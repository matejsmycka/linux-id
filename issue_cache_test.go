package main

import (
	"context"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
	"github.com/matejsmycka/linux-id/ctap2"
	"github.com/matejsmycka/linux-id/fidohid"
)

// Issue: one approval opened a 5 s window in which each CTAP2 request passed without a prompt.
// A different site could get a signed assertion, with the UV flag, and the user saw nothing.

// newFingerprintServer returns a server with one passkey for each RP.
// Its verifier is the approval cache with a fake fingerprint sensor behind it.
func newFingerprintServer(t *testing.T, rpIDs ...string) (*server, *fakeVerifier) {
	t.Helper()
	sensor := &fakeVerifier{performsUV: true, nextResult: VerifyResult{OK: true}}
	s := newTestServer(t, sensor, nil)
	for _, rpID := range rpIDs {
		registerCred(t, s, rpID, rpID, "alice", true)
	}
	sensor.callCount = 0
	s.verifier = newCachingVerifier(sensor)
	return s, sensor
}

func signIn(t *testing.T, s *server, rpID string) ctap2Write {
	t.Helper()
	resp := &fakeResponder{}
	payload := makeAssertionCBOR(t, rpID, nil, nil)
	s.handleGetAssertion(context.Background(), resp, fidohid.AuthEvent{}, payload)
	return resp.lastCtap2()
}

func hasUVFlag(t *testing.T, assertion []byte) bool {
	t.Helper()
	var top map[int]cbor.RawMessage
	if err := cbor.Unmarshal(assertion, &top); err != nil {
		t.Fatalf("decode assertion: %s", err)
	}
	var authData []byte
	if err := cbor.Unmarshal(top[2], &authData); err != nil {
		t.Fatalf("decode authData: %s", err)
	}
	const flagsOffset = 32
	return authData[flagsOffset]&ctap2.AuthFlagUV != 0
}

func TestIssue_ApprovalForOneSiteDoesNotSignInToAnotherSite(t *testing.T) {
	s, sensor := newFingerprintServer(t, "bank.example", "evil.example")

	bank := signIn(t, s, "bank.example")
	if bank.status != ctap2.StatusOK {
		t.Fatalf("bank.example: status = 0x%02x, want StatusOK", bank.status)
	}

	// Less than 5 s later, a different site asks. The user does not touch the sensor again.
	sensor.nextResult = VerifyResult{OK: false}
	evil := signIn(t, s, "evil.example")

	if sensor.callCount != 2 {
		t.Errorf("sensor was used %d time(s), want 2: evil.example needs its own scan", sensor.callCount)
	}
	if evil.status == ctap2.StatusOK {
		t.Fatalf("evil.example got a signed assertion without a scan (UV flag set: %v)", hasUVFlag(t, evil.data))
	}
}

func TestIssue_BrowserPreflightStillNeedsOnlyOneScan(t *testing.T) {
	s, sensor := newFingerprintServer(t, "bank.example")

	// A browser sends a preflight request and then the real request for one sign-in.
	for i := 1; i <= 2; i++ {
		if got := signIn(t, s, "bank.example"); got.status != ctap2.StatusOK {
			t.Fatalf("request %d: status = 0x%02x, want StatusOK", i, got.status)
		}
	}
	if sensor.callCount != 1 {
		t.Errorf("sensor was used %d time(s), want 1", sensor.callCount)
	}
}
