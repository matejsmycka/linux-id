package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/matejsmycka/linux-id/ctap2"
	"github.com/matejsmycka/linux-id/fidohid"
)

// Issue: the store kept each passkey that a user registered for one account.
// The login without a user name then used the oldest passkey.
// A site that deleted the old passkey refused that login.

// loginWithoutUserName does a GetAssertion with an empty allowList and returns the credential ID.
func loginWithoutUserName(t *testing.T, s *server, rpID string) []byte {
	t.Helper()
	resp := &fakeResponder{}
	payload := makeAssertionCBOR(t, rpID, nil, nil)
	s.handleGetAssertion(context.Background(), resp, fidohid.AuthEvent{}, payload)
	if got := resp.lastCtap2().status; got != ctap2.StatusOK {
		t.Fatalf("login at %s: status = 0x%02x, want StatusOK", rpID, got)
	}
	return assertedCredID(t, resp.lastCtap2().data)
}

func TestIssue_LoginAfterPasskeyIsRegisteredAgain(t *testing.T) {
	verifier := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	s := newTestServer(t, verifier, nil)

	// The site accepts one passkey for each account.
	acceptedBySite := map[string][]byte{}
	acceptedBySite["alice"] = registerCred(t, s, "shop.example", "Shop", "alice", true)

	// Alice deletes the passkey on the site and registers a new one.
	acceptedBySite["alice"] = registerCred(t, s, "shop.example", "Shop", "alice", true)

	offered := loginWithoutUserName(t, s, "shop.example")
	if !bytes.Equal(offered, acceptedBySite["alice"]) {
		t.Fatalf("the authenticator offered a passkey that the site deleted")
	}

	rpHash := rpIDHash("shop.example")
	stored, err := s.cs.FindByRPID(rpHash[:])
	if err != nil {
		t.Fatalf("read store: %s", err)
	}
	if len(stored) != 1 {
		t.Errorf("store has %d passkeys for alice at shop.example, want 1", len(stored))
	}
}

func TestIssue_SecondAccountDoesNotRemoveFirstAccount(t *testing.T) {
	verifier := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	s := newTestServer(t, verifier, nil)

	registerCred(t, s, "shop.example", "Shop", "alice", true)
	bob := registerCred(t, s, "shop.example", "Shop", "bob", true)

	rpHash := rpIDHash("shop.example")
	stored, err := s.cs.FindByRPID(rpHash[:])
	if err != nil {
		t.Fatalf("read store: %s", err)
	}
	if len(stored) != 2 {
		t.Fatalf("store has %d passkeys, want 2 (alice and bob)", len(stored))
	}

	// There is no account selection. The newest passkey is used.
	if offered := loginWithoutUserName(t, s, "shop.example"); !bytes.Equal(offered, bob) {
		t.Errorf("login did not use the newest passkey")
	}
}
