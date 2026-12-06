package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
	"github.com/matejsmycka/linux-id/ctap2"
	"github.com/matejsmycka/linux-id/fidohid"
)

func assertedCredID(t *testing.T, payload []byte) []byte {
	t.Helper()
	var top map[int]cbor.RawMessage
	if err := cbor.Unmarshal(payload, &top); err != nil {
		t.Fatalf("decode assertion: %s", err)
	}
	var desc struct {
		ID []byte `cbor:"id"`
	}
	if err := cbor.Unmarshal(top[1], &desc); err != nil {
		t.Fatalf("decode credential descriptor: %s", err)
	}
	return desc.ID
}

func TestGetAssertion_UsesNewestResidentCredentialAfterReRegister(t *testing.T) {
	verifier := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	s := newTestServer(t, verifier, nil)

	registerCred(t, s, "example.com", "Example", "alice", true)
	newest := registerCred(t, s, "example.com", "Example", "alice", true)

	resp := &fakeResponder{}
	payload := makeAssertionCBOR(t, "example.com", nil, nil)
	s.handleGetAssertion(context.Background(), resp, fidohid.AuthEvent{}, payload)

	if got := resp.lastCtap2().status; got != ctap2.StatusOK {
		t.Fatalf("status = 0x%02x, want StatusOK", got)
	}
	if got := assertedCredID(t, resp.lastCtap2().data); !bytes.Equal(got, newest) {
		t.Errorf("assertion used a stale credential")
	}
}

func TestMakeCredential_ResidentKeyStoreFailureIsReported(t *testing.T) {
	verifier := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	s := newTestServer(t, verifier, nil)

	dir := filepath.Join(os.Getenv("HOME"), ".config", "linux-id")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %s", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "creds.json"), []byte("not json"), 0o600); err != nil {
		t.Fatalf("write: %s", err)
	}

	resp := &fakeResponder{}
	payload := makeMakeCredCBOR(t, "example.com", "Example", "alice", true, false)
	s.handleMakeCredential(context.Background(), resp, fidohid.AuthEvent{}, payload)

	if got := resp.lastCtap2().status; got != ctap2.StatusOther {
		t.Errorf("status = 0x%02x, want StatusOther (0x7F)", got)
	}
}
