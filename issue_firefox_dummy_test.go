package main

import (
	"context"
	"strings"
	"testing"

	"github.com/matejsmycka/linux-id/ctap2"
	"github.com/matejsmycka/linux-id/fidohid"
)

func TestIssue45_FirefoxDummyTouchRequestDoesNotPrompt(t *testing.T) {
	verifier := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	s := newTestServer(t, verifier, nil)

	dummy := &fakeResponder{}
	s.handleMakeCredential(context.Background(), dummy, fidohid.AuthEvent{},
		makeMakeCredCBOR(t, "make.me.blink", "", "dummy", false, false))
	if got := dummy.lastCtap2().status; got != ctap2.StatusOK {
		t.Fatalf("dummy touch request: status = 0x%02x, want StatusOK", got)
	}

	real := &fakeResponder{}
	s.handleMakeCredential(context.Background(), real, fidohid.AuthEvent{},
		makeMakeCredCBOR(t, "github.com", "GitHub", "alice", false, false))
	if got := real.lastCtap2().status; got != ctap2.StatusOK {
		t.Fatalf("real request: status = 0x%02x, want StatusOK", got)
	}

	if verifier.callCount != 1 {
		t.Errorf("user was asked %d times for one sign-in, want 1; asked for %q",
			verifier.callCount, verifier.prompts)
	}
	if len(verifier.prompts) != 1 || !strings.Contains(verifier.prompts[0], "github.com") {
		t.Errorf("prompts = %q, want one naming the real relying party", verifier.prompts)
	}
}

func TestIssue45_RealRequestStillPromptsWhenDummyIsAbsent(t *testing.T) {
	verifier := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	s := newTestServer(t, verifier, nil)

	resp := &fakeResponder{}
	s.handleMakeCredential(context.Background(), resp, fidohid.AuthEvent{},
		makeMakeCredCBOR(t, "github.com", "GitHub", "alice", false, false))
	if got := resp.lastCtap2().status; got != ctap2.StatusOK {
		t.Fatalf("status = 0x%02x, want StatusOK", got)
	}
	if verifier.callCount != 1 {
		t.Errorf("callCount = %d, want 1", verifier.callCount)
	}
}

func TestIssue45_DummyTouchRequestIsNotApprovedForAnotherRP(t *testing.T) {
	verifier := &fakeVerifier{nextResult: VerifyResult{OK: false}}
	s := newTestServer(t, verifier, nil)
	s.verifier = newCachingVerifier(verifier)

	dummy := &fakeResponder{}
	s.handleMakeCredential(context.Background(), dummy, fidohid.AuthEvent{},
		makeMakeCredCBOR(t, "make.me.blink", "", "dummy", false, false))
	if got := dummy.lastCtap2().status; got != ctap2.StatusOK {
		t.Fatalf("dummy touch request: status = 0x%02x, want StatusOK", got)
	}

	real := &fakeResponder{}
	s.handleMakeCredential(context.Background(), real, fidohid.AuthEvent{},
		makeMakeCredCBOR(t, "github.com", "GitHub", "alice", false, false))
	if got := real.lastCtap2().status; got == ctap2.StatusOK {
		t.Fatal("the skipped dummy prompt approved a registration the user refused")
	}
}
