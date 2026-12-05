package main

import (
	"context"
	"strings"
	"testing"
)

// verifyOK verifies a request whose prompt names its relying party, as the
// handlers' prompts do ("FIDO2 Authenticate: <rp>").
func verifyOK(t *testing.T, v UserVerifier, prompt string) {
	t.Helper()
	rpID := prompt[strings.LastIndex(prompt, " ")+1:]
	ch, err := v.VerifyUser(context.Background(), VerifyRequest{RPID: rpID, Prompt: prompt})
	if err != nil {
		t.Fatalf("VerifyUser(%q): %s", prompt, err)
	}
	if r := <-ch; !r.OK {
		t.Fatalf("VerifyUser(%q) result not OK: %+v", prompt, r)
	}
}

func TestCachingVerifier_DoesNotReuseApprovalForOtherRP(t *testing.T) {
	inner := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	v := newCachingVerifier(inner)

	verifyOK(t, v, "FIDO2 Authenticate: bank.example")
	verifyOK(t, v, "FIDO2 Authenticate: evil.example")

	if inner.callCount != 2 {
		t.Errorf("inner.callCount = %d, want 2: approval for one RP was reused for a different RP", inner.callCount)
	}
}

func TestCachingVerifier_DoesNotReuseAssertionApprovalForRegistration(t *testing.T) {
	inner := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	v := newCachingVerifier(inner)

	verifyOK(t, v, "FIDO2 Authenticate: bank.example")
	verifyOK(t, v, "FIDO2 Register: bank.example")

	if inner.callCount != 2 {
		t.Errorf("inner.callCount = %d, want 2: assertion approval was reused for a registration", inner.callCount)
	}
}

func TestCachingVerifier_ReusesApprovalForSamePrompt(t *testing.T) {
	inner := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	v := newCachingVerifier(inner)

	verifyOK(t, v, "FIDO2 Authenticate: bank.example")
	verifyOK(t, v, "FIDO2 Authenticate: bank.example")

	if inner.callCount != 1 {
		t.Errorf("inner.callCount = %d, want 1", inner.callCount)
	}
}

func TestCachingVerifier_NeverServesRequestsWithoutRP(t *testing.T) {
	inner := &fakeVerifier{nextResult: VerifyResult{OK: true}}
	v := newCachingVerifier(inner)
	for range 2 {
		ch, err := v.VerifyUser(context.Background(), VerifyRequest{Prompt: "FIDO2: select linux-id"})
		if err != nil {
			t.Fatal(err)
		}
		<-ch
	}
	if inner.callCount != 2 {
		t.Errorf("inner.callCount = %d, want 2: a request without an RP was served from the cache", inner.callCount)
	}
}
