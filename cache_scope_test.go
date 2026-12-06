package main

import "testing"

func verifyOK(t *testing.T, v UserVerifier, prompt string) {
	t.Helper()
	ch, err := v.VerifyUser(prompt)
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
