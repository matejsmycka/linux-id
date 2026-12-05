//go:build e2etest

package main

import "context"

// approveVerifier approves every request as if the user had verified, so
// end-to-end tests can drive the real uhid transport with libfido2. It is only
// compiled with -tags e2etest.
type approveVerifier struct{}

func (approveVerifier) VerifyUser(context.Context, VerifyRequest) (<-chan VerifyResult, error) {
	ch := make(chan VerifyResult, 1)
	ch <- VerifyResult{OK: true}
	return ch, nil
}

func (approveVerifier) PerformsUV() bool { return true }

func init() { testVerifiers["e2e-approve"] = func() UserVerifier { return approveVerifier{} } }
