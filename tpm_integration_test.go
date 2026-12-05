package main

import (
	"crypto/sha256"
	"os"
	"testing"
	"time"

	tpm2 "github.com/google/go-tpm/tpm2"
	"github.com/matejsmycka/linux-id/ctap2"
	"github.com/matejsmycka/linux-id/tpm"
)

// TestReset_TPM drives reset through the server against the real TPM:
// credentials registered on it, and legacy key handles, stop working after a
// reset (the NV counter moved and the legacy marker exists). Skipped unless
// LINUXID_TPM_TEST=1. Uses test NV indices, removed afterwards.
func TestReset_TPM(t *testing.T) {
	if os.Getenv("LINUXID_TPM_TEST") != "1" {
		t.Skip("set LINUXID_TPM_TEST=1 to run against /dev/tpmrm0")
	}
	tp, err := tpm.New("/dev/tpmrm0")
	if err != nil {
		t.Fatal(err)
	}
	oldGen, oldLegacy := tpm.GenerationIndex, tpm.LegacyRetiredIndex
	tpm.GenerationIndex, tpm.LegacyRetiredIndex = tpm2.TPMHandle(0x013C1DFD), tpm2.TPMHandle(0x013C1DFC)
	t.Cleanup(func() {
		tpm.UndefineGenerationForTest(tp)
		tpm.GenerationIndex, tpm.LegacyRetiredIndex = oldGen, oldLegacy
	})

	v := &fakeVerifier{performsUV: true, nextResult: VerifyResult{OK: true}}
	s := newTestServer(t, v, &fakePinentry{})
	s.signer, s.gens = tp, tp
	s.startedAt = time.Now()

	cred := registerCred(t, s, "tpm.example", "TPM", "alice", true)
	if got := assertWith(t, s, "tpm.example", cred); got != ctap2.StatusOK {
		t.Fatalf("credential on the TPM: 0x%02x", got)
	}
	app := sha256.Sum256([]byte("tpm.example"))
	legacy, _, _, err := tp.RegisterKey(app[:])
	if err != nil {
		t.Fatal(err)
	}
	if got := assertWith(t, s, "tpm.example", legacy); got != ctap2.StatusOK {
		t.Fatalf("legacy TPM key handle before reset: 0x%02x", got)
	}

	before, _ := tp.Generation()
	if got := ctapReset(t, s); got != ctap2.StatusOK {
		t.Fatalf("reset: 0x%02x", got)
	}
	if after, _ := tp.Generation(); after != before+1 {
		t.Fatalf("generation %d after reset from %d", after, before)
	}
	if got := assertWith(t, s, "tpm.example", cred); got != ctap2.StatusNoCredentials {
		t.Errorf("credential after reset: 0x%02x", got)
	}
	if got := assertWith(t, s, "tpm.example", legacy); got != ctap2.StatusNoCredentials {
		t.Errorf("legacy TPM key handle after reset: 0x%02x", got)
	}
}
