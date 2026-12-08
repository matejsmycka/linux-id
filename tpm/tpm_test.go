package tpm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"os"
	"testing"
)

// These tests need a TPM. Set LINUX_ID_TEST_TPM to a device or an swtpm socket,
// for example the path that e2e/start-swtpm-socket.sh prints.
// Set LINUX_ID_TEST_TPM_ALT to a second TPM to test the hardware binding.
func testTPM(t *testing.T, env string) *TPM {
	t.Helper()
	path := os.Getenv(env)
	if path == "" {
		t.Skipf("%s is not set", env)
	}
	tpm, err := New(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	return tpm
}

func appParam(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func TestRegisterSignVerify(t *testing.T) {
	tpm := testTPM(t, "LINUX_ID_TEST_TPM")
	app := appParam("example.com")

	keyHandle, x, y, err := tpm.RegisterKey(app)
	if err != nil {
		t.Fatalf("RegisterKey: %v", err)
	}
	digest := sha256.Sum256([]byte("message"))
	sig, err := tpm.SignASN1(keyHandle, app, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}

	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("signature does not verify with the registered public key")
	}
}

func TestSignWithWrongAppParamFails(t *testing.T) {
	tpm := testTPM(t, "LINUX_ID_TEST_TPM")
	keyHandle, _, _, err := tpm.RegisterKey(appParam("example.com"))
	if err != nil {
		t.Fatalf("RegisterKey: %v", err)
	}
	digest := sha256.Sum256([]byte("message"))
	if _, err := tpm.SignASN1(keyHandle, appParam("evil.example"), digest[:]); err == nil {
		t.Fatal("key handle signed for a different application")
	}
}

// Every call flushes its transient objects. swtpm has only 3 object slots and
// no resource manager on a socket, so a leak fails this loop quickly.
func TestNoHandleLeak(t *testing.T) {
	tpm := testTPM(t, "LINUX_ID_TEST_TPM")
	app := appParam("example.com")
	digest := sha256.Sum256([]byte("message"))
	for i := 0; i < 10; i++ {
		keyHandle, _, _, err := tpm.RegisterKey(app)
		if err != nil {
			t.Fatalf("RegisterKey #%d: %v", i, err)
		}
		if _, err := tpm.SignASN1(keyHandle, app, digest[:]); err != nil {
			t.Fatalf("SignASN1 #%d: %v", i, err)
		}
	}
}

func TestKeyHandleBoundToTPM(t *testing.T) {
	tpmA := testTPM(t, "LINUX_ID_TEST_TPM")
	tpmB := testTPM(t, "LINUX_ID_TEST_TPM_ALT")
	app := appParam("example.com")

	keyHandle, _, _, err := tpmA.RegisterKey(app)
	if err != nil {
		t.Fatalf("RegisterKey: %v", err)
	}
	digest := sha256.Sum256([]byte("message"))
	if _, err := tpmB.SignASN1(keyHandle, app, digest[:]); err == nil {
		t.Fatal("key handle from TPM A signed on TPM B")
	}
}
