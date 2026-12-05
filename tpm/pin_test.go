package tpm

import (
	"bytes"
	"testing"
)

// A sealed PIN object accepts its PIN and refuses another. Makes exactly one
// wrong guess against the real TPM's dictionary attack counter.
func TestPINObject_TPM(t *testing.T) {
	tp := realTPM(t)
	pin := bytes.Repeat([]byte{0x42}, 16)
	blob, err := tp.SealPIN(pin)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, pin) {
		t.Fatal("PIN hash appears in the blob")
	}
	if ok, err := tp.CheckPIN(blob, pin); !ok || err != nil {
		t.Fatalf("right PIN: %v, %v", ok, err)
	}
	if ok, err := tp.CheckPIN(blob, bytes.Repeat([]byte{0x43}, 16)); ok || err != nil {
		t.Fatalf("wrong PIN: %v, %v", ok, err)
	}
	if ok, err := tp.CheckPIN(blob, pin); !ok || err != nil {
		t.Fatalf("right PIN after a wrong one: %v, %v", ok, err)
	}
	if _, err := tp.CheckPIN(append([]byte{}, blob[:len(blob)-1]...), pin); err == nil {
		t.Fatal("truncated blob accepted")
	}
}
