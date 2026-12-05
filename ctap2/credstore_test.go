package ctap2

import (
	"bytes"
	"testing"
)

func newTempStore(t *testing.T) *CredStore {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	return NewCredStore()
}

func mustSave(t *testing.T, cs *CredStore, credID, rpIDHash, userID string) {
	t.Helper()
	err := cs.Save(StoredCredential{
		CredID:   []byte(credID),
		RPIDHash: []byte(rpIDHash),
		UserID:   []byte(userID),
	})
	if err != nil {
		t.Fatalf("save %s: %s", credID, err)
	}
}

func TestSave_SameRPAndUserReplacesOldCredential(t *testing.T) {
	cs := newTempStore(t)
	mustSave(t, cs, "old", "rp", "alice")
	mustSave(t, cs, "new", "rp", "alice")

	got, err := cs.FindByRPID([]byte("rp"))
	if err != nil {
		t.Fatalf("find: %s", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d credentials, want 1", len(got))
	}
	if !bytes.Equal(got[0].CredID, []byte("new")) {
		t.Errorf("CredID = %q, want %q", got[0].CredID, "new")
	}
}

func TestSave_DifferentUsersAreKeptNewestLast(t *testing.T) {
	cs := newTempStore(t)
	mustSave(t, cs, "a1", "rp", "alice")
	mustSave(t, cs, "b1", "rp", "bob")
	mustSave(t, cs, "a2", "rp", "alice")

	got, err := cs.FindByRPID([]byte("rp"))
	if err != nil {
		t.Fatalf("find: %s", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d credentials, want 2", len(got))
	}
	if !bytes.Equal(got[0].CredID, []byte("b1")) || !bytes.Equal(got[1].CredID, []byte("a2")) {
		t.Errorf("order = %q, %q; want b1, a2", got[0].CredID, got[1].CredID)
	}
}

func TestSave_SameUserOnOtherRPIsKept(t *testing.T) {
	cs := newTempStore(t)
	mustSave(t, cs, "c1", "rp1", "alice")
	mustSave(t, cs, "c2", "rp2", "alice")

	for _, rp := range []string{"rp1", "rp2"} {
		got, err := cs.FindByRPID([]byte(rp))
		if err != nil || len(got) != 1 {
			t.Errorf("%s: got %d credentials (err=%v), want 1", rp, len(got), err)
		}
	}
}
