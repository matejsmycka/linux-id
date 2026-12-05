package ctap2

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
)

// StoredCredential is a resident credential entry persisted to disk.
type StoredCredential struct {
	CredID      []byte `json:"credId"`
	RPIDHash    []byte `json:"rpIdHash"`
	RPID        string `json:"rpId"`
	RPName      string `json:"rpName"`
	UserID      []byte `json:"userId"`
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
}

// CredStore persists resident credentials in a JSON file, by default
// ~/.config/linux-id/creds.json.
type CredStore struct {
	path string
}

// DefaultCredStorePath returns ~/.config/linux-id/creds.json.
func DefaultCredStorePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".config", "linux-id", "creds.json")
}

// NewCredStore returns a CredStore backed by DefaultCredStorePath.
func NewCredStore() *CredStore {
	return NewCredStoreAt(DefaultCredStorePath())
}

// NewCredStoreAt returns a CredStore backed by the file at path.
func NewCredStoreAt(path string) *CredStore {
	return &CredStore{path: path}
}

func (cs *CredStore) load() ([]StoredCredential, error) {
	data, err := os.ReadFile(cs.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var creds []StoredCredential
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, err
	}
	return creds, nil
}

func (cs *CredStore) store(creds []StoredCredential) error {
	if err := os.MkdirAll(filepath.Dir(cs.path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return err
	}
	tmp := cs.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, cs.path)
}

// Save adds c as the newest entry.
// Save removes each entry that has the same CredID, or the same RP and user (CTAP 2.1 §6.1.2).
func (cs *CredStore) Save(c StoredCredential) error {
	creds, err := cs.load()
	if err != nil {
		return err
	}
	kept := make([]StoredCredential, 0, len(creds)+1)
	for _, existing := range creds {
		if !c.replaces(existing) {
			kept = append(kept, existing)
		}
	}
	return cs.store(append(kept, c))
}

func (c StoredCredential) replaces(old StoredCredential) bool {
	if bytes.Equal(old.CredID, c.CredID) {
		return true
	}
	sameRP := bytes.Equal(old.RPIDHash, c.RPIDHash)
	sameUser := bytes.Equal(old.UserID, c.UserID)
	return sameRP && sameUser
}

// FindByRPID returns all credentials whose RPIDHash matches. The newest entry is last.
func (cs *CredStore) FindByRPID(rpIdHash []byte) ([]StoredCredential, error) {
	creds, err := cs.load()
	if err != nil {
		return nil, err
	}
	var result []StoredCredential
	for _, c := range creds {
		if bytes.Equal(c.RPIDHash, rpIdHash) {
			result = append(result, c)
		}
	}
	return result, nil
}

// List returns every stored credential, oldest first.
func (cs *CredStore) List() ([]StoredCredential, error) {
	return cs.load()
}

// Wipe empties the store. It is used by authenticatorReset, which retires
// every credential anyway.
func (cs *CredStore) Wipe() error {
	return cs.store(nil)
}
