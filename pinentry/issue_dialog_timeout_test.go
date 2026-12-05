package pinentry

import (
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Issue: the confirm dialog had no timeout, but the CTAP2 handler stops after 35 s.
// A dialog that the user did not answer stayed open.
// Each subsequent request then failed with "other request already in progress".

// unansweredDialog is a pinentry in which the user never clicks.
// It obeys SETTIMEOUT, but it counts each second as one millisecond.
type unansweredDialog struct {
	mu          sync.Mutex
	lastCommand string
	timeout     time.Duration
	closed      chan struct{}
	closeOnce   sync.Once
}

func newUnansweredDialog() *unansweredDialog {
	return &unansweredDialog{closed: make(chan struct{})}
}

func (d *unansweredDialog) Start(string, []string) error { return nil }

func (d *unansweredDialog) Close() error {
	d.closeOnce.Do(func() { close(d.closed) })
	return nil
}

func (d *unansweredDialog) Write(b []byte) (int, error) {
	command := strings.TrimSpace(string(b))

	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastCommand = command
	if seconds, found := strings.CutPrefix(command, "SETTIMEOUT "); found {
		n, _ := strconv.Atoi(seconds)
		d.timeout = time.Duration(n) * time.Millisecond
	}
	return len(b), nil
}

func (d *unansweredDialog) ReadLine() ([]byte, bool, error) {
	d.mu.Lock()
	waitsForUser := strings.HasPrefix(d.lastCommand, "CONFIRM")
	timeout := d.timeout
	d.mu.Unlock()

	if !waitsForUser {
		return []byte("OK"), false, nil
	}

	var dialogTimedOut <-chan time.Time
	if timeout > 0 {
		dialogTimedOut = time.After(timeout)
	}
	select {
	case <-dialogTimedOut:
		return []byte("ERR 83886142 Timeout"), false, nil
	case <-d.closed:
		return nil, false, io.EOF
	}
}

func TestIssue_UnansweredDialogDoesNotBlockNextRequest(t *testing.T) {
	pe := New()
	pe.process = newUnansweredDialog()

	first, err := pe.ConfirmGeneric("FIDO2 Authenticate: first.example")
	if err != nil {
		t.Fatalf("first request: %s", err)
	}

	select {
	case result := <-first:
		if result.OK {
			t.Fatalf("the request was approved, but the user did not click")
		}
	case <-time.After(time.Second):
		t.Fatalf("the dialog is still open after its timeout")
	}

	// The first request is done. A request for a different site must get its own dialog.
	deadline := time.Now().Add(time.Second)
	for {
		_, err := pe.ConfirmGeneric("FIDO2 Authenticate: second.example")
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("second request refused: %s", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
