package fprintd

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// Issue: a bus client can send a VerifyStatus signal directly to linux-id.
// The match rule does not stop such a signal.
// The old code read only the body, thus a forged "verify-match" was a fingerprint match.

// forgedMatch is the strongest forgery: correct device path and signal name, wrong sender.
func forgedMatch() *dbus.Signal {
	attacker := signalOrigin{sender: ":1.666", path: testOrigin.path}
	return signalFrom(attacker, []interface{}{"verify-match", true})
}

func TestIssue_ForgedMatchDoesNotApproveWrongFinger(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	bus := make(chan *dbus.Signal, 2)
	// The forged signal arrives before the sensor reports the wrong finger.
	bus <- forgedMatch()
	bus <- signalFrom(testOrigin, []interface{}{"verify-no-match", true})

	err := waitForVerifyResult(ctx, testOrigin, bus)
	if err == nil {
		t.Fatalf("a forged signal approved a finger that the sensor refused")
	}
	if !errors.Is(err, ErrNoMatch) {
		t.Errorf("err = %v, want ErrNoMatch from the sensor", err)
	}
}

func TestIssue_ForgedMatchDoesNotApproveWithoutScan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	bus := make(chan *dbus.Signal, 1)
	// Nobody touches the sensor. Only the forged signal arrives.
	bus <- forgedMatch()

	if err := waitForVerifyResult(ctx, testOrigin, bus); err == nil {
		t.Fatalf("a forged signal approved a request, but no finger was scanned")
	}
}
