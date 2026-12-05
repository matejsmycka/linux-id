package fprintd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

var ErrNoMatch = errors.New("fprintd: fingerprint did not match an enrolled finger")

const (
	maxAttempts   = 3
	attemptGap    = 500 * time.Millisecond
	settleDelay   = 100 * time.Millisecond
	totalDeadline = 30 * time.Second
)

const (
	fprintBusName      = "net.reactivated.Fprint"
	verifyStatusSignal = "net.reactivated.Fprint.Device.VerifyStatus"
)

// signalOrigin identifies the one sender and device that can report a verify result.
// The bus also delivers signals that other clients send directly to this connection.
type signalOrigin struct {
	sender string
	path   dbus.ObjectPath
}

func (o signalOrigin) accepts(sig *dbus.Signal) bool {
	return sig.Sender == o.sender && sig.Path == o.path && sig.Name == verifyStatusSignal
}

// fprintdOrigin must run after a call to fprintd, because the bus starts fprintd on demand.
func fprintdOrigin(conn *dbus.Conn, device dbus.ObjectPath) (signalOrigin, error) {
	var owner string
	call := conn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, fprintBusName)
	if err := call.Store(&owner); err != nil {
		return signalOrigin{}, fmt.Errorf("get fprintd bus owner: %w", err)
	}
	return signalOrigin{sender: owner, path: device}, nil
}

func drainSignals(ch <-chan *dbus.Signal) int {
	n := 0
	for {
		select {
		case <-ch:
			n++
		default:
			return n
		}
	}
}

type Result struct {
	OK    bool
	Error error
}

type Fprintd struct {
	mu     sync.Mutex
	active chan Result
}

func New() *Fprintd { return &Fprintd{} }

// VerifyPresence starts a fingerprint scan that is stopped when ctx is done.
// onRetry, if not nil, is called from the scan's goroutine each time a finger
// did not match and the scan starts another attempt.
// If a scan is already in progress, returns the same result channel
// (deduplication for browser retries); that scan keeps the context and
// onRetry it was started with.
func (f *Fprintd) VerifyPresence(ctx context.Context, onRetry func()) (chan Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.active != nil {
		return f.active, nil
	}

	ch := make(chan Result, 1)
	f.active = ch
	go func() {
		err := verifyFingerprint(ctx, onRetry)
		result := Result{OK: err == nil, Error: err}
		f.mu.Lock()
		f.active = nil
		f.mu.Unlock()
		ch <- result
	}()
	return ch, nil
}

func verifyFingerprint(parent context.Context, onRetry func()) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()

	manager := conn.Object("net.reactivated.Fprint",
		dbus.ObjectPath("/net/reactivated/Fprint/Manager"))
	var devices []dbus.ObjectPath
	if err := manager.Call("net.reactivated.Fprint.Manager.GetDevices", 0).Store(&devices); err != nil {
		return err
	}
	if len(devices) == 0 {
		return fmt.Errorf("no fingerprint devices found")
	}

	device := conn.Object("net.reactivated.Fprint", devices[0])

	origin, err := fprintdOrigin(conn, devices[0])
	if err != nil {
		return err
	}

	// Subscribe to VerifyStatus signals BEFORE VerifyStart so the first
	// status update from the sensor cannot race ahead of our channel.
	// Scoping by sender + object path keeps the match strict.
	if err := conn.AddMatchSignal(
		dbus.WithMatchSender("net.reactivated.Fprint"),
		dbus.WithMatchInterface("net.reactivated.Fprint.Device"),
		dbus.WithMatchMember("VerifyStatus"),
		dbus.WithMatchObjectPath(devices[0]),
	); err != nil {
		return err
	}
	sigCh := make(chan *dbus.Signal, 4)
	conn.Signal(sigCh)

	if err := device.Call("net.reactivated.Fprint.Device.Claim", 0, "").Err; err != nil {
		return err
	}
	defer device.Call("net.reactivated.Fprint.Device.Release", 0)

	if err := device.Call("net.reactivated.Fprint.Device.VerifyStart", 0, "any").Err; err != nil {
		return err
	}
	defer device.Call("net.reactivated.Fprint.Device.VerifyStop", 0)

	ctx, cancel := context.WithTimeout(parent, totalDeadline)
	defer cancel()

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			log.Printf("fprintd: attempt %d/%d (previous: no-match), restarting verify", attempt, maxAttempts)
			if onRetry != nil {
				onRetry()
			}
			device.Call("net.reactivated.Fprint.Device.VerifyStop", 0)
			select {
			case <-time.After(attemptGap):
			case <-ctx.Done():
				return verifyAbandoned(ctx)
			}
			if err := device.Call("net.reactivated.Fprint.Device.VerifyStart", 0, "any").Err; err != nil {
				return fmt.Errorf("VerifyStart on attempt %d: %w", attempt, err)
			}
		} else {
			log.Printf("fprintd: attempt %d/%d, awaiting fingerprint", attempt, maxAttempts)
		}

		select {
		case <-time.After(settleDelay):
		case <-ctx.Done():
			return verifyAbandoned(ctx)
		}
		if dropped := drainSignals(sigCh); dropped > 0 {
			log.Printf("fprintd: drained %d phantom signal(s) before attempt %d", dropped, attempt)
		}

		err := waitForVerifyResult(ctx, origin, sigCh)
		if err == nil {
			log.Printf("fprintd: attempt %d/%d matched", attempt, maxAttempts)
			return nil
		}
		if !errors.Is(err, ErrNoMatch) {
			log.Printf("fprintd: attempt %d/%d terminal failure: %v", attempt, maxAttempts, err)
			return err
		}
		lastErr = err
	}
	log.Printf("fprintd: all %d attempts exhausted with no match", maxAttempts)
	return lastErr
}

func waitForVerifyResult(ctx context.Context, origin signalOrigin, sigCh <-chan *dbus.Signal) error {
	for {
		select {
		case sig, open := <-sigCh:
			if !open {
				return fmt.Errorf("fprintd: bus connection closed")
			}
			if !origin.accepts(sig) {
				log.Printf("fprintd: ignored signal %q from %q on %q", sig.Name, sig.Sender, sig.Path)
				continue
			}
			if len(sig.Body) >= 2 {
				name, _ := sig.Body[0].(string)
				done, _ := sig.Body[1].(bool)
				log.Printf("fprintd: signal %q done=%v", name, done)
			}
			matched, terminal, err := processVerifyStatus(sig.Body)
			if matched {
				return nil
			}
			if terminal {
				return err
			}
		case <-ctx.Done():
			return verifyAbandoned(ctx)
		}
	}
}

// verifyAbandoned reports why the scan stopped before a result arrived.
func verifyAbandoned(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return fmt.Errorf("fingerprint verification cancelled: %w", ctx.Err())
	}
	return fmt.Errorf("fingerprint verification timed out: %w", context.DeadlineExceeded)
}

func processVerifyStatus(body []interface{}) (matched, terminal bool, err error) {
	if len(body) < 2 {
		return false, false, nil
	}
	result, _ := body[0].(string)
	done, _ := body[1].(bool)
	if !done {
		return false, false, nil
	}
	if result == "verify-match" {
		return true, true, nil
	}
	if result == "verify-no-match" {
		return false, true, ErrNoMatch
	}
	return false, true, fmt.Errorf("fingerprint verification failed: %s", result)
}
