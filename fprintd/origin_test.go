package fprintd

import (
	"context"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

var testOrigin = signalOrigin{sender: ":1.42", path: "/net/reactivated/Fprint/Device/0"}

func signalFrom(o signalOrigin, body []interface{}) *dbus.Signal {
	return &dbus.Signal{Sender: o.sender, Path: o.path, Name: verifyStatusSignal, Body: body}
}

func TestWaitForVerifyResult_IgnoresForgedMatch(t *testing.T) {
	match := []interface{}{"verify-match", true}

	otherSender := signalFrom(testOrigin, match)
	otherSender.Sender = ":1.666"

	otherPath := signalFrom(testOrigin, match)
	otherPath.Path = "/net/reactivated/Fprint/Device/1"

	otherName := signalFrom(testOrigin, match)
	otherName.Name = "org.example.Fake.VerifyStatus"

	forged := map[string]*dbus.Signal{
		"other sender": otherSender,
		"other path":   otherPath,
		"other name":   otherName,
		"no origin":    {Body: match},
	}
	for name, sig := range forged {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			ch := make(chan *dbus.Signal, 1)
			ch <- sig
			if err := waitForVerifyResult(ctx, testOrigin, ch); err == nil {
				t.Errorf("forged signal was accepted as a match")
			}
		})
	}
}

func TestWaitForVerifyResult_ForgedSignalDoesNotHideRealResult(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ch := make(chan *dbus.Signal, 2)
	ch <- &dbus.Signal{Sender: ":1.666", Body: []interface{}{"verify-no-match", true}}
	ch <- signalFrom(testOrigin, []interface{}{"verify-match", true})
	if err := waitForVerifyResult(ctx, testOrigin, ch); err != nil {
		t.Errorf("err = %v, want nil", err)
	}
}

func TestWaitForVerifyResult_ClosedChannelReturnsError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ch := make(chan *dbus.Signal)
	close(ch)
	if err := waitForVerifyResult(ctx, testOrigin, ch); err == nil {
		t.Errorf("err = nil, want an error for a closed channel")
	}
}
