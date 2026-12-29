package main

import (
	"bufio"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/matejsmycka/linux-id/fprintd"
	"github.com/matejsmycka/linux-id/notify"
)

// startTestBus runs a private bus that serves as both system and session bus.
func startTestBus(t *testing.T) *dbus.Conn {
	t.Helper()
	path, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon is not installed")
	}
	cmd := exec.Command(path, "--session", "--nofork", "--print-address")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	addr, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr = strings.TrimSpace(addr)
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", addr)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", addr)

	conn, err := dbus.Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func serve(t *testing.T, conn *dbus.Conn, name string, obj any, path dbus.ObjectPath, iface string) {
	t.Helper()
	if err := conn.Export(obj, path, iface); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.RequestName(name, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}
}

const testDevice = dbus.ObjectPath("/net/reactivated/Fprint/Device/0")

type fakeManager struct{}

func (fakeManager) GetDevices() ([]dbus.ObjectPath, *dbus.Error) {
	return []dbus.ObjectPath{testDevice}, nil
}

// fakeDevice reports the next result some time after each VerifyStart.
type fakeDevice struct {
	conn    *dbus.Conn
	results chan string
}

func (d fakeDevice) Claim(string) *dbus.Error { return nil }
func (d fakeDevice) Release() *dbus.Error     { return nil }
func (d fakeDevice) VerifyStop() *dbus.Error  { return nil }
func (d fakeDevice) VerifyStart(string) *dbus.Error {
	time.AfterFunc(300*time.Millisecond, func() {
		d.conn.Emit(testDevice, "net.reactivated.Fprint.Device.VerifyStatus", <-d.results, true)
	})
	return nil
}

type notifyEvent struct {
	call        string
	id          uint32
	title, body string
}

type fakeNotifications struct{ events chan notifyEvent }

func (n fakeNotifications) Notify(_ string, replaces uint32, _, title, body string,
	_ []string, _ map[string]dbus.Variant, _ int32) (uint32, *dbus.Error) {
	n.events <- notifyEvent{"notify", replaces, title, body}
	return 7, nil
}

func (n fakeNotifications) CloseNotification(id uint32) *dbus.Error {
	n.events <- notifyEvent{call: "close", id: id}
	return nil
}

func scanWithResults(t *testing.T, conn *dbus.Conn, prompt string, results ...string) VerifyResult {
	t.Helper()
	dev := fakeDevice{conn: conn, results: make(chan string, len(results))}
	for _, r := range results {
		dev.results <- r
	}
	serve(t, conn, "net.reactivated.Fprint", fakeManager{},
		"/net/reactivated/Fprint/Manager", "net.reactivated.Fprint.Manager")
	if err := conn.Export(dev, testDevice, "net.reactivated.Fprint.Device"); err != nil {
		t.Fatal(err)
	}

	fp := fprintd.New()
	fp.ShowPrompt = func(title, body string) fprintd.Prompt { return notify.Show(title, body) }
	ch, err := (&fprintdVerifier{fp: fp}).VerifyUser(prompt)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("scan did not finish")
		return VerifyResult{}
	}
}

func expectEvents(t *testing.T, events <-chan notifyEvent, want ...notifyEvent) {
	t.Helper()
	for i, w := range want {
		select {
		case got := <-events:
			if got != w {
				t.Errorf("event %d = %+v, want %+v", i, got, w)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("event %d missing, want %+v", i, w)
		}
	}
}

func TestNotify_ShownUpdatedAndClosed(t *testing.T) {
	const first, retry = "Touch the fingerprint sensor", "Fingerprint not recognized, try again"
	const body = "FIDO2 Authenticate: example.com"
	show := notifyEvent{"notify", 0, first, body}
	again := notifyEvent{"notify", 7, retry, body}
	closed := notifyEvent{call: "close", id: 7}

	tests := []struct {
		name    string
		results []string
		ok      bool
		want    []notifyEvent
	}{
		{"match", []string{"verify-match"}, true, []notifyEvent{show, closed}},
		{"retry then match", []string{"verify-no-match", "verify-match"}, true, []notifyEvent{show, again, closed}},
		{"no match", []string{"verify-no-match", "verify-no-match", "verify-no-match"}, false,
			[]notifyEvent{show, again, again, closed}},
		{"sensor failure", []string{"verify-disconnected"}, false, []notifyEvent{show, closed}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := startTestBus(t)
			n := fakeNotifications{events: make(chan notifyEvent, 16)}
			serve(t, conn, "org.freedesktop.Notifications", n,
				"/org/freedesktop/Notifications", "org.freedesktop.Notifications")
			if r := scanWithResults(t, conn, body, tt.results...); r.OK != tt.ok {
				t.Errorf("OK = %v (%v), want %v", r.OK, r.Error, tt.ok)
			}
			expectEvents(t, n.events, tt.want...)
		})
	}
}

func TestNotify_MissingServiceDoesNotFailScan(t *testing.T) {
	conn := startTestBus(t)
	if r := scanWithResults(t, conn, "x", "verify-match"); !r.OK {
		t.Errorf("scan failed without a notification service: %v", r.Error)
	}
}

func TestNotify_MissingSessionBusDoesNotFailScan(t *testing.T) {
	conn := startTestBus(t)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
	if r := scanWithResults(t, conn, "x", "verify-match"); !r.OK {
		t.Errorf("scan failed without a session bus: %v", r.Error)
	}
}

func TestNotify_BodyIsSanitized(t *testing.T) {
	conn := startTestBus(t)
	n := fakeNotifications{events: make(chan notifyEvent, 16)}
	serve(t, conn, "org.freedesktop.Notifications", n,
		"/org/freedesktop/Notifications", "org.freedesktop.Notifications")
	notify.Show("t", "<b>a&b</b>\n\u202e"+strings.Repeat("x", 300)).Close()
	got := <-n.events
	want := "&lt;b&gt;a&amp;b&lt;/b&gt;" + strings.Repeat("x", 190) + "…"
	if got.body != want {
		t.Errorf("body = %q, want %q", got.body, want)
	}
}
