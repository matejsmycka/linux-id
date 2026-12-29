// Package notify shows a desktop notification while linux-id waits for the user.
//
// It is best effort: a missing session bus or notification service is logged
// and never delays or fails the request that the notification is about.
package notify

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/godbus/dbus/v5"
)

const (
	busName     = "org.freedesktop.Notifications"
	objectPath  = dbus.ObjectPath("/org/freedesktop/Notifications")
	callTimeout = 2 * time.Second
	maxBodyLen  = 200

	// Critical urgency keeps the notification on screen until it is closed.
	// Desktops hide a normal one after a few seconds, long before a scan ends.
	urgencyCritical = byte(2)
)

// Prompt is a notification that is shown until Close. Its methods do not block.
type Prompt struct {
	titles chan string
}

// Show displays a notification. The caller must call Close.
func Show(title, body string) *Prompt {
	p := &Prompt{titles: make(chan string, 8)}
	p.titles <- title
	go func() {
		if err := p.run(cleanBody(body)); err != nil {
			log.Printf("notify: %s", err)
		}
	}()
	return p
}

// Update replaces the title. It must not be called after Close.
func (p *Prompt) Update(title string) {
	select {
	case p.titles <- title:
	default: // The notification service is stuck; do not wait for it.
	}
}

// Close removes the notification. It must be called exactly once.
func (p *Prompt) Close() { close(p.titles) }

func (p *Prompt) run(body string) error {
	conn, err := dbus.Connect(sessionBusAddress())
	if err != nil {
		return fmt.Errorf("connect to session bus: %w", err)
	}
	defer conn.Close()
	service := conn.Object(busName, objectPath)

	var id uint32
	for title := range p.titles {
		if err := show(service, &id, title, body); err != nil {
			return fmt.Errorf("show notification: %w", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	// An error only means that the user already dismissed the notification.
	service.CallWithContext(ctx, busName+".CloseNotification", 0, id)
	return nil
}

// show displays the notification, or replaces it when id is already set.
func show(service dbus.BusObject, id *uint32, title, body string) error {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	hints := map[string]dbus.Variant{
		"urgency":   dbus.MakeVariant(urgencyCritical),
		"transient": dbus.MakeVariant(true),
	}
	return service.CallWithContext(ctx, busName+".Notify", 0,
		"linux-id", *id, "auth-fingerprint-symbolic", title, body,
		[]string{}, hints, int32(0)).Store(id)
}

// sessionBusAddress never starts a new bus, unlike dbus.ConnectSessionBus.
func sessionBusAddress() string {
	if addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" && addr != "autolaunch:" {
		return addr
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	return "unix:path=" + dbus.EscapeBusAddressValue(dir+"/bus")
}

var markupEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// cleanBody makes text that contains an RP ID safe to display. The RP ID comes
// from the client, and notification services may parse the body as markup.
func cleanBody(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxBodyLen {
		s = string(r[:maxBodyLen]) + "…"
	}
	return markupEscaper.Replace(s)
}
