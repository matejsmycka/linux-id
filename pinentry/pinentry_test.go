package pinentry

import (
	"strings"
	"testing"

	"github.com/twpayne/go-pinentry/v4"
)

// okProcess is a pinentry that records each command and replies OK.
type okProcess struct {
	lines []string
}

func (p *okProcess) Start(string, []string) error { return nil }
func (p *okProcess) Close() error                 { return nil }

func (p *okProcess) Write(b []byte) (int, error) {
	p.lines = append(p.lines, strings.TrimSpace(string(b)))
	return len(b), nil
}

func (p *okProcess) ReadLine() ([]byte, bool, error) {
	return []byte("OK"), false, nil
}

func TestClientOptions_SetDialogTimeout(t *testing.T) {
	proc := &okProcess{}
	options := append(clientOptions("pinentry", "FIDO2 Authenticate: example.com"), pinentry.WithProcess(proc))

	client, err := pinentry.NewClient(options...)
	if err != nil {
		t.Fatalf("NewClient: %s", err)
	}
	defer client.Close()

	want := "SETTIMEOUT 30"
	for _, line := range proc.lines {
		if line == want {
			return
		}
	}
	t.Errorf("pinentry did not receive %q; got %q", want, proc.lines)
}
