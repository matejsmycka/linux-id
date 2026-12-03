package pinentry

import (
	"crypto/rand"
	"errors"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/twpayne/go-pinentry/v4"
)

func New() *Pinentry {
	return &Pinentry{}
}

type Pinentry struct {
	mu            sync.Mutex
	activeRequest *request

	// process replaces the pinentry program. Only tests set it.
	process pinentry.Process
}

type request struct {
	timeout       time.Duration
	pendingResult chan Result
	extendTimeout chan time.Duration

	challengeParam   [32]byte
	applicationParam [32]byte
}

type Result struct {
	OK    bool
	Error error
}

const (
	defaultTimeout       = 2 * time.Second
	clientGoneTimeoutErr = "client is likely gone"
	timeoutErr           = "request timed out"
	anotherRequestErr    = "another request is already in progress"
)

func (pe *Pinentry) ConfirmPresence(prompt string, challengeParam, applicationParam [32]byte) (chan Result, error) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	timeout := 2 * time.Second

	if pe.activeRequest != nil {
		if challengeParam != pe.activeRequest.challengeParam || applicationParam != pe.activeRequest.applicationParam {
			return nil, errors.New("other request already in progress")
		}

		extendTimeoutChan := pe.activeRequest.extendTimeout

		go func() {
			select {
			case extendTimeoutChan <- timeout:
			case <-time.After(timeout):
			}
		}()

		return pe.activeRequest.pendingResult, nil
	}

	pe.activeRequest = &request{
		timeout:          timeout,
		challengeParam:   challengeParam,
		applicationParam: applicationParam,
		pendingResult:    make(chan Result),
		extendTimeout:    make(chan time.Duration),
	}

	go pe.prompt(pe.activeRequest, prompt)

	return pe.activeRequest.pendingResult, nil
}

// dialogTimeout must be less than the 35 s CTAP2 handler timeout in package main.
// If the dialog stays open after the handler stops, it blocks all subsequent requests.
const dialogTimeout = 30 * time.Second

func clientOptions(binary, prompt string) []pinentry.ClientOption {
	return []pinentry.ClientOption{
		pinentry.WithBinaryName(binary),
		pinentry.WithDesc(prompt),
		pinentry.WithTitle("LINUX-ID"),
		pinentry.WithPrompt("LINUX-ID"),
		pinentry.WithTimeout(dialogTimeout),
	}
}

func (pe *Pinentry) prompt(req *request, prompt string) {
	sendResult := func(r Result) {
		select {
		case req.pendingResult <- r:
		case <-time.After(req.timeout):
			// we expect requests to come in every ~750ms.
			// If we've been waiting for 2 seconds the client
			// is likely gone.
		}

		pe.mu.Lock()
		pe.activeRequest = nil
		pe.mu.Unlock()
	}

	clientBinary := FindPinentryGUIPath()
	if clientBinary == "" {
		log.Printf("Failed to detect gui pinentry binary. Falling back to default `pinentry`")
		clientBinary = "pinentry"
	}

	options := clientOptions(clientBinary, prompt)
	if pe.process != nil {
		options = append(options, pinentry.WithProcess(pe.process))
	}

	client, err := pinentry.NewClient(options...)
	if err != nil {
		sendResult(Result{Error: err})
		return
	}
	defer client.Close()

	confirmed, err := client.Confirm(prompt)
	if err != nil {
		sendResult(Result{Error: err})
		return
	}

	timer := time.NewTimer(req.timeout)

	for {
		select {
		case ok := <-func() chan bool {
			result := make(chan bool, 1)
			result <- confirmed
			return result
		}():
			sendResult(Result{OK: ok})
			return

		case <-timer.C:
			sendResult(Result{OK: false, Error: errors.New(timeoutErr)})
			return

		case d := <-req.extendTimeout:
			if !timer.Stop() {
				<-timer.C
			}
			timer.Reset(d)
		}
	}
}

// ConfirmGeneric shows a confirmation dialog without challenge-based deduplication.
// Use this for CTAP2 operations where browser retries don't occur.
func (pe *Pinentry) ConfirmGeneric(prompt string) (chan Result, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	return pe.ConfirmPresence(prompt, nonce, nonce)
}

func FindPinentryGUIPath() string {
	if path := os.Getenv("PINENTRY_PATH"); path != "" {
		if p, _ := exec.LookPath(path); p != "" {
			return p
		}
	}

	candidates := []string{
		"pinentry",
		"pinentry-gtk",
		"pinentry-qt",
		"pinentry-qt5",
		"pinentry-qt4",
		"pinentry-x11",
		"pinentry-fltk",
	}
	for _, candidate := range candidates {
		p, _ := exec.LookPath(candidate)
		if p != "" {
			return p
		}
	}
	return ""
}
