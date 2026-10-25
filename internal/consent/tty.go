package consent

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"strings"
	"time"
)

// The terminal channel (no GUI, e.g. a VPS over SSH, or --tty).
//
// amipatched opens the controlling terminal itself (/dev/tty on Unix,
// CONIN$/CONOUT$ on Windows) instead of using stdin/stdout. When an agent
// runs `amipatched apply`, the agent owns stdin and stdout: it could pipe in
// "yes" or read a code from stdout and send it back. The controlling
// terminal is the window the human is looking at, which the agent's tool
// call doesn't read from or write to.
//
// The human sees the full plan and a random 4-character code, and types the
// code back. A random code (rather than "y/n") means typed-ahead or
// replayed input can't approve: nobody knows the code before it is shown.
//
// Honest limit: a program that creates its own pseudo-terminal (expect,
// script, a pty library) and runs amipatched inside it *is* that process's
// controlling terminal, and can read the code and type it. Doing that takes
// unrestricted shell access, and with that an agent could run the package
// manager directly; amipatched can't stop that path (threat model B3,
// "agent with unrestricted shell", out of scope). On a desktop the dialog
// is the default channel and is not affected.

// codeAlphabet has no characters that are easy to confuse when reading or
// typing: no 0/O, 1/I/L, 2/Z, 5/S, 8/B, 6/G.
const codeAlphabet = "ACDEFHJKMNPQRTUVWXY34679"

const (
	codeLength   = 4 // 24^4 = 331,776 codes, ~18 bits
	codeAttempts = 3
	maxInputLine = 256
)

// terminal is the controlling terminal: what the human reads and types on.
type terminal interface {
	io.Reader
	io.Writer
	Close() error
}

// openTerminal is a test seam; production uses the platform implementation.
var openTerminal = openControllingTerminal

// newCode returns a random code from codeAlphabet using crypto/rand.
// Rejection sampling keeps every character equally likely (a plain modulo
// would favour the first few letters).
func newCode() (string, error) {
	const n = len(codeAlphabet)
	limit := 256 - 256%n // largest multiple of n that fits in a byte
	out := make([]byte, 0, codeLength)
	buf := make([]byte, 16)
	for len(out) < codeLength {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("generating approval code: %w", err)
		}
		for _, b := range buf {
			if int(b) < limit && len(out) < codeLength {
				out = append(out, codeAlphabet[int(b)%n])
			}
		}
	}
	return string(out), nil
}

// askOnTerminal prints the plan and asks for the code. It returns nil when
// the right code was typed, ErrDeclined when the human cancelled or got it
// wrong three times, ErrTimeout when time ran out, or the context's error.
func askOnTerminal(ctx context.Context, t io.ReadWriter, pr prompt, timeout time.Duration) error {
	code, err := newCode()
	if err != nil {
		return err
	}
	return askCode(ctx, t, pr, code, timeout)
}

// askCode is askOnTerminal with a known code (so tests can type it).
func askCode(ctx context.Context, t io.ReadWriter, pr prompt, code string, timeout time.Duration) error {
	fmt.Fprint(t, "\n"+pr.ttyText())

	lines, stop := readLines(t)
	defer close(stop)
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for left := codeAttempts; left > 0; left-- {
		fmt.Fprintf(t, "\nType %s and press Enter to approve (or just press Enter to cancel): ", code)
		var line string
		var ok bool
		select {
		case <-ctx.Done():
			fmt.Fprint(t, "\nCancelled. Nothing was changed.\n")
			return ctx.Err()
		case <-timer.C:
			fmt.Fprint(t, "\nNo answer in time. Nothing was changed.\n")
			return ErrTimeout
		case line, ok = <-lines:
		}
		answer := strings.TrimSpace(line)
		switch {
		case !ok || isCancelWord(answer): // end of input (Ctrl-D), Enter, "n", "no", ...
			fmt.Fprint(t, "Cancelled. Nothing was changed.\n")
			return ErrDeclined
		case strings.EqualFold(answer, code):
			fmt.Fprint(t, "Approved.\n")
			return nil
		case left > 1:
			fmt.Fprintf(t, "That doesn't match. %d %s left.\n", left-1, plural(left-1, "try", "tries"))
		}
	}
	fmt.Fprint(t, "That doesn't match. Cancelled; nothing was changed.\n")
	return ErrDeclined
}

func isCancelWord(s string) bool {
	switch strings.ToLower(s) {
	case "", "n", "no", "q", "quit", "c", "cancel":
		return true
	}
	return false
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// readLines reads lines in a goroutine so the caller can give up on a
// timeout. Over-long lines are cut (an answer is 4 characters). The channel
// is closed at end of input; closing stop lets the goroutine exit.
func readLines(r io.Reader) (<-chan string, chan<- struct{}) {
	lines := make(chan string)
	stop := make(chan struct{})
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, maxInputLine), maxInputLine)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-stop:
				return
			}
		}
		if sc.Err() == bufio.ErrTooLong {
			select {
			case lines <- "(too long)":
			case <-stop:
			}
		}
	}()
	return lines, stop
}
