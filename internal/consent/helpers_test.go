package consent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/safeexec"
	"github.com/amipatched/amipatched/internal/store"
)

// TestMain replaces every seam that could touch the real machine with a
// fake that fails loudly. No test in this package ever starts a real dialog
// program or opens the real terminal; tests that need a dialog or terminal
// install their own fakes.
func TestMain(m *testing.M) {
	runCommand = func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
		panic(fmt.Sprintf("test tried to run a real command: %q", argv))
	}
	openTerminal = func() (terminal, error) { return nil, errors.New("no terminal in tests") }
	findDialogs = func() []backend { return nil }
	systemPath = func(name string) (string, error) { return "", errors.New("no system tools in tests") }
	getenv = func(string) string { return "" }
	os.Exit(m.Run())
}

// --- plans ---

func testStep(id string, risk model.RiskClass) model.Step {
	return model.Step{
		ID:            id,
		Manager:       "brew",
		Summary:       "Update PHP 8.3.30 → 8.3.36 (Homebrew)",
		Target:        model.StepTarget{Name: "php", From: "8.3.30", To: "8.3.36"},
		Commands:      []model.Command{{Argv: []string{"/opt/homebrew/bin/brew", "upgrade", "php@8.3"}}},
		Risk:          risk,
		Reversibility: model.Reversible,
	}
}

func testPlan(steps ...model.Step) *model.Plan {
	p := &model.Plan{Schema: model.PlanSchema, ID: "pl_test123", Steps: steps}
	p.Seal()
	return p
}

func memStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func outcomes(t *testing.T, st *store.Store, outcome string) int {
	t.Helper()
	n, err := st.ConsentOutcomesSince(context.Background(), time.Unix(0, 0), outcome)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// --- fake dialog ---

// fakeDialog is a dialog backend that records each box it is asked to show
// and answers from a script of process results.
type fakeDialog struct {
	mu      sync.Mutex
	boxes   []dialogBox
	results []*safeexec.Result
	err     error
}

// install makes approve() find this dialog and routes runCommand to it.
func (f *fakeDialog) install(t *testing.T) {
	t.Helper()
	b := backend{
		name:           "fake",
		commandsButton: true,
		selfTimeout:    true,
		argv: func(box dialogBox) ([]string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.boxes = append(f.boxes, box)
			return []string{"/fake/dialog"}, nil
		},
		parse: parseOsascript,
	}
	setSeam(t, &findDialogs, func() []backend { return []backend{b} })
	setSeam(t, &runCommand, func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if argv[0] != "/fake/dialog" {
			t.Fatalf("unexpected command %q", argv)
		}
		if f.err != nil {
			return nil, f.err
		}
		if len(f.results) == 0 {
			t.Fatal("fake dialog shown more often than scripted")
		}
		r := f.results[0]
		f.results = f.results[1:]
		return r, nil
	})
}

func clicked(label string) *safeexec.Result {
	return &safeexec.Result{Stdout: []byte("button:" + label + "\n")}
}

// --- fake terminal ---

// fakeTerminal is what the human "types" (in) and what they see (out).
type fakeTerminal struct {
	in  io.Reader
	out lockedBuffer
}

func (f *fakeTerminal) Read(p []byte) (int, error)  { return f.in.Read(p) }
func (f *fakeTerminal) Write(p []byte) (int, error) { return f.out.Write(p) }
func (f *fakeTerminal) Close() error                { return nil }

type lockedBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b = append(l.b, p...)
	return len(p), nil
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b)
}

// setSeam swaps a package variable for the duration of a test.
func setSeam[T any](t *testing.T, v *T, fake T) {
	t.Helper()
	old := *v
	*v = fake
	t.Cleanup(func() { *v = old })
}
