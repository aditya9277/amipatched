// Package update executes approved plans: journal first, run argv-only
// commands with a clean environment, verify, run tests if approved, roll back
// automatically on failure, and record everything for undo.
package update

import (
	"context"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/store"
)

// Verifier re-checks the machine after a step. The app supplies one backed by
// a targeted re-inventory. It returns the version now installed for the step's
// target (empty if absent).
type Verifier interface {
	InstalledVersion(ctx context.Context, step model.Step) (string, error)
}

// Options control execution.
type Options struct {
	Home       string
	JournalDir string
	Branch     bool // create a git branch amipatched/<plan-id> in each project before changing it
	Verifier   Verifier
	Logf       func(format string, args ...any)
}

// Apply runs the approved steps of a plan. It re-checks preconditions first,
// refuses any step not covered by the approval, and never runs a shell.
func Apply(ctx context.Context, st *store.Store, p *model.Plan, a *model.Approval, opts Options) (*model.Change, error) {
	return apply(ctx, st, p, a, opts)
}

// UndoPlan builds a plan that reverses a previous change (restoring journaled
// files and running the recorded undo commands). It must be approved like any plan.
func UndoPlan(ctx context.Context, st *store.Store, changeID string) (*model.Plan, error) {
	return undoPlan(ctx, st, changeID)
}
