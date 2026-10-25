package mcp

import (
	"context"

	"github.com/amipatched/amipatched/internal/app"
	"github.com/amipatched/amipatched/internal/model"
)

// backend is the slice of *app.App that the MCP server uses.
//
// Why an interface: the tools only translate between MCP and the app API, so
// tests can drive a real client↔server session against a fake backend
// without scanning a machine or showing approval dialogs. *app.App satisfies
// it directly; the compile-time check below keeps the two in sync.
//
// Note what is NOT here: there is no method that approves a plan. Apply and
// Undo ask amipatched's consent package for a human decision; the MCP layer
// can only ask.
type backend interface {
	// Run scans (read-only for the user's environment), matches and stores a report.
	Run(ctx context.Context, o app.ScanOptions) (*app.Result, error)
	// LatestReport returns the last stored report.
	LatestReport(ctx context.Context) (*model.Report, error)
	// Finding returns one finding from the latest report by ID or unique prefix.
	Finding(ctx context.Context, id string) (*model.Finding, error)
	// Plan builds and stores a plan. Nothing on the machine changes.
	Plan(ctx context.Context, targets []string) (*model.Plan, error)
	// Apply triggers the human approval flow, then runs approved steps.
	Apply(ctx context.Context, planID string, o app.ApplyOptions) ([]app.ApplyOutcome, error)
	// Undo triggers the human approval flow for reversing a change.
	Undo(ctx context.Context, changeID string, o app.ApplyOptions) ([]app.ApplyOutcome, error)
	// History lists recent changes, newest first.
	History(ctx context.Context, n int) ([]model.Change, error)
	// Doctor reports amipatched's own health and safety settings.
	Doctor(ctx context.Context) []app.Check
	// ConsentMode returns the effective consent mode and a warning, if any.
	ConsentMode(ctx context.Context) (mode, warning string)
}

var _ backend = (*app.App)(nil)
