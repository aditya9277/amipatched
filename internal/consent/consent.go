// Package consent gets a human decision on a plan. It is the only place where
// authority enters amipatched (threat model B4).
//
// Rule: anyone (the user, an AI agent, a script) can request an apply; only a
// human can approve it, through a channel amipatched controls and an agent's
// output cannot produce:
//  1. a native OS dialog shown by amipatched itself (default on desktops),
//  2. a typed code on the controlling terminal (/dev/tty) when there's no GUI.
//
// There is no --yes. In the opt-in "agent" consent mode (which itself requires
// one-time human approval), the calling agent's own approval prompt is trusted
// and the approval is recorded as such.
package consent

import (
	"context"
	"errors"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/store"
)

// Errors returned by Approve.
var (
	ErrDeclined    = errors.New("the change was declined")
	ErrTimeout     = errors.New("no decision was made in time")
	ErrNoChannel   = errors.New("approval needed: no display or terminal is available here")
	ErrRateLimited = errors.New("too many declined requests recently; try again later")
	ErrBusy        = errors.New("another approval request is already open")
)

// Request asks for approval of a plan.
type Request struct {
	Plan     *model.Plan
	StepIDs  []string // subset to approve; empty means all runnable steps
	Mode     string   // config.ConsentHuman or config.ConsentAgent (already verified as human-approved)
	ForceTTY bool     // --tty: skip the dialog
	Timeout  time.Duration
	Store    *store.Store
	Home     string
	Action   string // "apply" or "undo"; changes dialog wording
	ViaAgent bool   // requested through the MCP server; wording only
}

// Approve shows the plan to a human and returns their decision bound to the
// plan hash. High-risk steps are never approved together with low-risk ones:
// callers must split them (see SplitByRisk).
func Approve(ctx context.Context, req Request) (*model.Approval, error) {
	return approve(ctx, req)
}

// ApproveConfig asks a human to approve elevated settings (consent: agent,
// auto-apply policies). summary is written by amipatched, never by the caller.
func ApproveConfig(ctx context.Context, st *store.Store, summary, hash string, forceTTY bool) error {
	return approveConfig(ctx, st, summary, hash, forceTTY)
}

// ConfigApproved reports whether the given sensitive-config hash was approved by a human.
func ConfigApproved(ctx context.Context, st *store.Store, hash string) bool {
	return configApproved(ctx, st, hash)
}

// SplitByRisk groups step IDs into approval batches: all low-risk steps
// together, and each high-risk step on its own.
func SplitByRisk(p *model.Plan) [][]string { return splitByRisk(p) }

// Available reports which approval channel would be used here ("dialog",
// "tty" or "" if none), for doctor and agent guidance.
func Available(forceTTY bool) string { return available(forceTTY) }
