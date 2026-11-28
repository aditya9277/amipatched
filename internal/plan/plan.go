// Package plan turns findings into a sealed plan: exact argv per step, files
// that will change, preconditions, risk class, reversibility, cooldown and
// provenance status. Plans never execute anything.
package plan

import (
	"context"
	"time"

	"github.com/aditya9277/amipatched/internal/config"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/registry"
)

// Input to planning.
type Input struct {
	Findings []model.Finding // the findings to fix (already selected by the caller)
	Inv      *model.Inventory
	Registry *registry.Client
	Cfg      *config.Config
	Home     string
	Now      time.Time
}

// Build creates and seals a plan. Findings that can't be fixed automatically
// appear in Plan.Skipped with manual instructions (never executed).
func Build(ctx context.Context, in Input) (*model.Plan, error) {
	return build(ctx, in)
}

// CheckPreconditions verifies that every precondition of the given steps still
// holds (file hashes, versions, manager binaries). A stale plan must be rebuilt.
func CheckPreconditions(p *model.Plan, stepIDs []string) error {
	return checkPreconditions(p, stepIDs)
}

// Supports reports whether the planner can propose an automated step for a
// finding (used by match to set Finding.Plannable).
func Supports(f model.Finding) bool { return supports(f) }
