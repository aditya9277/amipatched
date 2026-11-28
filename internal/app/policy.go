package app

import (
	"context"
	"errors"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/plan"
	"github.com/aditya9277/amipatched/internal/update"
)

// applyWithPolicy executes steps under a human-approved auto-apply policy.
// Only callable from the watcher, only after PoliciesActive returned true.
func (a *App) applyWithPolicy(ctx context.Context, p *model.Plan, stepIDs []string) ([]ApplyOutcome, error) {
	if !a.PoliciesActive(ctx) {
		return nil, errors.New("policies are not approved")
	}
	requireTests := false
	for _, pol := range a.Cfg.Policies {
		if pol.RequireTests {
			requireTests = true
		}
	}
	var ids []string
	for _, s := range p.Steps {
		if !contains(stepIDs, s.ID) || model.HighRisk(s.Risk) || s.Risk != model.RiskPatch {
			continue
		}
		if requireTests && s.Tests == nil {
			continue // policy demands tests but none were detected: leave it for a human
		}
		ids = append(ids, s.ID)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if err := plan.CheckPreconditions(p, ids); err != nil {
		return nil, err
	}
	ap := &model.Approval{Channel: model.ApprovalPolicy, PlanID: p.ID, PlanHash: p.Hash, StepIDs: ids, At: a.Now(), Note: "auto-apply policy approved by a human"}
	ch, err := update.Apply(ctx, a.Store, p, ap, update.Options{Home: a.Paths.Home, JournalDir: a.Paths.Journal, Verifier: &verifier{a: a}, Logf: a.Logf})
	out := ApplyOutcome{Batch: ids, Decision: "approved", Change: ch}
	if err != nil {
		out.Error = err.Error()
	}
	return []ApplyOutcome{out}, nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
