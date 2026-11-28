package consent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aditya9277/amipatched/internal/config"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/store"
)

// Timeouts for a decision. The CLI default is 5 minutes (spec §3.8).
const (
	defaultTimeout = 5 * time.Minute
	maxTimeout     = 30 * time.Minute
)

// What an approval is bound to.
//
// An Approval names one plan (PlanID), one exact version of it (PlanHash)
// and the exact steps the human saw (StepIDs). The executor runs only those
// steps of that plan, and re-checks the plan's preconditions after the
// click, so "approve one thing, run another" doesn't work: changing even
// one character of the plan changes its hash.

func approve(ctx context.Context, req Request) (*model.Approval, error) {
	steps, err := checkRequest(req)
	if err != nil {
		return nil, err
	}
	ids := stepIDs(steps)
	at := now()

	// consent: agent. The app has already checked that a human approved this
	// setting (ConfigApproved on the current config hash); the calling
	// agent's own permission prompt is trusted and the approval is recorded
	// as coming from the agent, so history never shows it as a human click.
	if req.Mode == config.ConsentAgent {
		_ = req.Store.RecordConsent(ctx, at, req.Plan.ID, outcomeApproved, string(model.ApprovalAgent))
		return &model.Approval{
			Channel:  model.ApprovalAgent,
			PlanID:   req.Plan.ID,
			PlanHash: req.Plan.Hash,
			StepIDs:  ids,
			At:       at,
			Note:     "consent: agent (the calling agent's own approval prompt was trusted)",
		}, nil
	}

	// Every other mode, including unknown ones, means a human decides.
	pr := buildPlanPrompt(req.Plan, steps, req.Action, req.Home, req.ViaAgent)
	channel, err := askGuarded(ctx, req.Store, req.Plan.ID, pr, req.ForceTTY, req.Timeout)
	if err != nil {
		return nil, err
	}
	return &model.Approval{
		Channel:  channel,
		PlanID:   req.Plan.ID,
		PlanHash: req.Plan.Hash,
		StepIDs:  ids,
		At:       now(),
	}, nil
}

// checkRequest validates a request and resolves the steps it covers.
func checkRequest(req Request) ([]model.Step, error) {
	if req.Plan == nil {
		return nil, errors.New("no plan to approve")
	}
	if req.Store == nil {
		return nil, errors.New("consent needs the store (for rate limiting and records)")
	}
	if req.Plan.Hash == "" || req.Plan.ComputeHash() != req.Plan.Hash {
		return nil, errors.New("the plan's contents don't match its hash; refusing to ask for approval (make a new plan)")
	}
	return resolveSteps(req.Plan, req.StepIDs)
}

// resolveSteps returns the steps to approve, in plan order. An empty list
// means every runnable (non-blocked) step. Unknown or blocked steps are
// refused, and so is any set that mixes a high-risk step with any other:
// the app already splits plans with SplitByRisk, and this check makes sure
// a single click can never approve a major upgrade hidden among patches.
func resolveSteps(p *model.Plan, want []string) ([]model.Step, error) {
	wanted := map[string]bool{}
	for _, id := range want {
		wanted[id] = true
	}
	var steps []model.Step
	found := map[string]bool{}
	for _, s := range p.Steps {
		if len(want) > 0 && !wanted[s.ID] {
			continue
		}
		found[s.ID] = true
		if s.Blocked != "" {
			if len(want) > 0 {
				return nil, fmt.Errorf("step %s can't run: %s", s.ID, s.Blocked)
			}
			continue
		}
		steps = append(steps, s)
	}
	for _, id := range want {
		if !found[id] {
			return nil, fmt.Errorf("step %q is not part of plan %s", id, p.ID)
		}
	}
	if len(steps) == 0 {
		return nil, errors.New("this plan has no steps that can run")
	}
	if len(steps) > 1 {
		for _, s := range steps {
			if model.HighRisk(s.Risk) {
				return nil, fmt.Errorf("step %s is %s risk and must be approved on its own (see SplitByRisk)", s.ID, s.Risk)
			}
		}
	}
	return steps, nil
}

func stepIDs(steps []model.Step) []string {
	ids := make([]string, len(steps))
	for i, s := range steps {
		ids[i] = s.ID
	}
	return ids
}

// splitByRisk: one batch with every low-risk runnable step, then one batch
// per high-risk step, in plan order.
func splitByRisk(p *model.Plan) [][]string {
	if p == nil {
		return nil
	}
	var low []string
	var high [][]string
	for _, s := range p.Steps {
		switch {
		case s.Blocked != "":
		case model.HighRisk(s.Risk):
			high = append(high, []string{s.ID})
		default:
			low = append(low, s.ID)
		}
	}
	if len(low) == 0 {
		return high
	}
	return append([][]string{low}, high...)
}

// --- settings approval ---

// approveConfig asks a human to approve settings that let amipatched act
// with less supervision (consent: agent, auto-apply policies). The approved
// hash is stored; if the config file later changes (say, an agent edits it
// to widen a policy), the hash no longer matches and the elevated settings
// are ignored until a human approves again. There is deliberately no agent
// mode here: an agent can't approve its own permissions.
func approveConfig(ctx context.Context, st *store.Store, summary, hash string, forceTTY bool) error {
	if st == nil {
		return errors.New("consent needs the store")
	}
	if hash == "" {
		return errors.New("no settings hash to approve")
	}
	if _, err := askGuarded(ctx, st, "config", buildConfigPrompt(summary), forceTTY, defaultTimeout); err != nil {
		return err
	}
	return st.SetMeta(ctx, metaConfigHash, hash)
}

func configApproved(ctx context.Context, st *store.Store, hash string) bool {
	if st == nil || hash == "" {
		return false
	}
	v, err := st.GetMeta(ctx, metaConfigHash)
	return err == nil && v == hash
}

// --- asking, with the guards around it ---

// askGuarded applies the rate limit and the one-request-at-a-time lock,
// asks the human, and records what happened. subject is the plan ID (or
// "config") used in the consent records.
func askGuarded(ctx context.Context, st *store.Store, subject string, pr prompt, forceTTY bool, timeout time.Duration) (model.ApprovalChannel, error) {
	timeout = clampTimeout(timeout)
	at := now()
	if err := checkRateLimit(ctx, st, at); err != nil {
		if errors.Is(err, ErrRateLimited) {
			_ = st.RecordConsent(ctx, at, subject, outcomeRateLimited, "")
		}
		return "", err
	}
	intended := available(forceTTY)
	if intended == "" {
		return "", ErrNoChannel
	}
	release, err := acquirePending(ctx, st, at, timeout)
	if err != nil {
		return "", err
	}
	defer release()

	_ = st.RecordConsent(ctx, at, subject, outcomeRequested, intended)
	channel, err := askHuman(ctx, pr, forceTTY, timeout)
	done := now()
	// Records use a fresh context so a cancelled request is still logged.
	bg := context.Background()
	switch {
	case err == nil:
		_ = st.RecordConsent(bg, done, subject, outcomeApproved, string(channel))
	case errors.Is(err, ErrDeclined):
		_ = st.RecordConsent(bg, done, subject, outcomeDeclined, string(channel))
		noteDecline(bg, st, done)
	case errors.Is(err, ErrTimeout):
		_ = st.RecordConsent(bg, done, subject, outcomeTimedOut, string(channel))
	case ctx.Err() != nil:
		_ = st.RecordConsent(bg, done, subject, outcomeCancelled, string(channel))
	}
	return channel, err
}

// askHuman tries the dialog tools, then the terminal. A dialog that couldn't
// be shown at all moves on to the next option; a dialog the human answered
// (or ignored) is final.
func askHuman(ctx context.Context, pr prompt, forceTTY bool, timeout time.Duration) (model.ApprovalChannel, error) {
	if !forceTTY {
		for _, b := range findDialogs() {
			err := askWithDialog(ctx, b, pr, timeout)
			if errors.Is(err, errDialogFailed) {
				continue
			}
			return model.ApprovalDialog, err
		}
	}
	t, err := openTerminal()
	if err != nil {
		return "", ErrNoChannel
	}
	defer t.Close()
	return model.ApprovalTTY, askOnTerminal(ctx, t, pr, timeout)
}

func clampTimeout(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return defaultTimeout
	case d < 10*time.Second:
		return 10 * time.Second
	case d > maxTimeout:
		return maxTimeout
	}
	return d
}
