package plan

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/plan/precond"
)

// registryChecks looks the proposed version up in the official registry and
// applies the three supply-chain gates (SPEC §3.8 "Cooldown and provenance"):
//  1. it must exist (and not be yanked) — we never install a version we
//     couldn't confirm;
//  2. it must be older than cooldown_hours (default 72), unless it fixes an
//     actively exploited bug — fresh releases are where poisoned versions live;
//  3. if earlier releases had provenance attestations, this one must too —
//     a missing attestation is what a stolen-token release looks like.
//
// A failed gate sets Step.Blocked: the step stays in the plan, visible, but
// the executor refuses to run it.
func (b *builder) registryChecks(f model.Finding, st *model.Step, eco, name, ver string) {
	block := func(reason string) {
		if st.Blocked == "" {
			st.Blocked = reason
		}
	}
	required := b.cfg.CooldownHours
	st.Cooldown = &model.CooldownStatus{Required: required}
	if b.in.Registry == nil {
		st.Cooldown.Unknown = true
		block("amipatched couldn't check the " + eco + " registry, and it only installs versions it can confirm exist.")
		return
	}
	info, err := b.in.Registry.Version(b.ctx, eco, name, ver)
	if err != nil {
		st.Cooldown.Unknown = true
		block(fmt.Sprintf("amipatched couldn't check %s %s in the %s registry (%v), and it only installs versions it can confirm exist. Try again when you're online.", name, ver, eco, err))
		return
	}
	if !info.Exists {
		block(fmt.Sprintf("%s %s isn't published in the %s registry.", name, ver, eco))
		return
	}
	if info.Yanked {
		block(fmt.Sprintf("%s %s was withdrawn (yanked) by its publisher.", name, ver))
	}
	if info.Deprecated {
		st.Warnings = append(st.Warnings, fmt.Sprintf("%s %s is marked deprecated by its publisher.", name, ver))
	}

	// Cooldown.
	exploited := f.Exploitation == model.ExploitActive || f.Exploitation == model.ExploitPoC || f.Kind == model.FindingCompromised
	if info.PublishedAt == nil {
		st.Cooldown.Unknown = true
		if required > 0 && !exploited {
			block(fmt.Sprintf("amipatched couldn't tell when %s %s was published, so it can't apply its %s waiting period for fresh releases.", name, ver, exactHours(required)))
		}
	} else {
		st.Cooldown.PublishedAt = info.PublishedAt
		age := b.in.Now.Sub(*info.PublishedAt).Hours()
		st.Cooldown.AgeHours = math.Round(age*10) / 10
		if age < required {
			if exploited {
				st.Cooldown.Bypassed = true
				st.Cooldown.Reason = "fixes an actively exploited bug"
				st.Warnings = append(st.Warnings, fmt.Sprintf("Published %s ago. Proposed anyway because it fixes an actively exploited bug.", hours(age)))
			} else {
				st.Cooldown.Reason = "too new"
				block(fmt.Sprintf("published %s ago; amipatched waits %s for fresh releases (that's where poisoned versions live). Override with cooldown_hours.", hours(age), exactHours(required)))
			}
		}
	}

	// Provenance continuity.
	st.Provenance = &model.ProvenanceStatus{Current: info.HasAttestation}
	if !info.AttestationKnown {
		st.Provenance.Note = "The " + eco + " registry doesn't publish provenance attestations, so this couldn't be checked."
		return
	}
	prev, known, err := b.in.Registry.PreviousAttested(b.ctx, eco, name, ver)
	if err != nil || !known {
		st.Provenance.Note = "Couldn't check whether earlier releases had provenance attestations."
		return
	}
	st.Provenance.Checked, st.Provenance.Previous = true, prev
	if prev && !info.HasAttestation {
		st.Provenance.Downgrade = true
		st.Provenance.Note = "Earlier releases were built and signed by the project's CI; this one wasn't."
		block(fmt.Sprintf("Earlier releases of %s came with provenance (proof they were built by the project's own CI), but %s doesn't. That's what a release published with a stolen token looks like (axios, LiteLLM), so amipatched won't install it automatically.", name, ver))
	}
}

// hours formats a duration in hours the way a person would say it.
func hours(h float64) string {
	switch {
	case h < 1:
		m := int(math.Round(h * 60))
		if m <= 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", m)
	case h < 48:
		n := int(math.Round(h))
		if n == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", n)
	default:
		return fmt.Sprintf("%d days", int(math.Round(h/24)))
	}
}

// exactHours formats a configured number of hours as written ("72 hours").
func exactHours(h float64) string {
	if h == 1 {
		return "1 hour"
	}
	return strconv.FormatFloat(h, 'f', -1, 64) + " hours"
}

// --- CheckPreconditions ----------------------------------------------------

func checkPreconditions(p *model.Plan, stepIDs []string) error {
	if p == nil {
		return fmt.Errorf("no plan")
	}
	var steps []model.Step
	if len(stepIDs) == 0 {
		for _, s := range p.Steps {
			if s.Blocked == "" {
				steps = append(steps, s)
			}
		}
	} else {
		var missing []string
		for _, id := range stepIDs {
			found := false
			for _, s := range p.Steps {
				if s.ID == id {
					steps = append(steps, s)
					found = true
				}
			}
			if !found {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("the plan has no step %s", strings.Join(missing, ", "))
		}
	}
	// File and binary checks happen here; "item-version" needs a
	// re-inventory, which the executor does through its Verifier right
	// before each step.
	return precond.Check(steps, nil)
}
