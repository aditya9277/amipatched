package report

import (
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
)

// planText writes a plan in plain language with the exact commands. This text
// is also the source of the approval dialog, so it is generated only from the
// plan model, sanitized, and never includes caller- or agent-supplied text.
func planText(w io.Writer, p *model.Plan, opt Options) error {
	rd := newRedactor(Options{Home: opt.Home}, nil)
	t := &textDoc{opt: opt}
	t.raw(style(opt, ansiBold, "Plan "+clean(p.ID)+": "+clean(p.Summary)))
	if len(p.Steps) > 0 {
		t.para(0, fmt.Sprintf("Overall risk: %s. Overall: %s.", riskClassWords(p.Risk), reversibilityWords(p.Reversible)))
	}
	t.para(0, "Nothing has changed yet. Applying this plan needs your approval.")

	for i, s := range p.Steps {
		planStep(t, rd, i+1, len(p.Steps), s)
	}
	if len(p.Skipped) > 0 {
		t.heading("Do this yourself (amipatched can't automate these)")
		for _, sk := range p.Skipped {
			t.item(2, "-", clean(sk.FindingID)+": "+rd.text(clean(sk.Reason)))
			for j, m := range sk.Manual {
				t.item(4, fmt.Sprintf("%d.", j+1), rd.text(clean(m)))
			}
		}
	}
	if len(p.Steps) == 0 && len(p.Skipped) == 0 {
		t.para(0, "There is nothing to do in this plan.")
	}
	return t.write(w)
}

func planStep(t *textDoc, rd *redactor, n, total int, s model.Step) {
	title := fmt.Sprintf("Step %d of %d: %s", n, total, clean(s.Summary))
	if s.Blocked != "" {
		title += "  [BLOCKED]"
	}
	t.heading(title)
	if s.Blocked != "" {
		t.para(2, style(t.opt, ansiYellow, "Blocked: ")+rd.text(clean(s.Blocked)))
	}
	target := clean(s.Target.Name)
	if s.Target.From != "" || s.Target.To != "" {
		target += " " + clean(s.Target.From) + " → " + clean(s.Target.To)
	}
	if s.Target.Project != "" {
		target += " in " + rd.text(clean(s.Target.Project))
	}
	t.item(2, "What:", target+" (with "+clean(s.Manager)+")")
	t.item(2, "Risk:", riskClassWords(s.Risk))
	t.item(2, "Undo:", reversibilityWords(s.Reversibility))
	if s.Cooldown != nil {
		t.item(2, "Release age:", cooldownWords(s.Cooldown))
	}
	if s.Provenance != nil {
		t.item(2, "Provenance:", provenanceWords(s.Provenance))
	}
	if s.NeedsBuild {
		t.item(2, "!", "This package needs to run build scripts. They are off during the update and need a separate approval.")
	}
	for _, warn := range s.Warnings {
		t.item(2, "!", rd.text(clean(warn)))
	}
	if len(s.ChangesFiles) > 0 {
		t.para(2, "Files that will change:")
		for _, f := range s.ChangesFiles {
			t.item(4, "-", rd.text(clean(f)))
		}
	}
	if len(s.Commands) > 0 {
		t.para(2, "Commands (exactly what will run, in this order):")
		for _, c := range s.Commands {
			t.raw("    $ " + rd.text(argvLine(c.Argv)))
			if c.Dir != "" {
				t.raw("      (in " + rd.text(clean(c.Dir)) + ")")
			}
		}
	}
	if s.Tests != nil {
		t.para(2, "Tests (run only if you approve them, because they run project code):")
		t.raw("    $ " + rd.text(argvLine(s.Tests.Argv)))
	}
}

// cooldownWords explains release-age gating: why we waited, or why we didn't.
func cooldownWords(c *model.CooldownStatus) string {
	switch {
	case c.Unknown:
		return "the publish time of this version couldn't be determined."
	case c.Bypassed:
		return fmt.Sprintf("published %s ago, sooner than the %s amipatched usually waits. Proposed anyway: %s.", hoursWords(c.AgeHours), hoursWords(c.Required), clean(c.Reason))
	case c.AgeHours > 0:
		return fmt.Sprintf("published %s ago (amipatched waits at least %s for brand-new releases, in case they were published by attackers).", hoursWords(c.AgeHours), hoursWords(c.Required))
	}
	return fmt.Sprintf("must be at least %s old.", hoursWords(c.Required))
}

func hoursWords(h float64) string {
	if h >= 48 {
		return fmt.Sprintf("%d days", int(math.Round(h/24)))
	}
	n := int(math.Round(h))
	if n == 1 {
		return "1 hour"
	}
	return fmt.Sprintf("%d hours", n)
}

// provenanceWords explains the attestation-downgrade check.
func provenanceWords(p *model.ProvenanceStatus) string {
	var s string
	switch {
	case !p.Checked:
		s = "not checked (this registry doesn't publish attestations)"
	case p.Downgrade:
		s = "BLOCKED: earlier releases were published with a verified build attestation and this one wasn't, a common sign of a stolen publishing token"
	case p.Current:
		s = "published with a verified build attestation"
	default:
		s = "no build attestation, same as earlier releases"
	}
	if p.Note != "" {
		s += " (" + clean(p.Note) + ")"
	}
	return strings.TrimSpace(s)
}
