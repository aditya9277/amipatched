package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
)

// maxTailLines caps command output shown for a failed step.
const maxTailLines = 5

// changeText writes the outcome of an apply or undo, step by step.
func changeText(w io.Writer, c *model.Change, opt Options) error {
	rd := newRedactor(Options{Home: opt.Home}, nil)
	t := &textDoc{opt: opt}
	t.raw(style(opt, ansiBold, fmt.Sprintf("Change %s: %s", clean(c.ID), changeStatusWords(c.Status))))
	if c.Summary != "" {
		t.para(0, rd.text(c.Summary))
	}
	for _, s := range c.Steps {
		mark, words := stepOutcome(s)
		t.item(0, mark, clean(s.StepID)+": "+words)
		if s.VerifyNote != "" {
			t.item(2, "verify:", rd.text(clean(s.VerifyNote)))
		}
		if s.Error != "" {
			t.item(2, "error:", rd.text(clean(s.Error)))
		}
		if !s.OK {
			stepFailureOutput(t, rd, s)
		}
	}
	switch {
	case c.UndoOf != "":
		t.raw("")
		t.para(0, "This undid change "+clean(c.UndoOf)+".")
	case c.Status == model.ChangeApplied || c.Status == model.ChangePartial:
		t.raw("")
		t.raw("Undo with: amipatched undo " + clean(c.ID))
	case c.Status == model.ChangeFailed:
		t.raw("")
		t.para(0, "Some files could not be restored automatically. The originals are saved in "+rd.text(clean(c.JournalDir))+".")
	}
	return t.write(w)
}

// changeStatusWords explains a change status.
func changeStatusWords(s model.ChangeStatus) string {
	switch s {
	case model.ChangeApplied:
		return "applied and verified"
	case model.ChangeRolledBack:
		return "failed, and everything was rolled back"
	case model.ChangePartial:
		return "partly applied (failed steps were rolled back)"
	case model.ChangeUndone:
		return "undone"
	case model.ChangeFailed:
		return "failed and could not be fully restored: needs your attention"
	case model.ChangeDeclined:
		return "declined: nothing changed"
	}
	return string(s)
}

// stepOutcome returns a mark and words for one step.
func stepOutcome(s model.StepResult) (string, string) {
	switch {
	case s.TestsRun && !s.TestsOK && s.RolledBack:
		return "✗", "tests failed → reverted"
	case s.TestsRun && !s.TestsOK:
		return "✗", "tests failed (not reverted)"
	case !s.OK && s.RolledBack:
		return "✗", "failed and rolled back"
	case !s.OK:
		return "✗", "failed and NOT rolled back: needs attention"
	case s.Verified && s.TestsRun:
		return "✓", "applied, verified, tests passed"
	case s.Verified:
		return "✓", "applied and verified"
	}
	return "✓", "applied (could not verify the new version)"
}

// stepFailureOutput shows the failing command and the end of its output.
func stepFailureOutput(t *textDoc, rd *redactor, s model.StepResult) {
	for _, cr := range s.Commands {
		if cr.ExitCode == 0 {
			continue
		}
		t.raw(fmt.Sprintf("    $ %s  (exit %d)", rd.text(argvLine(cr.Argv)), cr.ExitCode))
		lines := strings.Split(strings.TrimSpace(cr.StderrTail), "\n")
		if len(lines) > maxTailLines {
			lines = lines[len(lines)-maxTailLines:]
		}
		for _, l := range lines {
			if l = clean(l); l != "" {
				t.raw("      " + rd.text(l))
			}
		}
	}
}
