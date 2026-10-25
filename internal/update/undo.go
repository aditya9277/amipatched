package update

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/plan/precond"
	"github.com/amipatched/amipatched/internal/store"
)

// undoPlan builds a plan that reverses a change. It goes through the same
// consent and executor as any plan.
//
// Convention: an undo plan has FindingIDs == ["undo:<change-id>"]. The
// executor recognises it, records Change.UndoOf, and refuses to undo the same
// change twice.
//
// Each successfully applied step becomes one undo step (in reverse order):
// restore the journaled files (RestoreFrom = that step's journal directory),
// then run the original step's undo commands. Preconditions are the files'
// current hashes, so an undo refuses to overwrite changes made since.
func undoPlan(ctx context.Context, st *store.Store, changeID string) (*model.Plan, error) {
	c, err := st.GetChange(ctx, changeID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("there is no change %s", changeID)
	}
	if err != nil {
		return nil, err
	}
	if c.UndoOf != "" {
		return nil, fmt.Errorf("change %s is itself an undo; to redo the update, plan it again", changeID)
	}
	switch c.Status {
	case model.ChangeApplied, model.ChangePartial:
	default:
		return nil, fmt.Errorf("change %s is %s, so there is nothing to undo", changeID, c.Status)
	}
	if err := refuseDoubleUndo(ctx, st, changeID, "", nil); err != nil { // no undo plan exists yet: any finished undo counts
		return nil, err
	}
	orig, _, err := st.GetPlan(ctx, c.PlanID)
	if err != nil {
		return nil, fmt.Errorf("loading the plan of change %s: %w", changeID, err)
	}
	now := time.Now().UTC()
	p := &model.Plan{
		Schema:     model.PlanSchema,
		ID:         model.StableID("pl_", "undo", changeID, now.Format(time.RFC3339Nano)),
		CreatedAt:  now,
		FindingIDs: []string{undoPrefix + changeID},
	}
	for i := len(c.Steps) - 1; i >= 0; i-- {
		res := c.Steps[i]
		if !res.OK || res.RolledBack {
			continue
		}
		s := findStep(orig, res.StepID)
		if s == nil {
			return nil, fmt.Errorf("change %s refers to step %s, which isn't in its plan", changeID, res.StepID)
		}
		if s.Reversibility == model.Irreversible {
			p.Skipped = append(p.Skipped, model.SkippedFix{FindingID: s.ID, Reason: s.Summary + " can't be undone automatically.", Manual: nonEmpty(s.Undo.Note)})
			continue
		}
		if len(s.Undo.Files) == 0 && len(s.Undo.Argv) == 0 {
			p.Skipped = append(p.Skipped, model.SkippedFix{FindingID: s.ID, Reason: "Nothing to undo automatically for: " + s.Summary, Manual: nonEmpty(s.Undo.Note)})
			continue
		}
		u, err := undoStep(p.ID, c, s)
		if err != nil {
			return nil, err
		}
		p.Steps = append(p.Steps, u)
	}
	if len(p.Steps) == 0 {
		var manual []string
		for _, sk := range p.Skipped {
			manual = append(manual, sk.Manual...)
		}
		msg := fmt.Sprintf("nothing in change %s can be undone automatically", changeID)
		if len(manual) > 0 {
			msg += ": " + strings.Join(manual, " ")
		}
		return nil, errors.New(msg)
	}
	p.Summary = fmt.Sprintf("Undo change %s: %d step(s) to put back.", changeID, len(p.Steps))
	if len(p.Skipped) > 0 {
		p.Summary += fmt.Sprintf(" %d step(s) can't be undone automatically.", len(p.Skipped))
	}
	p.Seal()
	return p, nil
}

func undoStep(planID string, c *model.Change, s *model.Step) (model.Step, error) {
	u := model.Step{
		ID:      model.StableID("st_", planID, s.ID),
		Manager: "amipatched-restore",
		Target: model.StepTarget{
			ItemID: s.Target.ItemID, Name: s.Target.Name, Project: s.Target.Project,
			From: s.Target.To, To: s.Target.From, // swapped: going back
		},
		ChangesFiles:  append([]string{}, s.Undo.Files...),
		Risk:          s.Risk,
		Reversibility: model.Reversible,
		FindingIDs:    []string{undoPrefix + c.ID},
		RestoreFrom:   filepath.Join(c.JournalDir, s.ID),
		// Undoing the undo: restore this step's own journal, then run the
		// same reinstall commands.
		Undo: model.UndoSpec{Kind: s.Undo.Kind, Argv: s.Undo.Argv, Files: s.Undo.Files, Note: "Undoing this restores the files as they were before the undo."},
	}
	if len(s.Undo.Files) == 0 {
		// No files to restore (e.g. volta): undoing the undo re-runs the original commands.
		u.Undo = model.UndoSpec{Kind: "argv", Note: "Undoing this runs the original update again."}
		for _, c := range s.Commands {
			u.Undo.Argv = append(u.Undo.Argv, append([]string{}, c.Argv...))
		}
	}
	if u.Risk == "" {
		u.Risk = model.RiskPatch
	}
	// Commands: the original undo argv, with the original step's safety env.
	var env []string
	dir := s.Target.Project
	if len(s.Commands) > 0 {
		env, dir = s.Commands[0].Env, s.Commands[0].Dir
	}
	for _, argv := range s.Undo.Argv {
		u.Commands = append(u.Commands, model.Command{Argv: append([]string{}, argv...), Dir: dir, Env: env})
	}
	// Preconditions: files must still be as they are now; programs must be
	// the same files the original step used (hash re-taken now).
	for _, f := range u.ChangesFiles {
		h, err := precond.FileHash(f)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			u.Preconditions = append(u.Preconditions, model.Precondition{Kind: precond.FileAbsent, Target: f})
		case err != nil:
			return u, fmt.Errorf("can't check %s: %v", f, err)
		default:
			u.Preconditions = append(u.Preconditions, model.Precondition{Kind: precond.FileSHA256, Target: f, Expected: h})
		}
	}
	for _, pc := range s.Preconditions {
		switch pc.Kind {
		case precond.BinarySHA256:
			uses := append([]model.Command{}, u.Commands...)
			for _, argv := range u.Undo.Argv {
				uses = append(uses, model.Command{Argv: argv})
			}
			if !usedBy(pc.Target, uses) {
				continue
			}
			h, err := precond.FileHash(pc.Target)
			if err != nil {
				return u, fmt.Errorf("the program %s used by this change is gone (%v)", pc.Target, err)
			}
			u.Preconditions = append(u.Preconditions, model.Precondition{Kind: precond.BinarySHA256, Target: pc.Target, Expected: h})
		case precond.ItemVersion:
			u.Preconditions = append(u.Preconditions, model.Precondition{Kind: precond.ItemVersion, Target: pc.Target, Expected: s.Target.To})
		}
	}
	files := make([]string, 0, len(u.ChangesFiles))
	for _, f := range u.ChangesFiles {
		files = append(files, filepath.Base(f))
	}
	if len(files) > 0 {
		u.Summary = fmt.Sprintf("Restore %s to before change %s", strings.Join(files, ", "), c.ID)
		if len(u.Commands) > 0 {
			u.Summary += ", then reinstall from it"
		}
		u.Summary += "."
	} else {
		u.Summary = fmt.Sprintf("Go back to %s %s (undo of change %s).", s.Target.Name, s.Target.From, c.ID)
	}
	return u, nil
}

// usedBy reports whether a program path appears in the commands (as argv[0]
// or as the program sudo runs).
func usedBy(path string, cmds []model.Command) bool {
	for _, c := range cmds {
		for _, a := range c.Argv {
			if a == path {
				return true
			}
		}
	}
	return false
}

func findStep(p *model.Plan, id string) *model.Step {
	for i := range p.Steps {
		if p.Steps[i].ID == id {
			return &p.Steps[i]
		}
	}
	return nil
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
