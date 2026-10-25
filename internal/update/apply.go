package update

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/plan/precond"
	"github.com/amipatched/amipatched/internal/safeexec"
	"github.com/amipatched/amipatched/internal/store"
	"github.com/amipatched/amipatched/internal/update/managers"
	"github.com/amipatched/amipatched/internal/version"
)

// Timeouts. Compiling a runtime (pyenv, rbenv, cargo install) is slow.
var (
	commandTimeout = 45 * time.Minute
	testsTimeout   = 10 * time.Minute
	gitTimeout     = 30 * time.Second
)

// outputTail is how much of each command's stdout/stderr is stored.
const outputTail = 4096

// undoPrefix marks an undo plan: Plan.FindingIDs == ["undo:<change-id>"].
const undoPrefix = "undo:"

// sudoEnvAllowed are the only VAR=value assignments allowed between sudo and
// its program (sudo clears the environment, so they must go on its command
// line). Anything else, like LD_PRELOAD, is refused.
var sudoEnvAllowed = map[string]bool{"DEBIAN_FRONTEND": true}

// run is the state of one apply.
type run struct {
	ctx context.Context
	// cleanup is ctx without its cancellation: rollback and the change record
	// must finish even if the user pressed Ctrl-C or an agent cancelled the call.
	cleanup context.Context
	st      *store.Store
	p       *model.Plan
	opts    Options
	j       *journal
	change  *model.Change
	known   precond.Known
	inRepo  map[string]bool // project dir -> git status/branch already handled
	git     string          // absolute path of git, "" if not found
	stop    bool            // a rollback failed: run nothing more
	dirty   map[string]bool // step IDs whose rollback was incomplete
}

func (r *run) logf(format string, args ...any) {
	if r.opts.Logf != nil {
		r.opts.Logf(format, args...)
	}
}

func apply(ctx context.Context, st *store.Store, p *model.Plan, a *model.Approval, opts Options) (*model.Change, error) {
	steps, err := checkApproval(p, a)
	if err != nil {
		return nil, err
	}
	for _, s := range steps {
		if err := validateStep(s, opts); err != nil {
			return nil, fmt.Errorf("refusing to run step %s: %w", s.ID, err)
		}
	}
	undoOf := undoTarget(p)
	if undoOf != "" {
		if err := refuseDoubleUndo(ctx, st, undoOf, p.ID, a.StepIDs); err != nil {
			return nil, err
		}
	}
	known, err := knownFromEarlierBatches(ctx, st, p, opts.JournalDir)
	if err != nil {
		return nil, err
	}
	// The rescan before running: every file and program the approved steps
	// depend on must be exactly as planned (or as an earlier batch of this
	// same plan left it).
	if err := precond.Check(steps, known); err != nil {
		return nil, fmt.Errorf("the machine changed since this plan was made (%v); run `amipatched plan` again", err)
	}
	r := &run{ctx: ctx, cleanup: context.WithoutCancel(ctx), st: st, p: p, opts: opts, known: known, inRepo: map[string]bool{}, dirty: map[string]bool{}}
	if g, err := safeexec.LookPath("git"); err == nil {
		r.git = g
	}
	// Refuse dirty lockfiles/manifests before anything changes.
	if err := r.checkGit(steps); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	changeID := model.StableID("ch_", p.ID, now.Format(time.RFC3339Nano))
	j, err := openJournal(opts.JournalDir, changeID)
	if err != nil {
		return nil, fmt.Errorf("creating the journal: %w", err)
	}
	defer j.close()
	r.j = j
	r.change = &model.Change{
		ID: changeID, PlanID: p.ID, UndoOf: undoOf, Approval: *a, StartedAt: now, JournalDir: j.dir(),
		// Until the end, the record says "failed": if amipatched is killed
		// half-way, history shows a change that needs attention, not success.
		Status:  model.ChangeFailed,
		Summary: "In progress. If you see this, amipatched stopped before finishing; the journal has the original files.",
	}
	if err := st.PutChange(r.cleanup, r.change); err != nil {
		return nil, fmt.Errorf("recording the change: %w", err)
	}

	for _, s := range steps {
		var res model.StepResult
		switch {
		case r.stop:
			res = model.StepResult{StepID: s.ID, Error: "not run: an earlier step couldn't be rolled back"}
		case ctx.Err() != nil:
			res = model.StepResult{StepID: s.ID, Error: "not run: cancelled"}
		default:
			res = r.step(s)
		}
		r.change.Steps = append(r.change.Steps, res)
		_ = st.PutChange(r.cleanup, r.change) // keep the record current after every step
	}
	r.finish()
	if err := st.PutChange(r.cleanup, r.change); err != nil {
		return r.change, fmt.Errorf("recording the result: %w", err)
	}
	return r.change, nil
}

// checkApproval binds the approval to this exact plan and returns the
// approved steps in plan order.
func checkApproval(p *model.Plan, a *model.Approval) ([]model.Step, error) {
	if p == nil || a == nil {
		return nil, errors.New("refusing to apply: a plan and a human approval are both required")
	}
	if p.Hash == "" || p.ComputeHash() != p.Hash {
		return nil, errors.New("refusing to apply: the plan's content doesn't match its hash")
	}
	if a.PlanID != p.ID || a.PlanHash != p.Hash {
		return nil, errors.New("refusing to apply: the approval was given for a different plan")
	}
	if len(a.StepIDs) == 0 {
		return nil, errors.New("refusing to apply: the approval doesn't cover any step")
	}
	approved := map[string]bool{}
	for _, id := range a.StepIDs {
		approved[id] = true
	}
	var steps []model.Step
	for _, s := range p.Steps {
		if !approved[s.ID] {
			continue
		}
		delete(approved, s.ID)
		if s.Blocked != "" {
			return nil, fmt.Errorf("refusing to apply: step %s is blocked (%s)", s.ID, s.Blocked)
		}
		steps = append(steps, s)
	}
	if len(approved) > 0 {
		var ids []string
		for id := range approved {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		return nil, fmt.Errorf("refusing to apply: the approval names steps that aren't in the plan: %s", strings.Join(ids, ", "))
	}
	return steps, nil
}

// validateStep is the executor's own check that a step only contains what a
// manager template can produce (defence in depth: the plan is already hashed
// and approved, but the executor doesn't trust the planner blindly).
func validateStep(s model.Step, opts Options) error {
	hashed := map[string]bool{}
	for _, pc := range s.Preconditions {
		if pc.Kind == precond.BinarySHA256 {
			hashed[pc.Target] = true
		}
	}
	checkCmd := func(argv []string, env []string, dir string) error {
		if len(argv) == 0 {
			return errors.New("empty command")
		}
		prog, err := program(argv[0], hashed)
		if err != nil {
			return err
		}
		switch prog {
		case "sudo":
			if s.Risk != model.RiskSystem {
				return errors.New("sudo is only allowed in system steps")
			}
			i := 1
			for i < len(argv) && strings.Contains(argv[i], "=") && !strings.HasPrefix(argv[i], "-") {
				if k, _, _ := strings.Cut(argv[i], "="); !sudoEnvAllowed[k] {
					return fmt.Errorf("sudo may not set %q", k)
				}
				i++
			}
			if i >= len(argv) {
				return errors.New("sudo without a program")
			}
			target, err := program(argv[i], hashed)
			if err != nil {
				return err
			}
			if !managers.SudoTargets[target] {
				return fmt.Errorf("sudo may not run %s", target)
			}
		case "git":
			return errors.New("git is never part of a plan step")
		}
		for _, kv := range env {
			k, _, ok := strings.Cut(kv, "=")
			if !ok || !(safeexec.FixedEnvAllowed(k) || safeexec.EnvAllowed(k)) {
				return fmt.Errorf("environment variable %q is not allowed", k)
			}
		}
		if dir != "" {
			if !filepath.IsAbs(dir) {
				return fmt.Errorf("working directory %q is not absolute", dir)
			}
			if s.Target.Project != "" {
				if _, err := relInside(s.Target.Project, filepath.Join(dir, "x")); err != nil {
					return fmt.Errorf("working directory %s is outside the project", dir)
				}
			}
		}
		return nil
	}
	if len(s.Commands) == 0 && s.RestoreFrom == "" {
		return errors.New("step has no commands")
	}
	for _, c := range s.Commands {
		if err := checkCmd(c.Argv, c.Env, c.Dir); err != nil {
			return err
		}
	}
	for _, argv := range s.Undo.Argv {
		if err := checkCmd(argv, nil, ""); err != nil {
			return fmt.Errorf("undo command: %w", err)
		}
	}
	if s.Tests != nil {
		if err := checkCmd(s.Tests.Argv, s.Tests.Env, s.Tests.Dir); err != nil {
			return fmt.Errorf("tests: %w", err)
		}
	}
	for _, f := range append(append([]string{}, s.ChangesFiles...), s.Undo.Files...) {
		if _, err := relInside(s.Target.Project, f); err != nil {
			return fmt.Errorf("file %s is outside the step's project", f)
		}
	}
	if s.RestoreFrom != "" {
		if _, err := relInside(opts.JournalDir, s.RestoreFrom); err != nil {
			return fmt.Errorf("restore source %s is outside amipatched's journal", s.RestoreFrom)
		}
	}
	return nil
}

// program checks an absolute argv entry against the template allowlist and
// returns the program it is. It must also carry a binary-sha256 precondition.
func program(path string, hashed map[string]bool) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("program %q is not an absolute path", path)
	}
	prog, ok := managers.AllowedBasename(filepath.Base(path))
	if !ok {
		return "", fmt.Errorf("program %s is not one amipatched runs", path)
	}
	if !hashed[path] {
		return "", fmt.Errorf("program %s has no recorded hash", path)
	}
	return prog, nil
}

// undoTarget returns the change an undo plan reverses (see undoPrefix).
func undoTarget(p *model.Plan) string {
	if len(p.FindingIDs) == 1 && strings.HasPrefix(p.FindingIDs[0], undoPrefix) {
		return strings.TrimPrefix(p.FindingIDs[0], undoPrefix)
	}
	return ""
}

// refuseDoubleUndo refuses a second undo of the same change. An earlier
// approval batch of the same undo plan only blocks the steps it already ran:
// an undo split into a low-risk and a high-risk batch must be able to finish.
// ranAny reports whether change c successfully ran any of the given steps.
func ranAny(c model.Change, stepIDs []string) bool {
	for _, r := range c.Steps {
		if r.OK && slices.Contains(stepIDs, r.StepID) {
			return true
		}
	}
	return false
}

func refuseDoubleUndo(ctx context.Context, st *store.Store, changeID, planID string, stepIDs []string) error {
	changes, err := st.ChangesUndoing(ctx, changeID)
	if err != nil {
		return err
	}
	for _, c := range changes {
		if c.Status != model.ChangeUndone && c.Status != model.ChangePartial {
			continue
		}
		if c.PlanID == planID && !ranAny(c, stepIDs) {
			continue // a different batch of this same undo plan
		}
		if c.Status == model.ChangeUndone || ranAny(c, stepIDs) {
			return fmt.Errorf("change %s was already undone by %s", changeID, c.ID)
		}
	}
	return nil
}

// knownFromEarlierBatches collects the files that earlier approval batches of
// this same plan changed, with the hashes they left behind.
func knownFromEarlierBatches(ctx context.Context, st *store.Store, p *model.Plan, journalDir string) (precond.Known, error) {
	known := precond.Known{}
	mine, err := st.ChangesForPlan(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	if len(mine) == 0 || journalDir == "" {
		return known, nil
	}
	sort.SliceStable(mine, func(i, j int) bool { return mine[i].StartedAt.Before(mine[j].StartedAt) })
	root, err := os.OpenRoot(journalDir)
	if err != nil {
		return known, nil
	}
	defer root.Close()
	for _, c := range mine {
		for _, res := range c.Steps {
			if !res.OK || res.RolledBack {
				continue
			}
			m, _, err := readManifest(root, filepath.Clean(journalDir), filepath.Join(c.JournalDir, res.StepID))
			if err != nil {
				continue
			}
			for path, h := range m.After {
				known[path] = h
			}
		}
	}
	return known, nil
}

// step runs one approved step: re-check, journal, run, verify, test, and
// roll back on any failure.
func (r *run) step(s model.Step) model.StepResult {
	res := model.StepResult{StepID: s.ID}
	r.logf("step %s: %s", s.ID, s.Summary)

	// 1. Rescan right before running.
	if err := precond.Check([]model.Step{s}, r.known); err != nil {
		res.Error = "not run: the machine changed since the plan was made (" + err.Error() + ")"
		return res
	}
	if note, err := r.checkItemVersion(s); err != nil {
		res.Error = "not run: " + err.Error()
		return res
	} else if note != "" {
		res.VerifyNote = note
	}
	if err := r.prepareGit(s); err != nil {
		res.Error = "not run: " + err.Error()
		return res
	}

	// 2. Journal before change.
	files := s.ChangesFiles
	if len(files) > 0 && s.Target.Project == "" {
		res.Error = "not run: the step changes files but has no project directory"
		return res
	}
	m, err := r.j.record(s.ID, s.Target.Project, files)
	if err != nil {
		res.Error = "not run: couldn't journal the files first: " + err.Error()
		return res
	}

	// 3. Undo steps first restore files from the change being undone.
	if s.RestoreFrom != "" && len(s.Undo.Files) > 0 {
		if err := restore(r.j.root, r.j.baseDir, s.RestoreFrom, s.Undo.Files); err != nil {
			return r.rollback(s, res, "restoring files from the journal failed: "+err.Error())
		}
	}

	// 4. Run the commands.
	for _, c := range s.Commands {
		cr, err := r.exec(c, commandTimeout)
		res.Commands = append(res.Commands, cr)
		if err != nil {
			return r.rollback(s, res, filepath.Base(c.Argv[0])+" failed: "+err.Error())
		}
		if cr.ExitCode != 0 {
			return r.rollback(s, res, fmt.Sprintf("%s exited with code %d", filepath.Base(c.Argv[0]), cr.ExitCode))
		}
	}

	// 5. Verify the new version.
	if err := r.verify(s, &res); err != nil {
		return r.rollback(s, res, err.Error())
	}

	// 6. Tests (shown in the plan, so covered by the approval).
	if s.Tests != nil {
		res.TestsRun = true
		cr, err := r.exec(*s.Tests, testsTimeout)
		res.Commands = append(res.Commands, cr)
		res.TestsOK = err == nil && cr.ExitCode == 0
		if !res.TestsOK {
			reason := fmt.Sprintf("the project's tests failed (exit code %d)", cr.ExitCode)
			if err != nil {
				reason = "the project's tests didn't finish: " + err.Error()
			}
			return r.rollback(s, res, reason)
		}
	}

	// 7. Remember what the files look like now (for later batches of this plan).
	m.After = map[string]string{}
	for _, f := range files {
		h, err := precond.FileHash(f)
		if errors.Is(err, fs.ErrNotExist) {
			h = precond.Absent
		} else if err != nil {
			continue
		}
		m.After[f] = h
		r.known[f] = h
	}
	_ = r.j.writeManifest(m)
	res.OK = true
	return res
}

// checkItemVersion confirms the item is still at the planned "from" version.
func (r *run) checkItemVersion(s model.Step) (string, error) {
	for _, pc := range s.Preconditions {
		if pc.Kind != precond.ItemVersion {
			continue
		}
		if r.opts.Verifier == nil {
			return "Couldn't re-check the installed version before running (no verifier).", nil
		}
		got, err := r.opts.Verifier.InstalledVersion(r.ctx, s)
		if err != nil {
			return "", fmt.Errorf("couldn't re-check the installed version of %s: %v", pc.Target, err)
		}
		if got != pc.Expected {
			return "", fmt.Errorf("%s is now at version %q, but the plan was made for %s", pc.Target, got, pc.Expected)
		}
	}
	return "", nil
}

func (r *run) verify(s model.Step, res *model.StepResult) error {
	if s.Target.To == "" {
		res.VerifyNote = "Nothing to verify for this step."
		return nil
	}
	if r.opts.Verifier == nil {
		res.Verified = false
		res.VerifyNote = "Not verified: no verifier was available to re-check the installed version."
		return nil
	}
	got, err := r.opts.Verifier.InstalledVersion(r.ctx, s)
	if err != nil {
		return fmt.Errorf("couldn't verify the new version: %v", err)
	}
	ok := got == s.Target.To
	if !ok && s.VerifyAtLeast && got != "" {
		if c, err := version.Compare(model.RuntimeEcosystem, "semver", got, s.Target.To); err == nil && c >= 0 {
			ok = true
		}
	}
	if !ok {
		if got == "" {
			got = "nothing"
		}
		return fmt.Errorf("after the update, %s is at %s instead of %s", s.Target.Name, got, s.Target.To)
	}
	res.Verified = true
	res.VerifyNote = fmt.Sprintf("%s is now at %s.", s.Target.Name, got)
	return nil
}

// rollback restores the journaled files and runs the step's undo commands.
func (r *run) rollback(s model.Step, res model.StepResult, reason string) model.StepResult {
	res.OK = false
	res.Error = reason
	r.logf("step %s failed (%s); rolling back", s.ID, reason)
	if len(s.ChangesFiles) == 0 && len(s.Undo.Argv) == 0 {
		// Nothing was journaled and there's no undo command: be honest.
		res.RolledBack = false
		res.Error = reason + ". This kind of change can't be rolled back automatically"
		if s.Undo.Note != "" {
			res.Error += ": " + s.Undo.Note
		}
		// A side-by-side install left the old version untouched; anything
		// else (brew, system packages) may have changed the machine.
		if len(res.Commands) > 0 && s.Reversibility != model.Reversible {
			r.dirty[s.ID] = true
		}
		return res
	}
	var problems []string
	if len(s.ChangesFiles) > 0 {
		if err := restore(r.j.root, r.j.baseDir, filepath.Join(r.j.dir(), s.ID), nil); err != nil {
			problems = append(problems, "restoring files: "+err.Error())
		}
	}
	env := []string(nil)
	if len(s.Commands) > 0 {
		env = s.Commands[0].Env // the same fixed safety settings as the step
	}
	if len(problems) == 0 {
		for _, argv := range s.Undo.Argv {
			cr, err := r.execCtx(r.cleanup, model.Command{Argv: argv, Dir: s.Target.Project, Env: env}, commandTimeout)
			res.Commands = append(res.Commands, cr)
			if err != nil || cr.ExitCode != 0 {
				problems = append(problems, fmt.Sprintf("undo command %s failed (exit code %d)", filepath.Base(argv[0]), cr.ExitCode))
				break
			}
		}
	}
	if len(problems) > 0 {
		res.RolledBack = false
		res.Error = reason + ". ROLLBACK INCOMPLETE: " + strings.Join(problems, "; ") + ". The original files are in " + filepath.Join(r.j.dir(), s.ID)
		r.stop = true
		r.dirty[s.ID] = true
		return res
	}
	// Restored to the pre-step state.
	for _, f := range s.ChangesFiles {
		if h, err := precond.FileHash(f); err == nil {
			r.known[f] = h
		} else if errors.Is(err, fs.ErrNotExist) {
			r.known[f] = precond.Absent
		}
	}
	res.RolledBack = true
	return res
}

// exec runs one command through safeexec: absolute argv, no shell, clean
// environment, timeout, capped output.
func (r *run) exec(c model.Command, timeout time.Duration) (model.CommandResult, error) {
	return r.execCtx(r.ctx, c, timeout)
}

// execCtx is exec with an explicit context (rollback uses r.cleanup).
// System steps run interactively so sudo can ask for a password.
func (r *run) execCtx(ctx context.Context, c model.Command, timeout time.Duration) (model.CommandResult, error) {
	cr := model.CommandResult{Argv: c.Argv, Dir: c.Dir, ExitCode: -1}
	interactive := len(c.Argv) > 0 && filepath.Base(c.Argv[0]) == "sudo"
	out, err := safeexec.Run(ctx, c.Argv, safeexec.Options{Dir: c.Dir, Env: c.Env, Timeout: timeout, MaxOut: outputTail, Interactive: interactive})
	if out != nil {
		cr.ExitCode, cr.Duration = out.ExitCode, out.Duration
		cr.StdoutTail, cr.StderrTail = string(out.Stdout), string(out.Stderr)
	}
	return cr, err
}

// finish sets the change status and summary.
func (r *run) finish() {
	c := r.change
	c.FinishedAt = time.Now().UTC()
	applied, clean, dirty := 0, 0, 0
	var failures []string
	for i, res := range c.Steps {
		switch {
		case res.OK:
			applied++
		case r.dirty[res.StepID]:
			dirty++
			failures = append(failures, r.stepName(i)+": "+res.Error+".")
		default: // rolled back, or refused before anything ran
			clean++
			failures = append(failures, r.stepName(i)+": "+res.Error+".")
		}
	}
	total := len(c.Steps)
	switch {
	case dirty > 0:
		c.Status = model.ChangeFailed
	case applied == total && c.UndoOf != "":
		c.Status = model.ChangeUndone
	case applied == total:
		c.Status = model.ChangeApplied
	case applied > 0:
		c.Status = model.ChangePartial
	default:
		c.Status = model.ChangeRolledBack
	}
	verb := "Applied"
	if c.UndoOf != "" {
		verb = "Undid"
	}
	switch c.Status {
	case model.ChangeApplied, model.ChangeUndone:
		c.Summary = fmt.Sprintf("%s %d of %d steps.", verb, applied, total)
		if c.UndoOf != "" {
			c.Summary = fmt.Sprintf("Undid change %s (%d steps).", c.UndoOf, applied)
		}
	case model.ChangePartial:
		c.Summary = fmt.Sprintf("%s %d of %d steps; the rest failed and were rolled back or not run. %s", verb, applied, total, strings.Join(failures, " "))
	case model.ChangeRolledBack:
		c.Summary = "Nothing was changed: " + strings.Join(failures, " ") + " Everything was put back as it was."
	case model.ChangeFailed:
		c.Summary = "A step failed and amipatched could NOT fully put things back. Please check: " + strings.Join(failures, " ")
	}
}

func (r *run) stepName(i int) string {
	id := r.change.Steps[i].StepID
	for _, s := range r.p.Steps {
		if s.ID == id && s.Target.Name != "" {
			return s.Target.Name
		}
	}
	return id
}
