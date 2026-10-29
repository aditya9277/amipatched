package plan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/amipatched/amipatched/internal/config"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/plan/precond"
	"github.com/amipatched/amipatched/internal/registry"
	"github.com/amipatched/amipatched/internal/safeexec"
	"github.com/amipatched/amipatched/internal/update/managers"
	"github.com/amipatched/amipatched/internal/version"
)

// eolManagers can install a new release line side by side, which is the only
// way an end-of-life finding is ever planned (always as a major step).
var eolManagers = map[string]bool{"fnm": true, "volta": true, "mise": true, "asdf": true, "pyenv": true, "rbenv": true}

func supports(f model.Finding) bool {
	it := f.Item
	if it == nil || f.FixedVersion == "" {
		return false
	}
	m := normalizeManager(it.Manager)
	switch f.Kind {
	case model.FindingVulnerable:
		if !f.FixAvailable {
			return false
		}
		switch it.Kind {
		case model.KindPackage:
			pm := projectManager(it, "")
			// pip (requirements.txt) and pipenv only ever produce manual steps.
			return pm != "" && pm != "pip" && pm != "pipenv"
		case model.KindGlobalPackage:
			return managers.Global[m] != nil
		case model.KindRuntime:
			if m == "brew" {
				return true
			}
			return managers.Runtime[m] != nil && m != "nvm" && managers.RuntimeTool(m, it.Name) != ""
		case model.KindBrewFormula:
			return true
		case model.KindOSPackage:
			return systemManager(it) != ""
		}
	case model.FindingEOL:
		return it.Kind == model.KindRuntime && eolManagers[m] && managers.RuntimeTool(m, it.Name) != ""
	}
	return false
}

// builder carries state across one Build call.
type builder struct {
	ctx  context.Context
	in   Input
	cfg  *config.Config
	plan *model.Plan
	bins map[string]binary // program name -> resolved binary
	ids  []string          // finding IDs covered by the finding being planned
}

// group is several findings about the same item that one update fixes
// (for example three advisories against lodash 4.17.20).
type group struct {
	f   model.Finding // representative: the highest fixed version, most urgent exploitation
	ids []string
}

// groupFindings merges plannable findings that target the same item, so one
// step updates it once, to the highest fixed version (which fixes them all).
func groupFindings(fs []model.Finding) []group {
	var out []group
	index := map[string]int{}
	for _, f := range fs {
		if f.Item == nil || !supports(f) {
			out = append(out, group{f: f, ids: []string{f.ID}})
			continue
		}
		key := string(f.Kind) + "\x00" + f.Item.ID
		i, ok := index[key]
		if !ok {
			index[key] = len(out)
			out = append(out, group{f: f, ids: []string{f.ID}})
			continue
		}
		g := &out[i]
		g.ids = append(g.ids, f.ID)
		urgent := model.ExploitationRank(f.Exploitation) > model.ExploitationRank(g.f.Exploitation)
		if versionLess(f.Item.Ecosystem, g.f.FixedVersion, f.FixedVersion) {
			exp := g.f.Exploitation
			g.f = f
			if model.ExploitationRank(exp) > model.ExploitationRank(f.Exploitation) {
				g.f.Exploitation = exp
			}
		} else if urgent {
			g.f.Exploitation = f.Exploitation
		}
	}
	return out
}

// versionLess compares versions in an ecosystem, falling back to semver-ish
// ordering for runtimes and anything the ecosystem parser rejects.
func versionLess(eco, a, b string) bool {
	if eco == "" {
		eco = model.RuntimeEcosystem
	}
	c, err := version.Compare(eco, "semver", a, b)
	if err != nil {
		c, err = version.Compare(model.RuntimeEcosystem, "semver", a, b)
	}
	if err != nil {
		return a < b
	}
	return c < 0
}

type binary struct {
	path, hash string
	err        error
}

func build(ctx context.Context, in Input) (*model.Plan, error) {
	if len(in.Findings) == 0 {
		return nil, errors.New("no findings to plan")
	}
	cfg := in.Cfg
	if cfg == nil {
		cfg = config.Default()
	}
	var ids []string
	for _, f := range in.Findings {
		ids = append(ids, f.ID)
	}
	p := &model.Plan{
		Schema:     model.PlanSchema,
		ID:         model.StableID("pl_", strings.Join(ids, ","), in.Now.UTC().Format("2006-01-02T15:04:05.000000000Z")),
		CreatedAt:  in.Now.UTC(),
		FindingIDs: ids,
	}
	b := &builder{ctx: ctx, in: in, cfg: cfg, plan: p, bins: map[string]binary{}}
	for _, g := range groupFindings(in.Findings) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b.ids = g.ids
		b.finding(g.f)
	}
	b.addBrewUpdate()
	p.Summary = planSummary(p)
	p.Seal()
	return p, nil
}

// skip records a finding we won't automate, with instructions for a human.
func (b *builder) skip(f model.Finding, reason string, manual ...string) {
	if len(manual) == 0 {
		manual = append(manual, f.Advice...)
	}
	ids := b.ids
	if len(ids) == 0 {
		ids = []string{f.ID}
	}
	for _, id := range ids {
		b.plan.Skipped = append(b.plan.Skipped, model.SkippedFix{FindingID: id, Reason: reason, Manual: manual})
	}
}

func (b *builder) finding(f model.Finding) {
	it := f.Item
	if !supports(f) {
		b.skip(f, notPlannableReason(f), manualFor(f)...)
		return
	}
	switch {
	case it.Kind == model.KindPackage:
		dirs := projectDirs(b.in.Inv, f, it)
		if len(dirs) == 0 {
			b.skip(f, "amipatched couldn't tell which project this dependency belongs to.")
			return
		}
		for _, dir := range dirs {
			m := projectManager(it, dir)
			b.addStep(f, stepInput{manager: m, tmpl: managers.Project[m], eco: it.Ecosystem, name: it.Name, dir: dir})
		}
	case it.Kind == model.KindGlobalPackage:
		m := normalizeManager(it.Manager)
		eco := managers.RegistryEcosystem(m)
		if m == "npm" {
			eco = "npm" // pnpm/yarn globals aren't templated
		}
		b.addStep(f, stepInput{manager: m, tmpl: managers.Global[m], eco: eco, name: it.Name})
	case it.Kind == model.KindBrewFormula || (it.Kind == model.KindRuntime && normalizeManager(it.Manager) == "brew"):
		b.addStep(f, stepInput{manager: "brew", tmpl: managers.Runtime["brew"], eco: "Homebrew", name: brewFormula(it), target: it.Name})
	case it.Kind == model.KindRuntime:
		m := normalizeManager(it.Manager)
		b.addStep(f, stepInput{manager: m, tmpl: managers.Runtime[m], eco: model.RuntimeEcosystem, name: it.Name})
		b.addPinSwitches(f, m)
	case it.Kind == model.KindOSPackage:
		m := systemManager(it)
		b.addStep(f, stepInput{manager: m, tmpl: managers.System[m], eco: osNameEcosystem(it, m), name: it.Name})
	}
}

// stepInput is what finding() works out before a template runs.
type stepInput struct {
	manager   string
	tmpl      managers.Template
	eco       string // ecosystem for name validation (and the registry, if it has one)
	name      string
	dir       string // project directory, "" for machine-wide steps
	pinFile   string // mise use: pin file name in dir
	target    string // name the verifier looks for, if not name (brew: the item, not the formula)
	switchPin bool   // mise use step
}

func (b *builder) addStep(f model.Finding, si stepInput) {
	it := f.Item
	from, to := it.Version, f.FixedVersion
	regEco := managers.RegistryEcosystem(si.manager)
	if regEco == "" || (it.Kind != model.KindPackage && it.Kind != model.KindGlobalPackage) {
		regEco = ""
	}
	var swapNote string
	if regEco != "" && b.in.Registry != nil && registry.ValidName(regEco, si.name) && registry.ValidVersion(to) {
		// The first fixed release can be one its publisher pulled (lodash
		// 4.18.0: "Bad release"). Propose the lowest good one at or above it.
		if usable, ok, err := b.in.Registry.Usable(b.ctx, regEco, si.name, to); err == nil && ok && usable != to {
			swapNote = fmt.Sprintf("%s %s, the first release with the fix, was withdrawn or deprecated by its publisher, so amipatched proposes %s, the next good release.", si.name, to, usable)
			to = usable
		}
	}
	skip := func(reason string, manual ...string) {
		if si.dir != "" {
			reason = "In " + projectName(b.in.Inv, si.dir) + ": " + reason
		}
		b.skip(f, reason, manual...)
	}
	if si.tmpl == nil {
		skip(fmt.Sprintf("amipatched has no command template for %q.", si.manager))
		return
	}
	// Validate every template input first (threat model B4/B5).
	if !registry.ValidName(si.eco, si.name) {
		skip(fmt.Sprintf("The name %q doesn't look like a valid %s package name, so amipatched won't put it in a command.", si.name, si.eco))
		return
	}
	if !registry.ValidVersion(to) || !registry.ValidVersion(from) {
		skip("The version numbers involved aren't plain versions, so amipatched won't put them in a command.")
		return
	}
	if si.dir != "" {
		if st, err := os.Lstat(si.dir); err != nil || !st.IsDir() || !filepath.IsAbs(si.dir) {
			skip("The project folder " + si.dir + " isn't there any more.")
			return
		}
	}
	req := managers.Request{
		Name: si.name, Version: to, From: from, Dir: si.dir, Direct: it.Direct, PinFile: si.pinFile,
		Exists: func(rel string) bool {
			return si.dir != "" && filepath.IsLocal(rel) && exists(filepath.Join(si.dir, rel))
		},
	}
	if si.manager == "yarn" && si.dir != "" {
		req.YarnBerry = isYarnBerry(b.in.Home, si.dir)
		req.YarnProjectCode = req.YarnBerry && yarnRunsProjectCode(b.in.Home, si.dir)
	}
	var spec managers.Spec
	if si.switchPin {
		spec = managers.MiseUse(req)
	} else {
		spec = si.tmpl(req)
	}
	if spec.Skip != "" {
		skip(spec.Skip, spec.Manual...)
		return
	}

	st := model.Step{
		Manager:       si.manager,
		Target:        model.StepTarget{ItemID: it.ID, Name: si.name, From: from, To: to, Project: si.dir},
		Reversibility: spec.Reversibility,
		NeedsBuild:    spec.NeedsBuild,
		VerifyAtLeast: spec.VerifyAtLeast,
		Warnings:      append([]string{}, spec.Warnings...),
		FindingIDs:    append([]string{}, b.ids...),
	}
	if swapNote != "" {
		st.Warnings = append(st.Warnings, swapNote)
	}
	if len(st.FindingIDs) == 0 {
		st.FindingIDs = []string{f.ID}
	}
	if si.target != "" {
		st.Target.Name = si.target
	}
	kindTag := "update"
	if si.switchPin {
		kindTag = "use:" + si.pinFile
	}
	st.ID = model.StableID("st_", b.plan.ID, f.ID, si.dir, si.manager, si.name, kindTag)

	// Risk: the template's class, else from the version change.
	st.Risk = spec.Risk
	if st.Risk == "" {
		st.Risk = bumpRisk(from, to)
	}
	if f.Kind == model.FindingEOL {
		st.Risk = model.RiskMajor // EOL migrations are never low-risk and never bundled
		st.Warnings = append(st.Warnings, fmt.Sprintf("%s %s no longer gets security fixes. This installs %s alongside it; switching your projects over is a major upgrade, so test them.", display(it.Name), version.Line(it.Name, from), to))
	}

	// Commands, with every program resolved to an absolute, hashed path.
	extra := b.extraDirs(si.manager)
	for _, c := range spec.Commands {
		argv, err := b.resolveArgv(&st, c.Argv, extra)
		if err != nil && st.Blocked == "" {
			st.Blocked = err.Error()
		}
		st.Commands = append(st.Commands, model.Command{Argv: argv, Dir: si.dir, Env: c.Env})
	}

	// Files that change: journaled before the step and hash-checked at apply.
	for _, rel := range spec.ChangesFiles {
		if !filepath.IsLocal(rel) || si.dir == "" {
			st.Blocked = "internal error: template file " + rel + " is outside the project"
			continue
		}
		abs := filepath.Join(si.dir, rel)
		st.ChangesFiles = append(st.ChangesFiles, abs)
		h, err := precond.FileHash(abs)
		switch {
		case errors.Is(err, os.ErrNotExist):
			st.Preconditions = append(st.Preconditions, model.Precondition{Kind: precond.FileAbsent, Target: abs})
		case err != nil:
			if st.Blocked == "" {
				st.Blocked = fmt.Sprintf("%s can't be journaled safely (%v)", abs, err)
			}
		default:
			st.Preconditions = append(st.Preconditions, model.Precondition{Kind: precond.FileSHA256, Target: abs, Expected: h})
		}
	}
	// The installed version must still be the one we planned from. Runtime
	// installs are side by side (the old version isn't touched), and brew/OS
	// packages can have several versions around, so only packages get this.
	if it.Kind == model.KindPackage || it.Kind == model.KindGlobalPackage {
		st.Preconditions = append(st.Preconditions, model.Precondition{Kind: precond.ItemVersion, Target: si.name, Expected: from})
	}

	// Undo: restore the journaled files, then run the undo commands.
	st.Undo = model.UndoSpec{Kind: "none", Note: spec.UndoNote}
	for _, c := range spec.Undo {
		argv, err := b.resolveArgv(&st, c.Argv, extra)
		if err != nil && st.Blocked == "" {
			st.Blocked = err.Error()
		}
		st.Undo.Argv = append(st.Undo.Argv, argv)
	}
	switch {
	case len(st.ChangesFiles) > 0:
		st.Undo.Kind, st.Undo.Files = "restore-files", append([]string{}, st.ChangesFiles...)
	case len(st.Undo.Argv) > 0:
		st.Undo.Kind = "argv"
	}

	// npm records packages with install scripts; with scripts off they may
	// need a manual rebuild.
	if si.manager == "npm" && si.dir != "" && npmHasInstallScript(b.in.Home, si.dir, si.name) {
		st.NeedsBuild = true
		st.Warnings = append(st.Warnings, fmt.Sprintf("%s has an install script, and amipatched keeps install scripts off. If it stops working after the update, run `npm rebuild %s` yourself once you trust the new version.", si.name, si.name))
	}

	// Registry checks: the version must exist, be old enough, and not lose provenance.
	if regEco != "" {
		b.registryChecks(f, &st, regEco, si.name, to)
	}

	// Tests, for project steps.
	if si.dir != "" && !si.switchPin {
		if argv, env := detectTests(b.in.Home, si.dir, si.manager); argv != nil {
			rargv, err := b.resolveArgv(&st, argv, extra)
			if err == nil {
				st.Tests = &model.Command{Argv: rargv, Dir: si.dir, Env: env}
			} else {
				st.Warnings = append(st.Warnings, "Tests were found but "+err.Error()+", so they won't run.")
			}
		}
	}

	st.Summary = stepSummary(b.in.Inv, f, st, spec, si)
	b.plan.Steps = append(b.plan.Steps, st)
}

// addPinSwitches adds "mise use" steps for projects pinned to the exact old
// version in a mise/asdf pin file. They are separate steps (runtime-switch)
// so the human approves each project on its own.
func (b *builder) addPinSwitches(f model.Finding, manager string) {
	if manager != "mise" || b.in.Inv == nil {
		return
	}
	it := f.Item
	for _, p := range b.in.Inv.Projects {
		for _, pin := range p.RuntimePins {
			base := filepath.Base(pin.File)
			if pin.Runtime != it.Name || strings.TrimPrefix(pin.Constraint, "v") != it.Version {
				continue
			}
			if base != "mise.toml" && base != ".mise.toml" && base != ".tool-versions" {
				continue
			}
			b.addStep(f, stepInput{manager: "mise", tmpl: managers.Runtime["mise"], eco: model.RuntimeEcosystem, name: it.Name, dir: p.Path, pinFile: base, switchPin: true})
		}
	}
}

// addBrewUpdate puts one "brew update" step before the first brew step.
func (b *builder) addBrewUpdate() {
	var findings []string
	first := -1
	for i, s := range b.plan.Steps {
		if s.Manager == "brew" {
			findings = append(findings, s.FindingIDs...)
			if first < 0 {
				first = i
			}
		}
	}
	if first < 0 {
		return
	}
	spec := managers.BrewUpdate()
	st := model.Step{
		ID:            model.StableID("st_", b.plan.ID, "brew-update"),
		Manager:       "brew",
		Summary:       "Refresh Homebrew's list of available versions (brew update), so the upgrades below can find the fixed releases.",
		Target:        model.StepTarget{Name: "Homebrew"},
		Risk:          spec.Risk,
		Reversibility: spec.Reversibility,
		Undo:          model.UndoSpec{Kind: "none", Note: spec.UndoNote},
		FindingIDs:    findings,
	}
	for _, c := range spec.Commands {
		argv, err := b.resolveArgv(&st, c.Argv, nil)
		if err != nil && st.Blocked == "" {
			st.Blocked = err.Error()
		}
		st.Commands = append(st.Commands, model.Command{Argv: argv, Env: c.Env})
	}
	steps := append([]model.Step{}, b.plan.Steps[:first]...)
	steps = append(steps, st)
	b.plan.Steps = append(steps, b.plan.Steps[first:]...)
}

func (b *builder) extraDirs(manager string) []string {
	switch manager {
	case "npm", "pnpm", "yarn":
		return runtimeBinDirs(b.in.Inv, model.RuntimeNode)
	}
	return nil
}

// resolveArgv replaces bare program names with absolute paths and adds a
// binary-sha256 precondition for each. For sudo, the program sudo runs is
// resolved and hashed too. On error the original argv is returned (the step
// is blocked and can't run).
func (b *builder) resolveArgv(st *model.Step, argv []string, extra []string) ([]string, error) {
	out := append([]string{}, argv...)
	if len(out) == 0 {
		return out, errors.New("internal error: empty command")
	}
	idx := []int{0}
	if out[0] == "sudo" {
		if st.Risk != model.RiskSystem {
			return argv, errors.New("internal error: sudo outside a system step")
		}
		for i := 1; i < len(out); i++ {
			if !strings.Contains(out[i], "=") { // skip VAR=value settings
				if !managers.SudoTargets[out[i]] {
					return argv, fmt.Errorf("internal error: sudo may not run %q", out[i])
				}
				idx = append(idx, i)
				break
			}
		}
		if len(idx) != 2 {
			return argv, errors.New("internal error: sudo without a program")
		}
	}
	for _, i := range idx {
		bin := b.resolve(out[i], extra)
		if bin.err != nil {
			return argv, bin.err
		}
		out[i] = bin.path
		addPrecondition(st, model.Precondition{Kind: precond.BinarySHA256, Target: bin.path, Expected: bin.hash})
	}
	return out, nil
}

func addPrecondition(st *model.Step, pc model.Precondition) {
	for _, p := range st.Preconditions {
		if p == pc {
			return
		}
	}
	st.Preconditions = append(st.Preconditions, pc)
}

// resolve finds a program, checks that its resolved file name is one we
// expect (not a version-manager shim) and hashes it.
func (b *builder) resolve(name string, extra []string) binary {
	key := name + "\x00" + strings.Join(extra, "\x00")
	if bin, ok := b.bins[key]; ok {
		return bin
	}
	var bin binary
	var path string
	var err error
	if managers.SystemTools[name] {
		path, err = safeexec.SystemPath(name)
		if err == nil {
			path, err = filepath.EvalSymlinks(path)
		}
	} else {
		path, err = safeexec.LookPath(name, extra...)
	}
	switch {
	case err != nil:
		bin.err = fmt.Errorf("%s isn't installed (or isn't on your PATH)", name)
	default:
		if prog, ok := managers.AllowedBasename(filepath.Base(path)); !ok || prog != name {
			bin.err = fmt.Errorf("`%s` resolves to %s, which looks like a version-manager shim rather than %s itself; amipatched only runs the real program", name, path, name)
			break
		}
		bin.path = path
		bin.hash, bin.err = precond.FileHash(path)
		if bin.err != nil {
			bin.err = fmt.Errorf("couldn't hash %s: %v", path, bin.err)
		}
	}
	b.bins[key] = bin
	return bin
}

func bumpRisk(from, to string) model.RiskClass {
	switch version.Bump(from, to) {
	case "patch":
		return model.RiskPatch
	case "minor":
		return model.RiskMinor
	}
	return model.RiskMajor
}
