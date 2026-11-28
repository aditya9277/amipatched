// Package app wires amipatched's components into the operations exposed by the
// CLI and the MCP server: scan, report, explain, plan, apply, undo, sync,
// doctor and the watcher tick. Both front ends call only this package, so the
// safety rules live in one place.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/advisory"
	"github.com/aditya9277/amipatched/internal/config"
	"github.com/aditya9277/amipatched/internal/consent"
	"github.com/aditya9277/amipatched/internal/curated"
	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/inventory"
	"github.com/aditya9277/amipatched/internal/match"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/paths"
	"github.com/aditya9277/amipatched/internal/plan"
	"github.com/aditya9277/amipatched/internal/prioritize"
	"github.com/aditya9277/amipatched/internal/registry"
	"github.com/aditya9277/amipatched/internal/report"
	"github.com/aditya9277/amipatched/internal/store"
	"github.com/aditya9277/amipatched/internal/update"
	"github.com/aditya9277/amipatched/internal/version"
)

// App holds the opened state for one invocation.
type App struct {
	Paths   paths.Paths
	Cfg     *config.Config
	Store   *store.Store
	Fetch   *fetch.Client
	Curated *curated.Data
	Stderr  io.Writer
	Verbose bool
	Now     func() time.Time
	// SysRoot points scans at a fake machine root (end-to-end tests only; set
	// from AMIPATCHED_TEST_SYSROOT, which requires AMIPATCHED_HOME to be set too).
	SysRoot string
}

// OpenOptions control Open.
type OpenOptions struct {
	Offline bool
	Verbose bool
	Stderr  io.Writer
}

// Open resolves paths, loads config, opens the store.
func Open(opts OpenOptions) (*App, error) {
	p, err := paths.Resolve()
	if err != nil {
		return nil, err
	}
	if err := p.Ensure(); err != nil {
		return nil, fmt.Errorf("creating amipatched directories: %w", err)
	}
	cfg, err := config.Load(p.ConfigFile())
	if err != nil {
		return nil, err
	}
	st, err := store.Open(p.DBFile())
	if err != nil {
		return nil, fmt.Errorf("opening store: %w", err)
	}
	cur, err := curated.Load()
	if err != nil {
		st.Close()
		return nil, err
	}
	fc := fetch.New()
	fc.Offline = opts.Offline
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	a := &App{Paths: p, Cfg: cfg, Store: st, Fetch: fc, Curated: cur, Stderr: stderr, Verbose: opts.Verbose, Now: time.Now}
	// The test sysroot is honoured only inside a sandboxed AMIPATCHED_HOME, so it
	// can never redirect a normal user's scan.
	if root := os.Getenv("AMIPATCHED_TEST_SYSROOT"); root != "" && os.Getenv("AMIPATCHED_HOME") != "" {
		a.SysRoot = root
	}
	return a, nil
}

// Close releases resources.
func (a *App) Close() error { return a.Store.Close() }

// Logf writes progress to stderr when verbose.
func (a *App) Logf(format string, args ...any) {
	if a.Verbose {
		fmt.Fprintf(a.Stderr, format+"\n", args...)
	}
}

// ConsentMode returns the effective consent mode. "agent" is honoured only if a
// human approved the current sensitive-config hash; otherwise we fall back to
// "human" and return a warning.
func (a *App) ConsentMode(ctx context.Context) (mode, warning string) {
	if a.Cfg.Consent != config.ConsentAgent {
		return config.ConsentHuman, ""
	}
	if consent.ConfigApproved(ctx, a.Store, a.Cfg.SensitiveHash()) {
		return config.ConsentAgent, "consent is set to \"agent\": amipatched trusts your AI agent's own approval prompt and does not show its own dialog"
	}
	return config.ConsentHuman, "config asks for consent \"agent\" but a human hasn't approved that setting yet; using the approval dialog (run `amipatched config approve`)"
}

// PoliciesActive reports whether auto-apply policies are approved and in force.
func (a *App) PoliciesActive(ctx context.Context) bool {
	return len(a.Cfg.Policies) > 0 && consent.ConfigApproved(ctx, a.Store, a.Cfg.SensitiveHash())
}

// ApproveConfig asks a human to approve the elevated settings in the config file.
func (a *App) ApproveConfig(ctx context.Context, forceTTY bool) error {
	if !a.Cfg.Elevated() {
		return errors.New("nothing to approve: consent is \"human\" and there are no auto-apply policies")
	}
	var b strings.Builder
	if a.Cfg.Consent == config.ConsentAgent {
		b.WriteString("Let AI agents apply fixes without amipatched's own approval popup. Your agent's own permission prompt (if it has one) will be the only check.\n")
	}
	for _, p := range a.Cfg.Policies {
		fmt.Fprintf(&b, "Automatically apply %s-level updates for %s in the background", p.Class, strings.Join(p.Ecosystems, ", "))
		if p.RequireTests {
			b.WriteString(", only when the project's tests pass")
		}
		b.WriteString(".\n")
	}
	return consent.ApproveConfig(ctx, a.Store, b.String(), a.Cfg.SensitiveHash(), forceTTY)
}

// ScanOptions control Run.
type ScanOptions struct {
	Only     []string
	Roots    []string
	Exclude  []string
	Probe    bool
	Local    bool // local mode for this run, whatever the config says
	SkipSync bool
}

// Result of a scan.
type Result struct {
	Inventory *model.Inventory
	Findings  []model.Finding
	Report    *model.Report
	Sync      *advisory.SyncReport
	MatchMode string // model.MatchOnline, MatchLocal or MatchOffline
}

// MatchMode is how this run looks up package advisories. Online is the
// default; the user's `online: false` or a per-run local request wins over
// it, and --offline wins over everything.
func (a *App) MatchMode(local bool) string {
	switch {
	case a.Fetch.Offline:
		return model.MatchOffline
	case local || !a.Cfg.Online:
		return model.MatchLocal
	}
	return model.MatchOnline
}

// onlineData reports whether a run in this mode uses online results: online
// mode, or offline with online configured (it reuses the last online result).
func (a *App) onlineData(mode string) bool {
	return mode == model.MatchOnline || (mode == model.MatchOffline && a.Cfg.Online)
}

// dumpsSynced reports whether any OSV dump was downloaded before.
func (a *App) dumpsSynced(ctx context.Context) bool {
	srcs, err := a.Store.Sources(ctx, a.Now())
	if err != nil {
		return true // only decides whether to print a note
	}
	for _, s := range srcs {
		if strings.HasPrefix(s.Name, "osv:") && !s.LastSuccess.IsZero() {
			return true
		}
	}
	return false
}

// dumpEcosystems are the OSV dumps to sync: only local mode needs them.
func dumpEcosystems(mode string, inv *model.Inventory) []string {
	if mode != model.MatchLocal || inv == nil {
		return nil
	}
	return advisory.EcosystemsFor(inv)
}

func (a *App) invOptions(o ScanOptions) inventory.Options {
	roots := o.Roots
	if len(roots) == 0 {
		roots = a.Cfg.ExpandedRoots()
	}
	return inventory.Options{
		Home: a.Paths.Home, Roots: roots, Exclude: append(a.Cfg.ExpandedExclude(), o.Exclude...),
		Categories: o.Only, Probe: o.Probe, Offline: a.Fetch.Offline, SysRoot: a.SysRoot, Logf: a.Logf, Now: a.Now,
	}
}

// Run scans, syncs what's needed, matches, prioritizes and stores a report.
func (a *App) Run(ctx context.Context, o ScanOptions) (*Result, error) {
	a.Logf("scanning…")
	inv, err := inventory.Scan(ctx, a.invOptions(o))
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	if err := a.Store.PutInventory(ctx, inv); err != nil {
		return nil, err
	}
	res := &Result{Inventory: inv, MatchMode: a.MatchMode(o.Local)}
	if !o.SkipSync && !a.Fetch.Offline {
		if res.MatchMode == model.MatchLocal && !a.dumpsSynced(ctx) {
			fmt.Fprintln(a.Stderr, "Local mode: downloading advisory data once (typically 50–300 MB) so nothing about your machine is sent. Later scans only fetch what changed.")
		}
		a.Logf("updating advisory data…")
		rep, err := advisory.Sync(ctx, a.Store, a.Fetch, advisory.SyncOptions{Ecosystems: dumpEcosystems(res.MatchMode, inv), Logf: a.Logf, Now: a.Now})
		if err != nil {
			inv.Warnings = append(inv.Warnings, "advisory sync failed: "+err.Error())
		}
		res.Sync = rep
	}
	if err := a.matchAndReport(ctx, res, true); err != nil {
		return nil, err
	}
	return res, nil
}

// Rematch matches the latest stored inventory against current advisory data
// without rescanning the disk (used by the watcher and after sync).
func (a *App) Rematch(ctx context.Context) (*Result, error) {
	inv, err := a.Store.LatestInventory(ctx)
	if err != nil {
		return nil, err
	}
	res := &Result{Inventory: inv, MatchMode: a.MatchMode(false)}
	// The watcher calls this every hour: ask OSV again only as often as it
	// syncs, and reuse the last answer in between.
	st, err := a.Store.GetSource(ctx, advisory.OnlineSource)
	if err != nil {
		return nil, err
	}
	refresh := a.Now().Sub(st.LastAttempt) >= a.Cfg.Watch.SyncEvery
	return res, a.matchAndReport(ctx, res, refresh)
}

// onlineAdvisories runs the online check (or reuses the last result when
// refresh is false or there is no network).
func (a *App) onlineAdvisories(ctx context.Context, res *Result, refresh bool) ([]model.Advisory, error) {
	if !refresh || a.Fetch.Offline {
		return advisory.LastOnline(ctx, a.Store)
	}
	items := res.Inventory.Items
	if n := advisory.OnlineQueryCount(items); n > 0 {
		fmt.Fprintf(a.Stderr, "Online mode: checking %d package names and versions with OSV.dev (api.osv.dev). Nothing else is sent. Use --local to keep them on this machine.\n", n)
	}
	out, err := advisory.QueryOnline(ctx, a.Store, a.Fetch, items, a.Now())
	if err != nil {
		msg := "online check with OSV.dev failed: " + err.Error()
		if out.Cached {
			msg += " (showing what the last successful check found)"
		}
		res.Inventory.Warnings = append(res.Inventory.Warnings, msg)
	}
	return out.Advisories, nil
}

// freshnessFor keeps the freshness entries for the data a run uses, so
// leftover data from the other mode doesn't raise warnings:
//   - online: fresh online results, not the OSV dumps (which matching skips
//     via match.Input.SkipDumps, so hiding them hides nothing in use);
//   - local: the dumps, not the online cache;
//   - offline: everything stored that is matched, so its age is shown.
func (a *App) freshnessFor(mode string, all []model.SourceStatus) []model.SourceStatus {
	hideDumps := mode == model.MatchOnline
	hideOnline := !a.onlineData(mode)
	out := all[:0:0]
	for _, s := range all {
		if (hideDumps && strings.HasPrefix(s.Name, "osv:")) || (hideOnline && s.Name == advisory.OnlineSource) {
			continue
		}
		out = append(out, s)
	}
	return out
}

func (a *App) matchAndReport(ctx context.Context, res *Result, refreshOnline bool) error {
	inv := res.Inventory
	var extra []model.Advisory
	online := a.onlineData(res.MatchMode)
	if online {
		adv, err := a.onlineAdvisories(ctx, res, refreshOnline && res.MatchMode == model.MatchOnline)
		if err != nil {
			return err
		}
		extra = adv
	}
	now := a.Now()
	findings, err := match.Run(ctx, match.Input{Inv: inv, Store: a.Store, Curated: a.Curated, Extra: extra, SkipDumps: res.MatchMode == model.MatchOnline, Now: now, DormantDays: a.Cfg.DormantDays})
	if err != nil {
		return fmt.Errorf("match: %w", err)
	}
	prioritize.Assign(findings)
	for i := range findings {
		fs, _, err := a.Store.SeenFinding(ctx, findings[i].ID, findings[i].Bucket, now)
		if err == nil {
			findings[i].FirstSeen = fs
		}
	}
	fresh, err := a.Store.Sources(ctx, now)
	if err != nil {
		return err
	}
	fresh = a.freshnessFor(res.MatchMode, fresh)
	prev, err := a.Store.LatestReport(ctx, 0)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if n := a.Store.BadRecords(); n > 0 {
		inv.Warnings = append(inv.Warnings, fmt.Sprintf("%d stored advisories couldn't be read and were skipped; run `amipatched sync --refresh` to repair the data", n))
	}
	mode, warn := a.ConsentMode(ctx)
	rep := report.Build(report.BuildInput{Inv: inv, Findings: findings, Freshness: fresh, Previous: prev, ConsentMode: mode, MatchMode: res.MatchMode, Now: now})
	if warn != "" {
		rep.Warnings = append(rep.Warnings, warn)
	}
	if err := a.Store.PutReport(ctx, rep); err != nil {
		return err
	}
	res.Findings, res.Report = findings, rep
	return nil
}

// LatestReport returns the last stored report.
func (a *App) LatestReport(ctx context.Context) (*model.Report, error) {
	r, err := a.Store.LatestReport(ctx, 0)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errors.New("no scan yet: run `amipatched scan` first")
	}
	return r, err
}

// Finding returns a finding from the latest report by ID or unique ID prefix.
func (a *App) Finding(ctx context.Context, id string) (*model.Finding, error) {
	r, err := a.LatestReport(ctx)
	if err != nil {
		return nil, err
	}
	var hits []*model.Finding
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.ID == id {
			return f, nil
		}
		if strings.HasPrefix(f.ID, id) {
			hits = append(hits, f)
		}
	}
	switch len(hits) {
	case 0:
		return nil, fmt.Errorf("no finding %q in the latest report", id)
	case 1:
		return hits[0], nil
	}
	return nil, fmt.Errorf("%q matches %d findings; use more characters", id, len(hits))
}

// SelectFindings resolves plan targets: finding IDs/prefixes, item names
// ("php", "node", "lodash"), or "all" (every plannable finding outside FYI).
func (a *App) SelectFindings(ctx context.Context, targets []string) ([]model.Finding, error) {
	r, err := a.LatestReport(ctx)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 || (len(targets) == 1 && targets[0] == "all") {
		var out []model.Finding
		for _, f := range r.Findings {
			if f.Plannable && f.Bucket != model.BucketFYI {
				out = append(out, f)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("nothing to fix automatically in the latest report")
		}
		return out, nil
	}
	seen := map[string]bool{}
	var out []model.Finding
	for _, t := range targets {
		matched := false
		for _, f := range r.Findings {
			if f.ID == t || (len(t) >= 4 && strings.HasPrefix(f.ID, t)) || (f.Item != nil && strings.EqualFold(f.Item.Name, t)) {
				matched = true
				if !seen[f.ID] {
					seen[f.ID] = true
					out = append(out, f)
				}
			}
		}
		if !matched {
			return nil, fmt.Errorf("no finding matches %q", t)
		}
	}
	return out, nil
}

// Plan builds, seals and stores a plan for the given targets.
func (a *App) Plan(ctx context.Context, targets []string) (*model.Plan, error) {
	fs, err := a.SelectFindings(ctx, targets)
	if err != nil {
		return nil, err
	}
	inv, err := a.Store.LatestInventory(ctx)
	if err != nil {
		return nil, err
	}
	p, err := plan.Build(ctx, plan.Input{Findings: fs, Inv: inv, Registry: &registry.Client{F: a.Fetch}, Cfg: a.Cfg, Home: a.Paths.Home, Now: a.Now()})
	if err != nil {
		return nil, err
	}
	if p.Hash == "" {
		p.Seal()
	}
	if len(p.Steps) > 0 {
		if err := a.Store.PutPlan(ctx, p); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// ApplyOptions control Apply.
type ApplyOptions struct {
	ForceTTY bool
	Branch   bool
	StepIDs  []string
	Timeout  time.Duration
	// ViaAgent: the request came through the MCP server. It only changes the
	// popup's "Requested by" line; it never changes what is allowed.
	ViaAgent bool
}

// ApplyOutcome is the result of one approval batch.
type ApplyOutcome struct {
	Batch    []string      `json:"steps"`
	Decision string        `json:"decision"` // approved, declined, timed_out, no_channel, rate_limited, busy
	Change   *model.Change `json:"change,omitempty"`
	Error    string        `json:"error,omitempty"`
}

// Apply asks for approval (per risk batch) and executes approved steps.
func (a *App) Apply(ctx context.Context, planID string, o ApplyOptions) ([]ApplyOutcome, error) {
	p, status, err := a.Store.GetPlan(ctx, planID)
	if err != nil {
		return nil, err
	}
	if status != store.PlanPending {
		return nil, fmt.Errorf("plan %s is %s; create a new plan", planID, status)
	}
	if err := plan.CheckPreconditions(p, o.StepIDs); err != nil {
		_ = a.Store.SetPlanStatus(ctx, planID, store.PlanStale)
		return nil, fmt.Errorf("the machine changed since this plan was made (%v); run `amipatched plan` again", err)
	}
	return a.approveAndRun(ctx, p, o, "apply")
}

func (a *App) approveAndRun(ctx context.Context, p *model.Plan, o ApplyOptions, action string) ([]ApplyOutcome, error) {
	mode, _ := a.ConsentMode(ctx)
	done, err := a.stepsAlreadyApplied(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	batches := withoutSteps(consent.SplitByRisk(p), done)
	if len(o.StepIDs) > 0 {
		batches = filterBatches(batches, o.StepIDs)
	}
	if len(batches) == 0 {
		if len(done) > 0 {
			return nil, errors.New("every step of this plan has already been applied")
		}
		return nil, errors.New("this plan has no steps that can run")
	}
	var outs []ApplyOutcome
	for _, batch := range batches {
		out := ApplyOutcome{Batch: batch}
		ap, err := consent.Approve(ctx, consent.Request{Plan: p, StepIDs: batch, Mode: mode, ForceTTY: o.ForceTTY, Timeout: o.Timeout, Store: a.Store, Home: a.Paths.Home, Action: action, ViaAgent: o.ViaAgent})
		if err != nil {
			out.Decision, out.Error = decisionFor(err), err.Error()
			outs = append(outs, out)
			if errors.Is(err, consent.ErrNoChannel) || errors.Is(err, consent.ErrRateLimited) || errors.Is(err, consent.ErrBusy) || errors.Is(err, context.Canceled) {
				break
			}
			continue
		}
		out.Decision = "approved"
		ch, err := update.Apply(ctx, a.Store, p, ap, update.Options{Home: a.Paths.Home, JournalDir: a.Paths.Journal, Branch: o.Branch, Verifier: &verifier{a: a}, Logf: a.Logf})
		if err != nil {
			out.Error = err.Error()
		}
		out.Change = ch
		outs = append(outs, out)
	}
	// The plan is finished only when every runnable step has been applied; if
	// a popup was missed or declined, the rest can still be applied later.
	if done, err := a.stepsAlreadyApplied(ctx, p.ID); err == nil && len(withoutSteps(consent.SplitByRisk(p), done)) == 0 {
		_ = a.Store.SetPlanStatus(ctx, p.ID, store.PlanApplied)
	} else if allDeclined(outs) && len(done) == 0 {
		_ = a.Store.SetPlanStatus(ctx, p.ID, store.PlanDeclined)
	}
	return outs, nil
}

// stepsAlreadyApplied returns the steps of a plan that earlier changes applied.
func (a *App) stepsAlreadyApplied(ctx context.Context, planID string) (map[string]bool, error) {
	changes, err := a.Store.ChangesForPlan(ctx, planID)
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, c := range changes {
		for _, r := range c.Steps {
			if r.OK {
				done[r.StepID] = true
			}
		}
	}
	return done, nil
}

// withoutSteps drops steps that are already done from approval batches.
func withoutSteps(batches [][]string, done map[string]bool) [][]string {
	var out [][]string
	for _, b := range batches {
		var nb []string
		for _, id := range b {
			if !done[id] {
				nb = append(nb, id)
			}
		}
		if len(nb) > 0 {
			out = append(out, nb)
		}
	}
	return out
}

func allDeclined(outs []ApplyOutcome) bool {
	for _, o := range outs {
		if o.Decision != "declined" {
			return false
		}
	}
	return len(outs) > 0
}

func decisionFor(err error) string {
	switch {
	case errors.Is(err, consent.ErrDeclined):
		return "declined"
	case errors.Is(err, consent.ErrTimeout):
		return "timed_out"
	case errors.Is(err, consent.ErrNoChannel):
		return "no_channel"
	case errors.Is(err, consent.ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, consent.ErrBusy):
		return "busy"
	}
	return "error"
}

func filterBatches(batches [][]string, want []string) [][]string {
	w := map[string]bool{}
	for _, s := range want {
		w[s] = true
	}
	var out [][]string
	for _, b := range batches {
		var nb []string
		for _, s := range b {
			if w[s] {
				nb = append(nb, s)
			}
		}
		if len(nb) > 0 {
			out = append(out, nb)
		}
	}
	return out
}

// Undo plans and (after approval) executes the reversal of a change.
func (a *App) Undo(ctx context.Context, changeID string, o ApplyOptions) ([]ApplyOutcome, error) {
	p, err := update.UndoPlan(ctx, a.Store, changeID)
	if err != nil {
		return nil, err
	}
	if p.Hash == "" {
		p.Seal()
	}
	if err := a.Store.PutPlan(ctx, p); err != nil {
		return nil, err
	}
	return a.approveAndRun(ctx, p, o, "undo")
}

// History lists recent changes.
func (a *App) History(ctx context.Context, n int) ([]model.Change, error) {
	return a.Store.Changes(ctx, n)
}

// UndoneBy maps a change ID to the change that undid it, within cs. An undo
// is always newer than what it undoes, so a newest-first list that holds the
// original holds its undo too.
func UndoneBy(cs []model.Change) map[string]string {
	out := map[string]string{}
	for _, c := range cs {
		if c.UndoOf != "" && c.Status == model.ChangeUndone {
			out[c.UndoOf] = c.ID
		}
	}
	return out
}

// Sync updates advisory data for the ecosystems in the latest inventory.
// In online mode the OSV dumps are skipped (packages are checked live at
// scan time) unless asked for with --source osv or osv:<ecosystem>.
func (a *App) Sync(ctx context.Context, force bool, sources []string) (*advisory.SyncReport, error) {
	var ecos []string
	if inv, err := a.Store.LatestInventory(ctx); err == nil {
		mode := a.MatchMode(false)
		if slices.Contains(sources, "osv") {
			mode = model.MatchLocal // an explicit request for the dumps
		}
		ecos = dumpEcosystems(mode, inv)
	}
	return advisory.Sync(ctx, a.Store, a.Fetch, advisory.SyncOptions{Ecosystems: ecos, Sources: sources, Force: force, Logf: a.Logf, Now: a.Now})
}

// verifier re-inventories a step's target to confirm the new version.
type verifier struct{ a *App }

func (v *verifier) InstalledVersion(ctx context.Context, s model.Step) (string, error) {
	var targets []string
	if s.Target.Project != "" {
		targets = append(targets, s.Target.Project)
	}
	inv, err := inventory.ScanTargets(ctx, v.a.invOptions(ScanOptions{}), targets)
	if err != nil {
		return "", err
	}
	kinds := kindsForManager(s.Manager)
	var versions []string
	for _, it := range inv.Items {
		if !strings.EqualFold(it.Name, s.Target.Name) {
			continue
		}
		if len(kinds) > 0 && !kinds[it.Kind] {
			continue // an apt step must not be verified against a brew formula of the same name
		}
		if s.Target.Project != "" && it.Kind != model.KindRuntime && !containsProjectPath(inv, it, s.Target.Project) {
			continue
		}
		versions = append(versions, it.Version)
	}
	if len(versions) == 0 {
		return "", nil
	}
	// Several installs can sit side by side: prefer the target version.
	for _, ver := range versions {
		if ver == s.Target.To {
			return ver, nil
		}
	}
	return newestVersion(versions), nil
}

// newestVersion orders versions as versions (8.3.14 > 8.3.9), not as text.
func newestVersion(versions []string) string {
	newest := versions[0]
	for _, ver := range versions[1:] {
		if c, err := version.Compare(model.RuntimeEcosystem, "semver", ver, newest); err == nil && c > 0 {
			newest = ver
		}
	}
	return newest
}

// kindsForManager limits verification to the kinds of items a manager installs.
// nil means "any kind" (project managers are already scoped by project).
func kindsForManager(manager string) map[model.ItemKind]bool {
	switch manager {
	case "apt", "dnf", "apk":
		return map[model.ItemKind]bool{model.KindOSPackage: true}
	case "brew":
		return map[model.ItemKind]bool{model.KindBrewFormula: true, model.KindRuntime: true}
	case "nvm", "fnm", "volta", "mise", "asdf", "pyenv", "rbenv":
		return map[model.ItemKind]bool{model.KindRuntime: true}
	}
	return nil
}

func containsProjectPath(inv *model.Inventory, it model.Item, path string) bool {
	if len(it.Projects) == 0 {
		return strings.HasPrefix(it.Location, path)
	}
	for _, pid := range it.Projects {
		if p := inv.ProjectByID(pid); p != nil && p.Path == path {
			return true
		}
	}
	return false
}
