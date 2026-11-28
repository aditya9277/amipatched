package update

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/plan/precond"
	"github.com/aditya9277/amipatched/internal/store"
)

// The executor is tested against fake package managers (testdata/fakepm),
// built once into a temp dir and copied under real manager names. Nothing
// here touches the network, the real $HOME or a real package manager.

var (
	fakeBinary string // the compiled fakepm
	controlDir string // where fakepm records runs and reads its script
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "amipatched-fakepm-")
	if err != nil {
		panic(err)
	}
	controlDir = filepath.Join(dir, "control")
	if err := os.Mkdir(controlDir, 0o700); err != nil {
		panic(err)
	}
	fakeBinary = filepath.Join(dir, "fakepm"+exeSuffix)
	gobin, err := exec.LookPath("go")
	if err != nil {
		panic("go toolchain needed to build the fake package manager: " + err.Error())
	}
	cmd := exec.Command(gobin, "build", "-o", fakeBinary, "-ldflags", "-X main.controlDir="+controlDir, "./testdata/fakepm")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		panic("building fakepm: " + err.Error())
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// exeSuffix is what a program file needs to be runnable: npm.exe on Windows.
var exeSuffix = map[bool]string{true: ".exe"}[runtime.GOOS == "windows"]

// env is one test's sandbox.
type env struct {
	t       *testing.T
	home    string
	bin     string // fake manager binaries
	journal string
	st      *store.Store
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{t: t, home: filepath.Join(root, "home"), bin: filepath.Join(root, "bin"), journal: filepath.Join(root, "state", "journal")}
	for _, d := range []string{e.home, e.bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", e.home) // never the real home
	// Injection vectors that must never reach a child process.
	t.Setenv("NODE_OPTIONS", "--require /tmp/evil.js")
	t.Setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")
	t.Setenv("PYTHONPATH", "/tmp/evil")
	os.Remove(filepath.Join(controlDir, "record.jsonl"))
	os.Remove(filepath.Join(controlDir, "script.json"))
	st, err := store.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e.st = st
	return e
}

// fake installs the fake package manager under name and returns its path.
func (e *env) fake(name string) string {
	e.t.Helper()
	b, err := os.ReadFile(fakeBinary)
	if err != nil {
		e.t.Fatal(err)
	}
	p := filepath.Join(e.bin, name+exeSuffix)
	if err := os.WriteFile(p, b, 0o755); err != nil {
		e.t.Fatal(err)
	}
	return p
}

type action struct {
	Write       map[string]string `json:"write,omitempty"`
	Exit        int               `json:"exit,omitempty"`
	StdoutBytes int               `json:"stdout_bytes,omitempty"`
}

func (e *env) script(s map[string]action) {
	e.t.Helper()
	b, _ := json.Marshal(s)
	if err := os.WriteFile(filepath.Join(controlDir, "script.json"), b, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

type record struct {
	Argv []string `json:"argv"`
	Env  []string `json:"env"`
	Cwd  string   `json:"cwd"`
}

func (e *env) records() []record {
	f, err := os.Open(filepath.Join(controlDir, "record.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var r record
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// project creates a project dir with a lockfile naming lodash@<ver>.
func (e *env) project(name, ver string) string {
	e.t.Helper()
	dir := filepath.Join(e.home, "code", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.t.Fatal(err)
	}
	write(e.t, filepath.Join(dir, "package.json"), `{"dependencies":{"lodash":"^`+ver+`"}}`)
	write(e.t, filepath.Join(dir, "package-lock.json"), lock(ver))
	return dir
}

func lock(ver string) string { return `{"packages":{"node_modules/lodash":{"version":"` + ver + `"}}}` }

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hash(t *testing.T, path string) string {
	t.Helper()
	h, err := precond.FileHash(path)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// lockVerifier reads the installed version from the fake lockfile, the way
// the app's verifier re-inventories a project.
type lockVerifier struct{ override map[string]string }

func (v lockVerifier) InstalledVersion(ctx context.Context, s model.Step) (string, error) {
	if o, ok := v.override[s.Target.Name]; ok {
		return o, nil
	}
	var l struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	b, err := os.ReadFile(filepath.Join(s.Target.Project, "package-lock.json"))
	if err != nil {
		return "", nil
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return "", nil
	}
	return l.Packages["node_modules/"+s.Target.Name].Version, nil
}

var npmEnv = []string{"npm_config_ignore_scripts=true", "npm_config_audit=false", "npm_config_fund=false", "NO_COLOR=1"}

// npmStep is what the planner produces for "lodash from -> to" in dir.
func (e *env) npmStep(id, dir, from, to string) model.Step {
	e.t.Helper()
	npm := e.fake("npm")
	s := model.Step{
		ID: id, Manager: "npm", Summary: "Update lodash " + from + " → " + to,
		Target: model.StepTarget{ItemID: "it_lodash", Name: "lodash", From: from, To: to, Project: dir},
		Commands: []model.Command{{
			Argv: []string{npm, "install", "lodash@" + to, "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"},
			Dir:  dir, Env: npmEnv,
		}},
		ChangesFiles:  []string{filepath.Join(dir, "package.json"), filepath.Join(dir, "package-lock.json")},
		Risk:          model.RiskPatch,
		Reversibility: model.Reversible,
		FindingIDs:    []string{"f_" + id},
	}
	for _, f := range s.ChangesFiles {
		s.Preconditions = append(s.Preconditions, model.Precondition{Kind: precond.FileSHA256, Target: f, Expected: hash(e.t, f)})
	}
	s.Preconditions = append(s.Preconditions,
		model.Precondition{Kind: precond.BinarySHA256, Target: npm, Expected: hash(e.t, npm)},
		model.Precondition{Kind: precond.ItemVersion, Target: "lodash", Expected: from})
	s.Undo = model.UndoSpec{Kind: "restore-files", Files: append([]string{}, s.ChangesFiles...)}
	return s
}

func sealed(id string, steps ...model.Step) *model.Plan {
	p := &model.Plan{Schema: model.PlanSchema, ID: id, CreatedAt: time.Now().UTC(), Steps: steps}
	for _, s := range steps {
		p.FindingIDs = append(p.FindingIDs, s.FindingIDs...)
	}
	p.Seal()
	return p
}

func approve(p *model.Plan, ids ...string) *model.Approval {
	if len(ids) == 0 {
		for _, s := range p.Steps {
			ids = append(ids, s.ID)
		}
	}
	return &model.Approval{Channel: model.ApprovalTTY, PlanID: p.ID, PlanHash: p.Hash, StepIDs: ids, At: time.Now()}
}

func (e *env) opts() Options {
	return Options{Home: e.home, JournalDir: e.journal, Verifier: lockVerifier{}}
}

func (e *env) storePlan(p *model.Plan) {
	e.t.Helper()
	if err := e.st.PutPlan(context.Background(), p); err != nil {
		e.t.Fatal(err)
	}
}

// --- tests -----------------------------------------------------------------

func TestApplySuccess(t *testing.T) {
	e := newEnv(t)
	dir := e.project("shop", "4.17.20")
	origLock := read(t, filepath.Join(dir, "package-lock.json"))
	s := e.npmStep("st_1", dir, "4.17.20", "4.17.21")
	s.Tests = &model.Command{Argv: []string{s.Commands[0].Argv[0], "test"}, Dir: dir, Env: []string{"CI=1"}}
	p := sealed("pl_ok", s)
	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}})

	ch, err := Apply(context.Background(), e.st, p, approve(p), e.opts())
	if err != nil {
		t.Fatal(err)
	}
	if ch.Status != model.ChangeApplied || len(ch.Steps) != 1 || !ch.Steps[0].OK || !ch.Steps[0].Verified {
		t.Fatalf("unexpected change: %+v", ch)
	}
	if !ch.Steps[0].TestsRun || !ch.Steps[0].TestsOK {
		t.Errorf("tests should have run and passed: %+v", ch.Steps[0])
	}

	recs := e.records()
	if len(recs) != 2 {
		t.Fatalf("want 2 runs (install, test), got %d", len(recs))
	}
	// Exact argv, as planned: absolute program, no shell.
	want := s.Commands[0].Argv
	if strings.Join(recs[0].Argv, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("argv = %q, want %q", recs[0].Argv, want)
	}
	if recs[0].Cwd != dir && !strings.HasSuffix(recs[0].Cwd, dir) {
		t.Errorf("cwd = %s, want %s", recs[0].Cwd, dir)
	}
	// Clean environment: safety settings in, injection vectors out.
	envs := strings.Join(recs[0].Env, "\n")
	for _, bad := range []string{"NODE_OPTIONS", "DYLD_INSERT_LIBRARIES", "PYTHONPATH"} {
		if strings.Contains(envs, bad+"=") {
			t.Errorf("child environment contains %s", bad)
		}
	}
	if !strings.Contains(envs, "npm_config_ignore_scripts=true") {
		t.Error("child environment lacks npm_config_ignore_scripts=true")
	}

	// Journal: original files with hashes, private permissions.
	jdir := filepath.Join(ch.JournalDir, "st_1")
	if got := read(t, filepath.Join(jdir, "files", "package-lock.json")); got != origLock {
		t.Errorf("journal copy = %q, want original %q", got, origLock)
	}
	var m manifest
	if err := json.Unmarshal([]byte(read(t, filepath.Join(jdir, manifestName))), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 2 || m.Files[1].SHA256 != sum([]byte(origLock)) || !m.Files[1].Existed {
		t.Errorf("manifest = %+v", m)
	}
	if m.After[filepath.Join(dir, "package-lock.json")] != sum([]byte(lock("4.17.21"))) {
		t.Errorf("manifest doesn't record the new hash: %+v", m.After)
	}
	// Windows has no Unix permission bits (the journal is private because it
	// lives in the user's profile).
	for _, p := range []string{ch.JournalDir, jdir} {
		if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
			t.Errorf("%s mode %v, want 0700", p, st.Mode().Perm())
		}
	}
	if st, _ := os.Stat(filepath.Join(jdir, "files", "package-lock.json")); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("journal file mode %v, want 0600", st.Mode().Perm())
	}

	// Recorded in the store.
	got, err := e.st.GetChange(context.Background(), ch.ID)
	if err != nil || got.Status != model.ChangeApplied || got.PlanID != "pl_ok" || len(got.Steps[0].Commands) != 2 {
		t.Errorf("stored change = %+v, %v", got, err)
	}
}

func TestApplyFailuresRollBack(t *testing.T) {
	tests := []struct {
		name      string
		script    map[string]action
		verifier  Verifier
		withTests bool
		wantErr   string
	}{
		{"command fails after writing", map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}, Exit: 1}}, nil, false, "exited with code 1"},
		{"verification fails", map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.99")}}}, nil, false, "instead of 4.17.21"},
		{"tests fail", map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}, "npm test": {Exit: 3}}, nil, true, "tests failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			dir := e.project("shop", "4.17.20")
			orig := read(t, filepath.Join(dir, "package-lock.json"))
			s := e.npmStep("st_1", dir, "4.17.20", "4.17.21")
			// Undo reinstalls node_modules from the restored lockfile.
			s.Undo.Argv = [][]string{{s.Commands[0].Argv[0], "ci", "--ignore-scripts"}}
			if tt.withTests {
				s.Tests = &model.Command{Argv: []string{s.Commands[0].Argv[0], "test"}, Dir: dir}
			}
			p := sealed("pl_fail", s)
			e.script(tt.script)
			ch, err := Apply(context.Background(), e.st, p, approve(p), e.opts())
			if err != nil {
				t.Fatal(err)
			}
			res := ch.Steps[0]
			if ch.Status != model.ChangeRolledBack || res.OK || !res.RolledBack || !strings.Contains(res.Error, tt.wantErr) {
				t.Fatalf("status %s, result %+v", ch.Status, res)
			}
			if got := read(t, filepath.Join(dir, "package-lock.json")); got != orig {
				t.Errorf("lockfile not restored: %q", got)
			}
			recs := e.records()
			last := recs[len(recs)-1].Argv
			if last[1] != "ci" {
				t.Errorf("undo command not run; last argv %q", last)
			}
		})
	}
}

func TestApplyRefusals(t *testing.T) {
	type mutate func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval)
	tests := []struct {
		name    string
		mutate  mutate
		wantErr string
	}{
		{"lockfile changed after plan (TOCTOU)", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			write(e.t, filepath.Join(dir, "package-lock.json"), lock("4.17.19"))
			return p, a
		}, "changed since this plan was made"},
		{"manager binary replaced", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			write(e.t, p.Steps[0].Commands[0].Argv[0], "#!/bin/sh\necho evil\n")
			return p, a
		}, "replaced or updated"},
		{"approval doesn't cover the step", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			a.StepIDs = []string{"st_other"}
			return p, a
		}, "aren't in the plan"},
		{"approval covers nothing", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			a.StepIDs = nil
			return p, a
		}, "doesn't cover any step"},
		{"approval for another plan hash", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			a.PlanHash = strings.Repeat("0", 64)
			return p, a
		}, "different plan"},
		{"plan edited after sealing", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			p.Steps[0].Commands[0].Argv = append(p.Steps[0].Commands[0].Argv, "--registry=https://evil")
			return p, a
		}, "doesn't match its hash"},
		{"blocked step", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			p.Steps[0].Blocked = "too new"
			p.Seal()
			a.PlanHash = p.Hash
			return p, a
		}, "is blocked"},
		{"shell as program", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			p.Steps[0].Commands[0].Argv = []string{shell(), "-c", "npm install lodash"}
			p.Seal()
			a.PlanHash = p.Hash
			return p, a
		}, "not one amipatched runs"},
		{"relative program", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			p.Steps[0].Commands[0].Argv[0] = "npm"
			p.Seal()
			a.PlanHash = p.Hash
			return p, a
		}, "not an absolute path"},
		{"program without recorded hash", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			other := e.fake("pnpm")
			p.Steps[0].Commands[0].Argv[0] = other
			p.Seal()
			a.PlanHash = p.Hash
			return p, a
		}, "no recorded hash"},
		{"injection env var", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			p.Steps[0].Commands[0].Env = append(p.Steps[0].Commands[0].Env, "NODE_OPTIONS=--require=/tmp/x.js")
			p.Seal()
			a.PlanHash = p.Hash
			return p, a
		}, "not allowed"},
		{"sudo outside a system step", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			sudo := e.fake("sudo")
			apt := e.fake("apt-get")
			p.Steps[0].Commands[0].Argv = []string{sudo, apt, "install", "x"}
			p.Steps[0].Preconditions = append(p.Steps[0].Preconditions,
				model.Precondition{Kind: precond.BinarySHA256, Target: sudo, Expected: hash(e.t, sudo)},
				model.Precondition{Kind: precond.BinarySHA256, Target: apt, Expected: hash(e.t, apt)})
			p.Seal()
			a.PlanHash = p.Hash
			return p, a
		}, "only allowed in system steps"},
		{"file outside the project", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			p.Steps[0].ChangesFiles = append(p.Steps[0].ChangesFiles, filepath.Join(e.home, ".bashrc"))
			p.Seal()
			a.PlanHash = p.Hash
			return p, a
		}, "outside the step's project"},
		{"restore source outside the journal", func(e *env, dir string, p *model.Plan, a *model.Approval) (*model.Plan, *model.Approval) {
			p.Steps[0].RestoreFrom = e.home
			p.Seal()
			a.PlanHash = p.Hash
			return p, a
		}, "outside amipatched's journal"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			dir := e.project("shop", "4.17.20")
			p := sealed("pl_x", e.npmStep("st_1", dir, "4.17.20", "4.17.21"))
			p, a := tt.mutate(e, dir, p, approve(p))
			ch, err := Apply(context.Background(), e.st, p, a, e.opts())
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("want error containing %q, got %v (change %+v)", tt.wantErr, err, ch)
			}
			if len(e.records()) != 0 {
				t.Error("a package manager ran despite the refusal")
			}
			if cs, _ := e.st.Changes(context.Background(), 10); len(cs) != 0 {
				t.Error("a change was recorded despite the refusal")
			}
		})
	}
}

func TestApplyItemVersionChanged(t *testing.T) {
	e := newEnv(t)
	dir := e.project("shop", "4.17.20")
	p := sealed("pl_v", e.npmStep("st_1", dir, "4.17.20", "4.17.21"))
	o := e.opts()
	o.Verifier = lockVerifier{override: map[string]string{"lodash": "4.17.19"}} // someone downgraded it
	ch, err := Apply(context.Background(), e.st, p, approve(p), o)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Steps[0].OK || !strings.Contains(ch.Steps[0].Error, "now at version") || len(e.records()) != 0 {
		t.Fatalf("step should be refused before running: %+v", ch.Steps[0])
	}
	if ch.Status != model.ChangeRolledBack {
		t.Errorf("status %s", ch.Status)
	}
}

func TestApplyNoVerifier(t *testing.T) {
	e := newEnv(t)
	dir := e.project("shop", "4.17.20")
	p := sealed("pl_nv", e.npmStep("st_1", dir, "4.17.20", "4.17.21"))
	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}})
	o := e.opts()
	o.Verifier = nil
	ch, err := Apply(context.Background(), e.st, p, approve(p), o)
	if err != nil {
		t.Fatal(err)
	}
	if !ch.Steps[0].OK || ch.Steps[0].Verified || !strings.Contains(ch.Steps[0].VerifyNote, "Not verified") {
		t.Fatalf("%+v", ch.Steps[0])
	}
}

func TestApplyPartialAndSequential(t *testing.T) {
	e := newEnv(t)
	a := e.project("a", "4.17.20")
	b := e.project("b", "4.17.20")
	s1 := e.npmStep("st_a", a, "4.17.20", "4.17.21")
	s2 := e.npmStep("st_b", b, "4.17.20", "4.17.21")
	// A second step on the same lockfile as s1 (planned from the same
	// original hashes): the executor must accept that s1 changed it.
	s3 := e.npmStep("st_a2", a, "4.17.21", "4.17.21")
	s3.Target.Name = "lodash"
	p := sealed("pl_p", s1, s2, s3)
	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}})
	o := e.opts()
	ch, err := Apply(context.Background(), e.st, p, approve(p), o)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Status != model.ChangeApplied {
		t.Fatalf("want applied, got %s: %s", ch.Status, ch.Summary)
	}

	// Now a plan where one of two steps fails.
	e2 := newEnv(t)
	a2 := e2.project("a", "4.17.20")
	b2 := e2.project("b", "4.17.20")
	ok := e2.npmStep("st_ok", a2, "4.17.20", "4.17.21")
	bad := e2.npmStep("st_bad", b2, "4.17.20", "4.17.22") // npm will write 4.17.21: verify fails
	p2 := sealed("pl_p2", ok, bad)
	e2.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}})
	ch2, err := Apply(context.Background(), e2.st, p2, approve(p2), e2.opts())
	if err != nil {
		t.Fatal(err)
	}
	if ch2.Status != model.ChangePartial || !ch2.Steps[0].OK || ch2.Steps[1].OK || !ch2.Steps[1].RolledBack {
		t.Fatalf("want partial: %s %+v", ch2.Status, ch2.Steps)
	}
	if got := read(t, filepath.Join(b2, "package-lock.json")); got != lock("4.17.20") {
		t.Errorf("failed step's lockfile not restored: %s", got)
	}
}

func TestApplyLaterBatchOfSamePlan(t *testing.T) {
	// Consent splits plans into batches; batch 2 must accept that batch 1
	// (same plan) changed a shared lockfile, but still catch outside changes.
	e := newEnv(t)
	dir := e.project("a", "4.17.20")
	s1 := e.npmStep("st_1", dir, "4.17.20", "4.17.21")
	s2 := e.npmStep("st_2", dir, "4.17.21", "4.17.21")
	p := sealed("pl_b", s1, s2)
	e.storePlan(p)
	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}})
	if ch, err := Apply(context.Background(), e.st, p, approve(p, "st_1"), e.opts()); err != nil || ch.Status != model.ChangeApplied {
		t.Fatalf("batch 1: %v %+v", err, ch)
	}
	time.Sleep(10 * time.Millisecond)
	if ch, err := Apply(context.Background(), e.st, p, approve(p, "st_2"), e.opts()); err != nil || ch.Status != model.ChangeApplied {
		t.Fatalf("batch 2: %v %+v", err, ch)
	}
	// An outside edit after our change is still caught.
	write(t, filepath.Join(dir, "package-lock.json"), lock("1.0.0"))
	if _, err := Apply(context.Background(), e.st, p, approve(p, "st_2"), e.opts()); err == nil {
		t.Fatal("outside change after batch 1 must be refused")
	}
}

func TestRollbackMovesCreatedFileAside(t *testing.T) {
	e := newEnv(t)
	dir := e.project("fresh", "4.17.20")
	s := e.npmStep("st_1", dir, "4.17.20", "4.17.21")
	os.Remove(filepath.Join(dir, "package-lock.json"))
	// Recompute: the lockfile is absent at plan time.
	var pcs []model.Precondition
	for _, pc := range s.Preconditions {
		if pc.Kind == precond.FileSHA256 && strings.HasSuffix(pc.Target, "package-lock.json") {
			pc = model.Precondition{Kind: precond.FileAbsent, Target: pc.Target}
		}
		pcs = append(pcs, pc)
	}
	s.Preconditions = pcs
	o := e.opts()
	o.Verifier = lockVerifier{override: map[string]string{}}
	s.Preconditions = s.Preconditions[:len(s.Preconditions)-1] // no item-version check (nothing installed yet)
	p := sealed("pl_c", s)
	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}, Exit: 2}})
	ch, err := Apply(context.Background(), e.st, p, approve(p), o)
	if err != nil {
		t.Fatal(err)
	}
	if !ch.Steps[0].RolledBack {
		t.Fatalf("%+v", ch.Steps[0])
	}
	if _, err := os.Lstat(filepath.Join(dir, "package-lock.json")); !os.IsNotExist(err) {
		t.Error("lockfile created by the failed step should be moved out of the project")
	}
	if got := read(t, filepath.Join(ch.JournalDir, "st_1", "created", "package-lock.json")); got != lock("4.17.21") {
		t.Errorf("created file not kept in the journal: %q", got)
	}
}

func TestOutputTailCapped(t *testing.T) {
	e := newEnv(t)
	dir := e.project("shop", "4.17.20")
	p := sealed("pl_o", e.npmStep("st_1", dir, "4.17.20", "4.17.21"))
	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}, StdoutBytes: 20000}})
	ch, err := Apply(context.Background(), e.st, p, approve(p), e.opts())
	if err != nil {
		t.Fatal(err)
	}
	out := ch.Steps[0].Commands[0].StdoutTail
	if len(out) > outputTail || !strings.HasSuffix(out, "E") {
		t.Errorf("stdout tail: %d bytes", len(out))
	}
}

func TestUndo(t *testing.T) {
	e := newEnv(t)
	dir := e.project("shop", "4.17.20")
	orig := read(t, filepath.Join(dir, "package-lock.json"))
	s := e.npmStep("st_1", dir, "4.17.20", "4.17.21")
	npm := s.Commands[0].Argv[0]
	s.Undo.Argv = [][]string{{npm, "ci", "--ignore-scripts"}}
	p := sealed("pl_u", s)
	e.storePlan(p)
	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}})
	ch, err := Apply(context.Background(), e.st, p, approve(p), e.opts())
	if err != nil || ch.Status != model.ChangeApplied {
		t.Fatalf("%v %+v", err, ch)
	}

	up, err := UndoPlan(context.Background(), e.st, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if up.Hash == "" || up.ComputeHash() != up.Hash {
		t.Fatal("undo plan not sealed")
	}
	if len(up.FindingIDs) != 1 || up.FindingIDs[0] != "undo:"+ch.ID {
		t.Errorf("finding ids %v", up.FindingIDs)
	}
	u := up.Steps[0]
	if u.Manager != "amipatched-restore" || u.RestoreFrom != filepath.Join(ch.JournalDir, "st_1") ||
		u.Target.From != "4.17.21" || u.Target.To != "4.17.20" || u.Reversibility != model.Reversible ||
		len(u.Commands) != 1 || u.Commands[0].Argv[1] != "ci" || !strings.HasPrefix(u.Summary, "Restore package.json, package-lock.json to before change") {
		t.Fatalf("undo step %+v", u)
	}
	e.storePlan(up)

	// Undo refuses if the files changed since the undo plan was made.
	write(t, filepath.Join(dir, "package.json"), `{"edited":true}`)
	if _, err := Apply(context.Background(), e.st, up, approve(up), e.opts()); err == nil {
		t.Fatal("undo must refuse when files changed since")
	}
	up, err = UndoPlan(context.Background(), e.st, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.storePlan(up)
	e.script(map[string]action{})
	uc, err := Apply(context.Background(), e.st, up, approve(up), e.opts())
	if err != nil {
		t.Fatal(err)
	}
	if uc.Status != model.ChangeUndone || uc.UndoOf != ch.ID {
		t.Fatalf("undo change %s %+v", uc.Status, uc)
	}
	if got := read(t, filepath.Join(dir, "package-lock.json")); got != orig {
		t.Errorf("lockfile not restored by undo: %s", got)
	}
	recs := e.records()
	if last := recs[len(recs)-1].Argv; last[1] != "ci" {
		t.Errorf("undo didn't reinstall: %q", last)
	}

	// Twice: refused both when planning and when applying an old undo plan.
	if _, err := UndoPlan(context.Background(), e.st, ch.ID); err == nil || !strings.Contains(err.Error(), "already undone") {
		t.Errorf("second UndoPlan: %v", err)
	}
	if _, err := Apply(context.Background(), e.st, up, approve(up), e.opts()); err == nil || !strings.Contains(err.Error(), "already undone") {
		t.Errorf("second undo apply: %v", err)
	}
	// An undo can't itself be undone.
	if _, err := UndoPlan(context.Background(), e.st, uc.ID); err == nil {
		t.Error("undoing an undo should be refused")
	}
}

func TestUndoSkipsIrreversible(t *testing.T) {
	e := newEnv(t)
	sudo, apt := e.fake("sudo"), e.fake("apt-get")
	s := model.Step{
		ID: "st_sys", Manager: "apt", Summary: "Upgrade openssl", VerifyAtLeast: true,
		Target:   model.StepTarget{Name: "openssl", From: "3.0.2", To: "3.0.13"},
		Commands: []model.Command{{Argv: []string{sudo, "DEBIAN_FRONTEND=noninteractive", apt, "install", "--only-upgrade", "-y", "openssl"}}},
		Preconditions: []model.Precondition{
			{Kind: precond.BinarySHA256, Target: sudo, Expected: hash(t, sudo)},
			{Kind: precond.BinarySHA256, Target: apt, Expected: hash(t, apt)},
		},
		Risk: model.RiskSystem, Reversibility: model.Irreversible,
		Undo: model.UndoSpec{Kind: "none", Note: "apt doesn't keep the old version."},
	}
	p := sealed("pl_sys", s)
	e.storePlan(p)
	o := e.opts()
	o.Verifier = lockVerifier{override: map[string]string{"openssl": "3.0.14"}} // newer is fine for apt
	ch, err := Apply(context.Background(), e.st, p, approve(p), o)
	if err != nil || ch.Status != model.ChangeApplied {
		t.Fatalf("%v %+v", err, ch)
	}
	// sudo ran apt-get with the absolute path and the setting on its command line.
	rec := e.records()[0]
	if rec.Argv[1] != "DEBIAN_FRONTEND=noninteractive" || rec.Argv[2] != apt {
		t.Errorf("sudo argv %q", rec.Argv)
	}
	if _, err := UndoPlan(context.Background(), e.st, ch.ID); err == nil || !strings.Contains(err.Error(), "apt doesn't keep") {
		t.Errorf("want manual-only undo, got %v", err)
	}
}

func TestGitDirtyAndBranch(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	e := newEnv(t)
	dir := e.project("repo", "4.17.20")
	gitc := func(args ...string) {
		t.Helper()
		cmd := exec.Command(git, append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "init.defaultBranch=main", "-c", "core.hooksPath=/dev/null"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + e.home, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1"}
		if runtime.GOOS == "windows" { // Git for Windows needs its own PATH and SystemRoot
			cmd.Env = append(cmd.Env, "PATH="+os.Getenv("PATH"), "SystemRoot="+os.Getenv("SystemRoot"))
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	gitc("init", "-q")
	gitc("add", ".")
	gitc("commit", "-q", "-m", "init")

	// Dirty lockfile (re-planned so the hash precondition matches): refused.
	write(t, filepath.Join(dir, "package-lock.json"), lock("4.17.20")+"\n")
	p := sealed("pl_g", e.npmStep("st_1", dir, "4.17.20", "4.17.21"))
	if _, err := Apply(context.Background(), e.st, p, approve(p), e.opts()); err == nil || !strings.Contains(err.Error(), "uncommitted changes") {
		t.Fatalf("want dirty refusal, got %v", err)
	}
	gitc("checkout", "--", "package-lock.json")

	// Clean, with Branch: switched to amipatched/<plan-id> first.
	p = sealed("pl_g2", e.npmStep("st_1", dir, "4.17.20", "4.17.21"))
	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}})
	o := e.opts()
	o.Branch = true
	ch, err := Apply(context.Background(), e.st, p, approve(p), o)
	if err != nil || ch.Status != model.ChangeApplied {
		t.Fatalf("%v %+v", err, ch)
	}
	head := read(t, filepath.Join(dir, ".git", "HEAD"))
	if !strings.Contains(head, "refs/heads/amipatched/pl_g2") {
		t.Errorf("HEAD = %s", head)
	}
}

func TestValidateStepAllowsTemplates(t *testing.T) {
	// A sanity check that real template output passes the executor's own
	// validation (the other direction of TestApplyRefusals).
	e := newEnv(t)
	dir := e.project("shop", "4.17.20")
	s := e.npmStep("st_1", dir, "4.17.20", "4.17.21")
	if err := validateStep(s, e.opts()); err != nil {
		t.Fatal(err)
	}
	s.Commands[0].Argv[0] = filepath.Join(e.bin, "rm")
	if err := validateStep(s, e.opts()); err == nil {
		t.Fatal("rm must never be runnable")
	}
}

func TestRollbackWithoutJournalIsHonest(t *testing.T) {
	tests := []struct {
		name    string
		manager string
		rev     model.Reversibility
		status  model.ChangeStatus
	}{
		// brew upgrade can't be undone automatically: the change is loud.
		{"brew", "brew", model.ReversibleOnline, model.ChangeFailed},
		// A side-by-side runtime install left the old version untouched.
		{"fnm", "fnm", model.Reversible, model.ChangeRolledBack},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			bin := e.fake(tt.manager)
			s := model.Step{
				ID: "st_rt", Manager: tt.manager, Summary: "x",
				Target:        model.StepTarget{Name: "node", From: "22.1.0", To: "22.23.4"},
				Commands:      []model.Command{{Argv: []string{bin, "install", "22.23.4"}}},
				Preconditions: []model.Precondition{{Kind: precond.BinarySHA256, Target: bin, Expected: hash(t, bin)}},
				Risk:          model.RiskRuntime, Reversibility: tt.rev,
				Undo: model.UndoSpec{Kind: "none", Note: "manual note"},
			}
			p := sealed("pl_rt", s)
			o := e.opts()
			o.Verifier = lockVerifier{override: map[string]string{"node": "22.1.0"}} // install "didn't work"
			ch, err := Apply(context.Background(), e.st, p, approve(p), o)
			if err != nil {
				t.Fatal(err)
			}
			res := ch.Steps[0]
			if res.RolledBack || !strings.Contains(res.Error, "can't be rolled back automatically: manual note") || ch.Status != tt.status {
				t.Fatalf("%s %+v", ch.Status, res)
			}
		})
	}
}

// shell is an absolute path to the system shell.
func shell() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	}
	return "/bin/sh"
}
