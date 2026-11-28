package plan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/config"
	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/plan/precond"
	"github.com/aditya9277/amipatched/internal/registry"
)

// Planner tests never execute anything: the "package managers" on PATH are
// tiny scripts that are only resolved and hashed. Registry answers come from
// an httptest server behind a transport that redirects the real registry
// hosts to it.

var now = time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)

type pkgVersion struct {
	published time.Time
	attested  bool
}

// npmDeprecated holds deprecation messages ("name@version" -> message) that
// npmRegistry adds to its packuments. Tests that set it restore it.
var npmDeprecated = map[string]string{}

// npmRegistry serves packuments built from the given versions.
func npmRegistry(t *testing.T, pkgs map[string]map[string]pkgVersion) *registry.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, _ := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/"))
		vers, ok := pkgs[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		doc := map[string]any{"name": name, "versions": map[string]any{}, "time": map[string]string{}}
		for v, pv := range vers {
			dist := map[string]any{"tarball": "x"}
			if pv.attested {
				dist["attestations"] = map[string]any{"url": "x", "provenance": map[string]string{"predicateType": "https://slsa.dev/provenance/v1"}}
			}
			meta := map[string]any{"version": v, "dist": dist}
			if msg := npmDeprecated[name+"@"+v]; msg != "" {
				meta["deprecated"] = msg
			}
			doc["versions"].(map[string]any)[v] = meta
			doc["time"].(map[string]string)[v] = pv.published.Format(time.RFC3339Nano)
		}
		json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	f := fetch.New()
	f.HTTP.Transport = redirect{target: target}
	return &registry.Client{F: f}
}

type redirect struct{ target *url.URL }

func (rd redirect) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = rd.target.Scheme, rd.target.Host
	return http.DefaultTransport.RoundTrip(r)
}

// sandbox: a fake home, a bin dir on PATH with fake managers, and projects.
type sandbox struct {
	t    *testing.T
	home string
	bin  string
}

func newSandbox(t *testing.T, programs ...string) *sandbox {
	t.Helper()
	root := t.TempDir()
	sb := &sandbox{t: t, home: filepath.Join(root, "home"), bin: filepath.Join(root, "bin")}
	os.MkdirAll(sb.home, 0o755)
	os.MkdirAll(sb.bin, 0o755)
	t.Setenv("HOME", sb.home)
	t.Setenv("PATH", sb.bin)
	for _, p := range programs {
		sb.program(p, "#!/bin/sh\nexit 0\n")
	}
	return sb
}

// program puts a fake program on PATH. The plan only resolves and hashes
// programs (it never runs them), so the content is just bytes to hash. On
// Windows a program needs an extension to be found, as npm.cmd or fnm.exe.
var exeSuffix = map[bool]string{true: ".exe"}[runtime.GOOS == "windows"]

func (sb *sandbox) program(name, content string) string {
	p := filepath.Join(sb.bin, name+exeSuffix)
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		sb.t.Fatal(err)
	}
	return p
}

func (sb *sandbox) project(name string, files map[string]string) string {
	dir := filepath.Join(sb.home, "code", name)
	os.MkdirAll(dir, 0o755)
	for rel, c := range files {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(c), 0o644); err != nil {
			sb.t.Fatal(err)
		}
	}
	return dir
}

func npmProjectFiles(testScript string) map[string]string {
	pkg := `{"name":"shop","dependencies":{"lodash":"^4.17.20"}`
	if testScript != "" {
		pkg += `,"scripts":{"test":` + strconvQuote(testScript) + `}`
	}
	return map[string]string{
		"package.json":      pkg + "}",
		"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"},"node_modules/esbuild":{"version":"0.21.0","hasInstallScript":true}}}`,
	}
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

func pkgFinding(id, name, from, fixed, dir string, direct bool, exp model.Exploitation) model.Finding {
	it := &model.Item{ID: "it_" + name, Kind: model.KindPackage, Name: name, Version: from, Ecosystem: "npm",
		Location: filepath.Join(dir, "package-lock.json"), Manager: "npm", Direct: direct}
	return model.Finding{ID: id, Kind: model.FindingVulnerable, Item: it, FixedVersion: fixed, FixAvailable: true, Exploitation: exp,
		Projects: []model.ProjectRef{{ID: "pr_1", Name: filepath.Base(dir), Path: dir}}, Advice: []string{"Update " + name + "."}}
}

func runtimeFinding(id, name, manager, from, fixed string, kind model.FindingKind) model.Finding {
	it := &model.Item{ID: "it_" + name + from, Kind: model.KindRuntime, Name: name, Version: from, Ecosystem: model.RuntimeEcosystem, Manager: manager}
	return model.Finding{ID: id, Kind: kind, Item: it, FixedVersion: fixed, FixAvailable: true, Advice: []string{"Upgrade " + name + "."}}
}

func build1(t *testing.T, reg *registry.Client, inv *model.Inventory, fs ...model.Finding) *model.Plan {
	t.Helper()
	p, err := Build(context.Background(), Input{Findings: fs, Inv: inv, Registry: reg, Cfg: config.Default(), Home: os.Getenv("HOME"), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if p.Hash == "" || p.ComputeHash() != p.Hash {
		t.Fatal("plan is not sealed")
	}
	return p
}

func old(days int) time.Time { return now.Add(-time.Duration(days) * 24 * time.Hour) }

func TestBuildNpmDirect(t *testing.T) {
	sb := newSandbox(t, "npm")
	dir := sb.project("shop", npmProjectFiles("vitest run"))
	reg := npmRegistry(t, map[string]map[string]pkgVersion{"lodash": {
		"4.17.20": {old(400), true}, "4.17.21": {old(30), true},
	}})
	p := build1(t, reg, nil, pkgFinding("f_1", "lodash", "4.17.20", "4.17.21", dir, true, model.ExploitNone))
	if len(p.Steps) != 1 {
		t.Fatalf("steps: %+v skipped: %+v", p.Steps, p.Skipped)
	}
	s := p.Steps[0]
	// EvalSymlinks as the planner does (on Windows it also expands 8.3
	// short names such as RUNNER~1).
	npm, _ := filepath.EvalSymlinks(filepath.Join(sb.bin, "npm"+exeSuffix))
	want := []string{npm, "install", "lodash@4.17.21", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}
	if strings.Join(s.Commands[0].Argv, " ") != strings.Join(want, " ") || s.Commands[0].Dir != dir {
		t.Errorf("argv %q dir %s", s.Commands[0].Argv, s.Commands[0].Dir)
	}
	if !contains(s.Commands[0].Env, "npm_config_ignore_scripts=true") {
		t.Errorf("env %v", s.Commands[0].Env)
	}
	if s.Blocked != "" || s.Risk != model.RiskPatch || s.Reversibility != model.Reversible || s.Manager != "npm" {
		t.Errorf("step %+v", s)
	}
	if s.Target.From != "4.17.20" || s.Target.To != "4.17.21" || s.Target.Project != dir {
		t.Errorf("target %+v", s.Target)
	}
	kinds := map[string]int{}
	for _, pc := range s.Preconditions {
		kinds[pc.Kind]++
	}
	// One binary hash: the update and the test command both run the same npm.
	if kinds[precond.FileSHA256] != 2 || kinds[precond.BinarySHA256] != 1 || kinds[precond.ItemVersion] != 1 || len(s.Preconditions) != 4 {
		t.Errorf("preconditions %+v", s.Preconditions)
	}
	if s.Undo.Kind != "restore-files" || len(s.Undo.Files) != 2 {
		t.Errorf("undo %+v", s.Undo)
	}
	if s.Tests == nil || strings.Join(s.Tests.Argv[1:], " ") != "test" || s.Tests.Argv[0] != npm {
		t.Errorf("tests %+v", s.Tests)
	}
	if s.Cooldown == nil || s.Cooldown.Bypassed || s.Cooldown.Required != 72 || s.Cooldown.AgeHours != 720 {
		t.Errorf("cooldown %+v", s.Cooldown)
	}
	if s.Provenance == nil || !s.Provenance.Checked || !s.Provenance.Current || !s.Provenance.Previous || s.Provenance.Downgrade {
		t.Errorf("provenance %+v", s.Provenance)
	}
	if !strings.HasPrefix(s.Summary, "Update lodash 4.17.20 → 4.17.21 in shop (npm). Low risk") {
		t.Errorf("summary %q", s.Summary)
	}
	if p.Summary != "1 update: 1 low-risk patch update." {
		t.Errorf("plan summary %q", p.Summary)
	}
	if p.Schema != model.PlanSchema || !strings.HasPrefix(p.ID, "pl_") || p.Risk != model.RiskPatch {
		t.Errorf("plan %+v", p)
	}
	if err := CheckPreconditions(p, nil); err != nil {
		t.Errorf("fresh plan should pass its preconditions: %v", err)
	}
}

func TestBuildRegistryGates(t *testing.T) {
	tests := []struct {
		name       string
		versions   map[string]pkgVersion
		exp        model.Exploitation
		blocked    string // substring; "" means runnable
		bypassed   bool
		downgraded bool
	}{
		{"too fresh", map[string]pkgVersion{"4.17.20": {old(400), false}, "4.17.21": {now.Add(-6 * time.Hour), false}}, model.ExploitNone,
			"published 6 hours ago; amipatched waits 72 hours for fresh releases (that's where poisoned versions live). Override with cooldown_hours.", false, false},
		{"fresh but actively exploited", map[string]pkgVersion{"4.17.20": {old(400), false}, "4.17.21": {now.Add(-6 * time.Hour), false}}, model.ExploitActive, "", true, false},
		{"fresh with public exploit", map[string]pkgVersion{"4.17.20": {old(400), false}, "4.17.21": {now.Add(-2 * time.Hour), false}}, model.ExploitPoC, "", true, false},
		{"attestation downgrade", map[string]pkgVersion{"4.17.20": {old(400), true}, "4.17.21": {old(10), false}}, model.ExploitActive, "provenance", false, true},
		{"version not published", map[string]pkgVersion{"4.17.20": {old(400), false}}, model.ExploitNone, "isn't published", false, false},
		{"never attested is fine", map[string]pkgVersion{"4.17.20": {old(400), false}, "4.17.21": {old(10), false}}, model.ExploitNone, "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sb := newSandbox(t, "npm")
			dir := sb.project("shop", npmProjectFiles(""))
			reg := npmRegistry(t, map[string]map[string]pkgVersion{"lodash": tt.versions})
			p := build1(t, reg, nil, pkgFinding("f_1", "lodash", "4.17.20", "4.17.21", dir, true, tt.exp))
			s := p.Steps[0]
			if tt.blocked == "" && s.Blocked != "" || tt.blocked != "" && !strings.Contains(s.Blocked, tt.blocked) {
				t.Errorf("blocked = %q, want %q", s.Blocked, tt.blocked)
			}
			if s.Cooldown.Bypassed != tt.bypassed {
				t.Errorf("bypassed %v", s.Cooldown)
			}
			if tt.bypassed && s.Cooldown.Reason != "fixes an actively exploited bug" {
				t.Errorf("reason %q", s.Cooldown.Reason)
			}
			if s.Provenance != nil && s.Provenance.Downgrade != tt.downgraded {
				t.Errorf("provenance %+v", s.Provenance)
			}
		})
	}
}

func TestBuildOfflineBlocks(t *testing.T) {
	sb := newSandbox(t, "npm")
	dir := sb.project("shop", npmProjectFiles(""))
	f := fetch.New()
	f.Offline = true
	p := build1(t, &registry.Client{F: f}, nil, pkgFinding("f_1", "lodash", "4.17.20", "4.17.21", dir, true, model.ExploitNone))
	if !strings.Contains(p.Steps[0].Blocked, "only installs versions it can confirm exist") {
		t.Errorf("blocked %q", p.Steps[0].Blocked)
	}
}

func TestBuildHostileInputs(t *testing.T) {
	sb := newSandbox(t, "npm")
	dir := sb.project("shop", npmProjectFiles(""))
	reg := npmRegistry(t, nil)
	tests := []struct{ name, pkg, from, fixed string }{
		{"flag as name", "--registry=https://evil", "1.0.0", "1.0.1"},
		{"shell in name", "foo;rm", "1.0.0", "1.0.1"},
		{"traversal", "@scope/../x", "1.0.0", "1.0.1"},
		{"range as version", "lodash", "4.17.20", "^4.17.21"},
		{"url as version", "lodash", "4.17.20", "git+ssh://evil/x"},
		{"file as version", "lodash", "4.17.20", "file:../x"},
		{"flag as version", "lodash", "4.17.20", "--ignore-scripts=false"},
		{"confusable", "lоdash", "4.17.20", "4.17.21"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := build1(t, reg, nil, pkgFinding("f_1", tt.pkg, tt.from, tt.fixed, dir, true, model.ExploitNone))
			if len(p.Steps) != 0 || len(p.Skipped) != 1 {
				t.Fatalf("hostile input produced a step: %+v", p.Steps)
			}
			for _, m := range p.Skipped[0].Manual {
				if strings.Contains(m, tt.fixed) && strings.Contains(m, "install") {
					t.Errorf("manual text carries the hostile value: %q", m)
				}
			}
		})
	}
}

func TestBuildManagersAndKinds(t *testing.T) {
	sb := newSandbox(t, "npm", "pnpm", "fnm", "volta", "mise", "brew", "pyenv", "cargo", "uv")
	reg := npmRegistry(t, map[string]map[string]pkgVersion{"minimist": {"1.2.5": {old(900), false}, "1.2.8": {old(500), false}}})

	t.Run("npm transitive", func(t *testing.T) {
		dir := sb.project("t1", npmProjectFiles(""))
		p := build1(t, reg, nil, pkgFinding("f_t", "minimist", "1.2.5", "1.2.8", dir, false, model.ExploitNone))
		s := p.Steps[0]
		if s.Commands[0].Argv[1] != "update" || s.Commands[0].Argv[2] != "minimist" || !strings.Contains(s.Summary, "indirect dependency") {
			t.Errorf("%q %s", s.Commands[0].Argv, s.Summary)
		}
	})
	t.Run("pnpm from lockfile", func(t *testing.T) {
		dir := sb.project("t2", map[string]string{"package.json": "{}", "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"})
		f := pkgFinding("f_p", "minimist", "1.2.5", "1.2.8", dir, true, model.ExploitNone)
		f.Item.Location = filepath.Join(dir, "pnpm-lock.yaml")
		p := build1(t, reg, nil, f)
		if s := p.Steps[0]; s.Manager != "pnpm" || filepath.Base(s.Commands[0].Argv[0]) != "pnpm"+exeSuffix || s.Commands[0].Argv[2] != "minimist@1.2.8" {
			t.Errorf("%+v", s)
		}
	})
	t.Run("npm with node_modules is reversible online", func(t *testing.T) {
		files := npmProjectFiles("")
		files["node_modules/.package-lock.json"] = "{}"
		dir := sb.project("t3", files)
		p := build1(t, reg, nil, pkgFinding("f_n", "minimist", "1.2.5", "1.2.8", dir, true, model.ExploitNone))
		s := p.Steps[0]
		if len(s.Commands) != 2 || s.Commands[1].Argv[1] != "ci" || s.Reversibility != model.ReversibleOnline || len(s.Undo.Argv) != 1 {
			t.Errorf("%+v", s)
		}
	})
	t.Run("install script detected", func(t *testing.T) {
		reg := npmRegistry(t, map[string]map[string]pkgVersion{"esbuild": {"0.21.0": {old(900), false}, "0.21.5": {old(400), false}}})
		dir := sb.project("t4", npmProjectFiles(""))
		p := build1(t, reg, nil, pkgFinding("f_e", "esbuild", "0.21.0", "0.21.5", dir, true, model.ExploitNone))
		if s := p.Steps[0]; !s.NeedsBuild || !strings.Contains(strings.Join(s.Warnings, " "), "npm rebuild esbuild") {
			t.Errorf("%+v", s)
		}
	})
	t.Run("fnm runtime", func(t *testing.T) {
		p := build1(t, reg, nil, runtimeFinding("f_r", "node", "fnm", "22.1.0", "22.23.4", model.FindingVulnerable))
		s := p.Steps[0]
		if s.Risk != model.RiskRuntime || strings.Join(s.Commands[0].Argv[1:], " ") != "install 22.23.4 --progress never" || s.Cooldown != nil || s.Blocked != "" {
			t.Errorf("%+v", s)
		}
		if !strings.Contains(s.Summary, "Install Node.js 22.23.4 next to 22.1.0 (fnm)") {
			t.Errorf("summary %q", s.Summary)
		}
	})
	t.Run("eol is a major step", func(t *testing.T) {
		p := build1(t, reg, nil, runtimeFinding("f_eol", "node", "fnm", "20.19.1", "24.11.0", model.FindingEOL))
		s := p.Steps[0]
		if s.Risk != model.RiskMajor || !model.HighRisk(s.Risk) || !strings.Contains(p.Summary, "major Node.js upgrade") {
			t.Errorf("%+v / %s", s, p.Summary)
		}
	})
	t.Run("volta is a switch", func(t *testing.T) {
		p := build1(t, reg, nil, runtimeFinding("f_v", "node", "volta", "22.1.0", "22.23.4", model.FindingVulnerable))
		if s := p.Steps[0]; s.Risk != model.RiskSwitch || len(s.Undo.Argv) != 1 || s.Undo.Argv[0][2] != "node@22.1.0" {
			t.Errorf("%+v", s)
		}
	})
	t.Run("mise install plus pin switch", func(t *testing.T) {
		dir := sb.project("pinned", map[string]string{"mise.toml": "[tools]\nnode = \"22.1.0\"\n"})
		inv := &model.Inventory{Projects: []model.Project{{ID: "pr_x", Name: "pinned", Path: dir, RuntimePins: []model.RuntimePin{{Runtime: "node", Constraint: "22.1.0", File: "mise.toml"}}}}}
		p := build1(t, reg, inv, runtimeFinding("f_m", "node", "mise", "22.1.0", "22.23.4", model.FindingVulnerable))
		if len(p.Steps) != 2 {
			t.Fatalf("%+v", p.Steps)
		}
		use := p.Steps[1]
		if use.Risk != model.RiskSwitch || strings.Join(use.Commands[0].Argv[1:], " ") != "use --path mise.toml node@22.23.4" ||
			use.Commands[0].Dir != dir || len(use.ChangesFiles) != 1 || use.Undo.Kind != "restore-files" {
			t.Errorf("%+v", use)
		}
	})
	t.Run("nvm is manual", func(t *testing.T) {
		p := build1(t, reg, nil, runtimeFinding("f_nvm", "node", "nvm", "22.1.0", "22.23.4", model.FindingVulnerable))
		if len(p.Steps) != 0 || len(p.Skipped) != 1 || p.Skipped[0].Manual[0] != "In your terminal, run: nvm install 22.23.4" {
			t.Errorf("%+v", p.Skipped)
		}
	})
	t.Run("brew gets an update step first", func(t *testing.T) {
		it := &model.Item{ID: "it_php", Kind: model.KindBrewFormula, Name: "php@8.3", Version: "8.3.30", Location: "/opt/homebrew/Cellar/php@8.3/8.3.30"}
		f := model.Finding{ID: "f_php", Kind: model.FindingVulnerable, Item: it, FixedVersion: "8.3.36", FixAvailable: true}
		p := build1(t, reg, nil, f)
		if len(p.Steps) != 2 || strings.Join(p.Steps[0].Commands[0].Argv[1:], " ") != "update" ||
			strings.Join(p.Steps[1].Commands[0].Argv[1:], " ") != "upgrade --formula -y php@8.3" || p.Steps[1].Reversibility != model.ReversibleOnline {
			t.Fatalf("%+v", p.Steps)
		}
		if !contains(p.Steps[1].Commands[0].Env, "HOMEBREW_NO_INSTALL_CLEANUP=1") {
			t.Error("brew must keep old kegs")
		}
	})
	t.Run("pyenv needs build", func(t *testing.T) {
		p := build1(t, reg, nil, runtimeFinding("f_py", "python", "pyenv", "3.12.1", "3.12.8", model.FindingVulnerable))
		if s := p.Steps[0]; !s.NeedsBuild || len(s.Warnings) == 0 {
			t.Errorf("%+v", s)
		}
	})
	t.Run("os package is a system step", func(t *testing.T) {
		it := &model.Item{ID: "it_ssl", Kind: model.KindOSPackage, Name: "openssl", Version: "3.0.2-0ubuntu1.15", Ecosystem: "Ubuntu:22.04:LTS"}
		f := model.Finding{ID: "f_ssl", Kind: model.FindingVulnerable, Item: it, FixedVersion: "3.0.2-0ubuntu1.18", FixAvailable: true}
		p := build1(t, reg, nil, f)
		s := p.Steps[0]
		if s.Risk != model.RiskSystem || s.Reversibility != model.Irreversible || !model.HighRisk(s.Risk) {
			t.Errorf("%+v", s)
		}
		// apt-get only exists on Debian/Ubuntu; elsewhere the step is blocked.
		// sudo is resolved through symlinks: on Ubuntu 26.04 /usr/bin/sudo
		// points at sudo-rs in /usr/lib/cargo/bin.
		if argv := s.Commands[0].Argv; s.Blocked == "" && (!filepath.IsAbs(argv[0]) || filepath.Base(argv[0]) != "sudo" || !filepath.IsAbs(argv[2])) {
			t.Errorf("argv %q", argv)
		}
	})
	t.Run("not plannable kinds are skipped with advice", func(t *testing.T) {
		comp := pkgFinding("f_c", "litellm", "1.107.0", "1.106.2", "/x", true, model.ExploitActive)
		comp.Kind = model.FindingCompromised
		comp.Advice = []string{"Don't run python in this environment.", "Rotate your credentials."}
		bin := &model.Item{ID: "it_bin", Kind: model.KindBinary, Name: "gh", Meta: map[string]string{"module": "github.com/cli/cli/v2"}}
		trust := model.Finding{ID: "f_tr", Kind: model.FindingTrust, Item: bin}
		p := build1(t, reg, nil, comp, trust)
		if len(p.Steps) != 0 || len(p.Skipped) != 2 {
			t.Fatalf("%+v", p)
		}
		if p.Skipped[0].Manual[0] != "Don't run python in this environment." || !strings.Contains(p.Skipped[0].Reason, "incident response") {
			t.Errorf("%+v", p.Skipped[0])
		}
		if p.Skipped[1].Manual[0] != "Rebuild it with a current Go toolchain: go install github.com/cli/cli/v2@latest" {
			t.Errorf("%+v", p.Skipped[1])
		}
	})
	t.Run("requirements.txt is manual", func(t *testing.T) {
		dir := sb.project("py", map[string]string{"requirements.txt": "requests==2.31.0\n"})
		f := pkgFinding("f_rq", "requests", "2.31.0", "2.32.3", dir, true, model.ExploitNone)
		f.Item.Ecosystem, f.Item.Manager, f.Item.Location = "PyPI", "pip", filepath.Join(dir, "requirements.txt")
		p := build1(t, reg, nil, f)
		if len(p.Steps) != 0 || !strings.Contains(p.Skipped[0].Manual[0], "requests==2.32.3") {
			t.Errorf("%+v", p.Skipped)
		}
	})
}

func TestBuildShimRefused(t *testing.T) {
	sb := newSandbox(t)
	mise := sb.program("mise", "#!/bin/sh\n")
	if err := os.Symlink(mise, filepath.Join(sb.bin, "npm"+exeSuffix)); err != nil {
		t.Fatal(err)
	}
	dir := sb.project("shop", npmProjectFiles(""))
	reg := npmRegistry(t, map[string]map[string]pkgVersion{"lodash": {"4.17.20": {old(400), false}, "4.17.21": {old(30), false}}})
	p := build1(t, reg, nil, pkgFinding("f_1", "lodash", "4.17.20", "4.17.21", dir, true, model.ExploitNone))
	if !strings.Contains(p.Steps[0].Blocked, "version-manager shim") {
		t.Errorf("blocked %q", p.Steps[0].Blocked)
	}
}

func TestBuildGroupsFindings(t *testing.T) {
	sb := newSandbox(t, "npm")
	dir := sb.project("shop", npmProjectFiles(""))
	reg := npmRegistry(t, map[string]map[string]pkgVersion{"lodash": {"4.17.20": {old(400), false}, "4.17.21": {old(300), false}, "4.17.23": {now.Add(-time.Hour), false}}})
	a := pkgFinding("f_a", "lodash", "4.17.20", "4.17.21", dir, true, model.ExploitNone)
	b := pkgFinding("f_b", "lodash", "4.17.20", "4.17.23", dir, true, model.ExploitNone)
	c := pkgFinding("f_c", "lodash", "4.17.20", "4.17.21", dir, true, model.ExploitActive)
	p := build1(t, reg, nil, a, b, c)
	if len(p.Steps) != 1 {
		t.Fatalf("want one step for one item, got %d", len(p.Steps))
	}
	s := p.Steps[0]
	if s.Target.To != "4.17.23" || len(s.FindingIDs) != 3 {
		t.Errorf("%+v", s)
	}
	// The group carries the most urgent exploitation, so the fresh fix is allowed.
	if !s.Cooldown.Bypassed || s.Blocked != "" {
		t.Errorf("cooldown %+v blocked %q", s.Cooldown, s.Blocked)
	}
}

func TestCheckPreconditions(t *testing.T) {
	sb := newSandbox(t, "npm")
	dir := sb.project("shop", npmProjectFiles(""))
	reg := npmRegistry(t, map[string]map[string]pkgVersion{"lodash": {"4.17.20": {old(400), false}, "4.17.21": {old(30), false}}})
	tests := []struct {
		name   string
		change func(p *model.Plan)
		want   string
	}{
		{"unchanged", func(*model.Plan) {}, ""},
		{"lockfile edited", func(*model.Plan) { os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte("{}"), 0o644) }, "package-lock.json changed"},
		{"manifest removed", func(*model.Plan) { os.Remove(filepath.Join(dir, "package.json")) }, "package.json was removed"},
		{"npm replaced", func(*model.Plan) { sb.program("npm", "#!/bin/sh\necho evil\n") }, "was replaced or updated"},
		{"lockfile became a symlink", func(*model.Plan) {
			lf := filepath.Join(dir, "package-lock.json")
			os.Remove(lf)
			os.Symlink("/etc/hosts", lf)
		}, "not a regular file"},
		{"unknown step", func(p *model.Plan) { p.Steps[0].ID = "st_renamed" }, "no step"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := npmProjectFiles("")
			for rel, c := range files {
				os.Remove(filepath.Join(dir, rel))
				os.WriteFile(filepath.Join(dir, rel), []byte(c), 0o644)
			}
			sb.program("npm", "#!/bin/sh\nexit 0\n")
			p := build1(t, reg, nil, pkgFinding("f_1", "lodash", "4.17.20", "4.17.21", dir, true, model.ExploitNone))
			id := p.Steps[0].ID
			tt.change(p)
			err := CheckPreconditions(p, []string{id})
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
		})
	}
}

func TestSupports(t *testing.T) {
	pkg := func(eco, manager, loc string) *model.Item {
		return &model.Item{Kind: model.KindPackage, Name: "x", Version: "1.0.0", Ecosystem: eco, Manager: manager, Location: loc}
	}
	rt := func(name, manager string) *model.Item {
		return &model.Item{Kind: model.KindRuntime, Name: name, Version: "1.0.0", Manager: manager}
	}
	vuln := func(it *model.Item) model.Finding {
		return model.Finding{Kind: model.FindingVulnerable, Item: it, FixedVersion: "1.0.1", FixAvailable: true}
	}
	tests := []struct {
		name string
		f    model.Finding
		want bool
	}{
		{"npm package", vuln(pkg("npm", "npm", "/p/package-lock.json")), true},
		{"npm package, unknown manager", vuln(pkg("npm", "", "")), true},
		{"uv package", vuln(pkg("PyPI", "", "/p/uv.lock")), true},
		{"requirements.txt", vuln(pkg("PyPI", "pip", "/p/requirements.txt")), false},
		{"pipenv", vuln(pkg("PyPI", "", "/p/Pipfile.lock")), false},
		{"PyPI unknown", vuln(pkg("PyPI", "", "")), false},
		{"go module", vuln(pkg("Go", "", "/p/go.mod")), true},
		{"nuget has no template", vuln(pkg("NuGet", "", "")), false},
		{"pipx global", vuln(&model.Item{Kind: model.KindGlobalPackage, Name: "black", Manager: "pipx"}), true},
		{"pnpm global not templated", vuln(&model.Item{Kind: model.KindGlobalPackage, Name: "x", Manager: "pnpm"}), false},
		{"fnm node", vuln(rt("node", "fnm")), true},
		{"nvm node", vuln(rt("node", "nvm")), false},
		{"brew php runtime", vuln(rt("php", "brew")), true},
		{"asdf java", vuln(rt("java", "asdf")), false},
		{"system node (no manager)", vuln(rt("node", "")), false},
		{"brew formula", vuln(&model.Item{Kind: model.KindBrewFormula, Name: "openssl@3"}), true},
		{"apt package", vuln(&model.Item{Kind: model.KindOSPackage, Name: "openssl", Ecosystem: "Debian:12"}), true},
		{"no fix", model.Finding{Kind: model.FindingVulnerable, Item: pkg("npm", "npm", ""), FixAvailable: false}, false},
		{"nofix kind", model.Finding{Kind: model.FindingNoFix, Item: pkg("npm", "npm", ""), FixedVersion: "1.0.1"}, false},
		{"eol with fnm", model.Finding{Kind: model.FindingEOL, Item: rt("node", "fnm"), FixedVersion: "24.11.0"}, true},
		{"eol with brew", model.Finding{Kind: model.FindingEOL, Item: rt("php", "brew"), FixedVersion: "8.4.1"}, false},
		{"compromised", model.Finding{Kind: model.FindingCompromised, Item: pkg("npm", "npm", ""), FixedVersion: "1.0.1", FixAvailable: true}, false},
		{"posture", model.Finding{Kind: model.FindingPosture}, false},
		{"trust", model.Finding{Kind: model.FindingTrust, Item: &model.Item{Kind: model.KindBinary}}, false},
	}
	for _, tt := range tests {
		if got := Supports(tt.f); got != tt.want {
			t.Errorf("%s: Supports = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestPlanSummary(t *testing.T) {
	p := &model.Plan{Steps: []model.Step{
		{Risk: model.RiskPatch}, {Risk: model.RiskPatch},
		{Risk: model.RiskMajor, Manager: "fnm", Target: model.StepTarget{Name: "node"}},
	}}
	if got := planSummary(p); got != "3 updates: 2 low-risk patch updates and 1 major Node.js upgrade." {
		t.Errorf("%q", got)
	}
	p.Steps[0].Blocked = "x"
	p.Skipped = []model.SkippedFix{{}, {}}
	if got := planSummary(p); got != "3 updates: 2 low-risk patch updates and 1 major Node.js upgrade; 1 blocked (see why below); 2 fixes you'll need to do yourself." {
		t.Errorf("%q", got)
	}
}

func TestHours(t *testing.T) {
	for h, want := range map[float64]string{0.1: "6 minutes", 6: "6 hours", 1: "1 hour", 47: "47 hours", 72: "3 days"} {
		if got := hours(h); got != want {
			t.Errorf("hours(%v) = %q want %q", h, got, want)
		}
	}
	if exactHours(72) != "72 hours" {
		t.Error(exactHours(72))
	}
}

// The first fixed release can be one its publisher pulled. Seen on the first
// real apply: lodash 4.18.0 was deprecated as a "Bad release" the day after
// it shipped. The plan must target the next good release and say why.
func TestBuildSkipsDeprecatedFixRelease(t *testing.T) {
	npmDeprecated = map[string]string{"lodash@4.18.0": "Bad release. Please use lodash@4.17.21 instead."}
	t.Cleanup(func() { npmDeprecated = map[string]string{} })
	sb := newSandbox(t, "npm")
	dir := sb.project("shop", npmProjectFiles("vitest run"))
	reg := npmRegistry(t, map[string]map[string]pkgVersion{"lodash": {
		"4.17.20": {old(400), true}, "4.18.0": {old(30), true}, "4.18.1": {old(29), true},
	}})
	p := build1(t, reg, nil, pkgFinding("f_1", "lodash", "4.17.20", "4.18.0", dir, true, model.ExploitNone))
	if len(p.Steps) != 1 {
		t.Fatalf("steps: %+v skipped: %+v", p.Steps, p.Skipped)
	}
	s := p.Steps[0]
	if s.Target.To != "4.18.1" || !strings.Contains(strings.Join(s.Commands[0].Argv, " "), "lodash@4.18.1") {
		t.Fatalf("target %+v argv %q", s.Target, s.Commands[0].Argv)
	}
	explained := false
	for _, w := range s.Warnings {
		explained = explained || strings.Contains(w, "4.18.0") && strings.Contains(w, "4.18.1")
		if strings.Contains(w, "marked deprecated") {
			t.Errorf("the proposed version itself must not be deprecated: %q", w)
		}
	}
	if !explained {
		t.Errorf("warnings don't explain the switch: %q", s.Warnings)
	}
}
