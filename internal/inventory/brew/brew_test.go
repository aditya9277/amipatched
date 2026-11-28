package brew

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// writeFile creates a file (and its parents) under root.
func writeFile(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, root, rel string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
		t.Fatal(err)
	}
}

const phpReceipt = `{"installed_on_request": true, "installed_as_dependency": false, "time": 1775930032,
 "source": {"spec": "stable", "versions": {"stable": "8.3.30", "head": null, "version_scheme": 0}, "tap": "homebrew/core"}}`

const nodeReceipt = `{"installed_on_request": false, "source": {"versions": {"stable": "25.9.0"}, "tap": "homebrew/core"}}`

const caskReceipt = `{"installed_on_request": true, "source": {"tap": "homebrew/cask", "version": "2.6.1"}}`

// fakeMac builds a fake filesystem root with an Apple Silicon Homebrew prefix.
func fakeMac(t *testing.T) invenv.Env {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "Users", "student")
	mkdir(t, root, "Users/student")
	writeFile(t, root, "opt/homebrew/Cellar/php@8.3/8.3.30/INSTALL_RECEIPT.json", phpReceipt, 0o644)
	writeFile(t, root, "opt/homebrew/Cellar/node/25.9.0_1/INSTALL_RECEIPT.json", nodeReceipt, 0o644)
	mkdir(t, root, "opt/homebrew/Cellar/foo/1.2_3")
	writeFile(t, root, "opt/homebrew/Cellar/broken/2.0/INSTALL_RECEIPT.json", "{not json", 0o644)
	writeFile(t, root, "opt/homebrew/var/homebrew/pinned/node", "", 0o644)
	writeFile(t, root, "opt/homebrew/Caskroom/maccy/.metadata/INSTALL_RECEIPT.json", caskReceipt, 0o644)
	mkdir(t, root, "opt/homebrew/Caskroom/maccy/2.6.1")
	// A symlinked version dir must not be followed or reported.
	if err := os.Symlink(filepath.Join(root, "opt/homebrew/Cellar/foo/1.2_3"), filepath.Join(root, "opt/homebrew/Cellar/foo/latest")); err != nil {
		t.Fatal(err)
	}
	return invenv.Env{Home: home, Root: root, GOOS: "darwin"}
}

func findItem(items []model.Item, kind model.ItemKind, name string) *model.Item {
	for i := range items {
		if items[i].Kind == kind && items[i].Name == name {
			return &items[i]
		}
	}
	return nil
}

func TestDiscover(t *testing.T) {
	env := fakeMac(t)
	res := Discover(context.Background(), env)
	if len(res.Items) != 5 {
		t.Fatalf("got %d items, want 5: %+v", len(res.Items), res.Items)
	}
	tests := []struct {
		kind       model.ItemKind
		name       string
		version    string
		confidence model.Confidence
		meta       map[string]string
		absentMeta []string
	}{
		{model.KindBrewFormula, "php@8.3", "8.3.30", model.Confirmed,
			map[string]string{"tap": "homebrew/core", "installed_on_request": "true", "upstream_runtime": "php", "pkg_version": "8.3.30", "prefix": "/opt/homebrew"},
			[]string{"pinned"}},
		{model.KindBrewFormula, "node", "25.9.0", model.Confirmed,
			map[string]string{"pkg_version": "25.9.0_1", "installed_on_request": "false", "pinned": "true", "upstream_runtime": "node"}, nil},
		{model.KindBrewFormula, "foo", "1.2", model.Likely,
			map[string]string{"pkg_version": "1.2_3"}, []string{"tap", "upstream_runtime", "installed_on_request"}},
		{model.KindBrewFormula, "broken", "2.0", model.Likely, nil, []string{"tap"}},
		{model.KindBrewCask, "maccy", "2.6.1", model.Confirmed,
			map[string]string{"tap": "homebrew/cask", "installed_on_request": "true"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			it := findItem(res.Items, tt.kind, tt.name)
			if it == nil {
				t.Fatalf("item %s not found", tt.name)
			}
			if it.Version != tt.version || it.Confidence != tt.confidence {
				t.Errorf("version/confidence = %s/%s, want %s/%s", it.Version, it.Confidence, tt.version, tt.confidence)
			}
			if it.Ecosystem != Ecosystem || it.Manager != Manager {
				t.Errorf("ecosystem/manager = %s/%s", it.Ecosystem, it.Manager)
			}
			if want := model.NewItemID(it.Kind, Ecosystem, it.Name, it.Version, it.Location); it.ID != want {
				t.Errorf("ID = %s, want %s", it.ID, want)
			}
			if len(it.Evidence) == 0 || !strings.HasPrefix(it.Evidence[0].Path, env.Root) {
				t.Errorf("evidence = %+v", it.Evidence)
			}
			for k, v := range tt.meta {
				if it.Meta[k] != v {
					t.Errorf("Meta[%s] = %q, want %q", k, it.Meta[k], v)
				}
			}
			for _, k := range tt.absentMeta {
				if _, ok := it.Meta[k]; ok {
					t.Errorf("Meta[%s] should be absent, got %q", k, it.Meta[k])
				}
			}
		})
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "broken") {
		t.Errorf("warnings = %v, want one about the malformed receipt", res.Warnings)
	}
}

func TestDiscoverLinuxbrew(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "home/linuxbrew/.linuxbrew/Cellar/python@3.12/3.12.7_1/INSTALL_RECEIPT.json",
		`{"installed_on_request": true, "source": {"versions": {"stable": "3.12.7"}, "tap": "homebrew/core"}}`, 0o644)
	env := invenv.Env{Home: filepath.Join(root, "home", "student"), Root: root, GOOS: "linux"}
	res := Discover(context.Background(), env)
	if len(res.Items) != 1 {
		t.Fatalf("got %d items", len(res.Items))
	}
	it := res.Items[0]
	if it.Name != "python@3.12" || it.Version != "3.12.7" || it.Meta["upstream_runtime"] != "python" || it.Meta["prefix"] != "/home/linuxbrew/.linuxbrew" {
		t.Errorf("unexpected item %+v", it)
	}
}

func TestDiscoverEmpty(t *testing.T) {
	env := invenv.Env{Home: t.TempDir(), Root: t.TempDir(), GOOS: "darwin"}
	res := Discover(context.Background(), env)
	if len(res.Items) != 0 || len(res.Warnings) != 0 {
		t.Errorf("expected nothing, got %+v", res)
	}
}

func TestUpstreamRuntime(t *testing.T) {
	tests := map[string]string{
		"node": "node", "node@20": "node", "php": "php", "php@8.3": "php", "python@3.12": "python",
		"go": "go", "go@1.26": "go", "ruby@3.3": "ruby", "openjdk": "java", "openjdk@21": "java",
		"rust": "rust", "deno": "deno", "bun": "bun", "oven-sh/bun/bun": "bun", "dotnet@8": "dotnet",
		"git": "", "nodenv": "", "python-setuptools": "", "": "",
	}
	for in, want := range tests {
		if got := UpstreamRuntime(in); got != want {
			t.Errorf("UpstreamRuntime(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStripRevision(t *testing.T) {
	tests := map[string]string{"3.12.7_1": "3.12.7", "8.3.30": "8.3.30", "1.2_3": "1.2", "2024_01": "2024", "a_b": "a_b"}
	for in, want := range tests {
		if got := stripRevision(in); got != want {
			t.Errorf("stripRevision(%q) = %q, want %q", in, got, want)
		}
	}
}

// fakeRunner replaces runBrew for one test and records the calls.
type fakeRunner struct {
	stdout, stderr []byte
	exit           int
	err            error
	calls          [][]string
}

func (f *fakeRunner) install(t *testing.T) {
	t.Helper()
	orig := runBrew
	runBrew = func(ctx context.Context, argv []string) ([]byte, []byte, int, error) {
		f.calls = append(f.calls, argv)
		return f.stdout, f.stderr, f.exit, f.err
	}
	t.Cleanup(func() { runBrew = orig })
}

// withBrew adds a fake brew file. If it were ever executed it would create
// a marker file; tests assert the marker never appears.
func withBrew(t *testing.T, env invenv.Env) string {
	t.Helper()
	marker := filepath.Join(env.Root, "brew-was-executed")
	writeFile(t, env.Root, "opt/homebrew/bin/brew", "#!/bin/sh\ntouch '"+marker+"'\n", 0o755)
	return marker
}

func TestVulns(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "brew_vulns.json"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name         string
		brew         bool
		run          fakeRunner
		wantAdv      int
		wantWarnings []string // substrings, in order
	}{
		{"findings", true, fakeRunner{stdout: fixture, exit: 1}, 2,
			[]string{`"homebrew/core/ghost" but it was not found`, "could not check every formula: 2 skipped"}},
		{"old homebrew", true, fakeRunner{stderr: []byte("Error: Unknown command: brew vulns\n"), exit: 1}, 0,
			[]string{"not available in this Homebrew version"}},
		{"garbage output", true, fakeRunner{stdout: []byte("<html>oops"), exit: 0}, 0,
			[]string{"could not be read; vulnerability status of Homebrew formulae is unknown"}},
		{"empty output", true, fakeRunner{exit: 2}, 0, []string{"produced no output (exit 2)"}},
		{"timeout", true, fakeRunner{err: context.DeadlineExceeded}, 0, []string{"did not finish"}},
		{"no brew", false, fakeRunner{stdout: fixture}, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := fakeMac(t)
			marker := ""
			if tt.brew {
				marker = withBrew(t, env)
			}
			run := tt.run
			run.install(t)
			items := Discover(context.Background(), env).Items
			advs, warnings := Vulns(context.Background(), env, items)
			if len(advs) != tt.wantAdv {
				t.Fatalf("got %d advisories, want %d: %+v", len(advs), tt.wantAdv, advs)
			}
			if len(warnings) != len(tt.wantWarnings) {
				t.Fatalf("warnings = %q, want %d", warnings, len(tt.wantWarnings))
			}
			for i, w := range tt.wantWarnings {
				if !strings.Contains(warnings[i], w) {
					t.Errorf("warning %d = %q, want it to contain %q", i, warnings[i], w)
				}
			}
			if tt.brew {
				wantArgv := []string{filepath.Join(env.Root, "opt/homebrew/bin/brew"), "vulns", "--json"}
				if len(run.calls) != 1 || strings.Join(run.calls[0], " ") != strings.Join(wantArgv, " ") {
					t.Errorf("calls = %q, want %q", run.calls, wantArgv)
				}
				if _, err := os.Stat(marker); err == nil {
					t.Error("fake brew was executed")
				}
			} else if len(run.calls) != 0 {
				t.Errorf("brew should not run without a brew binary, calls = %q", run.calls)
			}
		})
	}
}

func TestVulnsMapping(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "brew_vulns.json"))
	if err != nil {
		t.Fatal(err)
	}
	env := fakeMac(t)
	withBrew(t, env)
	run := fakeRunner{stdout: fixture, exit: 1}
	run.install(t)
	items := Discover(context.Background(), env).Items
	php := findItem(items, model.KindBrewFormula, "php@8.3")
	advs, _ := Vulns(context.Background(), env, items)

	byID := map[string]model.DelegatedAdvisory{}
	for _, a := range advs {
		byID[a.Advisory.ID] = a
	}
	if _, ok := byID["CVE-2026-000001"]; ok {
		t.Error("patched vulnerability must not be reported")
	}
	first, ok := byID["GHSA-w8hw-w9fx-j79w"]
	if !ok {
		t.Fatalf("missing GHSA-w8hw-w9fx-j79w in %+v", advs)
	}
	a := first.Advisory
	if first.ItemID != php.ID || first.Tool != "brew vulns" {
		t.Errorf("item/tool = %s/%s", first.ItemID, first.Tool)
	}
	if a.Source != "brew-vulns" || a.Confidence != model.Confirmed {
		t.Errorf("source/confidence = %s/%s", a.Source, a.Confidence)
	}
	if strings.ContainsAny(a.Summary, "\x1b\x07") || !strings.HasPrefix(a.Summary, "RCE via OOM corruption") {
		t.Errorf("summary not sanitized: %q", a.Summary)
	}
	if len(a.Aliases) != 1 || a.Aliases[0] != "CVE-2026-109618" {
		t.Errorf("aliases = %v", a.Aliases)
	}
	if len(a.Severity) != 1 || a.Severity[0].Label != "critical" {
		t.Errorf("severity = %+v", a.Severity)
	}
	if len(a.Refs) != 1 || a.Refs[0].URL != "https://osv.dev/vulnerability/GHSA-w8hw-w9fx-j79w" {
		t.Errorf("refs = %+v", a.Refs)
	}
	af := a.Affected[0]
	if af.Ecosystem != "Homebrew" || af.Package != "php@8.3" || len(af.Versions) != 1 || af.Versions[0] != "8.3.30" {
		t.Errorf("affected = %+v", af)
	}
	if len(af.Ranges) != 2 || af.Ranges[0].Events[1].Fixed != "8.3.36" || af.Ranges[1].Events[1].Fixed != "8.4.27" {
		t.Errorf("ranges = %+v", af.Ranges)
	}
	// An option-looking "fixed version" is dropped, never passed on.
	second := byID["GHSA-6wmf-4rv5-p3rp"].Advisory
	if len(second.Affected[0].Ranges) != 1 || second.Affected[0].Ranges[0].Events[1].Fixed != "8.3.36" {
		t.Errorf("ranges = %+v", second.Affected[0].Ranges)
	}
}

func TestCountJSON(t *testing.T) {
	tests := map[string]int{`["a","b"]`: 2, `{"a":1}`: 1, `3`: 3, `null`: 0, `"x"`: 0, ``: 0, `-4`: 0}
	for in, want := range tests {
		if got := countJSON([]byte(in)); got != want {
			t.Errorf("countJSON(%s) = %d, want %d", in, got, want)
		}
	}
}

// brew passes OSV GIT ranges through: a commit ID is an upstream fix, never a
// version to update to.
func TestFixedRangesSeparatesCommits(t *testing.T) {
	got := fixedRanges([]string{"79ddfb460847999b807cba76d04e73891f29c6ee", "2.1.13", "20260101", "not a version!"})
	if len(got) != 3 {
		t.Fatalf("got %d ranges: %+v", len(got), got)
	}
	want := []string{model.RangeGit, model.RangeEcosystem, model.RangeEcosystem}
	for i, r := range got {
		if r.Type != want[i] {
			t.Errorf("range %d (%s): type %s, want %s", i, r.Events[1].Fixed, r.Type, want[i])
		}
	}
}
