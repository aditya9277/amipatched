package posture

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// fixture describes a fake machine. File keys starting with "~/" live under
// the fake home, keys starting with "/" under the fake system root.
type fixture struct {
	goos     string
	files    map[string]string
	dirs     []string
	envVars  map[string]string
	items    []model.Item
	projects []model.Project // Path is "~/..." and resolved by the test
	host     model.HostInfo
}

// setup builds the fixture in a temp dir and swaps in a fake environment.
func setup(t *testing.T, f fixture) (invenv.Env, *model.Inventory) {
	t.Helper()
	base := t.TempDir()
	env := invenv.Env{Home: filepath.Join(base, "home"), Root: filepath.Join(base, "root"), GOOS: f.goos}
	if env.GOOS == "" {
		env.GOOS = "darwin"
	}
	resolve := func(p string) string {
		if strings.HasPrefix(p, "~/") {
			return filepath.Join(env.Home, p[2:])
		}
		return env.Sys(p)
	}
	for p, content := range f.files {
		full := resolve(p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range f.dirs {
		if err := os.MkdirAll(resolve(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	vars := map[string]string{}
	for k, v := range f.envVars {
		vars[k] = resolveVar(v, resolve)
	}
	old := getenv
	getenv = func(k string) string { return vars[k] }
	t.Cleanup(func() { getenv = old })

	inv := &model.Inventory{Items: f.items, Host: f.host}
	for _, p := range f.projects {
		p.Path = resolve(p.Path)
		inv.Projects = append(inv.Projects, p)
	}
	return env, inv
}

func resolveVar(v string, resolve func(string) string) string {
	if strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "/") {
		return resolve(v)
	}
	return v
}

func item(kind model.ItemKind, name, ver string) model.Item {
	return model.Item{ID: "it_" + name + "_" + ver, Kind: kind, Name: name, Version: ver, Location: "/x/" + name}
}

func project(name string, manifests, lockfiles []string, git bool) model.Project {
	return model.Project{ID: "pr_" + name, Name: name, Path: "~/code/" + name, Manifests: manifests, Lockfiles: lockfiles, Git: git}
}

// summary is "code|subject" for each observation, sorted.
func summary(obs []model.Observation) []string {
	var out []string
	for _, o := range obs {
		out = append(out, o.Code+"|"+o.Subject)
	}
	sort.Strings(out)
	return out
}

func TestCheck(t *testing.T) {
	npm10 := item(model.KindGlobalPackage, "npm", "10.8.2")
	npm12 := item(model.KindGlobalPackage, "npm", "12.0.1")
	pnpm10 := item(model.KindGlobalPackage, "pnpm", "10.12.0")
	pnpm11 := item(model.KindGlobalPackage, "pnpm", "11.1.0")
	pnpmProj := project("web", []string{"package.json"}, []string{"pnpm-lock.yaml"}, false)
	yarnProj := project("shop", []string{"package.json"}, []string{"yarn.lock"}, false)
	bunProj := project("api", []string{"package.json"}, []string{"bun.lock"}, false)
	gitProj := project("site", []string{"package.json"}, []string{"package-lock.json"}, true)

	tests := []struct {
		name string
		fix  fixture
		want []string
	}{
		{name: "empty inventory", want: nil},

		// npm
		{name: "npm 10 without ignore-scripts", fix: fixture{items: []model.Item{npm10}},
			want: []string{"npm-install-scripts|npm 10.8.2"}},
		{name: "npm 10 with ignore-scripts", fix: fixture{items: []model.Item{npm10},
			files: map[string]string{"~/.npmrc": "registry=https://registry.npmjs.org/\nignore-scripts = TRUE\n"}}},
		{name: "npm 10 with ignore-scripts env", fix: fixture{items: []model.Item{npm10},
			envVars: map[string]string{"npm_config_ignore_scripts": "true"}}},
		{name: "npm 12", fix: fixture{items: []model.Item{npm12}}},
		{name: "npm ignore-scripts=false", fix: fixture{items: []model.Item{npm10},
			files: map[string]string{"~/.npmrc": "ignore-scripts=false\n"}},
			want: []string{"npm-install-scripts|npm 10.8.2"}},

		// pnpm
		{name: "pnpm 10 no config", fix: fixture{items: []model.Item{pnpm10}},
			want: []string{"pnpm-no-release-age|pnpm 10.12.0"}},
		{name: "pnpm 10 with global rc 1440", fix: fixture{items: []model.Item{pnpm10},
			files: map[string]string{"~/Library/Preferences/pnpm/rc": "minimum-release-age=1440\n"}}},
		{name: "pnpm 10 with XDG rc", fix: fixture{goos: "linux", items: []model.Item{pnpm10},
			files:   map[string]string{"~/xdg/pnpm/rc": "minimumReleaseAge=60\n"},
			envVars: map[string]string{"XDG_CONFIG_HOME": "~/xdg"}}},
		{name: "pnpm 11 global rc explicit 0", fix: fixture{items: []model.Item{pnpm11},
			files: map[string]string{"~/.config/pnpm/rc": "minimum-release-age=0\n"}},
			want: []string{"pnpm-no-release-age|pnpm settings"}},
		{name: "pnpm 11 workspace 0", fix: fixture{items: []model.Item{pnpm11}, projects: []model.Project{pnpmProj},
			files: map[string]string{"~/code/web/pnpm-workspace.yaml": "packages:\n  - 'apps/*'\nminimumReleaseAge: 0 # off\n"}},
			want: []string{"pnpm-no-release-age|web"}},
		{name: "pnpm 11 defaults are fine", fix: fixture{items: []model.Item{pnpm11}, projects: []model.Project{pnpmProj}}},
		{name: "pnpm 10 from corepack cache", fix: fixture{dirs: []string{"~/.cache/node/corepack/v1/pnpm/10.4.1"}},
			want: []string{"pnpm-no-release-age|pnpm 10.4.1"}},

		// yarn
		{name: "yarn 4.5 without gate", fix: fixture{projects: []model.Project{yarnProj},
			files: map[string]string{"~/code/shop/.yarnrc.yml": "yarnPath: .yarn/releases/yarn-4.5.0.cjs\n"}},
			want: []string{"yarn-no-age-gate|shop"}},
		{name: "yarn 4.15 from packageManager", fix: fixture{projects: []model.Project{yarnProj},
			files: map[string]string{
				"~/code/shop/.yarnrc.yml":  "nodeLinker: node-modules\n",
				"~/code/shop/package.json": `{"name":"shop","packageManager":"yarn@4.15.0+sha512.abc"}`,
			}}},
		{name: "yarn 4.5 with gate", fix: fixture{projects: []model.Project{yarnProj},
			files: map[string]string{"~/code/shop/.yarnrc.yml": "yarnPath: .yarn/releases/yarn-4.5.0.cjs\nnpmMinimalAgeGate: 3d\n"}}},
		{name: "yarn 4.5 with global gate", fix: fixture{projects: []model.Project{yarnProj},
			files: map[string]string{
				"~/code/shop/.yarnrc.yml": "yarnPath: .yarn/releases/yarn-4.5.0.cjs\n",
				"~/.yarnrc.yml":           "npmMinimalAgeGate: \"1d\"\n",
			}}},
		{name: "yarn 4.15 gate explicitly 0", fix: fixture{projects: []model.Project{yarnProj},
			files: map[string]string{"~/code/shop/.yarnrc.yml": "yarnPath: .yarn/releases/yarn-4.15.1.cjs\nnpmMinimalAgeGate: 0\n"}},
			want: []string{"yarn-no-age-gate|shop"}},
		{name: "yarn classic project", fix: fixture{projects: []model.Project{yarnProj},
			files: map[string]string{"~/code/shop/package.json": `{"packageManager":"yarn@1.22.22"}`}}},

		// bun
		{name: "bun installed, no bunfig", fix: fixture{items: []model.Item{item(model.KindRuntime, "bun", "1.3.2")}},
			want: []string{"bun-no-release-age|bun 1.3.2"}},
		{name: "bun global bunfig set", fix: fixture{items: []model.Item{item(model.KindRuntime, "bun", "1.3.2")},
			files: map[string]string{"~/.bunfig.toml": "[install]\nminimumReleaseAge = 259200\n"}}},
		{name: "bun project without bunfig", fix: fixture{projects: []model.Project{bunProj},
			files: map[string]string{"~/.bun/bin/bun": "binary"}},
			want: []string{"bun-no-release-age|bun (version unknown)"}},
		{name: "bun project with dotted bunfig", fix: fixture{projects: []model.Project{bunProj},
			files: map[string]string{"~/code/api/bunfig.toml": "install.minimumReleaseAge = 3600\n"}}},
		{name: "bun bunfig zero", fix: fixture{items: []model.Item{item(model.KindBrewFormula, "bun", "1.3.0")},
			files: map[string]string{"~/.bunfig.toml": "[install]\nminimumReleaseAge = 0\n"}},
			want: []string{"bun-no-release-age|bun 1.3.0"}},

		// uv
		{name: "uv without exclude-newer", fix: fixture{items: []model.Item{item(model.KindBrewFormula, "uv", "0.13.4")}},
			want: []string{"uv-no-exclude-newer|uv"}},
		{name: "uv with exclude-newer", fix: fixture{files: map[string]string{
			"~/.local/bin/uv":      "binary",
			"~/.config/uv/uv.toml": "exclude-newer = \"7 days\"\n",
		}}},
		{name: "uv with pip exclude-newer", fix: fixture{files: map[string]string{
			"~/.cargo/bin/uv":      "binary",
			"~/.config/uv/uv.toml": "[pip]\nexclude-newer = \"2026-10-01T00:00:00Z\"\n",
		}}},

		// lockfiles
		{name: "no lockfile", fix: fixture{projects: []model.Project{project("blog", []string{"package.json"}, nil, false)}},
			want: []string{"project-no-lockfile|blog"}},
		{name: "requirements only", fix: fixture{projects: []model.Project{project("ml", []string{"requirements.txt", "requirements-dev.txt"}, nil, false)}}},
		{name: "has lockfile", fix: fixture{projects: []model.Project{project("app", []string{"Cargo.toml"}, []string{"Cargo.lock"}, false)}}},

		// .env files
		{name: "env not ignored", fix: fixture{projects: []model.Project{gitProj},
			files: map[string]string{"~/code/site/.env": "API_KEY=abc", "~/code/site/.gitignore": "node_modules/\n"}},
			want: []string{"env-file-not-ignored|site"}},
		{name: "env ignored by .env*", fix: fixture{projects: []model.Project{gitProj},
			files: map[string]string{"~/code/site/.env": "x", "~/code/site/.env.local": "x", "~/code/site/.gitignore": "# secrets\n.env*\n!.env.example\n"}}},
		{name: "env re-included by negation", fix: fixture{projects: []model.Project{gitProj},
			files: map[string]string{"~/code/site/.env.production": "x", "~/code/site/.gitignore": ".env*\n!.env.production\n"}},
			want: []string{"env-file-not-ignored|site"}},
		{name: "env ignored by info/exclude", fix: fixture{projects: []model.Project{gitProj},
			files: map[string]string{"~/code/site/.env": "x", "~/code/site/.git/info/exclude": "/.env\n"}}},
		{name: "env ignored globally", fix: fixture{projects: []model.Project{gitProj},
			files: map[string]string{"~/code/site/.env": "x", "~/.config/git/ignore": "**/.env\n"}}},
		{name: "only env example", fix: fixture{projects: []model.Project{gitProj},
			files: map[string]string{"~/code/site/.env.example": "API_KEY="}}},
		{name: "env in non-git project", fix: fixture{projects: []model.Project{project("loose", []string{"package.json"}, []string{"package-lock.json"}, false)},
			files: map[string]string{"~/code/loose/.env": "x"}}},
		{name: "env dir-only rule does not match file", fix: fixture{projects: []model.Project{gitProj},
			files: map[string]string{"~/code/site/.env": "x", "~/code/site/.gitignore": ".env/\n"}},
			want: []string{"env-file-not-ignored|site"}},

		// automatic OS updates
		{name: "ubuntu missing 20auto-upgrades", fix: fixture{goos: "linux",
			host: model.HostInfo{Distro: "ubuntu", DistroVersion: "22.04"}, dirs: []string{"/etc/apt/apt.conf.d"}},
			want: []string{"unattended-upgrades-off|ubuntu 22.04"}},
		{name: "ubuntu unattended 0", fix: fixture{goos: "linux", host: model.HostInfo{Distro: "ubuntu", DistroVersion: "24.04"},
			files: map[string]string{"/etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n"}},
			want: []string{"unattended-upgrades-off|ubuntu 24.04"}},
		{name: "debian unattended 1", fix: fixture{goos: "linux", host: model.HostInfo{Distro: "debian", DistroVersion: "12"},
			files: map[string]string{"/etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"}}},
		{name: "fedora without timer", fix: fixture{goos: "linux", host: model.HostInfo{Distro: "fedora", DistroVersion: "41"}},
			want: []string{"unattended-upgrades-off|fedora 41"}},
		{name: "fedora with timer", fix: fixture{goos: "linux", host: model.HostInfo{Distro: "fedora", DistroVersion: "41"},
			files: map[string]string{"/etc/systemd/system/timers.target.wants/dnf-automatic-install.timer": ""}}},
		{name: "macOS skips OS update check", fix: fixture{goos: "darwin", host: model.HostInfo{Distro: "ubuntu"}}},
		{name: "unknown linux distro", fix: fixture{goos: "linux", host: model.HostInfo{Distro: "arch"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env, inv := setup(t, tc.fix)
			res := Check(context.Background(), env, inv)
			if got := summary(res.Observations); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("observations = %q, want %q", got, tc.want)
			}
			for _, o := range res.Observations {
				if o.Kind != model.ObsPosture || o.Title == "" || o.Detail == "" || len(o.Advice) == 0 || o.Impact == "" {
					t.Errorf("incomplete observation: %+v", o)
				}
			}
		})
	}
}

// Config files can hold registry tokens. None of their other content may
// leak into observations or warnings.
func TestSecretsNeverCopied(t *testing.T) {
	const secret = "SECRET123"
	env, inv := setup(t, fixture{
		items:    []model.Item{item(model.KindGlobalPackage, "npm", "10.8.2"), item(model.KindGlobalPackage, "pnpm", "10.1.0")},
		projects: []model.Project{project("shop", []string{"package.json"}, []string{"yarn.lock"}, true)},
		files: map[string]string{
			"~/.npmrc":                "//registry.npmjs.org/:_authToken=" + secret + "\n",
			"~/.config/pnpm/rc":       "//npm.pkg.github.com/:_authToken=" + secret + "\n",
			"~/.yarnrc.yml":           "npmAuthToken: " + secret + "\n",
			"~/.bunfig.toml":          "[install.scopes]\nmyorg = { token = \"" + secret + "\" }\n",
			"~/code/shop/.yarnrc.yml": "yarnPath: .yarn/releases/yarn-4.5.0.cjs\nnpmAuthToken: " + secret + "\n",
			"~/code/shop/.env":        "TOKEN=" + secret,
			"~/code/shop/.gitignore":  "dist/\n",
		},
	})
	inv.Items = append(inv.Items, item(model.KindRuntime, "bun", "1.3.2"))
	res := Check(context.Background(), env, inv)
	if len(res.Observations) < 4 {
		t.Fatalf("expected several observations, got %q", summary(res.Observations))
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret) {
		t.Fatalf("secret leaked into result: %s", b)
	}
}

func TestObservationsSorted(t *testing.T) {
	env, inv := setup(t, fixture{
		items: []model.Item{item(model.KindGlobalPackage, "npm", "11.0.0")},
		projects: []model.Project{
			project("zeta", []string{"package.json"}, nil, false),
			project("alpha", []string{"go.mod"}, nil, false),
		},
	})
	res := Check(context.Background(), env, inv)
	var order []string
	for _, o := range res.Observations {
		order = append(order, o.Code+"|"+o.Subject)
	}
	if len(order) != 3 || !sort.StringsAreSorted(order) {
		t.Errorf("not sorted: %q", order)
	}
}

func TestNilInventory(t *testing.T) {
	env, _ := setup(t, fixture{})
	if res := Check(context.Background(), env, nil); len(res.Observations) != 0 {
		t.Errorf("unexpected observations: %q", summary(res.Observations))
	}
}

func TestIsIgnored(t *testing.T) {
	tests := []struct {
		rules string
		name  string
		want  bool
	}{
		{".env", ".env", true},
		{"/.env", ".env", true},
		{"**/.env", ".env", true},
		{".env*", ".env.local", true},
		{"*.local", ".env.local", true},
		{"*", ".env", true},
		{".env*\n!.env.local", ".env.local", false},
		{"!.env\n.env", ".env", true},
		{"# .env", ".env", false},
		{".env/", ".env", false},
		{"config/.env", ".env", false},
		{"", ".env", false},
	}
	for _, tc := range tests {
		got := isIgnored(parseIgnore(strings.Split(tc.rules, "\n")), tc.name)
		if got != tc.want {
			t.Errorf("rules %q, %s: got %v want %v", tc.rules, tc.name, got, tc.want)
		}
	}
}

func TestIsPositiveSetting(t *testing.T) {
	tests := map[string]bool{
		"1440": true, "0": false, "1d": true, "0d": false, "3 days": true, "P7D": true,
		"2026-10-01T00:00:00Z": true, "": false, "false": false, "-5": false,
	}
	for in, want := range tests {
		if got := isPositiveSetting(in); got != want {
			t.Errorf("isPositiveSetting(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestConfigReaders(t *testing.T) {
	ini := []string{"; comment", "a=1", "minimum-release-age = \"60\"", "minimum-release-age=120"}
	if v, ok := iniValue(ini, "minimum-release-age"); !ok || v != "120" {
		t.Errorf("iniValue = %q %v", v, ok)
	}
	yaml := []string{"nested:", "  minimumReleaseAge: 5", "minimumReleaseAge: '10' # minutes"}
	if v, ok := yamlTopValue(yaml, "minimumReleaseAge"); !ok || v != "10" {
		t.Errorf("yamlTopValue = %q %v", v, ok)
	}
	toml := []string{"minimumReleaseAge = 1", "[install]", "minimumReleaseAge = 3600 # 1h", "[run]", "minimumReleaseAge = 2"}
	if v, ok := tomlValue(toml, "install", "minimumReleaseAge"); !ok || v != "3600" {
		t.Errorf("tomlValue = %q %v", v, ok)
	}
	if v, ok := tomlValue(toml, "", "minimumReleaseAge"); !ok || v != "1" {
		t.Errorf("tomlValue top = %q %v", v, ok)
	}
}
