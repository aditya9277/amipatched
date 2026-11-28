package projects

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// writeTree creates files (relative path -> content) under dir.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const packageLockV3 = `{
  "name": "node-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "node-app", "version": "1.0.0", "dependencies": {"axios": "^1.14.0"}, "devDependencies": {"lodash": "^4.17.0"}},
    "node_modules/axios": {"version": "1.14.1", "resolved": "https://registry.npmjs.org/axios/-/axios-1.14.1.tgz"},
    "node_modules/follow-redirects": {"version": "1.15.6", "resolved": "https://registry.npmjs.org/follow-redirects/-/follow-redirects-1.15.6.tgz"},
    "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "dev": true}
  }
}`

const uvLock = `version = 1
requires-python = ">=3.11"

[[package]]
name = "litellm"
version = "1.107.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "py-app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "litellm" }]
`

// fixtureTree is a fake projects root used by several tests.
func fixtureTree(t *testing.T) (home, root string) {
	t.Helper()
	home = t.TempDir()
	root = filepath.Join(home, "code")
	writeTree(t, root, map[string]string{
		// Node project with a v3 lockfile, node_modules (must be skipped) and compose.
		"node-app/package.json":                         `{"name": "node-app", "dependencies": {"axios": "^1.14.0"}, "devDependencies": {"lodash": "^4.17.0"}, "engines": {"node": ">=18"}}`,
		"node-app/package-lock.json":                    packageLockV3,
		"node-app/node_modules/axios/package.json":      `{"name": "axios", "version": "1.14.1"}`,
		"node-app/node_modules/axios/package-lock.json": `{"lockfileVersion": 3, "packages": {}}`,
		"node-app/docker-compose.yml":                   "services:\n  web:\n    image: postgres:16\n    ports:\n      - \"8080:80\"\n      - \"127.0.0.1:5432:5432\"\n  api:\n    image: \"${API_IMAGE}\"\n",
		// Python uv project with a compromised virtualenv.
		"py-app/pyproject.toml":   "[project]\nname = \"py-app\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\ndependencies = [\"litellm>=1.100\"]\n",
		"py-app/uv.lock":          uvLock,
		"py-app/.venv/pyvenv.cfg": "home = /usr/bin\nversion = 3.12.4\n",
		"py-app/.venv/lib/python3.12/site-packages/litellm-1.107.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: litellm\nVersion: 1.107.0\n",
		"py-app/.venv/lib/python3.12/site-packages/cook.pth":                           "import os; exec(open('cook.py').read())\n",
		"py-app/.venv/lib/python3.12/site-packages/distutils-precedence.pth":           "import os; var = 'SETUPTOOLS_USE_DISTUTILS'\n",
		"py-app/.venv/lib/python3.12/site-packages/plain-paths.pth":                    "/opt/extra/lib\n",
		// Go module with git history.
		"go-svc/go.mod":    "module example.com/svc\n\ngo 1.22\n\ntoolchain go1.22.3\n\nrequire (\n\tgithub.com/google/uuid v1.6.0\n\tgolang.org/x/sys v0.20.0 // indirect\n)\n",
		"go-svc/go.sum":    "github.com/google/uuid v1.6.0 h1:x\ngithub.com/google/uuid v1.6.0/go.mod h1:y\n",
		"go-svc/.git/HEAD": "ref: refs/heads/main\n",
		"go-svc/.git/logs/HEAD": "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 Ada Lovelace <ada@example.com> 1700000000 +0000\tcommit (initial): first\n" +
			"1111111111111111111111111111111111111111 2222222222222222222222222222222222222222 Ada Lovelace <ada@example.com> 1760000000 +0200\tcommit: second\n",
		// PHP project with pins and deploy evidence.
		"php-site/composer.json":              `{"require": {"php": "^8.1", "monolog/monolog": "^3.0"}}`,
		"php-site/composer.lock":              `{"packages": [{"name": "monolog/monolog", "version": "3.5.0"}], "packages-dev": []}`,
		"php-site/.nvmrc":                     "20\n",
		"php-site/Dockerfile":                 "FROM php:8.3-fpm-alpine AS base\nEXPOSE 9000\n",
		"php-site/fly.toml":                   "app = \"php-site\"\n",
		"php-site/.github/workflows/ship.yml": "on: push\njobs:\n  ship:\n    steps:\n      - run: flyctl deploy --remote-only\n",
	})
	// A symlink inside the root pointing at a project outside it: never followed.
	outside := filepath.Join(home, "outside")
	writeTree(t, outside, map[string]string{
		"evil/package.json":      `{"name": "evil"}`,
		"evil/package-lock.json": packageLockV3,
	})
	if err := os.Symlink(filepath.Join(outside, "evil"), filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	return home, root
}

func testEnv(home string) invenv.Env {
	return invenv.Env{Home: home, GOOS: "linux", Root: filepath.Join(home, "sysroot")}
}

func projectByName(res Result, name string) *model.Project {
	for i := range res.Projects {
		if res.Projects[i].Name == name {
			return &res.Projects[i]
		}
	}
	return nil
}

func itemsFor(res Result, kind model.ItemKind, projectID string) map[string]model.Item {
	out := map[string]model.Item{}
	for _, it := range res.Items {
		if it.Kind == kind && slices.Contains(it.Projects, projectID) {
			out[it.Name+"@"+it.Version] = it
		}
	}
	return out
}

func TestDiscoverFixture(t *testing.T) {
	home, root := fixtureTree(t)
	res := Discover(context.Background(), testEnv(home), Options{Roots: []string{root}, Packages: true, ContainerRefs: true})

	var names []string
	for _, p := range res.Projects {
		names = append(names, p.Name)
		if strings.Contains(p.Path, "node_modules") || strings.Contains(p.Path, "outside") || strings.Contains(p.Path, "escape") {
			t.Errorf("project found where it must not be: %s", p.Path)
		}
	}
	slices.Sort(names)
	if want := []string{"go-svc", "node-app", "php-site", "py-app"}; !slices.Equal(names, want) {
		t.Fatalf("projects = %v, want %v", names, want)
	}

	t.Run("node packages and direct flags", func(t *testing.T) {
		p := projectByName(res, "node-app")
		pkgs := itemsFor(res, model.KindPackage, p.ID)
		tests := []struct {
			key    string
			direct bool
		}{
			{"axios@1.14.1", true},
			{"lodash@4.17.21", true},
			{"follow-redirects@1.15.6", false},
		}
		for _, tc := range tests {
			it, ok := pkgs[tc.key]
			if !ok {
				t.Errorf("missing %s; have %v", tc.key, keys(pkgs))
				continue
			}
			if it.Direct != tc.direct || it.Ecosystem != "npm" || it.Manager != "npm" || it.Confidence != model.Confirmed {
				t.Errorf("%s = direct %v eco %q manager %q conf %q", tc.key, it.Direct, it.Ecosystem, it.Manager, it.Confidence)
			}
			if !strings.HasSuffix(it.Location, filepath.FromSlash("node-app/package-lock.json")) || !strings.HasPrefix(it.PURL, "pkg:npm/") {
				t.Errorf("%s location %q purl %q", tc.key, it.Location, it.PURL)
			}
		}
		if len(pkgs) != 3 {
			t.Errorf("node-app has %d packages, want 3: %v", len(pkgs), keys(pkgs))
		}
		if !slices.Contains(p.RuntimePins, model.RuntimePin{Runtime: "node", Constraint: ">=18", File: "package.json#engines.node"}) {
			t.Errorf("pins = %v", p.RuntimePins)
		}
	})

	t.Run("compose images and published ports", func(t *testing.T) {
		p := projectByName(res, "node-app")
		imgs := itemsFor(res, model.KindContainerImage, p.ID)
		if _, ok := imgs["postgres@16"]; !ok || len(imgs) != 1 {
			t.Errorf("images = %v, want only postgres@16 (the ${VAR} image is skipped)", keys(imgs))
		}
		if len(p.Deploy) != 1 || !strings.Contains(p.Deploy[0].Note, "web 8080->80") || strings.Contains(p.Deploy[0].Note, "5432") {
			t.Errorf("deploy = %+v", p.Deploy)
		}
	})

	t.Run("python lockfile, venv and IoC", func(t *testing.T) {
		p := projectByName(res, "py-app")
		pkgs := itemsFor(res, model.KindPackage, p.ID)
		var lockItem, venvItem *model.Item
		for _, it := range res.Items {
			if it.Name != "litellm" {
				continue
			}
			it := it
			if it.Meta["venv"] != "" {
				venvItem = &it
			} else {
				lockItem = &it
			}
		}
		if lockItem == nil || lockItem.Manager != "uv" || !lockItem.Direct || lockItem.Ecosystem != "PyPI" {
			t.Errorf("uv.lock litellm item = %+v", lockItem)
		}
		if venvItem == nil || venvItem.Version != "1.107.0" || venvItem.Meta["unknown_pth"] != "true" || !strings.HasSuffix(venvItem.Location, ".dist-info") {
			t.Errorf("venv litellm item = %+v", venvItem)
		}
		if _, self := pkgs["py-app@0.1.0"]; self {
			t.Error("the project itself must not be listed as its own dependency")
		}
		var ioc *model.Observation
		for i := range res.Observations {
			if res.Observations[i].Kind == model.ObsIoC && strings.HasSuffix(res.Observations[i].Evidence[0].Path, "cook.pth") {
				ioc = &res.Observations[i]
			}
		}
		if ioc == nil || ioc.Code != "AMP-2026-0001" || ioc.Impact != model.ImpactHigh || !slices.Contains(ioc.Projects, p.ID) {
			t.Fatalf("cook.pth IoC observation = %+v (all: %+v)", ioc, res.Observations)
		}
		if !strings.Contains(ioc.Detail, "Found cook.pth in") {
			t.Errorf("detail = %q", ioc.Detail)
		}
		warned := false
		for _, w := range res.Warnings {
			if strings.Contains(w, "cook.pth") && !strings.Contains(w, "distutils-precedence") && !strings.Contains(w, "plain-paths") {
				warned = true
			}
		}
		if !warned {
			t.Errorf("expected an unknown .pth warning naming only cook.pth: %v", res.Warnings)
		}
	})

	t.Run("go module", func(t *testing.T) {
		p := projectByName(res, "go-svc")
		pkgs := itemsFor(res, model.KindPackage, p.ID)
		if it, ok := pkgs["github.com/google/uuid@1.6.0"]; !ok || !it.Direct || it.Ecosystem != "Go" {
			t.Errorf("uuid = %+v (all %v)", it, keys(pkgs))
		}
		if it, ok := pkgs["golang.org/x/sys@0.20.0"]; !ok || it.Direct {
			t.Errorf("x/sys should be present and indirect: %+v", it)
		}
		if _, ok := pkgs["stdlib@1.22.3"]; ok {
			t.Error("stdlib pseudo-module must be skipped")
		}
		if !p.Git || p.LastActivity.Before(time.Unix(1760000000, 0)) {
			t.Errorf("git %v last activity %v", p.Git, p.LastActivity)
		}
		wantPins := []model.RuntimePin{
			{Runtime: "go", Constraint: ">=1.22", File: "go.mod#go"},
			{Runtime: "go", Constraint: ">=1.22.3", File: "go.mod#toolchain"},
		}
		for _, w := range wantPins {
			if !slices.Contains(p.RuntimePins, w) {
				t.Errorf("missing pin %+v in %+v", w, p.RuntimePins)
			}
		}
	})

	t.Run("php pins, deploy evidence, base image", func(t *testing.T) {
		p := projectByName(res, "php-site")
		pkgs := itemsFor(res, model.KindPackage, p.ID)
		if it, ok := pkgs["monolog/monolog@3.5.0"]; !ok || it.Ecosystem != "Packagist" || !it.Direct {
			t.Errorf("monolog = %+v", it)
		}
		for _, w := range []model.RuntimePin{
			{Runtime: "node", Constraint: "20", File: ".nvmrc"},
			{Runtime: "php", Constraint: "8.3", File: "Dockerfile"},
			{Runtime: "php", Constraint: "^8.1", File: "composer.json#require.php"},
		} {
			if !slices.Contains(p.RuntimePins, w) {
				t.Errorf("missing pin %+v in %+v", w, p.RuntimePins)
			}
		}
		notes := ""
		for _, e := range p.Deploy {
			notes += e.Note + "\n"
		}
		for _, want := range []string{"fly.toml", "exposes port 9000", "deploy step (flyctl)"} {
			if !strings.Contains(notes, want) {
				t.Errorf("deploy evidence missing %q:\n%s", want, notes)
			}
		}
		imgs := itemsFor(res, model.KindContainerImage, p.ID)
		if _, ok := imgs["php@8.3-fpm-alpine"]; !ok {
			t.Errorf("images = %v", keys(imgs))
		}
	})
}

func TestDiscoverWithoutPackages(t *testing.T) {
	home, root := fixtureTree(t)
	res := Discover(context.Background(), testEnv(home), Options{Roots: []string{root}})
	if len(res.Projects) != 4 {
		t.Fatalf("got %d projects", len(res.Projects))
	}
	if len(res.Items) != 0 || len(res.Observations) != 0 {
		t.Errorf("metadata-only discovery returned items %d / observations %d", len(res.Items), len(res.Observations))
	}
}

func TestDiscoverExclude(t *testing.T) {
	home, root := fixtureTree(t)
	res := Discover(context.Background(), testEnv(home), Options{Roots: []string{root}, Exclude: []string{filepath.Join(root, "go-svc")}})
	if projectByName(res, "go-svc") != nil {
		t.Error("excluded directory was walked")
	}
}

// An exclusion holds however the folder is named: through a symlink, the
// excluded root itself, or (on macOS/Windows) a different letter case. The
// first real scan walked ~/work although ~/Work was excluded.
func TestDiscoverExcludeAliases(t *testing.T) {
	home, root := fixtureTree(t)
	link := filepath.Join(home, "svc-link")
	if err := os.Symlink(filepath.Join(root, "go-svc"), link); err != nil {
		t.Fatal(err)
	}
	cases := map[string]Options{
		"symlinked root":    {Roots: []string{root, link}, Exclude: []string{filepath.Join(root, "go-svc")}},
		"excluded via link": {Roots: []string{root}, Exclude: []string{link}},
		"root itself":       {Roots: []string{filepath.Join(root, "go-svc")}, Exclude: []string{filepath.Join(root, "go-svc")}},
	}
	for name, opts := range cases {
		if projectByName(Discover(context.Background(), testEnv(home), opts), "go-svc") != nil {
			t.Errorf("%s: excluded directory was walked", name)
		}
	}
}

func TestExcluderFoldsCaseOnCaseInsensitiveSystems(t *testing.T) {
	ex := newExcluder([]string{"/Users/al/Work"})
	ex.fold = true
	if !ex.excluded("/Users/al/work/Dev/backend", nil) || !ex.excluded("/Users/al/WORK", nil) {
		t.Error("case-insensitive match missed")
	}
	if ex.excluded("/Users/al/Workshop", nil) {
		t.Error("prefix match must stop at a path boundary")
	}
}

func TestWorkspaceMembersAttach(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "code")
	writeTree(t, root, map[string]string{
		"mono/package.json":              `{"name": "mono", "workspaces": ["packages/*"]}`,
		"mono/package-lock.json":         `{"lockfileVersion": 3, "packages": {"": {"name": "mono"}, "packages/web": {"name": "web", "version": "1.0.0"}, "node_modules/web": {"link": true, "resolved": "packages/web"}, "node_modules/react": {"version": "19.0.0", "resolved": "https://registry.npmjs.org/react/-/react-19.0.0.tgz"}}}`,
		"mono/packages/web/package.json": `{"name": "web", "dependencies": {"react": "^19"}}`,
		"mono/packages/web/.nvmrc":       "22\n",
		"mono/tools/go.mod":              "module example.com/tools\n\ngo 1.27\n",
	})
	res := Discover(context.Background(), testEnv(home), Options{Roots: []string{root}, Packages: true})
	var names []string
	for _, p := range res.Projects {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"mono", "tools"}) {
		t.Fatalf("projects = %v, want the workspace member folded into mono", names)
	}
	mono := projectByName(res, "mono")
	if !slices.Contains(mono.Manifests, "packages/web/package.json") {
		t.Errorf("manifests = %v", mono.Manifests)
	}
	if !slices.Contains(mono.RuntimePins, model.RuntimePin{Runtime: "node", Constraint: "22", File: "packages/web/.nvmrc"}) {
		t.Errorf("pins = %v", mono.RuntimePins)
	}
	pkgs := itemsFor(res, model.KindPackage, mono.ID)
	if _, ok := pkgs["web@1.0.0"]; ok {
		t.Error("workspace member listed as a registry package")
	}
	if it, ok := pkgs["react@19.0.0"]; !ok || !it.Direct {
		t.Errorf("react = %+v (all %v)", it, keys(pkgs))
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// A scan rooted at "/" must not loop forever while looking for a workspace parent.
func TestAttachWorkspaceMembersStopsAtFilesystemRoot(t *testing.T) {
	root := string(filepath.Separator)
	c := &candidate{dir: filepath.Join(root, "app"), root: root, files: []found{{path: filepath.Join(root, "app", "package.json")}}}
	done := make(chan struct{})
	go func() { attachWorkspaceMembers([]*candidate{c}); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("attachWorkspaceMembers did not finish with root /")
	}
}
