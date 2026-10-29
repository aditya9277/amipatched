package inventory

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/inventory/ioc"
	"github.com/amipatched/amipatched/internal/inventory/projects"
	"github.com/amipatched/amipatched/internal/model"
)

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

// fixture builds a fake home with three projects under ~/code.
func fixture(t *testing.T) (home, root string) {
	t.Helper()
	home = t.TempDir()
	root = filepath.Join(home, "code")
	writeTree(t, root, map[string]string{
		"web/package.json":      `{"name": "web", "dependencies": {"axios": "^1.14.0"}, "engines": {"node": ">=18"}}`,
		"web/package-lock.json": `{"lockfileVersion": 3, "packages": {"": {"name": "web"}, "node_modules/axios": {"version": "1.14.1", "resolved": "https://registry.npmjs.org/axios/-/axios-1.14.1.tgz"}}}`,
		"shop/composer.json":    `{"require": {"php": "^8.1"}}`,
		"shop/composer.lock":    `{"packages": [{"name": "monolog/monolog", "version": "3.5.0"}]}`,
		"shop/.nvmrc":           "20\n",
		"shop/Dockerfile":       "FROM php:8.3-fpm-alpine\nEXPOSE 9000\n",
		"shop/fly.toml":         "app = 'shop'\n",
		"svc/go.mod":            "module example.com/svc\n\ngo 1.22\n\nrequire github.com/google/uuid v1.6.0\n",
	})
	return home, root
}

// calls records which readers ran.
type calls struct {
	mu    sync.Mutex
	names []string
}

func (c *calls) hit(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.names = append(c.names, name)
}

func (c *calls) list() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := slices.Clone(c.names)
	slices.Sort(out)
	return out
}

func runtimeItem(name, ver string) model.Item {
	return model.Item{
		ID:   model.NewItemID(model.KindRuntime, model.RuntimeEcosystem, name, ver, "/fake/"+name+"/"+ver),
		Kind: model.KindRuntime, Name: name, Version: ver, Ecosystem: model.RuntimeEcosystem,
		Location: "/fake/" + name + "/" + ver, Manager: "fake", Confidence: model.Confirmed,
	}
}

// fakeReaders keeps every reader away from the real machine. Sibling readers
// return canned data (as the in-progress siblings' stubs would, plus a few
// runtimes); our own readers run for real on the fake home and fake system root.
func fakeReaders(c *calls) readers {
	return readers{
		host: func(env invenv.Env) model.HostInfo { c.hit("host"); return model.HostInfo{OS: "linux"} },
		osItem: func(env invenv.Env, h model.HostInfo) model.Item {
			return model.Item{} // stub-like: empty item must be dropped
		},
		runtimes: func(ctx context.Context, env invenv.Env) invenv.Result {
			c.hit("runtimes")
			return invenv.Result{Items: []model.Item{
				runtimeItem("node", "20.19.1"), runtimeItem("node", "22.3.0"),
				runtimeItem("php", "8.3.12"), runtimeItem("go", "1.27.3"),
			}}
		},
		globals: func(ctx context.Context, env invenv.Env, rt []model.Item) invenv.Result {
			c.hit("globals")
			if len(rt) == 0 {
				return invenv.Result{Warnings: []string{"globals got no runtimes"}}
			}
			return invenv.Result{}
		},
		iocSweep: func(env invenv.Env) invenv.Result { c.hit("iocSweep"); return ioc.Sweep(env) },
		brew: func(ctx context.Context, env invenv.Env) invenv.Result {
			c.hit("brew")
			return invenv.Result{Items: []model.Item{{ID: "it_brew_php", Kind: model.KindBrewFormula, Name: "php", Version: "8.3.12", Confidence: model.Confirmed}}}
		},
		brewVulns: func(ctx context.Context, env invenv.Env, items []model.Item) ([]model.DelegatedAdvisory, []string) {
			c.hit("brewVulns")
			return []model.DelegatedAdvisory{{ItemID: items[0].ID, Tool: "brew vulns", Advisory: model.Advisory{ID: "CVE-2026-109618"}}}, nil
		},
		projects: func(ctx context.Context, env invenv.Env, o projects.Options) projects.Result {
			c.hit("projects")
			return projects.Discover(ctx, env, o)
		},
		localImages: func(ctx context.Context, env invenv.Env) invenv.Result { c.hit("localImages"); return invenv.Result{} },
		extensions:  func(ctx context.Context, env invenv.Env) invenv.Result { c.hit("extensions"); return invenv.Result{} },
		osPackages: func(ctx context.Context, env invenv.Env, h model.HostInfo) invenv.Result {
			c.hit("osPackages")
			return invenv.Result{}
		},
		trust: func(ctx context.Context, env invenv.Env) invenv.Result { c.hit("trust"); return invenv.Result{} },
		posture: func(ctx context.Context, env invenv.Env, inv *model.Inventory) invenv.Result {
			c.hit("posture")
			if len(inv.Projects) == 0 || len(inv.Items) == 0 {
				return invenv.Result{Warnings: []string{"posture ran before projects and items were ready"}}
			}
			return invenv.Result{Observations: []model.Observation{{Kind: model.ObsPosture, Code: "test-posture", Subject: "npm", Impact: model.ImpactLow}}}
		},
		listening: func(ctx context.Context, env invenv.Env) ([]model.ListeningPort, []string) {
			c.hit("listening")
			return []model.ListeningPort{{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Public: true}}, nil
		},
	}
}

func testEnv(home string) invenv.Env {
	return invenv.Env{Home: home, GOOS: "linux", Root: filepath.Join(home, "sysroot"),
		Now: func() time.Time { return time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC) }}
}

func fullPlan(cats []string, roots []string) plan {
	set, _ := selectCategories(cats)
	return plan{cats: set, roots: roots, full: true}
}

func TestRunFull(t *testing.T) {
	home, root := fixture(t)
	var c calls
	inv, err := run(context.Background(), Options{Home: home}, testEnv(home), fakeReaders(&c), fullPlan(nil, []string{root}))
	if err != nil {
		t.Fatal(err)
	}
	if inv.Schema != model.InventorySchema || inv.ID == "" || !slices.Equal(inv.Categories, model.AllCategories) || inv.Host.OS != "linux" {
		t.Errorf("header = %+v", inv)
	}
	if len(inv.Projects) != 3 {
		t.Fatalf("projects = %+v", inv.Projects)
	}
	for _, w := range inv.Warnings {
		if strings.Contains(w, "posture ran before") || strings.Contains(w, "globals got no runtimes") {
			t.Error(w)
		}
	}
	for _, it := range inv.Items {
		if it.Name == "" || it.ID == "" {
			t.Errorf("empty item kept: %+v", it)
		}
	}
	if len(inv.Delegated) != 1 || len(inv.Listening) != 1 || len(inv.Observations) != 1 {
		t.Errorf("delegated %v listening %v observations %v", inv.Delegated, inv.Listening, inv.Observations)
	}

	projectID := map[string]string{}
	for _, p := range inv.Projects {
		projectID[p.Name] = p.ID
	}
	linked := map[string][]string{}
	for _, it := range inv.Items {
		if it.Kind == model.KindRuntime {
			for _, pid := range it.Projects {
				for name, id := range projectID {
					if id == pid {
						linked[it.Name+" "+it.Version] = append(linked[it.Name+" "+it.Version], name)
					}
				}
			}
		}
	}
	for k := range linked {
		slices.Sort(linked[k])
	}
	want := map[string][]string{
		"node 20.19.1": {"shop", "web"}, // shop: .nvmrc 20; web: engines >=18
		"node 22.3.0":  {"web"},
		"php 8.3.12":   {"shop"}, // Dockerfile php:8.3 and composer ^8.1
		"go 1.27.3":    {"svc"},  // go.mod go 1.22 is a minimum
	}
	for k, v := range want {
		if !slices.Equal(linked[k], v) {
			t.Errorf("%s linked to %v, want %v", k, linked[k], v)
		}
	}

	sorted := slices.IsSortedFunc(inv.Items, func(a, b model.Item) int {
		return strings.Compare(string(a.Kind)+a.Name+a.Version, string(b.Kind)+b.Name+b.Version)
	})
	if !sorted {
		t.Error("items are not sorted by kind, name, version")
	}
}

func TestRunHonoursCategories(t *testing.T) {
	tests := []struct {
		cats      []string
		wantCalls []string
	}{
		{[]string{model.CatRuntimes}, []string{"host", "listening", "runtimes"}},
		{[]string{model.CatGlobal}, []string{"globals", "host", "iocSweep", "listening", "runtimes"}},
		{[]string{model.CatBrew}, []string{"brew", "brewVulns", "host", "listening"}},
		{[]string{model.CatContainers}, []string{"host", "listening", "localImages", "projects"}},
		{[]string{model.CatProjects, model.CatPosture}, []string{"host", "iocSweep", "listening", "posture", "projects"}},
		{[]string{model.CatExtensions, model.CatOS, model.CatTrust}, []string{"extensions", "host", "listening", "osPackages", "trust"}},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.cats, ","), func(t *testing.T) {
			home, root := fixture(t)
			var c calls
			inv, err := run(context.Background(), Options{Home: home}, testEnv(home), fakeReaders(&c), fullPlan(tc.cats, []string{root}))
			if err != nil {
				t.Fatal(err)
			}
			if got := c.list(); !slices.Equal(got, tc.wantCalls) {
				t.Errorf("readers called %v, want %v", got, tc.wantCalls)
			}
			if !slices.Equal(inv.Categories, tc.cats) {
				t.Errorf("categories = %v", inv.Categories)
			}
			if !slices.Contains(tc.cats, model.CatRuntimes) {
				for _, it := range inv.Items {
					if it.Kind == model.KindRuntime {
						t.Errorf("runtime item present without the runtimes category: %+v", it)
					}
				}
			}
			if slices.Equal(tc.cats, []string{model.CatContainers}) {
				for _, it := range inv.Items {
					if it.Kind == model.KindPackage {
						t.Errorf("package extracted without the projects category: %+v", it)
					}
				}
			}
		})
	}
}

func TestSelectCategoriesUnknown(t *testing.T) {
	cats, warns := selectCategories([]string{"runtimes", "bogus"})
	if !cats[model.CatRuntimes] || cats["bogus"] || len(warns) != 1 {
		t.Errorf("cats %v warns %v", cats, warns)
	}
}

func TestRunCancelled(t *testing.T) {
	home, root := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var c calls
	if _, err := run(ctx, Options{Home: home}, testEnv(home), fakeReaders(&c), fullPlan(nil, []string{root})); err == nil {
		t.Error("expected a cancellation error")
	}
}

func TestScanTargets(t *testing.T) {
	home, root := fixture(t)
	tests := []struct {
		name         string
		paths        []string
		wantCalls    []string
		wantProjects []string
	}{
		{"one project", []string{filepath.Join(root, "web")}, []string{"host", "projects"}, []string{"web"}},
		{"no paths", nil, []string{"brew", "globals", "host", "osPackages", "runtimes"}, nil},
		{"runtime dir", []string{filepath.Join(home, ".nvm/versions/node/v20.19.1")}, []string{"brew", "globals", "host", "osPackages", "runtimes"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var c calls
			inv, err := run(context.Background(), Options{Home: home}, testEnv(home), fakeReaders(&c), targetPlan(home, tc.paths))
			if err != nil {
				t.Fatal(err)
			}
			if got := c.list(); !slices.Equal(got, tc.wantCalls) {
				t.Errorf("readers called %v, want %v", got, tc.wantCalls)
			}
			var names []string
			for _, p := range inv.Projects {
				names = append(names, p.Name)
			}
			if !slices.Equal(names, tc.wantProjects) {
				t.Errorf("projects = %v, want %v", names, tc.wantProjects)
			}
			if tc.name == "one project" {
				found := false
				for _, it := range inv.Items {
					found = found || (it.Name == "axios" && it.Version == "1.14.1" && it.Location == filepath.Join(root, "web", "package-lock.json"))
				}
				if !found {
					t.Errorf("axios not re-inventoried: %+v", inv.Items)
				}
			}
		})
	}
}

func TestDefaultRoots(t *testing.T) {
	home := t.TempDir()
	writeTree(t, home, map[string]string{
		"code/a/package.json":           "{}",
		"Projects/readme.txt":           "",
		"hobby/.git/HEAD":               "ref: refs/heads/main\n",
		"stuff/game/Cargo.toml":         "",
		"stuff/notes/todo.txt":          "",
		"Documents/secret/package.json": "{}", // TCC-protected on macOS: never a default root
		".config/tool/package.json":     "{}", // dot-dir
		"Library/x/package.json":        "{}",
		"code/nested/go.mod":            "", // inside ~/code already
	})
	got := defaultRoots(home)
	var rel []string
	for _, r := range got {
		r, _ = filepath.Rel(home, r)
		rel = append(rel, filepath.ToSlash(r))
	}
	want := []string{"Projects", "code", "hobby", "stuff/game"}
	if runtime.GOOS != "darwin" {
		// Documents is only privacy-protected (TCC) on macOS.
		want = []string{"Documents/secret", "Projects", "code", "hobby", "stuff/game"}
	}
	if !slices.Equal(rel, want) {
		t.Errorf("roots = %v, want %v", rel, want)
	}
}

// On a case-insensitive disk "work" also finds the folder "Work": the root
// must carry the on-disk name, so reports and exclusions see ~/Work.
func TestDefaultRootsUseOnDiskName(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "Work"), 0o755); err != nil {
		t.Fatal(err)
	}
	roots := DefaultRoots(home)
	if len(roots) != 1 || roots[0] != filepath.Join(home, "Work") {
		t.Fatalf("roots = %v, want only %s", roots, filepath.Join(home, "Work"))
	}
}
