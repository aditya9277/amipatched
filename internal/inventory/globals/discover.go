package globals

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// getenv reads environment variables. It is a variable so tests can supply a
// fake environment; the shared invenv.Env does not carry one (yet).
var getenv = os.Getenv

// maxEntriesPerDir caps how many names we look at in any one directory, so a
// pathological tree can't make a scan run forever.
const maxEntriesPerDir = 20000

// maxMetadataFile caps metadata reads (package.json, METADATA, installed.json).
const maxMetadataFile = 1 << 20

// collector accumulates results and remembers which directories were already
// scanned, so a directory reached through two paths is only reported once.
type collector struct {
	env      invenv.Env
	res      invenv.Result
	seenDirs map[string]bool
}

func discover(ctx context.Context, env invenv.Env, runtimes []model.Item) invenv.Result {
	c := &collector{env: env, seenDirs: map[string]bool{}}
	steps := []func(){
		func() { c.npmGlobals(runtimes) },
		c.pnpmGlobals,
		c.yarnGlobals,
		func() { c.pythonGlobals(runtimes) },
		c.cargoInstalls,
		func() { c.gems(runtimes) },
		c.composerGlobals,
		c.goBinaries,
	}
	for _, step := range steps {
		if ctx.Err() != nil {
			c.res.Warnf("global packages: scan cancelled, results are partial")
			break
		}
		step()
	}
	sortItems(c.res.Items)
	return c.res
}

// goos returns the operating system being inventoried.
func (c *collector) goos() string {
	if c.env.GOOS != "" {
		return c.env.GOOS
	}
	return runtime.GOOS
}

// home joins path elements under the user's home directory.
func (c *collector) home(elem ...string) string {
	return filepath.Join(append([]string{c.env.Home}, elem...)...)
}

// envDir returns an environment variable's value if it is an absolute path.
func envDir(key string) string {
	v := getenv(key)
	if v == "" || !filepath.IsAbs(v) {
		return ""
	}
	return filepath.Clean(v)
}

// appData returns %APPDATA% (or its default under home) on Windows.
func (c *collector) appData() string {
	if v := envDir("APPDATA"); v != "" {
		return v
	}
	return c.home("AppData", "Roaming")
}

// localAppData returns %LOCALAPPDATA% (or its default under home) on Windows.
func (c *collector) localAppData() string {
	if v := envDir("LOCALAPPDATA"); v != "" {
		return v
	}
	return c.home("AppData", "Local")
}

// xdgData returns $XDG_DATA_HOME or ~/.local/share.
func (c *collector) xdgData() string {
	if v := envDir("XDG_DATA_HOME"); v != "" {
		return v
	}
	return c.home(".local", "share")
}

// xdgConfig returns $XDG_CONFIG_HOME or ~/.config.
func (c *collector) xdgConfig() string {
	if v := envDir("XDG_CONFIG_HOME"); v != "" {
		return v
	}
	return c.home(".config")
}

// firstVisit reports whether dir has not been scanned yet, keyed by its
// resolved path (symlinks resolved lexically, nothing is executed).
func (c *collector) firstVisit(dir string) bool {
	key := filepath.Clean(dir)
	if resolved, err := fsafe.ResolveLink(key, 40); err == nil {
		key = resolved
	}
	if c.seenDirs[key] {
		return false
	}
	c.seenDirs[key] = true
	return true
}

// list returns a directory's entry names, sorted and capped. Missing or
// unreadable directories yield nothing: absence is normal, not an error.
func (c *collector) list(dir string) []string {
	names, err := fsafe.ReadDirNames(c.env.Home, dir)
	if err != nil {
		return nil
	}
	sort.Strings(names)
	if len(names) > maxEntriesPerDir {
		c.res.Warnf("global packages: %s has more than %d entries; only the first were checked", dir, maxEntriesPerDir)
		names = names[:maxEntriesPerDir]
	}
	return names
}

// isDir reports whether path is a real directory (not a symlink to one).
func isDir(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir()
}

// within reports whether path is base itself or lies inside it.
func within(base, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// pkgItem builds a global-package item with a stable ID.
func pkgItem(eco, name, ver, purl, location, manager, evidence, note string) model.Item {
	return model.Item{
		ID:         model.NewItemID(model.KindGlobalPackage, eco, name, ver, location),
		Kind:       model.KindGlobalPackage,
		Name:       name,
		Version:    ver,
		Ecosystem:  eco,
		PURL:       purl,
		Location:   location,
		Manager:    manager,
		Evidence:   []model.Evidence{{Path: evidence, Note: note}},
		Confidence: model.Confirmed,
		Meta:       map[string]string{},
	}
}

// purl builds a package URL (https://github.com/package-url/purl-spec).
// Each path segment is percent-encoded; "@" in a namespace must be "%40".
func purl(typ, namespace, name, ver string) string {
	esc := func(s string) string { return strings.ReplaceAll(url.PathEscape(s), "@", "%40") }
	p := "pkg:" + typ + "/"
	if namespace != "" {
		p += esc(namespace) + "/"
	}
	p += esc(name)
	if ver != "" {
		p += "@" + url.PathEscape(ver)
	}
	return p
}

// runtimeDir returns a runtime item's install directory.
func runtimeDir(it model.Item) string {
	if it.Location != "" {
		return it.Location
	}
	return it.Meta["install_dir"]
}

// runtimesNamed filters runtime items by canonical name.
func runtimesNamed(items []model.Item, name string) []model.Item {
	var out []model.Item
	for _, it := range items {
		if it.Kind == model.KindRuntime && it.Name == name && runtimeDir(it) != "" {
			out = append(out, it)
		}
	}
	return out
}

func sortItems(items []model.Item) {
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Location < b.Location
	})
}
