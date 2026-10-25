package globals

import (
	"bufio"
	"bytes"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/model"
)

// nodeModulesDir is one global node_modules directory to read.
type nodeModulesDir struct {
	path      string // the node_modules directory
	base      string // symlinked packages must resolve inside this directory
	manager   string // npm, pnpm, yarn
	runtimeID string // node runtime item that owns this directory, if any
}

// npmGlobals reads `npm install -g` packages: under every node install, the
// shared Homebrew/system prefixes, ~/.npm-global and a custom npm prefix.
func (c *collector) npmGlobals(runtimes []model.Item) {
	var dirs []nodeModulesDir
	for _, rt := range runtimesNamed(runtimes, model.RuntimeNode) {
		loc := runtimeDir(rt)
		// Unix installs keep globals in lib/node_modules; Windows installs in node_modules.
		for _, nm := range []string{filepath.Join(loc, "lib", "node_modules"), filepath.Join(loc, "node_modules")} {
			dirs = append(dirs, nodeModulesDir{path: nm, base: nm, manager: "npm", runtimeID: rt.ID})
		}
	}
	shared := []string{
		c.env.Sys("/opt/homebrew/lib/node_modules"),
		c.env.Sys("/usr/local/lib/node_modules"),
		c.env.Sys("/usr/lib/node_modules"),
		c.home(".npm-global", "lib", "node_modules"),
	}
	if c.goos() == "windows" {
		shared = append(shared, filepath.Join(c.appData(), "npm", "node_modules"))
	}
	if prefix := c.npmPrefix(); prefix != "" {
		shared = append(shared, filepath.Join(prefix, "lib", "node_modules"), filepath.Join(prefix, "node_modules"))
	}
	for _, nm := range shared {
		dirs = append(dirs, nodeModulesDir{path: nm, base: nm, manager: "npm"})
	}
	for _, d := range dirs {
		c.readNodeModules(d)
	}
}

// npmPrefix returns the `prefix` setting from ~/.npmrc. The file can hold
// registry tokens, so only the prefix line is looked at and nothing else is
// kept or logged.
func (c *collector) npmPrefix() string {
	data, err := fsafe.ReadFile(c.env.Home, c.home(".npmrc"), maxMetadataFile)
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.TrimSpace(key) != "prefix" {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if rest, ok := strings.CutPrefix(value, "~/"); ok {
			value = c.home(rest)
		}
		if filepath.IsAbs(value) {
			return filepath.Clean(value)
		}
	}
	return ""
}

// pnpmGlobals reads `pnpm add -g` packages from pnpm's global directories
// (<global-dir>/<layout-version>/node_modules).
func (c *collector) pnpmGlobals() {
	var roots []string
	switch c.goos() {
	case "darwin":
		roots = append(roots, c.home("Library", "pnpm", "global"))
	case "windows":
		roots = append(roots, filepath.Join(c.localAppData(), "pnpm", "global"))
	default:
		roots = append(roots, filepath.Join(c.xdgData(), "pnpm", "global"))
	}
	if ph := envDir("PNPM_HOME"); ph != "" {
		roots = append(roots, filepath.Join(ph, "global"))
	}
	for _, root := range roots {
		for _, layout := range c.list(root) {
			nm := filepath.Join(root, layout, "node_modules")
			// Entries are symlinks into node_modules/.pnpm, so they must stay under root.
			c.readNodeModules(nodeModulesDir{path: nm, base: root, manager: "pnpm"})
		}
	}
}

// yarnGlobals reads `yarn global add` packages (Yarn classic). Only the
// packages listed in the global package.json are reported, not their deps.
func (c *collector) yarnGlobals() {
	dirs := []string{filepath.Join(c.xdgConfig(), "yarn", "global")}
	if c.goos() == "windows" {
		dirs = append(dirs, filepath.Join(c.localAppData(), "Yarn", "Data", "global"))
	}
	for _, dir := range dirs {
		if !c.firstVisit(dir) {
			continue
		}
		manifest := filepath.Join(dir, "package.json")
		data, err := fsafe.ReadFile(c.env.Home, manifest, maxMetadataFile)
		if err != nil {
			continue
		}
		var pj struct {
			Dependencies map[string]string `json:"dependencies"`
		}
		if err := json.Unmarshal(data, &pj); err != nil {
			c.res.Warnf("yarn: could not parse %s", manifest)
			continue
		}
		nm := filepath.Join(dir, "node_modules")
		for _, name := range sortedKeys(pj.Dependencies) {
			c.readNodePackage(nodeModulesDir{path: nm, base: dir, manager: "yarn"}, name)
		}
	}
}

// readNodeModules reports every top-level package in a node_modules
// directory, including scoped ones (@scope/name). Dependencies nested inside
// each package are not listed.
func (c *collector) readNodeModules(d nodeModulesDir) {
	if !c.firstVisit(d.path) {
		return
	}
	for _, name := range c.list(d.path) {
		if strings.HasPrefix(name, ".") {
			continue // .bin, .pnpm, .modules.yaml, .package-lock.json
		}
		if strings.HasPrefix(name, "@") {
			for _, scoped := range c.list(filepath.Join(d.path, name)) {
				if !strings.HasPrefix(scoped, ".") {
					c.readNodePackage(d, name+"/"+scoped)
				}
			}
			continue
		}
		c.readNodePackage(d, name)
	}
}

// readNodePackage reads one package's package.json (name and version only).
// A symlinked package (pnpm store link, `npm link`) is read only if it
// resolves inside d.base, so links never lead the scan elsewhere.
func (c *collector) readNodePackage(d nodeModulesDir, name string) {
	pkgDir := filepath.Join(d.path, filepath.FromSlash(name))
	resolved, err := fsafe.ResolveLink(pkgDir, 40)
	if err != nil || !within(d.base, resolved) {
		return
	}
	manifest := filepath.Join(resolved, "package.json")
	data, err := fsafe.ReadFile(c.env.Home, manifest, maxMetadataFile)
	if err != nil {
		return
	}
	var pj struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &pj); err != nil {
		c.res.Warnf("%s: could not parse %s", d.manager, manifest)
		return
	}
	if pj.Name == "" {
		pj.Name = name
	}
	if pj.Version == "" {
		return
	}
	it := pkgItem("npm", pj.Name, pj.Version, npmPURL(pj.Name, pj.Version), pkgDir, d.manager, manifest, d.manager+" global package.json")
	it.Direct = true
	if d.runtimeID != "" {
		it.Meta["runtime_item"] = d.runtimeID
	}
	c.res.Items = append(c.res.Items, it)
}

// npmPURL builds pkg:npm/name@ver or pkg:npm/%40scope/name@ver.
func npmPURL(name, ver string) string {
	if scope, rest, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") {
		return purl("npm", scope, rest, ver)
	}
	return purl("npm", "", name, ver)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
