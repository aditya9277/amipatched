package plan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/update/managers"
)

// This file answers "which manager owns this item, and where?" from the
// inventory and the project's files. Reads go through fsafe (denylist, size
// caps); nothing here executes anything.

// normalizeManager maps the names inventory readers might use to the names
// of our template tables.
func normalizeManager(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	switch m {
	case "homebrew":
		return "brew"
	case "bundle":
		return "bundler"
	case "gomod", "golang", "go-modules":
		return "go"
	case "yarn-berry", "yarn-classic", "yarn1", "yarn2", "berry":
		return "yarn"
	case "uv-tool", "uvtool", "uv tool":
		return "uv"
	case "cargo-install":
		return "cargo"
	case "npm-global":
		return "npm"
	case "rubygems", "gems":
		return "gem"
	case "apt-get", "dpkg", "debian":
		return "apt"
	case "rpm", "yum", "dnf5":
		return "dnf"
	case "alpine":
		return "apk"
	case "pip3", "requirements", "requirements.txt":
		return "pip"
	}
	return m
}

// lockfileManagers maps a lockfile or manifest name to its project manager.
var lockfileManagers = map[string]string{
	"package-lock.json":   "npm",
	"npm-shrinkwrap.json": "npm",
	"pnpm-lock.yaml":      "pnpm",
	"yarn.lock":           "yarn",
	"bun.lock":            "bun",
	"bun.lockb":           "bun",
	"uv.lock":             "uv",
	"poetry.lock":         "poetry",
	"Pipfile.lock":        "pipenv",
	"Pipfile":             "pipenv",
	"requirements.txt":    "pip",
	"composer.lock":       "composer",
	"composer.json":       "composer",
	"go.mod":              "go",
	"go.sum":              "go",
	"Cargo.lock":          "cargo",
	"Cargo.toml":          "cargo",
	"Gemfile.lock":        "bundler",
	"Gemfile":             "bundler",
}

// ecosystemManagers lists the project managers for each package ecosystem, in
// the order we look for their lockfiles.
var ecosystemManagers = map[string][]string{
	"npm":       {"pnpm", "bun", "yarn", "npm"},
	"PyPI":      {"uv", "poetry", "pipenv", "pip"},
	"Packagist": {"composer"},
	"Go":        {"go"},
	"crates.io": {"cargo"},
	"RubyGems":  {"bundler"},
}

// lockfileFor is the file whose presence identifies each manager.
var lockfileFor = map[string][]string{
	"pnpm": {"pnpm-lock.yaml"}, "bun": {"bun.lock", "bun.lockb"}, "yarn": {"yarn.lock"}, "npm": {"package-lock.json", "npm-shrinkwrap.json"},
	"uv": {"uv.lock"}, "poetry": {"poetry.lock"}, "pipenv": {"Pipfile.lock", "Pipfile"},
}

// projectManager picks the manager for a package item in a project dir.
// dir may be "" (then only the item's own data is used).
func projectManager(it *model.Item, dir string) string {
	cands := ecosystemManagers[it.Ecosystem]
	if len(cands) == 0 {
		return ""
	}
	// 1. The lockfile the item was read from is the strongest evidence.
	if m := lockfileManagers[filepath.Base(it.Location)]; m != "" && contains(cands, m) {
		return m
	}
	// 2. The inventory's own manager name.
	if m := normalizeManager(it.Manager); contains(cands, m) && dir == "" {
		return m
	}
	// 3. Lockfiles in the project directory.
	if dir != "" {
		for _, m := range cands {
			for _, f := range lockfileFor[m] {
				if exists(filepath.Join(dir, f)) {
					return m
				}
			}
		}
		if m := normalizeManager(it.Manager); contains(cands, m) {
			return m
		}
	}
	// 4. Ecosystem default: npm projects can always use npm; for Python we
	// can't tell uv/poetry from a bare requirements.txt, so it's "pip" (manual).
	return cands[len(cands)-1]
}

// projectDirs returns the directories of the projects that contain an item.
func projectDirs(inv *model.Inventory, f model.Finding, it *model.Item) []string {
	var dirs []string
	add := func(d string) {
		if d != "" && filepath.IsAbs(d) && !contains(dirs, d) {
			dirs = append(dirs, filepath.Clean(d))
		}
	}
	if inv != nil {
		for _, id := range it.Projects {
			if p := inv.ProjectByID(id); p != nil {
				add(p.Path)
			}
		}
	}
	if len(dirs) == 0 {
		for _, p := range f.Projects {
			add(p.Path)
		}
	}
	if len(dirs) == 0 && lockfileManagers[filepath.Base(it.Location)] != "" {
		add(filepath.Dir(it.Location))
	}
	return dirs
}

func projectName(inv *model.Inventory, dir string) string {
	if inv != nil {
		for _, p := range inv.Projects {
			if p.Path == dir && p.Name != "" {
				return p.Name
			}
		}
	}
	return filepath.Base(dir)
}

// systemManager maps an OS package item to apt/dnf/apk.
func systemManager(it *model.Item) string {
	if m := normalizeManager(it.Manager); managers.System[m] != nil {
		return m
	}
	base, _, _ := strings.Cut(it.Ecosystem, ":")
	switch base {
	case "Debian", "Ubuntu":
		return "apt"
	case "Alpine":
		return "apk"
	case "Red Hat", "Rocky Linux", "AlmaLinux", "Fedora", "Amazon Linux", "Oracle Linux":
		return "dnf"
	}
	return ""
}

// osNameEcosystem is the ecosystem used to validate an OS package name.
func osNameEcosystem(it *model.Item, manager string) string {
	if it.Ecosystem != "" {
		return it.Ecosystem
	}
	switch manager {
	case "apt":
		return "Debian"
	case "apk":
		return "Alpine"
	}
	return "Red Hat"
}

// brewFormula returns the Homebrew formula behind an item: an explicit
// Meta entry, else the Cellar directory name, else the item name.
func brewFormula(it *model.Item) string {
	for _, k := range []string{"formula", "brew_formula"} {
		if v := it.Meta[k]; v != "" {
			return v
		}
	}
	parts := strings.Split(filepath.ToSlash(it.Location), "/")
	for i, p := range parts {
		if p == "Cellar" && i+1 < len(parts) && parts[i+1] != "" {
			return parts[i+1]
		}
	}
	return it.Name
}

// runtimeBinDirs returns bin directories of the PATH-default install of a
// runtime, searched before PATH when resolving its package manager. This
// finds the real npm instead of a mise/volta shim.
func runtimeBinDirs(inv *model.Inventory, runtime string) []string {
	if inv == nil {
		return nil
	}
	var out []string
	for _, it := range inv.Items {
		if it.Kind != model.KindRuntime || it.Name != runtime || !it.OnPath || !filepath.IsAbs(it.Location) {
			continue
		}
		st, err := os.Stat(it.Location)
		switch {
		case err != nil:
		case st.IsDir():
			out = append(out, filepath.Join(it.Location, "bin"))
		default:
			out = append(out, filepath.Dir(it.Location))
		}
	}
	return out
}

// isYarnBerry reports whether yarn.lock is a Yarn 2+ lockfile.
func isYarnBerry(home, dir string) bool {
	b, err := fsafe.ReadFile(home, filepath.Join(dir, "yarn.lock"), 64<<20)
	if err != nil {
		return false
	}
	if len(b) > 4096 {
		b = b[:4096]
	}
	return bytes.Contains(b, []byte("__metadata:"))
}

// yarnRunsProjectCode reports whether .yarnrc.yml makes yarn run code from
// the repo: a checked-in Yarn release (yarnPath) or plugins.
func yarnRunsProjectCode(home, dir string) bool {
	b, err := fsafe.ReadFile(home, filepath.Join(dir, ".yarnrc.yml"), 1<<20)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "yarnPath:") || strings.HasPrefix(t, "plugins:") {
			return true
		}
	}
	return false
}

// npmHasInstallScript reports whether package-lock.json marks the package as
// having an install script (npm records "hasInstallScript": true).
func npmHasInstallScript(home, dir, name string) bool {
	b, err := fsafe.ReadFile(home, filepath.Join(dir, "package-lock.json"), 64<<20)
	if err != nil {
		return false
	}
	var lock struct {
		Packages map[string]struct {
			HasInstallScript bool `json:"hasInstallScript"`
		} `json:"packages"`
	}
	if json.Unmarshal(b, &lock) != nil {
		return false
	}
	for path, p := range lock.Packages {
		if p.HasInstallScript && (path == "node_modules/"+name || strings.HasSuffix(path, "/node_modules/"+name)) {
			return true
		}
	}
	return false
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
