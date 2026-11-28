package posture

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/version"
)

// toolVersion is one installed copy of a package manager.
type toolVersion struct {
	Version  string
	ItemID   string // empty for copies found outside the inventory (corepack cache)
	Evidence string // path that proved it
}

// toolVersions collects every installed version of a package manager: from
// inventory items (npm -g, Homebrew, runtimes) and from the corepack cache,
// where `corepack enable` keeps the versions projects ask for.
func toolVersions(env invenv.Env, inv *model.Inventory, name string) []toolVersion {
	var out []toolVersion
	for _, it := range inv.Items {
		if it.Name != name || it.Version == "" || !isToolItem(it) {
			continue
		}
		out = append(out, toolVersion{Version: it.Version, ItemID: it.ID, Evidence: itemEvidence(it)})
	}
	return append(out, corepackVersions(env, name)...)
}

// isToolItem reports item kinds that represent an installed tool.
func isToolItem(it model.Item) bool {
	switch it.Kind {
	case model.KindGlobalPackage, model.KindBrewFormula, model.KindRuntime, model.KindBinary:
		return true
	}
	return false
}

func itemEvidence(it model.Item) string {
	if len(it.Evidence) > 0 && it.Evidence[0].Path != "" {
		return it.Evidence[0].Path
	}
	return it.Location
}

// corepackDirs are where corepack caches package manager versions.
// Source: https://github.com/nodejs/corepack#environment-variables
// (COREPACK_HOME, default $XDG_CACHE_HOME/node/corepack or ~/.cache/node/corepack;
// %LOCALAPPDATA%\node\corepack on Windows). Newer corepack nests them under v1/.
func corepackDirs(env invenv.Env) []string {
	var roots []string
	if h := getenv("COREPACK_HOME"); h != "" {
		roots = append(roots, h)
	}
	if env.GOOS == "windows" {
		if l := getenv("LOCALAPPDATA"); l != "" {
			roots = append(roots, filepath.Join(l, "node", "corepack"))
		}
	} else {
		if x := getenv("XDG_CACHE_HOME"); x != "" {
			roots = append(roots, filepath.Join(x, "node", "corepack"))
		}
		roots = append(roots, filepath.Join(env.Home, ".cache", "node", "corepack"))
	}
	return roots
}

// corepackVersions lists <corepack>/[v1/]<name>/<version> directories.
func corepackVersions(env invenv.Env, name string) []toolVersion {
	var out []toolVersion
	seen := map[string]bool{}
	for _, root := range corepackDirs(env) {
		for _, dir := range []string{filepath.Join(root, "v1", name), filepath.Join(root, name)} {
			names, err := fsafe.ReadDirNames(env.Home, dir)
			if err != nil {
				continue
			}
			sort.Strings(names)
			for _, v := range names {
				p := filepath.Join(dir, v)
				if !looksLikeVersion(v) || seen[p] {
					continue
				}
				seen[p] = true
				out = append(out, toolVersion{Version: v, Evidence: p})
			}
		}
	}
	return out
}

// looksLikeVersion accepts "10.12.1" style names and rejects temp/lock files.
func looksLikeVersion(s string) bool {
	return s != "" && s[0] >= '0' && s[0] <= '9' && strings.Contains(s, ".")
}

// olderThan reports whether v < floor. Unparsable versions are never "older":
// we only make claims we can back up.
func olderThan(v, floor string) bool {
	c, err := version.Compare(model.RuntimeEcosystem, "semver", v, floor)
	return err == nil && c < 0
}

// selectOlder returns the copies older than floor (and at least min, if set).
func selectOlder(tvs []toolVersion, min, floor string) []toolVersion {
	var out []toolVersion
	for _, tv := range tvs {
		if min != "" && olderThan(tv.Version, min) {
			continue
		}
		if olderThan(tv.Version, floor) {
			out = append(out, tv)
		}
	}
	return out
}

// subjectFor builds "pnpm 10.12.0, 10.4.1" from a list of copies.
func subjectFor(name string, tvs []toolVersion) string {
	var vs []string
	seen := map[string]bool{}
	for _, tv := range tvs {
		if !seen[tv.Version] {
			seen[tv.Version] = true
			vs = append(vs, tv.Version)
		}
	}
	sort.Strings(vs)
	return name + " " + strings.Join(vs, ", ")
}

// itemIDs and evidence turn tool copies into observation fields.
func itemIDs(tvs []toolVersion) []string {
	var ids []string
	for _, tv := range tvs {
		if tv.ItemID != "" {
			ids = append(ids, tv.ItemID)
		}
	}
	return ids
}

func toolEvidence(name string, tvs []toolVersion) []model.Evidence {
	var ev []model.Evidence
	for _, tv := range tvs {
		ev = append(ev, model.Evidence{Path: tv.Evidence, Note: name + " " + tv.Version + " installed here"})
	}
	return ev
}
