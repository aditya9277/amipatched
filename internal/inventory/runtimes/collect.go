package runtimes

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// maxVersionDirs caps how many entries one manager directory may contribute,
// so a corrupted or hostile tree can't make a scan run forever.
const maxVersionDirs = 500

// collector accumulates installs from every reader and drops duplicates: the
// same install is often reachable through several paths (Homebrew opt/
// links, mise alias links, /usr/local links into the Cellar).
type collector struct {
	env      invenv.Env
	installs []*install
	seen     map[string]bool
	warnings []string
}

func newCollector(env invenv.Env) *collector {
	return &collector{env: env, seen: map[string]bool{}}
}

// add records an install unless an identical one is already known.
func (c *collector) add(in install) *install {
	key := strings.Join([]string{in.name, in.version, in.meta["dotnet_kind"], realPath(in.dir)}, "\x00")
	if c.seen[key] {
		return c.find(func(x *install) bool {
			return x.name == in.name && x.version == in.version && realPath(x.dir) == realPath(in.dir)
		})
	}
	c.seen[key] = true
	p := &in
	c.installs = append(c.installs, p)
	return p
}

// find returns the first install matching fn, or nil.
func (c *collector) find(fn func(*install) bool) *install {
	for _, in := range c.installs {
		if fn(in) {
			return in
		}
	}
	return nil
}

func (c *collector) warnf(format string, args ...any) {
	r := invenv.Result{}
	r.Warnf(format, args...)
	c.warnings = append(c.warnings, r.Warnings...)
}

// inspect reads the version of the install at dir: from metadata files when
// possible (confirmed), otherwise from the manager's directory name (likely).
// dirVersion is the version implied by the directory name, or "".
func (c *collector) inspect(name, dir, manager, dirVersion string) (install, bool) {
	in := install{name: name, dir: dir, manager: manager}
	if f, ok := readMetadata(c.env, name, dir); ok {
		in.version, in.evidence, in.note, in.confidence = f.version, f.evidence, f.note, model.Confirmed
		for k, v := range f.meta {
			in.setMeta(k, v)
		}
		return in, true
	}
	if dirVersion == "" {
		return install{}, false
	}
	in.version, in.evidence, in.confidence = dirVersion, dir, model.Likely
	in.note = "version from the " + manager + " install directory name"
	return in, true
}

// versionDirs lists the real (non-symlink, non-hidden) subdirectories of
// parent. Managers keep alias links next to real installs (mise "20 ->
// 20.11.0", "latest", "lts"); skipping links avoids double counting.
func versionDirs(env invenv.Env, parent string) []string {
	names, err := fsafe.ReadDirNames(env.Home, parent)
	if err != nil {
		return nil
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		if strings.HasPrefix(n, ".") || len(out) >= maxVersionDirs {
			continue
		}
		if isRealDir(filepath.Join(parent, n)) {
			out = append(out, n)
		}
	}
	return out
}

// items converts the collected installs to inventory items, sorted by name,
// then version, then location for stable output.
func (c *collector) items() []model.Item {
	out := make([]model.Item, 0, len(c.installs))
	for _, in := range c.installs {
		it := in.item()
		it.OnPath = in.onPath
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Location < b.Location
	})
	return out
}
