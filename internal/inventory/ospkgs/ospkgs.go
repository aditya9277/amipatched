// Package ospkgs inventories operating-system packages: dpkg, rpm, apk and
// pacman databases on Linux (SCALIBR extractors, reading files only), and
// installed programs from the registry on Windows. macOS has no system
// package database to read (Homebrew is its own category).
package ospkgs

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	sa "github.com/amipatched/amipatched/internal/inventory/scalibradapter"
	"github.com/amipatched/amipatched/internal/model"
)

// Discover returns Kind os-package items. host supplies the OSV ecosystem
// for distro packages (e.g. "Ubuntu:22.04:LTS"); when it is empty, the
// ecosystem SCALIBR derives from /etc/os-release is used.
func Discover(ctx context.Context, env invenv.Env, host model.HostInfo) invenv.Result {
	switch env.GOOS {
	case "linux":
		return linux(ctx, env, host)
	case "windows":
		return windows(ctx)
	}
	return invenv.Result{}
}

// databases are the package database locations each extractor understands
// (paths copied from the v0.5.3 extractors' FileRequired functions).
var databases = []struct {
	extractor string
	manager   string
	paths     []string // relative to the system root; "*" is globbed
}{
	{sa.DpkgStatus, "dpkg", []string{"var/lib/dpkg/status", "var/lib/dpkg/status.d/*"}},
	{sa.RPMDB, "rpm", []string{
		"usr/lib/sysimage/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/Packages", "usr/lib/sysimage/rpm/Packages.db",
		"var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "var/lib/rpm/Packages.db",
		"usr/share/rpm/rpmdb.sqlite", "usr/share/rpm/Packages", "usr/share/rpm/Packages.db",
	}},
	{sa.APKInstalled, "apk", []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"}},
	{sa.PacmanDesc, "pacman", []string{"var/lib/pacman/local/*/desc"}},
}

// databaseFiles returns the package database files present under root.
// The same file reached twice (e.g. /var/lib/rpm linked to
// /usr/lib/sysimage/rpm) is only listed once.
func databaseFiles(root string) ([]sa.File, map[string]string) {
	var files []sa.File
	managers := map[string]string{}
	var seen []os.FileInfo
	for _, db := range databases {
		for _, pat := range db.paths {
			matches, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(pat)))
			sort.Strings(matches)
			for _, m := range matches {
				st, err := os.Stat(m)
				if err != nil || !st.Mode().IsRegular() || strings.HasSuffix(m, ".md5sums") || sameAsAny(st, seen) {
					continue
				}
				seen = append(seen, st)
				files = append(files, sa.File{Path: m, Extractor: db.extractor})
				managers[db.extractor] = db.manager
			}
		}
	}
	return files, managers
}

func sameAsAny(st os.FileInfo, seen []os.FileInfo) bool {
	for _, s := range seen {
		if os.SameFile(st, s) {
			return true
		}
	}
	return false
}

func linux(ctx context.Context, env invenv.Env, host model.HostInfo) invenv.Result {
	var res invenv.Result
	root := env.Sys("/")
	files, managers := databaseFiles(root)
	if len(files) == 0 {
		return res
	}
	// SystemRoot: these root-owned paths commonly contain links (etc/os-release).
	pkgs, warns, err := sa.Run(ctx, sa.Request{Home: env.Home, Root: filepath.Clean(root), Files: files, SystemRoot: true, MaxFileSize: 512 << 20})
	res.Warnings = append(res.Warnings, warns...)
	if err != nil {
		res.Warnf("could not read OS packages: %v", err)
		return res
	}
	for _, p := range pkgs {
		if p.Name == "" || p.Version == "" {
			continue
		}
		res.Items = append(res.Items, osItem(p, managers[p.Extractor], host.OSVEcosystem))
	}
	return res
}

func osItem(p sa.Package, manager, hostEcosystem string) model.Item {
	eco := hostEcosystem
	if eco == "" {
		eco = p.Ecosystem
	}
	meta := p.Meta
	if meta == nil {
		meta = map[string]string{}
	}
	// A Debian binary package without a Source: field is its own source
	// package (deb-control(5)); OSV distro records are keyed by source.
	if manager == "dpkg" || manager == "apk" {
		if meta["source_name"] == "" {
			meta["source_name"] = p.Name
		}
		if meta["source_version"] == "" {
			meta["source_version"] = p.Version
		}
	}
	delete(meta, "status")
	return model.Item{
		ID:         model.NewItemID(model.KindOSPackage, eco, p.Name, p.Version, p.Location),
		Kind:       model.KindOSPackage,
		Name:       p.Name,
		Version:    p.Version,
		Ecosystem:  eco,
		PURL:       p.PURL,
		Location:   p.Location,
		Manager:    manager,
		Evidence:   []model.Evidence{{Path: p.Location, Note: "listed in the " + manager + " package database"}},
		Confidence: model.Confirmed,
		Meta:       meta,
	}
}
