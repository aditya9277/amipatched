package projects

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	sa "github.com/aditya9277/amipatched/internal/inventory/scalibradapter"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/store"
)

// chooseExtractFiles picks, per ecosystem, the lockfiles SCALIBR can read;
// manifests are used only for ecosystems without a readable lockfile
// (a requirements.txt-only Python project, a pom.xml, a .csproj). go.mod is
// always used for Go.
func chooseExtractFiles(files []found) []sa.File {
	hasLock := map[string]bool{}
	for _, f := range files {
		if r, _ := classify(filepath.Base(f.path)); r.lockfile && r.extractor != "" {
			hasLock[r.ecosystem] = true
		}
	}
	var out []sa.File
	for _, f := range files {
		r, _ := classify(filepath.Base(f.path))
		if r.lockfile || !hasLock[r.ecosystem] {
			out = append(out, sa.File{Path: f.path, Extractor: r.extractor})
		}
	}
	return out
}

// packageItems extracts the project's dependencies with SCALIBR.
func packageItems(ctx context.Context, env invenv.Env, info *projectInfo) invenv.Result {
	var res invenv.Result
	files := chooseExtractFiles(info.extract)
	if len(files) == 0 {
		return res
	}
	p := &info.project
	pkgs, warns, err := sa.Run(ctx, sa.Request{Home: env.Home, Root: p.Path, Files: files})
	for _, w := range warns {
		res.Warnf("project %s: %s", p.Name, w)
	}
	if err != nil {
		res.Warnf("project %s: could not read dependencies: %v", p.Name, err)
		return res
	}
	seen := map[string]bool{}
	for _, pkg := range pkgs {
		if !keepPackage(pkg, info.localNames) {
			continue
		}
		key := pkg.Ecosystem + "\x00" + pkg.Name + "\x00" + pkg.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		res.Items = append(res.Items, packageItem(pkg, p.ID, info.direct))
	}
	return res
}

// keepPackage drops entries we can't match by version: missing versions,
// git/local sources (no OSV ecosystem), version ranges from manifests, the
// project itself and its workspace members, and Go's "stdlib" pseudo-module
// (go.mod's go line is a minimum, not the toolchain in use; the installed Go
// runtime item covers the standard library).
func keepPackage(pkg sa.Package, localNames map[string]bool) bool {
	switch {
	case pkg.Version == "" || pkg.Ecosystem == "" || pkg.Ecosystem == "GIT":
		return false
	case isLocalName(pkg.Ecosystem, pkg.Name, localNames):
		return false
	case pkg.Meta["npm_source"] == npmSourceLocal:
		return false // a folder on this disk (file:, link:): the user's own code
	case pkg.Extractor == sa.GoMod && pkg.Name == "stdlib":
		return false
	case pkg.Extractor == sa.Requirements:
		c := pkg.Meta["version_comparator"]
		return c == "==" || c == "==="
	case strings.Contains(pkg.Version, "${"):
		return false // unresolved Maven property
	}
	return true
}

// npm package sources as SCALIBR reports them.
const (
	npmSourceLocal = "LOCAL" // file: or link: dependency
	npmSourceOther = "OTHER" // private registry or git
)

// isLocalName reports whether name is the project's own package or one of
// its workspace members, compared the way the ecosystem compares names
// (PyPI: acme_tools and acme-tools are the same package).
func isLocalName(eco, name string, localNames map[string]bool) bool {
	if localNames[name] {
		return true
	}
	want := store.NormalizePackage(eco, name)
	for n := range localNames {
		if store.NormalizePackage(eco, n) == want {
			return true
		}
	}
	return false
}

func packageItem(pkg sa.Package, projectID string, direct directNames) model.Item {
	rule, _ := classify(filepath.Base(pkg.Location))
	conf := model.Likely
	if rule.confirmed {
		conf = model.Confirmed
	}
	item := model.Item{
		ID:         model.NewItemID(model.KindPackage, pkg.Ecosystem, pkg.Name, pkg.Version, pkg.Location),
		Kind:       model.KindPackage,
		Name:       pkg.Name,
		Version:    pkg.Version,
		Ecosystem:  pkg.Ecosystem,
		PURL:       pkg.PURL,
		Location:   pkg.Location,
		Manager:    rule.manager,
		Projects:   []string{projectID},
		Direct:     direct.has(pkg.Ecosystem, pkg.Name),
		Evidence:   []model.Evidence{{Path: pkg.Location, Note: fmt.Sprintf("listed in %s", filepath.Base(pkg.Location))}},
		Confidence: conf,
	}
	if !rule.lockfile {
		item.Meta = map[string]string{"from": "manifest"}
	}
	if pkg.Meta["npm_source"] == npmSourceOther {
		if item.Meta == nil {
			item.Meta = map[string]string{}
		}
		item.Meta[model.MetaPrivateSource] = "true"
	}
	return item
}
