package projects

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/inventory/ioc"
	sa "github.com/amipatched/amipatched/internal/inventory/scalibradapter"
	"github.com/amipatched/amipatched/internal/model"
)

// sitePackagesDirs returns the site-packages directories of a virtualenv:
// lib/pythonX.Y/site-packages on Unix, Lib/site-packages on Windows
// (https://docs.python.org/3/library/venv.html). lib64 is usually a symlink
// to lib and is skipped by the real-directory check.
func sitePackagesDirs(venv string) []string {
	var out []string
	for _, pat := range []string{"lib/python*/site-packages", "lib64/python*/site-packages", "Lib/site-packages"} {
		matches, _ := filepath.Glob(filepath.Join(venv, filepath.FromSlash(pat)))
		for _, m := range matches {
			if isDir(m) {
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

// distMetadataFiles lists the metadata file of every installed distribution:
// <name>.dist-info/METADATA (PEP 376/566) and <name>.egg-info (a file, or a
// directory with PKG-INFO).
func distMetadataFiles(env invenv.Env, site string) []sa.File {
	names, err := fsafe.ReadDirNames(env.Home, site)
	if err != nil {
		return nil
	}
	sort.Strings(names)
	var out []sa.File
	for _, n := range names {
		p := filepath.Join(site, n)
		switch {
		case strings.HasSuffix(n, ".dist-info"):
			p = filepath.Join(p, "METADATA")
		case strings.HasSuffix(n, ".egg-info") && isDir(p):
			p = filepath.Join(p, "PKG-INFO")
		case !strings.HasSuffix(n, ".egg-info"):
			continue
		}
		if isRegular(p) {
			out = append(out, sa.File{Path: p, Extractor: sa.WheelEgg})
		}
	}
	return out
}

// venvItems inventories the distributions installed in one virtualenv and
// checks its site-packages for indicators of compromise. This catches
// compromised installs (LiteLLM 1.107.0) even when the lockfile was never
// updated. projectID may be empty for a virtualenv outside any project.
func venvItems(ctx context.Context, env invenv.Env, venv, projectID string, direct directNames, localNames map[string]bool) invenv.Result {
	var res invenv.Result
	var projects []string
	if projectID != "" {
		projects = []string{projectID}
	}
	for _, site := range sitePackagesDirs(venv) {
		rep := ioc.CheckSitePackages(env, site)
		for _, o := range rep.Observations {
			o.Projects = projects
			res.Observations = append(res.Observations, o)
		}
		res.Warnings = append(res.Warnings, rep.Warnings...)

		pkgs, warns, err := sa.Run(ctx, sa.Request{Home: env.Home, Root: site, Files: distMetadataFiles(env, site)})
		res.Warnings = append(res.Warnings, warns...)
		if err != nil {
			res.Warnf("could not read packages in %s: %v", site, err)
			continue
		}
		for _, pkg := range pkgs {
			if pkg.Version == "" || pkg.Ecosystem == "" {
				continue
			}
			// The project installed into its own venv (pip install -e .) is
			// the user's code, not a dependency.
			if isLocalName(pkg.Ecosystem, pkg.Name, localNames) || localInstall(env, pkg.Location) {
				continue
			}
			res.Items = append(res.Items, venvItem(pkg, venv, projects, direct, len(rep.UnknownPth) > 0))
		}
	}
	return res
}

// localInstall reports a distribution installed from a folder on this disk
// (editable or file:// install), per PEP 610's direct_url.json. Such code
// has no registry release for advisories to describe.
func localInstall(env invenv.Env, metadataPath string) bool {
	data, err := fsafe.ReadFile(env.Home, filepath.Join(filepath.Dir(metadataPath), "direct_url.json"), 64<<10)
	if err != nil {
		return false
	}
	var du struct {
		URL     string `json:"url"`
		DirInfo *struct {
			Editable bool `json:"editable"`
		} `json:"dir_info"`
	}
	if json.Unmarshal(data, &du) != nil {
		return false
	}
	return du.DirInfo != nil || strings.HasPrefix(du.URL, "file:")
}

func venvItem(pkg sa.Package, venv string, projects []string, direct directNames, unknownPth bool) model.Item {
	loc := filepath.Dir(pkg.Location) // the .dist-info directory
	if strings.HasSuffix(pkg.Location, ".egg-info") {
		loc = pkg.Location
	}
	meta := map[string]string{"venv": venv, "installed": "true"}
	if unknownPth {
		meta["unknown_pth"] = "true" // probe mode refuses to run python here
	}
	return model.Item{
		ID:         model.NewItemID(model.KindPackage, pkg.Ecosystem, pkg.Name, pkg.Version, loc),
		Kind:       model.KindPackage,
		Name:       pkg.Name,
		Version:    pkg.Version,
		Ecosystem:  pkg.Ecosystem,
		PURL:       pkg.PURL,
		Location:   loc,
		Manager:    "pip",
		Projects:   projects,
		Direct:     direct.has(pkg.Ecosystem, pkg.Name),
		Evidence:   []model.Evidence{{Path: pkg.Location, Note: fmt.Sprintf("installed in virtualenv %s", filepath.Base(venv))}},
		Confidence: model.Confirmed,
		Meta:       meta,
	}
}
