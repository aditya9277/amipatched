// Package ioc looks for indicators of compromise from amipatched's curated
// incident data (internal/curated) on disk: payload files dropped into Python
// site-packages and fixed paths such as lock files.
//
// Files are only checked for presence with Lstat, except .pth files, whose
// lines are read (never executed) to tell plain path entries from code.
package ioc

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/curated"
	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// IoC kinds from curated data that this package checks.
const (
	kindSitePackagesFile = "site-packages-file"
	kindAbsPath          = "abs-path"
)

// SiteReport is what we learned about one site-packages directory.
type SiteReport struct {
	Observations []model.Observation
	// UnknownPth lists .pth files that run code at Python startup and are not
	// on the allowlist. Probe mode must never run Python in this environment.
	UnknownPth []string
	Warnings   []string
}

// CheckSitePackages checks one site-packages directory for curated
// site-packages IoCs and for unknown startup hooks (.pth files with code).
func CheckSitePackages(env invenv.Env, dir string) SiteReport {
	var rep SiteReport
	names, err := fsafe.ReadDirNames(env.Home, dir)
	if err != nil {
		return rep
	}
	present := map[string]bool{}
	for _, n := range names {
		present[n] = true
	}
	dists := installedDists(names)
	for _, c := range curated.MustLoad().Compromised {
		for _, ioc := range c.IoCs {
			if ioc.Kind != kindSitePackagesFile || !present[ioc.Path] {
				continue
			}
			if ioc.RequiresPackage != "" && !dists[NormalizeName(ioc.RequiresPackage)] {
				continue
			}
			rep.Observations = append(rep.Observations, siteObservation(env, c, ioc, filepath.Join(dir, ioc.Path)))
		}
	}
	for _, n := range names {
		if filepath.Ext(n) == ".pth" && !benignPth(env, dir, n) {
			rep.UnknownPth = append(rep.UnknownPth, n)
		}
	}
	sort.Strings(rep.UnknownPth)
	if len(rep.UnknownPth) > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(
			"%s has Python startup hooks we don't recognise (%s); amipatched will never run Python in this environment, even with --probe",
			tildePath(env.Home, dir), strings.Join(rep.UnknownPth, ", ")))
	}
	return rep
}

// CheckAbsPaths checks curated abs-path IoCs ("~/" expands to home; other
// absolute paths go through env.Sys so tests can use a fake root).
func CheckAbsPaths(env invenv.Env) []model.Observation {
	var obs []model.Observation
	for _, c := range curated.MustLoad().Compromised {
		for _, ioc := range c.IoCs {
			if ioc.Kind != kindAbsPath {
				continue
			}
			p := env.Sys(ioc.Path)
			if rest, ok := strings.CutPrefix(ioc.Path, "~/"); ok {
				p = filepath.Join(env.Home, rest)
			}
			if _, err := os.Lstat(p); err == nil {
				obs = append(obs, pathObservation(env, c, ioc, p))
			}
		}
	}
	return obs
}

func siteObservation(env invenv.Env, c curated.Compromise, ioc curated.IoC, file string) model.Observation {
	o := baseObservation(c, ioc, file)
	o.Title = fmt.Sprintf("Found %s from a known malware incident in a Python environment", ioc.Path)
	o.Detail = fmt.Sprintf("Found %s in %s: this file is part of the incident \"%s\" (%s). %s",
		ioc.Path, tildePath(env.Home, filepath.Dir(file)), c.Title, ioc.Note, c.Payload)
	return o
}

func pathObservation(env invenv.Env, c curated.Compromise, ioc curated.IoC, file string) model.Observation {
	o := baseObservation(c, ioc, file)
	o.Title = fmt.Sprintf("Found %s, left behind by a known malware incident", tildePath(env.Home, file))
	o.Detail = fmt.Sprintf("Found %s: %s. It belongs to the incident \"%s\". %s",
		tildePath(env.Home, file), ioc.Note, c.Title, c.Payload)
	return o
}

func baseObservation(c curated.Compromise, ioc curated.IoC, file string) model.Observation {
	return model.Observation{
		Kind:    model.ObsIoC,
		Code:    c.ID,
		Subject: c.Package,
		Advice: []string{
			"Don't run python, pip or anything else from this environment until it is cleaned up.",
			"Treat the credentials on this machine as exposed and rotate them.",
			"Recreate the environment from a lockfile pinned to " + c.SafeVersion + " or later.",
		},
		Impact:   model.ImpactHigh,
		Evidence: []model.Evidence{{Path: file, Note: ioc.Note}},
		Refs:     c.Refs,
		Meta:     map[string]string{"ioc_kind": ioc.Kind, "ioc_path": ioc.Path},
	}
}

// installedDists returns the normalized names of distributions installed in
// a site-packages listing, from "<name>-<version>.dist-info" and
// "<name>-<version>[-pyX.Y].egg-info" entries (PEP 376 / PEP 427 naming:
// the name part never contains '-', which is escaped to '_').
func installedDists(names []string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		base, ok := strings.CutSuffix(n, ".dist-info")
		if !ok {
			base, ok = strings.CutSuffix(n, ".egg-info")
		}
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(base, "-")
		out[NormalizeName(name)] = true
	}
	return out
}

var nameSeparators = regexp.MustCompile(`[-_.]+`)

// NormalizeName applies PEP 503 name normalization ("Foo_Bar" -> "foo-bar").
func NormalizeName(name string) string {
	return strings.ToLower(nameSeparators.ReplaceAllString(name, "-"))
}

// tildePath shortens home to "~" for plain-language text.
func tildePath(home, p string) string {
	if home != "" {
		if rest, ok := strings.CutPrefix(p, home+string(filepath.Separator)); ok {
			return "~" + string(filepath.Separator) + rest
		}
	}
	return p
}
