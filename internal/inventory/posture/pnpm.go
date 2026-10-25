package posture

import (
	"path/filepath"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// pnpm 11 (2026-04-28) waits 1440 minutes (one day) before installing a fresh
// release by default. The setting, minimumReleaseAge, exists since 10.16.0.
// Source: https://pnpm.io/settings#minimumreleaseage
const pnpmSafeDefaultVersion = "11.0.0"

var pnpmReleaseAgeKeys = []string{"minimum-release-age", "minimumReleaseAge"}

// releaseAgeSetting is what one config file says about a cooldown.
type releaseAgeSetting struct {
	Path     string // the file that set it
	Found    bool
	Positive bool
}

// checkPnpm reports pnpm setups that install brand-new releases immediately.
func checkPnpm(env invenv.Env, inv *model.Inventory) []model.Observation {
	global := pnpmGlobalSetting(env)
	var out []model.Observation
	var unprotected []string
	for _, p := range inv.Projects {
		if !hasLockfile(p, "pnpm-lock.yaml") {
			continue
		}
		s := pnpmProjectSetting(env, p)
		switch {
		case s.Found && !s.Positive:
			out = append(out, pnpmProjectZero(p, s))
		case !s.Found:
			unprotected = append(unprotected, p.ID)
		}
	}
	old := selectOlder(toolVersions(env, inv, "pnpm"), "", pnpmSafeDefaultVersion)
	explicitZero := global.Found && !global.Positive
	if (len(old) > 0 && !global.Positive) || explicitZero {
		out = append(out, pnpmGlobal(old, global, unprotected))
	}
	return out
}

func pnpmGlobal(old []toolVersion, global releaseAgeSetting, projects []string) model.Observation {
	subject := "pnpm settings"
	if len(old) > 0 {
		subject = subjectFor("pnpm", old)
	}
	o := newObservation(CodePnpmNoReleaseAge, subject, model.ImpactMedium)
	o.Title = "pnpm installs brand-new package releases the moment they appear"
	o.Detail = "Fresh releases are where poisoned versions live: axios 1.14.1 was malicious " +
		"for about 3 hours in March 2026, and anyone who waited a day never got it. " +
		"pnpm's minimumReleaseAge setting makes pnpm wait before using a new release. " +
		"pnpm 11 waits one day (1440 minutes) by default; older pnpm doesn't wait at all " +
		"unless you turn it on."
	if global.Found && !global.Positive {
		o.Detail += " Your pnpm config sets it to 0, which turns the wait off."
	}
	o.Advice = []string{
		"Upgrade to pnpm 11 (`npm install -g pnpm@11` or `corepack use pnpm@11`).",
		"Or set `minimum-release-age=1440` in your pnpm rc file, or `minimumReleaseAge: 1440` in pnpm-workspace.yaml.",
	}
	o.Items = itemIDs(old)
	o.Projects = projects
	o.Evidence = toolEvidence("pnpm", old)
	if global.Path != "" {
		o.Evidence = append(o.Evidence, model.Evidence{Path: global.Path, Note: "minimumReleaseAge is 0"})
	}
	o.Refs = []model.Reference{{Type: "WEB", URL: "https://pnpm.io/settings#minimumreleaseage"}}
	return o
}

func pnpmProjectZero(p model.Project, s releaseAgeSetting) model.Observation {
	o := newObservation(CodePnpmNoReleaseAge, p.Name, model.ImpactMedium)
	o.Title = "This project turns off pnpm's wait for fresh releases"
	o.Detail = "Fresh releases are where poisoned versions live: axios 1.14.1 was malicious " +
		"for about 3 hours in March 2026. This project sets minimumReleaseAge to 0, so pnpm " +
		"installs a new release the moment it is published, even on pnpm 11."
	o.Advice = []string{"Remove the setting, or set `minimumReleaseAge: 1440` (one day) in pnpm-workspace.yaml."}
	o.Projects = []string{p.ID}
	o.Evidence = []model.Evidence{{Path: s.Path, Note: "minimumReleaseAge is 0"}}
	o.Refs = []model.Reference{{Type: "WEB", URL: "https://pnpm.io/settings#minimumreleaseage"}}
	return o
}

// pnpmGlobalRCs lists pnpm's global config file locations per OS.
// Source: https://pnpm.io/npmrc ("global configuration file").
func pnpmGlobalRCs(env invenv.Env) []string {
	var paths []string
	if x := getenv("XDG_CONFIG_HOME"); x != "" {
		paths = append(paths, filepath.Join(x, "pnpm", "rc"))
	}
	paths = append(paths, filepath.Join(env.Home, ".config", "pnpm", "rc"))
	switch env.GOOS {
	case "darwin":
		paths = append(paths, filepath.Join(env.Home, "Library", "Preferences", "pnpm", "rc"))
	case "windows":
		if l := getenv("LOCALAPPDATA"); l != "" {
			paths = append(paths, filepath.Join(l, "pnpm", "config", "rc"))
		}
	}
	return paths
}

func pnpmGlobalSetting(env invenv.Env) releaseAgeSetting {
	for _, p := range pnpmGlobalRCs(env) {
		lines, ok := readLines(env, p)
		if !ok {
			continue
		}
		if v, found := iniValue(lines, pnpmReleaseAgeKeys...); found {
			return releaseAgeSetting{Path: p, Found: true, Positive: isPositiveSetting(v)}
		}
	}
	return releaseAgeSetting{}
}

// pnpmProjectSetting reads pnpm-workspace.yaml, then the project's .npmrc.
func pnpmProjectSetting(env invenv.Env, p model.Project) releaseAgeSetting {
	ws := filepath.Join(p.Path, "pnpm-workspace.yaml")
	if lines, ok := readLines(env, ws); ok {
		if v, found := yamlTopValue(lines, "minimumReleaseAge"); found {
			return releaseAgeSetting{Path: ws, Found: true, Positive: isPositiveSetting(v)}
		}
	}
	rc := filepath.Join(p.Path, ".npmrc")
	if lines, ok := readLines(env, rc); ok {
		if v, found := iniValue(lines, pnpmReleaseAgeKeys...); found {
			return releaseAgeSetting{Path: rc, Found: true, Positive: isPositiveSetting(v)}
		}
	}
	return releaseAgeSetting{}
}

// hasLockfile reports whether a project has a lockfile with this base name.
func hasLockfile(p model.Project, name string) bool {
	for _, l := range p.Lockfiles {
		if filepath.Base(l) == name {
			return true
		}
	}
	return false
}
