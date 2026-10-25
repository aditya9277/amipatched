package posture

import (
	"path/filepath"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// checkBun reports Bun setups without install.minimumReleaseAge. Bun counts
// this setting in SECONDS and leaves it off by default.
// Source: https://bun.com/docs/runtime/bunfig#install-minimumreleaseage
func checkBun(env invenv.Env, inv *model.Inventory) []model.Observation {
	global := bunGlobalSetting(env)
	if global.Positive {
		return nil
	}
	var projects []string
	var evidence []model.Evidence
	for _, p := range inv.Projects {
		if !hasLockfile(p, "bun.lock") && !hasLockfile(p, "bun.lockb") {
			continue
		}
		cfg := filepath.Join(p.Path, "bunfig.toml")
		if s := bunSetting(env, cfg); s.Positive {
			continue
		}
		projects = append(projects, p.ID)
		evidence = append(evidence, model.Evidence{Path: p.Path, Note: "Bun project without minimumReleaseAge"})
	}
	installs := bunInstalls(env, inv)
	if len(installs) == 0 && len(projects) == 0 {
		return nil
	}
	o := newObservation(CodeBunNoReleaseAge, subjectFor("bun", installs), model.ImpactLow)
	if len(installs) == 0 {
		o.Subject = "bun settings"
	}
	o.Title = "Bun installs brand-new package releases the moment they appear"
	o.Detail = "Fresh releases are where poisoned versions live: axios 1.14.1 was malicious " +
		"for about 3 hours in March 2026. Bun can wait before using a new release, but only " +
		"if you set install.minimumReleaseAge in bunfig.toml. It is off by default, and " +
		"note that Bun counts it in seconds, not minutes."
	o.Advice = []string{"Add `[install]` with `minimumReleaseAge = 259200` (3 days) to ~/.bunfig.toml or your project's bunfig.toml."}
	o.Items = itemIDs(installs)
	o.Projects = projects
	o.Evidence = append(toolEvidence("bun", installs), evidence...)
	o.Refs = []model.Reference{{Type: "WEB", URL: "https://bun.com/docs/runtime/bunfig#install-minimumreleaseage"}}
	return []model.Observation{o}
}

// bunInstalls finds Bun from the inventory, or the standalone installer's
// default location (~/.bun/bin/bun).
func bunInstalls(env invenv.Env, inv *model.Inventory) []toolVersion {
	tvs := toolVersions(env, inv, model.RuntimeBun)
	if len(tvs) == 0 {
		p := filepath.Join(env.Home, ".bun", "bin", "bun")
		if fsafe.Exists(p) {
			tvs = append(tvs, toolVersion{Version: "(version unknown)", Evidence: p})
		}
	}
	return tvs
}

// bunGlobalSetting reads Bun's global config files.
func bunGlobalSetting(env invenv.Env) releaseAgeSetting {
	paths := []string{filepath.Join(env.Home, ".bunfig.toml")}
	if x := getenv("XDG_CONFIG_HOME"); x != "" {
		paths = append(paths, filepath.Join(x, ".bunfig.toml"))
	}
	for _, p := range paths {
		if s := bunSetting(env, p); s.Found {
			return s
		}
	}
	return releaseAgeSetting{}
}

// bunSetting reads only install.minimumReleaseAge from a bunfig.toml (which
// can also hold registry tokens).
func bunSetting(env invenv.Env, path string) releaseAgeSetting {
	lines, ok := readLines(env, path)
	if !ok {
		return releaseAgeSetting{}
	}
	v, found := tomlValue(lines, "install", "minimumReleaseAge")
	if !found {
		return releaseAgeSetting{}
	}
	return releaseAgeSetting{Path: path, Found: true, Positive: isPositiveSetting(v)}
}

// checkUv suggests uv's exclude-newer setting, which accepts relative
// durations like "7 days" since uv 0.9.17.
// Source: https://docs.astral.sh/uv/reference/settings/#exclude-newer
func checkUv(env invenv.Env, inv *model.Inventory) []model.Observation {
	installs := uvInstalls(env, inv)
	if len(installs) == 0 {
		return nil
	}
	for _, p := range uvConfigFiles(env) {
		lines, ok := readLines(env, p)
		if !ok {
			continue
		}
		if _, found := tomlValue(lines, "", "exclude-newer"); found {
			return nil
		}
		if _, found := tomlValue(lines, "pip", "exclude-newer"); found {
			return nil
		}
	}
	o := newObservation(CodeUvNoExcludeNewer, "uv", model.ImpactLow)
	o.Title = "Tip: uv can skip package releases that are only hours old"
	o.Detail = "Fresh releases are where poisoned versions live: the malicious LiteLLM 1.107.0 " +
		"wheels were on PyPI for under two hours in October 2026. uv's exclude-newer setting " +
		"makes it ignore anything published more recently than a cutoff, and since uv 0.9.17 " +
		"the cutoff can be relative, like \"7 days\"."
	o.Advice = []string{"Add `exclude-newer = \"7 days\"` to ~/.config/uv/uv.toml (or a project's pyproject.toml under [tool.uv])."}
	o.Items = itemIDs(installs)
	o.Evidence = toolEvidence("uv", installs)
	o.Refs = []model.Reference{{Type: "WEB", URL: "https://docs.astral.sh/uv/reference/settings/#exclude-newer"}}
	return []model.Observation{o}
}

// uvInstalls finds uv from the inventory or its standalone install locations.
func uvInstalls(env invenv.Env, inv *model.Inventory) []toolVersion {
	tvs := toolVersions(env, inv, "uv")
	if len(tvs) > 0 {
		return tvs
	}
	for _, p := range []string{
		filepath.Join(env.Home, ".local", "bin", "uv"),
		filepath.Join(env.Home, ".cargo", "bin", "uv"),
	} {
		if fsafe.Exists(p) {
			tvs = append(tvs, toolVersion{Version: "(version unknown)", Evidence: p})
		}
	}
	return tvs
}

// uvConfigFiles lists uv's user-level config locations.
// Source: https://docs.astral.sh/uv/concepts/configuration-files/
func uvConfigFiles(env invenv.Env) []string {
	var paths []string
	if env.GOOS == "windows" {
		if a := getenv("APPDATA"); a != "" {
			paths = append(paths, filepath.Join(a, "uv", "uv.toml"))
		}
		return paths
	}
	if x := getenv("XDG_CONFIG_HOME"); x != "" {
		paths = append(paths, filepath.Join(x, "uv", "uv.toml"))
	}
	return append(paths, filepath.Join(env.Home, ".config", "uv", "uv.toml"))
}
