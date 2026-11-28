package runtimes

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/version"
)

// Version managers put "shims" on PATH: small programs that pick a version
// when run. Running a shim to ask it would break rule I-1 (and the author's
// mise `go` shim fails when run without a version), so we read the same
// config files the shim would read, globally (no project directory).

// shim names a shim directory and the manager that owns it.
type shim struct {
	manager string
	dir     string
}

// shimDirs lists the shim directories we can resolve statically.
func shimDirs(env invenv.Env) []shim {
	return []shim{
		{"mise", filepath.Join(miseDir(env), "shims")},
		{"asdf", filepath.Join(asdfDir(env), "shims")},
		{"pyenv", filepath.Join(pyenvDir(env), "shims")},
		{"rbenv", filepath.Join(rbenvDir(env), "shims")},
		{"goenv", filepath.Join(goenvDir(env), "shims")},
		{"volta", filepath.Join(voltaDir(env), "bin")},
	}
}

// shimChoice is what a shim would run.
type shimChoice struct {
	version string   // "" = no version set; "system" = defer to the next PATH entry
	source  string   // config file that set it
	checked []string // config files consulted (for the "not set" warning)
	dir     string   // install dir when the choice resolves to one directly (mise aliases)
}

// resolveShim reads the version a manager's shim would select for runtime.
func resolveShim(env invenv.Env, manager, runtime string) shimChoice {
	switch manager {
	case "mise":
		return miseChoice(env, runtime)
	case "asdf":
		return toolVersionsChoice(env, runtime, asdfPluginName(runtime))
	case "pyenv":
		return versionFileChoice(filepath.Join(pyenvDir(env), "version"), env)
	case "rbenv":
		return versionFileChoice(filepath.Join(rbenvDir(env), "version"), env)
	case "goenv":
		return versionFileChoice(filepath.Join(goenvDir(env), "version"), env)
	case "volta":
		return voltaChoice(env, runtime)
	}
	return shimChoice{}
}

// miseConfigFiles are mise's global configs, closest first: files in the
// home directory apply to every directory beneath it and override the global
// config. Source: https://mise.jdx.dev/configuration.html
func miseConfigFiles(env invenv.Env) []string {
	cfg := filepath.Join(env.Home, ".config", "mise", "config.toml")
	if v := getenv("MISE_CONFIG_DIR"); v != "" && filepath.IsAbs(v) {
		cfg = filepath.Join(v, "config.toml")
	}
	return []string{
		filepath.Join(env.Home, ".mise.toml"),
		filepath.Join(env.Home, "mise.toml"),
		cfg,
	}
}

// miseChoice resolves a mise shim: [tools] in mise.toml files, then
// ~/.tool-versions (which mise also reads).
func miseChoice(env invenv.Env, runtime string) shimChoice {
	var choice shimChoice
	for _, file := range miseConfigFiles(env) {
		choice.checked = append(choice.checked, file)
		b, ok := readText(env, file)
		if !ok {
			continue
		}
		tools := tomlTable(b, "tools")
		for name, rt := range miseTools {
			if rt != runtime {
				continue
			}
			if v := tomlString(tools[name]); v != "" {
				return miseInstallFor(env, name, v, file, choice.checked)
			}
		}
	}
	tv := toolVersionsChoice(env, runtime, asdfPluginName(runtime), "node")
	tv.checked = append(choice.checked, tv.checked...)
	if tv.version != "" && tv.version != "system" {
		for name, rt := range miseTools {
			if rt == runtime && isRealOrLink(filepath.Join(miseDir(env), "installs", name, tv.version)) {
				return miseInstallFor(env, name, tv.version, tv.source, tv.checked)
			}
		}
	}
	return tv
}

// miseInstallFor maps a requested mise version ("20", "lts", "latest",
// "1.27.3") to an install directory using mise's own alias links
// (installs/node/20 -> ./20.11.0).
func miseInstallFor(env invenv.Env, tool, requested, source string, checked []string) shimChoice {
	requested = strings.TrimPrefix(requested, "prefix:")
	choice := shimChoice{version: requested, source: source, checked: checked}
	if requested == "system" {
		return choice
	}
	link := filepath.Join(miseDir(env), "installs", tool, requested)
	if target, err := fsafe.ResolveLink(link, 8); err == nil && isRealDir(target) {
		choice.dir = target
		choice.version = filepath.Base(target)
	}
	return choice
}

// isRealOrLink reports whether path exists (file, dir or link).
func isRealOrLink(path string) bool { return fsafe.Exists(path) }

// asdfPluginName is the asdf plugin name for a runtime.
func asdfPluginName(runtime string) string {
	for plugin, rt := range asdfPlugins {
		if rt == runtime && plugin != "dotnet" {
			return plugin
		}
	}
	return runtime
}

// toolVersionsChoice reads ~/.tool-versions ("nodejs 20.11.0 18.19.0"; the
// first version wins). Extra names are accepted aliases ("node" for mise).
// Source: https://asdf-vm.com/manage/configuration.html#tool-versions
func toolVersionsChoice(env invenv.Env, runtime, plugin string, aliases ...string) shimChoice {
	file := filepath.Join(env.Home, ".tool-versions")
	if v := getenv("ASDF_DEFAULT_TOOL_VERSIONS_FILENAME"); v != "" && !strings.ContainsAny(v, `/\`) {
		file = filepath.Join(env.Home, v)
	}
	choice := shimChoice{checked: []string{file}}
	b, ok := readText(env, file)
	if !ok {
		return choice
	}
	names := append([]string{plugin, runtime}, aliases...)
	for _, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		for _, n := range names {
			if f[0] == n {
				choice.version, choice.source = f[1], file
				return choice
			}
		}
	}
	return choice
}

// versionFileChoice reads a pyenv/rbenv/goenv global version file: the first
// non-comment word ("3.12.1"; pyenv allows several separated by spaces).
func versionFileChoice(file string, env invenv.Env) shimChoice {
	choice := shimChoice{checked: []string{file}}
	b, ok := readText(env, file)
	if !ok {
		return choice
	}
	for _, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if f := strings.Fields(line); len(f) > 0 {
			choice.version, choice.source = f[0], file
			return choice
		}
	}
	return choice
}

// voltaChoice reads Volta's default platform:
// ~/.volta/tools/user/platform.json {"node": {"runtime": "20.11.0", ...}}.
// Source: https://github.com/volta-cli/volta (crates/volta-core/src/platform)
func voltaChoice(env invenv.Env, runtime string) shimChoice {
	file := filepath.Join(voltaDir(env), "tools", "user", "platform.json")
	choice := shimChoice{checked: []string{file}}
	if runtime != model.RuntimeNode {
		return choice
	}
	b, ok := readText(env, file)
	if !ok {
		return choice
	}
	var platform struct {
		Node struct {
			Runtime string `json:"runtime"`
		} `json:"node"`
	}
	if json.Unmarshal(b, &platform) == nil && validVersion(platform.Node.Runtime) {
		choice.version, choice.source = platform.Node.Runtime, file
	}
	return choice
}

// rustupDefault reads rustup's default toolchain from settings.toml
// (`default_toolchain = "stable-aarch64-apple-darwin"`).
func rustupDefault(env invenv.Env) shimChoice {
	file := filepath.Join(rustupDir(env), "settings.toml")
	choice := shimChoice{checked: []string{file}}
	if b, ok := readText(env, file); ok {
		if tc := tomlValue(b, "", "default_toolchain"); tc != "" {
			choice.version, choice.source = tc, file
		}
	}
	return choice
}

// matchInstall finds the install a resolved shim choice points at. Versions
// may be partial ("3.12" for pyenv), in which case the newest matching
// install of that manager wins, as pyenv does.
func matchInstall(installs []*install, manager, runtime string, choice shimChoice) *install {
	if choice.dir != "" {
		real := realPath(choice.dir)
		for _, in := range installs {
			if in.name == runtime && realPath(in.dir) == real {
				return in
			}
		}
	}
	var candidates []*install
	for _, in := range installs {
		if in.name != runtime || in.manager != manager {
			continue
		}
		if in.version == choice.version || in.meta["toolchain"] == choice.version ||
			strings.HasPrefix(in.version, choice.version+".") || filepath.Base(in.dir) == choice.version {
			candidates = append(candidates, in)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	scheme := "semver"
	if runtime == model.RuntimePython {
		scheme = "pep440"
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		c, err := version.Compare(model.RuntimeEcosystem, scheme, candidates[i].version, candidates[j].version)
		return err == nil && c > 0
	})
	return candidates[0]
}
