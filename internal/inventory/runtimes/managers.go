package runtimes

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// versionRoot describes one version manager directory whose children are
// installs, one per version: <parent>/<versionDir>/<sub>.
type versionRoot struct {
	runtime string // canonical runtime name
	manager string
	parent  string
	sub     string              // path inside each version dir that is the install ("" = the dir itself)
	version func(string) string // directory name → version ("" = not a version)
}

// Plugin and tool names used by asdf and mise, mapped to canonical runtime
// names. asdf plugins: https://github.com/asdf-vm/asdf-plugins ; mise core
// tools: https://mise.jdx.dev/core-tools.html
var asdfPlugins = map[string]string{
	"nodejs": model.RuntimeNode, "python": model.RuntimePython, "php": model.RuntimePHP,
	"golang": model.RuntimeGo, "ruby": model.RuntimeRuby, "java": model.RuntimeJava,
	"rust": model.RuntimeRust, "deno": model.RuntimeDeno, "bun": model.RuntimeBun,
	"dotnet-core": model.RuntimeDotnet, "dotnet": model.RuntimeDotnet,
}

var miseTools = map[string]string{
	"node": model.RuntimeNode, "nodejs": model.RuntimeNode, "python": model.RuntimePython,
	"php": model.RuntimePHP, "go": model.RuntimeGo, "golang": model.RuntimeGo,
	"ruby": model.RuntimeRuby, "java": model.RuntimeJava, "rust": model.RuntimeRust,
	"deno": model.RuntimeDeno, "bun": model.RuntimeBun, "dotnet": model.RuntimeDotnet,
}

// homeDir returns $VAR when set, otherwise the default under home.
func homeDir(env invenv.Env, envVar string, defaultParts ...string) string {
	if v := getenv(envVar); v != "" && filepath.IsAbs(v) {
		return v
	}
	return filepath.Join(append([]string{env.Home}, defaultParts...)...)
}

// Manager data directories. Each honours the manager's own override variable.
func nvmDir(env invenv.Env) string    { return homeDir(env, "NVM_DIR", ".nvm") }
func voltaDir(env invenv.Env) string  { return homeDir(env, "VOLTA_HOME", ".volta") }
func asdfDir(env invenv.Env) string   { return homeDir(env, "ASDF_DATA_DIR", ".asdf") }
func pyenvDir(env invenv.Env) string  { return homeDir(env, "PYENV_ROOT", ".pyenv") }
func rbenvDir(env invenv.Env) string  { return homeDir(env, "RBENV_ROOT", ".rbenv") }
func goenvDir(env invenv.Env) string  { return homeDir(env, "GOENV_ROOT", ".goenv") }
func sdkmanDir(env invenv.Env) string { return homeDir(env, "SDKMAN_DIR", ".sdkman") }
func rustupDir(env invenv.Env) string { return homeDir(env, "RUSTUP_HOME", ".rustup") }
func cargoDir(env invenv.Env) string  { return homeDir(env, "CARGO_HOME", ".cargo") }
func miseDir(env invenv.Env) string {
	if env.GOOS == "windows" && getenv("MISE_DATA_DIR") == "" && getenv("LOCALAPPDATA") != "" {
		return filepath.Join(getenv("LOCALAPPDATA"), "mise")
	}
	return homeDir(env, "MISE_DATA_DIR", ".local", "share", "mise")
}

// fnmDirs lists fnm's possible data directories: $FNM_DIR, the XDG default,
// the macOS default and the legacy ~/.fnm.
// Source: https://github.com/Schniz/fnm/blob/master/src/directories.rs
func fnmDirs(env invenv.Env) []string {
	if v := getenv("FNM_DIR"); v != "" && filepath.IsAbs(v) {
		return []string{v}
	}
	dirs := []string{
		filepath.Join(env.Home, ".local", "share", "fnm"),
		filepath.Join(env.Home, "Library", "Application Support", "fnm"),
		filepath.Join(env.Home, ".fnm"),
	}
	if appData := getenv("APPDATA"); env.GOOS == "windows" && appData != "" {
		dirs = append(dirs, filepath.Join(appData, "fnm"))
	}
	return dirs
}

// nPrefix is where `n` keeps its version cache (N_PREFIX, default /usr/local).
func nPrefix(env invenv.Env) string {
	if v := getenv("N_PREFIX"); v != "" && filepath.IsAbs(v) {
		return v
	}
	return env.Sys("/usr/local")
}

// versionRoots lists every version-manager directory we know, with how to
// read a version from its directory names.
func versionRoots(env invenv.Env) []versionRoot {
	roots := []versionRoot{
		// nvm: ~/.nvm/versions/node/v20.11.0
		{model.RuntimeNode, "nvm", filepath.Join(nvmDir(env), "versions", "node"), "", versionFromDirName},
		// volta: ~/.volta/tools/image/node/20.11.0
		{model.RuntimeNode, "volta", filepath.Join(voltaDir(env), "tools", "image", "node"), "", versionFromDirName},
		// n: /usr/local/n/versions/node/20.11.0
		{model.RuntimeNode, "n", filepath.Join(nPrefix(env), "n", "versions", "node"), "", versionFromDirName},
		// pyenv: ~/.pyenv/versions/3.12.1 (names not starting with a digit are
		// other distributions such as pypy or miniconda, skipped by cpythonVersion)
		{model.RuntimePython, "pyenv", filepath.Join(pyenvDir(env), "versions"), "", cpythonVersion},
		// rbenv: ~/.rbenv/versions/3.3.6
		{model.RuntimeRuby, "rbenv", filepath.Join(rbenvDir(env), "versions"), "", cpythonVersion},
		// goenv: ~/.goenv/versions/1.22.2
		{model.RuntimeGo, "goenv", filepath.Join(goenvDir(env), "versions"), "", versionFromDirName},
		// SDKMAN: ~/.sdkman/candidates/java/21.0.7-tem
		{model.RuntimeJava, "sdkman", filepath.Join(sdkmanDir(env), "candidates", "java"), "", sdkmanVersion},
		// rustup: ~/.rustup/toolchains/stable-aarch64-apple-darwin
		{model.RuntimeRust, "rustup", filepath.Join(rustupDir(env), "toolchains"), "", rustToolchainVersion},
		// Go SDKs from `go install golang.org/dl/goX.Y.Z`: ~/sdk/go1.22.2
		{model.RuntimeGo, "go-sdk", filepath.Join(env.Home, "sdk"), "", goSDKVersion},
	}
	for _, dir := range fnmDirs(env) {
		// fnm: <dir>/node-versions/v20.11.0/installation
		roots = append(roots, versionRoot{model.RuntimeNode, "fnm", filepath.Join(dir, "node-versions"), "installation", versionFromDirName})
	}
	if env.GOOS == "windows" {
		roots = append(roots, windowsVersionRoots(env)...)
	}
	roots = append(roots, pluginRoots(filepath.Join(asdfDir(env), "installs"), "asdf", asdfPlugins)...)
	roots = append(roots, pluginRoots(filepath.Join(miseDir(env), "installs"), "mise", miseTools)...)
	return roots
}

// pluginRoots expands asdf/mise "installs/<plugin>/<version>" layouts.
func pluginRoots(installs, manager string, plugins map[string]string) []versionRoot {
	var roots []versionRoot
	for plugin, runtime := range plugins {
		roots = append(roots, versionRoot{runtime, manager, filepath.Join(installs, plugin), "", pluginVersion(runtime)})
	}
	return roots
}

// pluginVersion reads a version from an asdf/mise directory name. Java
// installs are named after the vendor ("temurin-21.0.7+6.0.LTS",
// "openjdk-21.0.2"); their release file has the real version, so the name is
// only a fallback.
func pluginVersion(runtime string) func(string) string {
	return func(name string) string {
		if runtime == model.RuntimeJava {
			if i := strings.LastIndex(name, "-"); i >= 0 {
				name = name[i+1:]
			}
		}
		return versionFromDirName(name)
	}
}

// cpythonVersion accepts only names that start with a digit ("3.12.1"),
// skipping "pypy3.10-7.3.12", "miniconda3-latest", "system".
func cpythonVersion(name string) string {
	if name == "" || name[0] < '0' || name[0] > '9' {
		return ""
	}
	return versionFromDirName(name)
}

// goSDKVersion accepts "go1.22.2" directories under ~/sdk.
func goSDKVersion(name string) string {
	if !strings.HasPrefix(name, "go") {
		return ""
	}
	return versionFromDirName(name)
}

// rustToolchainVersion reads a version from rustup toolchain names like
// "1.82.0-aarch64-apple-darwin". Channel names ("stable-…", "nightly-…")
// carry no version; their channel manifest does.
func rustToolchainVersion(name string) string {
	v, _, _ := strings.Cut(name, "-")
	if !allDigits(strings.ReplaceAll(v, ".", "")) {
		return ""
	}
	return versionFromDirName(v)
}

// scanVersionRoots inspects every install under every version root.
func (c *collector) scanVersionRoots(roots []versionRoot) {
	for _, r := range roots {
		for _, name := range versionDirs(c.env, r.parent) {
			dir := filepath.Join(r.parent, name)
			if r.sub != "" {
				dir = filepath.Join(dir, r.sub)
				if !isRealDir(dir) {
					continue
				}
			}
			in, ok := c.inspect(r.runtime, dir, r.manager, r.version(name))
			if !ok {
				continue
			}
			if r.manager == "rustup" {
				in.setMeta("toolchain", name)
			}
			c.addStandaloneMeta(&in)
			c.add(in)
		}
	}
}

// addStandaloneMeta fills in facts that depend only on the version.
func (c *collector) addStandaloneMeta(in *install) {
	if in.name == model.RuntimeJava {
		if lts := javaLTS(in.version); lts != "" {
			in.setMeta("lts", lts)
		}
	}
}

// javaLTS reports whether a Java feature release is a long-term-support line.
// 8 and 11 were LTS; since 17, every fourth feature release (two years) is.
// Source: https://www.oracle.com/java/technologies/java-se-support-roadmap.html
func javaLTS(v string) string {
	major, _, _ := strings.Cut(strings.TrimPrefix(v, "1."), ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return ""
	}
	if n == 8 || n == 11 || (n >= 17 && (n-17)%4 == 0) {
		return "true"
	}
	return "false"
}
