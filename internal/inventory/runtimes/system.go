package runtimes

import (
	"path/filepath"
	"regexp"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/brew"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// inspectAt is inspect for installs whose metadata lives in a subdirectory
// (Homebrew's openjdk keeps its JDK under libexec/), while the install is
// recorded at dir so PATH links into it still match.
func (c *collector) inspectAt(name, dir, metaDir, manager, dirVersion string) (install, bool) {
	in, ok := c.inspect(name, metaDir, manager, dirVersion)
	in.dir = dir
	return in, ok
}

// scanBrew finds runtimes installed as Homebrew formulae: Cellar/<formula>/<version>.
// The formula name decides the runtime (php@8.3 → php, openjdk@21 → java).
func (c *collector) scanBrew() {
	for _, prefix := range brew.Prefixes {
		cellar := c.env.Sys(prefix + "/Cellar")
		for _, formula := range versionDirs(c.env, cellar) {
			runtime := brew.UpstreamRuntime(formula)
			if runtime == "" {
				continue
			}
			for _, pkgVersion := range versionDirs(c.env, filepath.Join(cellar, formula)) {
				c.addBrewKeg(runtime, formula, filepath.Join(cellar, formula, pkgVersion), pkgVersion)
			}
		}
	}
}

// addBrewKeg inspects one installed formula version ("keg").
func (c *collector) addBrewKeg(runtime, formula, keg, pkgVersion string) {
	dirVersion := versionFromDirName(pkgVersion)
	var in install
	var ok bool
	switch runtime {
	case model.RuntimeDotnet:
		c.scanDotnetRoot(filepath.Join(keg, "libexec"), "brew")
		return
	case model.RuntimeJava:
		// macOS: libexec/openjdk.jdk/Contents/Home; Linux: libexec.
		in, ok = c.inspectAt(runtime, keg, filepath.Join(keg, "libexec", "openjdk.jdk"), "brew", "")
		if !ok {
			in, ok = c.inspectAt(runtime, keg, filepath.Join(keg, "libexec"), "brew", dirVersion)
		}
	default:
		in, ok = c.inspect(runtime, keg, "brew", dirVersion)
	}
	if !ok {
		return
	}
	in.setMeta("formula", formula)
	c.addStandaloneMeta(&in)
	c.add(in)
}

// scanGoInstalls finds Go distributions unpacked from go.dev downloads.
func (c *collector) scanGoInstalls() {
	dirs := []string{c.env.Sys("/usr/local/go")}
	if c.env.GOOS == "windows" {
		dirs = append(dirs, filepath.Join(programFiles(c.env), "Go"))
	}
	for _, dir := range dirs {
		if in, ok := c.inspect(model.RuntimeGo, dir, "go-installer", ""); ok {
			c.add(in)
		}
	}
}

// dotnetRoots are where the .NET installers put the shared runtimes and SDKs.
// Source: https://learn.microsoft.com/dotnet/core/install/how-to-detect-installed-versions
func (c *collector) dotnetRoots() []string {
	roots := []string{filepath.Join(c.env.Home, ".dotnet")}
	switch c.env.GOOS {
	case "darwin":
		roots = append(roots, c.env.Sys("/usr/local/share/dotnet"))
	case "linux":
		roots = append(roots, c.env.Sys("/usr/share/dotnet"), c.env.Sys("/usr/lib/dotnet"), c.env.Sys("/usr/local/share/dotnet"))
	case "windows":
		roots = append(roots, filepath.Join(programFiles(c.env), "dotnet"))
	}
	return roots
}

func (c *collector) scanDotnet() {
	for _, root := range c.dotnetRoots() {
		c.scanDotnetRoot(root, "dotnet-installer")
	}
}

// scanDotnetRoot lists shared/Microsoft.NETCore.App/<version> (runtimes) and
// sdk/<version> (SDKs). The .NET host picks runtimes by these directory
// names, so they are authoritative.
func (c *collector) scanDotnetRoot(root, manager string) {
	kinds := []struct{ sub, kind string }{
		{filepath.Join("shared", "Microsoft.NETCore.App"), "runtime"},
		{"sdk", "sdk"},
	}
	for _, k := range kinds {
		parent := filepath.Join(root, k.sub)
		for _, name := range versionDirs(c.env, parent) {
			if !validVersion(name) {
				continue // e.g. sdk/NuGetFallbackFolder
			}
			dir := filepath.Join(parent, name)
			in := install{
				name: model.RuntimeDotnet, version: name, dir: dir, manager: manager,
				evidence: dir, note: "version from the .NET " + k.kind + " directory", confidence: model.Confirmed,
			}
			in.setMeta("dotnet_kind", k.kind)
			in.setMeta("dotnet_root", root)
			c.add(in)
		}
	}
}

// scanJava finds JDKs installed outside version managers. Only directories
// with a `release` file count, so stray folders are ignored.
func (c *collector) scanJava() {
	type jdkParent struct{ dir, sub, manager string }
	var parents []jdkParent
	switch c.env.GOOS {
	case "darwin":
		parents = append(parents,
			jdkParent{c.env.Sys("/Library/Java/JavaVirtualMachines"), "Contents/Home", "system"},
			jdkParent{filepath.Join(c.env.Home, "Library", "Java", "JavaVirtualMachines"), "Contents/Home", "user"}, // IntelliJ downloads
		)
	case "linux":
		parents = append(parents, jdkParent{c.env.Sys("/usr/lib/jvm"), "", "system"})
	case "windows":
		for _, vendor := range []string{"Java", "Eclipse Adoptium", "Microsoft", "Zulu", "Amazon Corretto", "BellSoft"} {
			parents = append(parents, jdkParent{filepath.Join(programFiles(c.env), vendor), "", "windows"})
		}
	}
	for _, p := range parents {
		for _, name := range versionDirs(c.env, p.dir) {
			dir := filepath.Join(p.dir, name, filepath.FromSlash(p.sub))
			if in, ok := c.inspect(model.RuntimeJava, dir, p.manager, ""); ok {
				c.addStandaloneMeta(&in)
				c.add(in)
			}
		}
	}
}

// scanMacPython finds Python frameworks on macOS: Apple's Command Line Tools
// and Xcode (what /usr/bin/python3 runs) and the python.org installer.
func (c *collector) scanMacPython() {
	frameworks := []struct{ dir, manager string }{
		{"/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions", "xcode-clt"},
		{"/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions", "xcode"},
		{"/Library/Frameworks/Python.framework/Versions", "python.org"},
	}
	for _, f := range frameworks {
		parent := c.env.Sys(f.dir)
		for _, name := range versionDirs(c.env, parent) {
			if in, ok := c.inspect(model.RuntimePython, filepath.Join(parent, name), f.manager, ""); ok {
				c.add(in)
			}
		}
	}
}

// pythonLibRE matches /usr/lib/python3.10 style directories.
var pythonLibRE = regexp.MustCompile(`^python[0-9]+\.[0-9]+$`)

// scanLinuxSystem finds distro-installed Python and PHP only when their
// development headers give an exact version. Otherwise the version belongs
// to OS package inventory (dpkg/rpm), and we don't guess or duplicate it.
func (c *collector) scanLinuxSystem() {
	usrLib := c.env.Sys("/usr/lib")
	names, _ := fsafe.ReadDirNames(c.env.Home, usrLib)
	for _, n := range names {
		if !pythonLibRE.MatchString(n) {
			continue
		}
		header := c.env.Sys("/usr/include/" + n + "/patchlevel.h")
		b, ok := readText(c.env, header)
		if v := cDefine(b, "PY_VERSION"); ok && validVersion(v) {
			c.add(install{name: model.RuntimePython, version: v, dir: filepath.Join(usrLib, n), manager: "system",
				evidence: header, note: "version from patchlevel.h", confidence: model.Confirmed})
		}
	}
	phpInclude := c.env.Sys("/usr/include/php")
	headers := []string{filepath.Join(phpInclude, "main", "php_version.h")}
	for _, api := range versionDirs(c.env, phpInclude) {
		headers = append(headers, filepath.Join(phpInclude, api, "main", "php_version.h"))
	}
	for _, h := range headers {
		if f, ok := readPHPHeader(c.env, h); ok {
			c.add(install{name: model.RuntimePHP, version: f.version, dir: filepath.Dir(filepath.Dir(h)), manager: "system",
				evidence: f.evidence, note: f.note, confidence: model.Confirmed})
		}
	}
}

// scanUsrLocal finds runtimes installed straight into /usr/local (official
// tarballs, `n`, `make install` from source). Symlinked header directories
// belong to Homebrew on Intel Macs and are already covered by scanBrew.
func (c *collector) scanUsrLocal() {
	prefix := c.env.Sys("/usr/local")
	include := filepath.Join(prefix, "include")
	if isRealDir(filepath.Join(include, "node")) {
		if in, ok := c.inspect(model.RuntimeNode, prefix, "manual", ""); ok {
			c.add(in)
		}
	}
	if isRealDir(filepath.Join(include, "php")) {
		if in, ok := c.inspect(model.RuntimePHP, prefix, "manual", ""); ok {
			c.add(in)
		}
	}
	names, _ := fsafe.ReadDirNames(c.env.Home, include)
	for _, n := range names {
		if !pythonIncludeRE.MatchString(n) || !isRealDir(filepath.Join(include, n)) {
			continue
		}
		header := filepath.Join(include, n, "patchlevel.h")
		b, ok := readText(c.env, header)
		if v := cDefine(b, "PY_VERSION"); ok && validVersion(v) {
			c.add(install{name: model.RuntimePython, version: v, dir: prefix, manager: "manual",
				evidence: header, note: "version from patchlevel.h", confidence: model.Confirmed})
		}
	}
}

// standaloneBinary is a runtime installed by its own install script as a
// single binary (deno.land/install.sh, bun.sh/install).
type standaloneBinary struct {
	runtime, envVar, defaultDir, manager string
}

var standaloneBinaries = []standaloneBinary{
	{model.RuntimeDeno, "DENO_INSTALL", ".deno", "deno-installer"},
	{model.RuntimeBun, "BUN_INSTALL", ".bun", "bun-installer"},
}

// scanStandalone fingerprints deno and bun binaries installed by their own
// install scripts. The version comes from strings inside the binary
// (confidence likely); the binary is never run.
func (c *collector) scanStandalone() {
	for _, s := range standaloneBinaries {
		dir := homeDir(c.env, s.envVar, s.defaultDir)
		bin := filepath.Join(dir, "bin", s.runtime+exeSuffix(c.env))
		if !isFile(bin) {
			continue
		}
		v, err := fingerprintBinary(c.env.Home, s.runtime, bin)
		if err != nil || !validVersion(v) {
			c.warnf("%s: found %s but could not read its version without running it", s.runtime, bin)
			continue
		}
		c.add(install{name: s.runtime, version: v, dir: dir, manager: s.manager, evidence: bin,
			note: "version string found inside the binary (not executed)", confidence: model.Likely})
	}
}

// exeSuffix is ".exe" on Windows, where executables carry an extension.
func exeSuffix(env invenv.Env) string {
	if env.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// programFiles returns the Program Files directory on Windows, mapped under
// env.Root for tests.
func programFiles(env invenv.Env) string {
	pf := getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return env.Sys(pf)
}
