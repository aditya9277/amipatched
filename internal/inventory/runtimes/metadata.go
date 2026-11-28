package runtimes

import (
	"bufio"
	"bytes"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// maxMetaFile caps metadata files (headers, VERSION, release files). They are
// a few kilobytes; anything bigger is not what we expect.
const maxMetaFile = 1 << 20

// found is a version read from an on-disk metadata file.
type found struct {
	version  string
	evidence string // file that proved it
	note     string
	meta     map[string]string
}

// readMetadata reads a runtime's version from the files its installer leaves
// in the install directory. It never runs anything. ok is false when no
// metadata file was found or it could not be parsed.
func readMetadata(env invenv.Env, name, dir string) (found, bool) {
	switch name {
	case model.RuntimeNode:
		return readNodeHeader(env, dir)
	case model.RuntimePython:
		return readPythonHeader(env, dir)
	case model.RuntimePHP:
		return readPHPHeader(env, filepath.Join(dir, "include", "php", "main", "php_version.h"))
	case model.RuntimeRuby:
		return readRubyPkgConfig(env, dir)
	case model.RuntimeJava:
		return readJavaRelease(env, dir)
	case model.RuntimeGo:
		return readGoVersionFile(env, dir)
	case model.RuntimeRust:
		return readRustManifest(env, dir)
	}
	return found{}, false
}

// readText reads a small metadata file through fsafe.
func readText(env invenv.Env, path string) ([]byte, bool) {
	b, err := fsafe.ReadFile(env.Home, path, maxMetaFile)
	return b, err == nil
}

// cDefine finds `#define NAME value` in a C header and returns value with
// surrounding quotes removed.
func cDefine(header []byte, name string) string {
	sc := bufio.NewScanner(bytes.NewReader(header))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 3 && f[0] == "#define" && f[1] == name {
			return strings.Trim(f[2], `"`)
		}
	}
	return ""
}

// readNodeHeader reads include/node/node_version.h, which every Node.js
// install (official tarball, nvm, fnm, volta, mise, Homebrew) ships:
//
//	#define NODE_MAJOR_VERSION 24
//	#define NODE_MINOR_VERSION 14
//	#define NODE_PATCH_VERSION 1
//	#define NODE_VERSION_IS_LTS 1
//	#define NODE_VERSION_LTS_CODENAME "Krypton"
//
// Source: https://github.com/nodejs/node/blob/main/src/node_version.h
func readNodeHeader(env invenv.Env, dir string) (found, bool) {
	path := filepath.Join(dir, "include", "node", "node_version.h")
	b, ok := readText(env, path)
	if !ok {
		return found{}, false
	}
	major, minor, patch := cDefine(b, "NODE_MAJOR_VERSION"), cDefine(b, "NODE_MINOR_VERSION"), cDefine(b, "NODE_PATCH_VERSION")
	if !allDigits(major) || !allDigits(minor) || !allDigits(patch) {
		return found{}, false
	}
	f := found{version: major + "." + minor + "." + patch, evidence: path, note: "version from node_version.h"}
	if cDefine(b, "NODE_VERSION_IS_LTS") == "1" {
		f.meta = map[string]string{"lts": "true"}
		if code := cDefine(b, "NODE_VERSION_LTS_CODENAME"); code != "" && len(code) < 32 {
			f.meta["lts_codename"] = strings.ToLower(code)
		}
	} else {
		f.meta = map[string]string{"lts": "false"}
	}
	return f, true
}

// pythonIncludeRE matches CPython include directories such as "python3.12"
// or "python3.13t" (free-threaded build).
var pythonIncludeRE = regexp.MustCompile(`^python[0-9]+\.[0-9]+[a-z]?$`)

// readPythonHeader reads PY_VERSION from patchlevel.h. Unix installs keep it
// in include/pythonX.Y/, Windows installs in include/, and Homebrew's
// framework build under Frameworks/Python.framework/Versions/X.Y/include/.
// Source: https://github.com/python/cpython/blob/main/Include/patchlevel.h
func readPythonHeader(env invenv.Env, dir string) (found, bool) {
	var candidates []string
	for _, inc := range pythonIncludeDirs(env, dir) {
		candidates = append(candidates, filepath.Join(inc, "patchlevel.h"))
	}
	candidates = append(candidates, filepath.Join(dir, "include", "patchlevel.h")) // Windows layout
	for _, path := range candidates {
		b, ok := readText(env, path)
		if !ok {
			continue
		}
		v := cDefine(b, "PY_VERSION")
		if validVersion(v) {
			return found{version: v, evidence: path, note: "version from patchlevel.h"}, true
		}
	}
	return found{}, false
}

// pythonIncludeDirs lists include/pythonX.Y directories under dir, newest
// name first, including Homebrew's framework layout.
func pythonIncludeDirs(env invenv.Env, dir string) []string {
	var out []string
	add := func(include string) {
		names, err := fsafe.ReadDirNames(env.Home, include)
		if err != nil {
			return
		}
		sort.Sort(sort.Reverse(sort.StringSlice(names)))
		for _, n := range names {
			if pythonIncludeRE.MatchString(n) {
				out = append(out, filepath.Join(include, n))
			}
		}
	}
	add(filepath.Join(dir, "include"))
	versions := filepath.Join(dir, "Frameworks", "Python.framework", "Versions")
	if names, err := fsafe.ReadDirNames(env.Home, versions); err == nil {
		for _, n := range names {
			if n != "Current" {
				add(filepath.Join(versions, n, "include"))
			}
		}
	}
	return out
}

// readPHPHeader reads PHP_VERSION from main/php_version.h:
//
//	#define PHP_VERSION "8.3.30"
//
// Source: https://github.com/php/php-src/blob/master/main/php_version.h
func readPHPHeader(env invenv.Env, path string) (found, bool) {
	b, ok := readText(env, path)
	if !ok {
		return found{}, false
	}
	v := cDefine(b, "PHP_VERSION")
	if !validVersion(v) {
		return found{}, false
	}
	return found{version: v, evidence: path, note: "version from php_version.h"}, true
}

// readRubyPkgConfig reads lib/pkgconfig/ruby-X.Y.pc. Ruby's template sets
// RUBY_PROGRAM_VERSION to the full version (e.g. 3.3.6); the headers only
// carry the ABI version (3.3.0), which is not precise enough.
// Source: https://github.com/ruby/ruby/blob/master/template/ruby.pc.in
func readRubyPkgConfig(env invenv.Env, dir string) (found, bool) {
	pcDir := filepath.Join(dir, "lib", "pkgconfig")
	names, err := fsafe.ReadDirNames(env.Home, pcDir)
	if err != nil {
		return found{}, false
	}
	for _, n := range names {
		if !strings.HasPrefix(n, "ruby") || !strings.HasSuffix(n, ".pc") {
			continue
		}
		path := filepath.Join(pcDir, n)
		b, ok := readText(env, path)
		if !ok {
			continue
		}
		v := keyValue(b, "RUBY_PROGRAM_VERSION", "=")
		if validVersion(v) {
			return found{version: v, evidence: path, note: "version from Ruby's pkg-config file"}, true
		}
	}
	return found{}, false
}

// readJavaRelease reads JAVA_VERSION from a JDK's `release` file:
//
//	JAVA_VERSION="21.0.7"
//
// macOS bundles keep it in Contents/Home/release.
func readJavaRelease(env invenv.Env, dir string) (found, bool) {
	for _, path := range []string{filepath.Join(dir, "release"), filepath.Join(dir, "Contents", "Home", "release")} {
		b, ok := readText(env, path)
		if !ok {
			continue
		}
		v := keyValue(b, "JAVA_VERSION", "=")
		if !validVersion(v) {
			continue
		}
		f := found{version: v, evidence: path, note: "version from the JDK release file"}
		if impl := keyValue(b, "IMPLEMENTOR", "="); impl != "" && len(impl) < 64 {
			f.meta = map[string]string{"implementor": impl}
		}
		return f, true
	}
	return found{}, false
}

// readGoVersionFile reads the first line of a Go distribution's VERSION file
// ("go1.27.3"). Homebrew keeps the distribution in libexec/.
func readGoVersionFile(env invenv.Env, dir string) (found, bool) {
	for _, path := range []string{filepath.Join(dir, "VERSION"), filepath.Join(dir, "libexec", "VERSION")} {
		b, ok := readText(env, path)
		if !ok {
			continue
		}
		first, _, _ := strings.Cut(string(b), "\n")
		first = strings.TrimSpace(first)
		if !strings.HasPrefix(first, "go") {
			continue
		}
		v := strings.TrimPrefix(first, "go")
		if validVersion(v) {
			return found{version: v, evidence: path, note: "version from Go's VERSION file"}, true
		}
	}
	return found{}, false
}

// readRustManifest reads the toolchain's copy of the channel manifest, which
// has a `[pkg.rust]` table with `version = "1.82.0 (f6e511eec 2024-10-15)"`.
// Format: https://static.rust-lang.org/dist/channel-rust-stable.toml
func readRustManifest(env invenv.Env, dir string) (found, bool) {
	path := filepath.Join(dir, "lib", "rustlib", "multirust-channel-manifest.toml")
	b, ok := readText(env, path)
	if !ok {
		return found{}, false
	}
	full := tomlValue(b, "pkg.rust", "version")
	v, _, _ := strings.Cut(full, " ")
	if !validVersion(v) {
		return found{}, false
	}
	return found{version: v, evidence: path, note: "version from the toolchain's channel manifest"}, true
}

// keyValue finds `KEY<sep>value` on its own line and returns value without
// surrounding quotes or whitespace.
func keyValue(b []byte, key, sep string) string {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, sep)
		if ok && strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}
