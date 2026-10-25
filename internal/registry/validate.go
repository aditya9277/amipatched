package registry

import (
	"regexp"
	"strings"

	"golang.org/x/mod/module"
)

// This file holds the input validation that stands between untrusted data
// (advisory feeds, lockfiles, inventory) and the argv the executor runs.
// Every package name and version that reaches a command template passes
// through validName / validVersion first (threat model B4/B5, guarantee G3).
//
// The rules are deliberately stricter than the registries themselves: a name
// we reject just becomes a "do this yourself" instruction, while a name we
// wrongly accept could become a flag ("--registry=https://evil") or a path.

// maxNameLen is npm's limit and comfortably above every other registry's.
const maxNameLen = 214

// shellMeta are characters that never appear in a legitimate package name in
// any ecosystem we support. We never use a shell, but rejecting them keeps
// names unambiguous when they are shown to a human in the consent dialog.
const shellMeta = "`$&|;<>(){}[]*?!#%'\"\\=,^ \t\r\n\x00"

// Per-ecosystem grammars. Each regexp is anchored and ASCII-only.
var (
	// npm: optional @scope/, then a lowercase name that doesn't start with "." or "_".
	// https://github.com/npm/validate-npm-package-name (new-package rules)
	npmNameRE = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)

	// PyPI: PEP 508 names (case-insensitive).
	// https://packaging.python.org/en/latest/specifications/name-normalization/
	pypiNameRE = regexp.MustCompile(`^(?i)([a-z0-9]|[a-z0-9][a-z0-9._-]*[a-z0-9])$`)

	// Packagist: vendor/package, lowercase, Composer's own regexp.
	// https://getcomposer.org/doc/04-schema.md#name
	packagistNameRE = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)

	// crates.io: ASCII letter first, then letters, digits, - and _, at most 64 chars.
	// https://doc.rust-lang.org/cargo/reference/manifest.html#the-name-field
	cratesNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

	// RubyGems: letters, digits, ".", "-", "_"; we additionally require an
	// alphanumeric first character. https://guides.rubygems.org/name-your-gem/
	gemNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

	// NuGet: package IDs, at most 100 chars.
	// https://learn.microsoft.com/en-us/nuget/reference/nuspec#id
	nugetNameRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$`)

	// Runtime / tool names used by runtime managers: "node", "python", "php@8.3".
	toolNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]*(@[0-9][0-9.]*)?$`)

	// Homebrew formulae: "php", "php@8.3", "openssl@3", or tap-qualified "user/tap/formula".
	// https://docs.brew.sh/Formula-Cookbook
	brewNameRE = regexp.MustCompile(`^([a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9_-]*/)?[a-z0-9][a-z0-9+_.-]*(@[0-9][0-9.]*)?$`)

	// Debian/Ubuntu binary package names (Debian Policy 5.6.1).
	debNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

	// Alpine (apk) and RPM-based distributions.
	apkNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]*$`)
	rpmNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)
)

func validName(ecosystem, name string) bool {
	if !commonNameOK(name) {
		return false
	}
	// OS ecosystems carry a release suffix: "Debian:12", "Ubuntu:22.04:LTS", "Alpine:v3.20".
	base, _, _ := strings.Cut(ecosystem, ":")
	switch base {
	case "npm":
		return npmNameRE.MatchString(name) && !strings.Contains(name, "..")
	case "PyPI", "pypi":
		return pypiNameRE.MatchString(name)
	case "Packagist":
		return packagistNameRE.MatchString(name)
	case "Go":
		// The Go module path rules, from the go command's own implementation.
		// We also refuse paths without a dot in the first element (like
		// "std" or "local/x"), which cannot come from the proxy.
		first, _, _ := strings.Cut(name, "/")
		return module.CheckPath(name) == nil && strings.Contains(first, ".")
	case "crates.io":
		return cratesNameRE.MatchString(name)
	case "RubyGems":
		return gemNameRE.MatchString(name) && !strings.Contains(name, "..")
	case "NuGet":
		return len(name) <= 100 && nugetNameRE.MatchString(name) && !strings.Contains(name, "..")
	case "runtime":
		return len(name) <= 64 && toolNameRE.MatchString(name)
	case "Homebrew", "brew":
		return len(name) <= 128 && brewNameRE.MatchString(name) && !strings.Contains(name, "..")
	case "Debian", "Ubuntu":
		return debNameRE.MatchString(name) && !strings.Contains(name, "..")
	case "Alpine":
		return apkNameRE.MatchString(name) && !strings.Contains(name, "..")
	case "Red Hat", "Rocky Linux", "AlmaLinux", "Fedora", "openSUSE", "SUSE", "Amazon Linux", "Oracle Linux":
		return rpmNameRE.MatchString(name) && !strings.Contains(name, "..")
	}
	// Unknown ecosystem: we have no grammar, so nothing is valid.
	return false
}

// commonNameOK applies the rules shared by every ecosystem.
func commonNameOK(name string) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	if name[0] == '-' || name[0] == '.' || name[0] == '/' {
		return false // a flag, a hidden/relative path, or an absolute path
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		// ASCII only: rejects unicode confusables ("Ꭵ", Cyrillic "а") outright.
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	if strings.ContainsAny(name, shellMeta) {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, "//") || strings.Contains(name, ":") {
		return false // path traversal, URL schemes ("git+ssh://", "file:")
	}
	return true
}

// A plain version: starts with a digit (optionally after a "v", for Go),
// then only characters that appear in real version strings. Ranges ("^1",
// "~1.2", ">=1", "1 - 2", "1.x", "*"), tags ("latest"), URLs, paths and
// flags all fail. ":" is allowed only as a Debian/RPM epoch ("1:2.3-4").
var versionRE = regexp.MustCompile(`^v?[0-9]+(:[0-9A-Za-z])?[0-9A-Za-z.+~_-]*$`)

func validVersion(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	if !versionRE.MatchString(v) {
		return false
	}
	if strings.Contains(v, "..") || strings.Contains(v, "||") {
		return false
	}
	// Wildcard components make it a range: "1.x", "1.2.X".
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '+' }) {
		if part == "x" || part == "X" {
			return false
		}
	}
	return true
}
