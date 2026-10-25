package projects

import (
	"path/filepath"
	"strings"

	sa "github.com/amipatched/amipatched/internal/inventory/scalibradapter"
)

// fileRule describes a manifest or lockfile: which OSV ecosystem it belongs
// to, which package manager writes it, and which SCALIBR extractor (if any)
// reads resolved versions from it.
type fileRule struct {
	lockfile  bool   // true for lockfiles, false for manifests
	ecosystem string // OSV ecosystem name
	manager   string
	extractor string // scalibradapter extractor name; "" when we only record the file
	// confirmed is true when the extractor reports exact installed versions.
	// Manifest-derived versions (requirements.txt pins, pom.xml) are "likely".
	confirmed bool
}

// exactRules maps file names to rules. Ecosystem names follow the OSV schema
// (https://ossf.github.io/osv-schema/#affectedpackage-field).
var exactRules = map[string]fileRule{
	// JavaScript
	"package.json":        {ecosystem: "npm", manager: "npm"},
	"package-lock.json":   {lockfile: true, ecosystem: "npm", manager: "npm", extractor: sa.NPMLock, confirmed: true},
	"npm-shrinkwrap.json": {lockfile: true, ecosystem: "npm", manager: "npm", extractor: sa.NPMLock, confirmed: true},
	"pnpm-lock.yaml":      {lockfile: true, ecosystem: "npm", manager: "pnpm", extractor: sa.PNPMLock, confirmed: true},
	"yarn.lock":           {lockfile: true, ecosystem: "npm", manager: "yarn", extractor: sa.YarnLock, confirmed: true},
	"bun.lock":            {lockfile: true, ecosystem: "npm", manager: "bun", extractor: sa.BunLock, confirmed: true},
	"bun.lockb":           {lockfile: true, ecosystem: "npm", manager: "bun"}, // binary format, no parser
	// Python
	"pyproject.toml": {ecosystem: "PyPI", manager: "pip"},
	"Pipfile":        {ecosystem: "PyPI", manager: "pipenv"},
	"Pipfile.lock":   {lockfile: true, ecosystem: "PyPI", manager: "pipenv", extractor: sa.PipfileLock, confirmed: true},
	"poetry.lock":    {lockfile: true, ecosystem: "PyPI", manager: "poetry", extractor: sa.PoetryLock, confirmed: true},
	"uv.lock":        {lockfile: true, ecosystem: "PyPI", manager: "uv", extractor: sa.UVLock, confirmed: true},
	"pdm.lock":       {lockfile: true, ecosystem: "PyPI", manager: "pdm", extractor: sa.PDMLock, confirmed: true},
	// PHP
	"composer.json": {ecosystem: "Packagist", manager: "composer"},
	"composer.lock": {lockfile: true, ecosystem: "Packagist", manager: "composer", extractor: sa.ComposerLock, confirmed: true},
	// Go: go.mod lists every required module version (Go >= 1.17), so it is
	// both the manifest and what we extract; go.sum is recorded as the lockfile.
	"go.mod": {ecosystem: "Go", manager: "go", extractor: sa.GoMod, confirmed: true},
	"go.sum": {lockfile: true, ecosystem: "Go", manager: "go"},
	// Rust
	"Cargo.toml": {ecosystem: "crates.io", manager: "cargo"},
	"Cargo.lock": {lockfile: true, ecosystem: "crates.io", manager: "cargo", extractor: sa.CargoLock, confirmed: true},
	// Ruby
	"Gemfile":      {ecosystem: "RubyGems", manager: "bundler"},
	"gems.rb":      {ecosystem: "RubyGems", manager: "bundler"},
	"Gemfile.lock": {lockfile: true, ecosystem: "RubyGems", manager: "bundler", extractor: sa.GemfileLock, confirmed: true},
	"gems.locked":  {lockfile: true, ecosystem: "RubyGems", manager: "bundler", extractor: sa.GemfileLock, confirmed: true},
	// Java
	"pom.xml":          {ecosystem: "Maven", manager: "maven", extractor: sa.PomXML},
	"build.gradle":     {ecosystem: "Maven", manager: "gradle"},
	"build.gradle.kts": {ecosystem: "Maven", manager: "gradle"},
	"gradle.lockfile":  {lockfile: true, ecosystem: "Maven", manager: "gradle", extractor: sa.GradleLock, confirmed: true},
	// .NET
	"packages.lock.json": {lockfile: true, ecosystem: "NuGet", manager: "nuget", extractor: sa.NuGetLock, confirmed: true},
	// Dart
	"pubspec.yaml": {ecosystem: "Pub", manager: "pub"},
	"pubspec.lock": {lockfile: true, ecosystem: "Pub", manager: "pub", extractor: sa.PubspecLock, confirmed: true},
	// Elixir
	"mix.exs":  {ecosystem: "Hex", manager: "mix"},
	"mix.lock": {lockfile: true, ecosystem: "Hex", manager: "mix", extractor: sa.MixLock, confirmed: true},
	// R
	"renv.lock": {lockfile: true, ecosystem: "CRAN", manager: "renv", extractor: sa.RenvLock, confirmed: true},
	// C/C++
	"conanfile.txt": {ecosystem: "ConanCenter", manager: "conan"},
	"conanfile.py":  {ecosystem: "ConanCenter", manager: "conan"},
	"conan.lock":    {lockfile: true, ecosystem: "ConanCenter", manager: "conan", extractor: sa.ConanLock, confirmed: true},
}

// classify returns the rule for a manifest or lockfile name.
func classify(name string) (fileRule, bool) {
	if r, ok := exactRules[name]; ok {
		return r, true
	}
	ext := filepath.Ext(name)
	switch {
	case ext == ".txt" && strings.HasPrefix(name, "requirements"):
		// requirements.txt, requirements-dev.txt, ...: exact "==" pins only (see packages.go).
		return fileRule{ecosystem: "PyPI", manager: "pip", extractor: sa.Requirements}, true
	case ext == ".toml" && (name == "pylock.toml" || strings.HasPrefix(name, "pylock.")):
		// PEP 751 lock files: pylock.toml or pylock.<name>.toml.
		return fileRule{lockfile: true, ecosystem: "PyPI", manager: "pip", extractor: sa.PyLock, confirmed: true}, true
	case ext == ".csproj" || ext == ".fsproj" || ext == ".vbproj":
		return fileRule{ecosystem: "NuGet", manager: "nuget", extractor: sa.CSProj}, true
	}
	return fileRule{}, false
}

// IsManifestName reports whether a file name is a manifest or lockfile that
// makes its directory a project.
func IsManifestName(name string) bool {
	_, ok := classify(name)
	return ok
}

// pinFileNames are files that declare runtime versions (see pins.go).
var pinFileNames = map[string]bool{
	".nvmrc": true, ".node-version": true, ".python-version": true, ".ruby-version": true,
	".java-version": true, ".tool-versions": true, "mise.toml": true, ".mise.toml": true,
	"rust-toolchain": true, "rust-toolchain.toml": true, "global.json": true,
}

// isDockerfile matches the names SCALIBR's dockerbaseimage extractor accepts:
// "Dockerfile", "Dockerfile.prod", "api.dockerfile" (case-insensitive).
func isDockerfile(name string) bool {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	return strings.EqualFold(base, "dockerfile") || strings.EqualFold(ext, ".dockerfile")
}

// isComposeFile matches Docker Compose file names (compose.yaml,
// docker-compose.override.yml, ...), per the Compose specification's
// default file names.
func isComposeFile(name string) bool {
	ext := filepath.Ext(name)
	if ext != ".yml" && ext != ".yaml" {
		return false
	}
	return strings.HasPrefix(name, "compose") || strings.HasPrefix(name, "docker-compose")
}

func isYAML(name string) bool {
	ext := filepath.Ext(name)
	return ext == ".yml" || ext == ".yaml"
}

// skipDirs are directories never walked for projects, on top of
// fsafe.SkipDirName: installed dependencies, build outputs and tool caches.
// Each would otherwise contain thousands of files or vendored manifests that
// are not the user's projects.
var skipDirs = map[string]bool{
	"vendor": true, "bower_components": true, "jspm_packages": true, "target": true,
	"site-packages": true, "dist-packages": true, ".nox": true, ".bundle": true,
	".dart_tool": true, ".pub-cache": true, "elm-stuff": true, ".stack-work": true,
	"_build": true, "deps": true, ".yarn": true, ".pnpm-store": true, ".svelte-kit": true,
	".output": true, ".vercel": true, ".serverless": true, ".expo": true, ".angular": true,
	"Carthage": true, "coverage": true, ".nyc_output": true, ".docusaurus": true,
	".idea": true, ".vscode": true, ".venv": true, "venv": true,
}
