// Package managers holds the command templates for every package manager
// amipatched can drive. It is the closed list of commands amipatched will
// ever run on someone's machine (guarantee G3): nothing outside this package
// can add a command, and no data (advisories, lockfiles, registry metadata)
// can change one beyond the validated name and version.
//
// Adding a manager (contributors start here):
//
//  1. Create <manager>.go with one template function. Look at npm.go or
//     cargo.go for the shape: build argv slices with the program's bare name
//     first ("npm", not "/usr/local/bin/npm"); the planner resolves it to an
//     absolute path and records the binary's SHA-256.
//  2. Turn install/build scripts off if the manager can (and say how in a
//     comment with a link to the official docs).
//  3. List the files the command changes, so they are journaled and can be
//     restored, and say how to undo the change.
//  4. Register the template in the right table below and add the program to
//     Binaries.
//  5. Add a test in managers_test.go and, for project managers, a fake-run
//     test in package update.
//
// Rules every template follows (checked by tests):
//   - argv slices only, never a shell, never one big command string;
//   - no "rm", no deletion of any kind;
//   - "sudo" only in system-package templates (Risk system);
//   - inputs (Request) are already validated by package registry; templates
//     still never put a name or version first in argv.
package managers

import (
	"runtime"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
)

// Request is everything a template may use. The planner validates Name,
// Version and From with registry.ValidName / registry.ValidVersion before a
// template ever sees them.
type Request struct {
	Name    string // package, formula or tool name
	Version string // exact target version
	From    string // version installed now (used by undo commands)
	Dir     string // absolute project directory; "" for global installs, runtimes and OS packages
	Direct  bool   // declared directly in the project's manifest (not a transitive dependency)

	// Exists reports whether a file or directory exists relative to Dir.
	// Always non-nil (the planner provides it; it answers false without a Dir).
	Exists func(rel string) bool

	// YarnBerry is set when yarn.lock is a Yarn 2+ lockfile (has __metadata).
	YarnBerry bool
	// YarnProjectCode is set when .yarnrc.yml points at a Yarn release or
	// plugins stored in the project: running yarn there runs the repo's code.
	YarnProjectCode bool
	// PinFile is the runtime pin file a "use" template rewrites (mise).
	PinFile string
}

// Cmd is one command. Argv[0] is the program's bare name; the planner resolves
// it to an absolute path. Env holds fixed safety settings only.
type Cmd struct {
	Argv []string
	Env  []string
}

// Spec is what a template returns: the commands, what they change and how to
// undo them. A Spec with Skip set means "don't automate this": Manual then
// says what a human can do instead (shown, never executed).
type Spec struct {
	Commands      []Cmd
	ChangesFiles  []string // relative to Request.Dir; journaled before the step runs
	Undo          []Cmd    // run after the journal restores ChangesFiles
	UndoNote      string
	Reversibility model.Reversibility
	Risk          model.RiskClass // "" means: derive patch/minor/major from the version change
	NeedsBuild    bool
	Warnings      []string
	Note          string // one plain-language sentence added to the step summary

	// VerifyAtLeast: the manager can't install an exact version (brew, apt,
	// dnf, apk), so verification accepts the target version or newer.
	VerifyAtLeast bool

	Skip   string
	Manual []string
}

// Template builds the Spec for one request.
type Template func(r Request) Spec

// Project managers update a dependency inside one project, lockfile first.
var Project = map[string]Template{
	"npm":      npmProject,
	"pnpm":     pnpmProject,
	"yarn":     yarnProject,
	"bun":      bunProject,
	"uv":       uvProject,
	"poetry":   poetryProject,
	"pipenv":   pipenvProject,
	"pip":      pipProject,
	"composer": composerProject,
	"go":       goProject,
	"cargo":    cargoProject,
	"bundler":  bundlerProject,
}

// Global managers update a globally installed tool or package.
var Global = map[string]Template{
	"npm":   npmGlobal,
	"pipx":  pipxGlobal,
	"uv":    uvToolGlobal,
	"cargo": cargoInstallGlobal,
	"gem":   gemGlobal,
}

// Runtime managers install a language runtime side by side with the old one
// (or, for brew, upgrade a formula).
var Runtime = map[string]Template{
	"fnm":   fnmInstall,
	"volta": voltaInstall,
	"mise":  miseInstall,
	"asdf":  asdfInstall,
	"pyenv": pyenvInstall,
	"rbenv": rbenvInstall,
	"brew":  brewUpgrade,
	"nvm":   nvmInstall, // always a manual step: nvm is a shell function
}

// System managers upgrade an OS package with sudo (Linux only, Risk system).
var System = map[string]Template{
	"apt": aptUpgrade,
	"dnf": dnfUpgrade,
	"apk": apkUpgrade,
}

// Binaries lists every program a template may run, with the file names its
// resolved path may have. The planner refuses a program whose path resolves
// to anything else: for example mise and volta shims are symlinks to the
// version manager itself, which would read "npm install x" as its own
// "install" command.
var Binaries = map[string][]string{
	"npm":      {"npm", "npm-cli.js"},
	"pnpm":     {"pnpm", "pnpm.cjs", "pnpm.mjs", "pnpm.js"},
	"yarn":     {"yarn", "yarn.js", "yarn.cjs"},
	"bun":      {"bun"},
	"uv":       {"uv"},
	"poetry":   {"poetry"},
	"composer": {"composer", "composer.phar"},
	"go":       {"go"},
	"cargo":    {"cargo"},
	"bundle":   {"bundle"},
	"pipx":     {"pipx"},
	"gem":      {"gem"},
	"fnm":      {"fnm"},
	"volta":    {"volta"},
	"mise":     {"mise"},
	"asdf":     {"asdf"},
	"pyenv":    {"pyenv"},
	"rbenv":    {"rbenv"},
	"brew":     {"brew"},
	// System tools are resolved from fixed system directories only, never PATH.
	"sudo":    {"sudo"},
	"apt-get": {"apt-get"},
	"dnf":     {"dnf", "dnf5", "dnf-3"},
	"apk":     {"apk"},
	// git is used by the executor itself (branch and dirty checks), never by templates.
	"git": {"git"},
}

// SystemTools are resolved with safeexec.SystemPath (fixed directories),
// never through PATH.
var SystemTools = map[string]bool{"sudo": true, "apt-get": true, "dnf": true, "apk": true}

// SudoTargets are the only programs sudo may run.
var SudoTargets = map[string]bool{"apt-get": true, "dnf": true, "apk": true}

// AllowedBasename reports whether a resolved file name is acceptable for a
// program, and returns the program name it belongs to.
func AllowedBasename(base string) (program string, ok bool) {
	if runtime.GOOS == "windows" {
		// Windows programs carry an extension and names ignore case: NPM.CMD is npm.
		lower := strings.ToLower(base)
		for _, ext := range []string{".exe", ".cmd", ".bat"} {
			lower = strings.TrimSuffix(lower, ext)
		}
		base = lower
	}
	for prog, names := range Binaries {
		for _, n := range names {
			if n == base {
				return prog, true
			}
		}
	}
	return "", false
}

// RegistryEcosystem is the OSV ecosystem whose registry holds the packages a
// manager installs, or "" when there is no registry to check (runtimes, brew,
// OS packages: those versions come from the vendor or distribution).
func RegistryEcosystem(manager string) string {
	switch manager {
	case "npm", "pnpm", "yarn", "bun":
		return "npm"
	case "uv", "poetry", "pipenv", "pip", "pipx":
		return "PyPI"
	case "composer":
		return "Packagist"
	case "go":
		return "Go"
	case "cargo":
		return "crates.io"
	case "bundler", "gem":
		return "RubyGems"
	}
	return ""
}

// noColor keeps tool output readable in the stored logs.
const noColor = "NO_COLOR=1"

// cmd is a small helper so templates read like the command line they build.
func cmd(env []string, argv ...string) Cmd { return Cmd{Argv: argv, Env: env} }
