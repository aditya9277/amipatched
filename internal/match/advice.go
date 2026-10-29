package match

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/textsafe"
)

// advice returns concrete next steps. Commands in advice are written by us
// for a person to read; amipatched never runs advice text.
func (w textWriter) advice() []string {
	switch w.f.Kind {
	case model.FindingCompromised:
		return w.playbook()
	case model.FindingHeadsUp:
		return []string{"Nothing to install yet. After the release, run `amipatched scan` to see whether your version is affected."}
	case model.FindingPosture, model.FindingTrust:
		if w.d.obs != nil {
			return cleanList(w.d.obs.Advice, 8, 300)
		}
		return w.trustAdvice()
	case model.FindingEOL:
		return w.eolAdvice()
	case model.FindingNoFix:
		return w.noFixAdvice()
	}
	return w.updateAdvice()
}

// planHint is added first when the planner can automate the fix.
func (w textWriter) planHint() string {
	return fmt.Sprintf("Run `amipatched plan %s` to see the exact update steps; nothing changes until you approve them.", w.shortName())
}

func (w textWriter) updateAdvice() []string {
	f := w.f
	if f.Item != nil && f.FixedVersion == "" && f.Item.Kind == model.KindBrewFormula && upstreamFixOnly(w.d.hits) {
		return append([]string{
			fmt.Sprintf("Fixed upstream, but no Homebrew version with the fix is known yet. Run `brew upgrade %s` when Homebrew offers a newer version, then scan again to confirm.", f.Item.Name),
		}, w.deployedAdvice()...)
	}
	if f.Item == nil || f.FixedVersion == "" {
		return nil
	}
	it := f.Item
	var out []string
	switch it.Kind {
	case model.KindRuntime:
		how := " the same way you installed it"
		if it.Manager != "" && it.Manager != "system" {
			how = " using " + managerDisplay(it.Manager) + ", which installed it"
		}
		out = append(out, fmt.Sprintf("Update %s to %s%s.", runtimeDisplay(it.Name), f.FixedVersion, how))
		if it.Name == model.RuntimeGo {
			// Go programs embed the standard library: they need a rebuild, not a restart.
			out = append(out, "Then rebuild the Go programs you built with it, so they include the fixed standard library.")
		} else {
			out = append(out, fmt.Sprintf("Restart anything that runs %s (web servers, workers, dev servers) so the new version is actually used.", runtimeDisplay(it.Name)))
		}
	case model.KindBinary:
		out = append(out, fmt.Sprintf("Rebuild or reinstall %s with a current Go: install Go %s or newer, then %s.", it.Name, f.FixedVersion, goReinstall(*it)))
	case model.KindOSPackage:
		out = append(out, osPackageAdvice(*it, f.FixedVersion))
	case model.KindBrewFormula:
		out = append(out, fmt.Sprintf("Update it with Homebrew: `brew upgrade %s`.", it.Name))
	case model.KindGlobalPackage:
		out = append(out, fmt.Sprintf("Update the global install of %s to %s with the tool that installed it (%s).", it.Name, f.FixedVersion, managerOr(it.Manager, "your package manager")))
	case model.KindExtension:
		out = append(out, fmt.Sprintf("Update the %s extension to %s from your editor's extensions view.", it.Name, f.FixedVersion))
	default:
		where := "the affected project"
		if len(f.Projects) > 1 {
			where = "each affected project"
		}
		out = append(out, fmt.Sprintf("Update %s to %s in %s, so the lockfile pins the fixed version.", it.Name, f.FixedVersion, where))
	}
	return append(out, w.deployedAdvice()...)
}

// goReinstall says how to rebuild a `go install` binary, naming its module
// when the build info recorded one.
func goReinstall(it model.Item) string {
	if mod := it.Meta["main_module"]; mod != "" && !strings.ContainsAny(mod, " `'\"") {
		return "run `go install " + mod + "@latest`"
	}
	return "run `go install` for it again (or rebuild it from source)"
}

// osPackageAdvice uses the distro's own tool; never an upstream version.
func osPackageAdvice(it model.Item, fixed string) string {
	eco := strings.ToLower(it.Ecosystem)
	if strings.HasPrefix(eco, "ubuntu") || strings.HasPrefix(eco, "debian") {
		return fmt.Sprintf("Install the fixed package (%s) with apt: `sudo apt-get update && sudo apt-get install --only-upgrade %s`.", fixed, it.Name)
	}
	return fmt.Sprintf("Install the fixed package (%s) with your distribution's package manager.", fixed)
}

// deployedAdvice reminds people that this scan only sees this machine.
func (w textWriter) deployedAdvice() []string {
	var out []string
	for _, p := range w.f.Projects {
		if p.Deployed {
			out = append(out, fmt.Sprintf("Also update wherever %s is deployed (%s) and redeploy: this scan only covers this machine.", p.Name, p.DeployHint()))
		}
	}
	return out
}

// upstreamFixOnly reports hits whose only fixes are upstream commits.
func upstreamFixOnly(hits []hit) bool {
	any := false
	for _, h := range hits {
		if len(h.fixed) > 0 {
			return false
		}
		any = any || h.upstreamFix
	}
	return any
}

func (w textWriter) noFixAdvice() []string {
	return append([]string{
		"There is no fixed version yet. Until there is, avoid exposing this software to untrusted input or the internet.",
		"Check the advisory links below for workarounds the maintainers recommend.",
	}, w.deployedAdvice()...)
}

func (w textWriter) eolAdvice() []string {
	f := w.f
	if f.Item == nil {
		return nil
	}
	name := runtimeDisplay(f.Item.Name)
	target := "a supported release line"
	if w.d.upgradeTo != nil {
		target = name + " " + textsafe.Clean(w.d.upgradeTo.Cycle, 20)
	}
	out := []string{
		fmt.Sprintf("Install %s alongside the current version (with %s), then switch projects over one at a time and run their tests.", target, managerOr(f.Item.Manager, "your version manager")),
		"Update version pins (.nvmrc, .python-version, .tool-versions, engines, Dockerfile FROM) in the projects that use it.",
	}
	return append(out, w.deployedAdvice()...)
}

func (w textWriter) trustAdvice() []string {
	f := w.f
	if f.Item == nil || len(w.d.trust) == 0 {
		return nil
	}
	min := w.d.trust[0].minimum
	switch {
	case f.Item.Kind == model.KindBinary:
		return []string{fmt.Sprintf("Rebuild or reinstall %s with Go %s or newer: %s.", f.Item.Name, min, goReinstall(*f.Item))}
	case f.Item.Kind == model.KindRuntime && f.Item.Name == model.RuntimeGo:
		return []string{fmt.Sprintf("Update Go to %s or newer, then rebuild the Go programs you built with it.", min)}
	case f.Item.Kind == model.KindRuntime:
		return []string{fmt.Sprintf("Update %s to %s or newer.", runtimeDisplay(f.Item.Name), min)}
	}
	return []string{fmt.Sprintf("Update %s to %s or newer.", f.Item.Name, min)}
}

// --- compromised playbook (SPEC §3.7) ---

// playbook is incident response, in order: stop running it, check for
// indicators, list what was likely exposed (categories and paths only, never
// contents), rotate, then clean up. Clean-up steps are shown, never executed.
func (w textWriter) playbook() []string {
	steps := []string{w.dontRun()}
	steps = append(steps, w.iocSteps()...)
	steps = append(steps, w.exposedStep(), rotationStep, w.cleanupStep())
	if c := w.d.compromise; c != nil {
		if u := primaryURL(c.Refs); u != "" {
			steps = append(steps, "Read the incident report: "+u)
		}
	}
	return steps
}

// env is the environment the malicious release lives in (a venv, a project).
func (w textWriter) env() string {
	dir, _ := w.envInfo()
	return dir
}

// envInfo returns that environment and whether it is a disposable virtual
// environment. A shared Python installation (/usr/local, Homebrew) must never
// be described as something to delete.
func (w textWriter) envInfo() (dir string, venv bool) {
	if len(w.d.iocs) > 0 {
		return sitePackagesEnv(w.d.iocs[0].Path)
	}
	if w.f.Item != nil && w.f.Item.Location != "" {
		return sitePackagesEnv(w.f.Item.Location)
	}
	if len(w.f.Projects) > 0 {
		return w.f.Projects[0].Path, false
	}
	return "", false
}

// sitePackagesEnv finds the environment of a path inside site-packages.
// For a virtualenv (".venv/lib/python3.12/site-packages/x") it returns the
// venv root and true. For anything else (a system or Homebrew Python) it
// returns the site-packages directory itself and false.
func sitePackagesEnv(path string) (string, bool) {
	p := filepath.ToSlash(path)
	i := strings.LastIndex(p, "/site-packages")
	if i < 0 {
		return filepath.Dir(p), false
	}
	sp := p[:i+len("/site-packages")]
	// .../lib/python3.12/site-packages (Unix) or .../Lib/site-packages (Windows).
	root := filepath.ToSlash(filepath.Dir(sp))
	if strings.HasPrefix(filepath.Base(root), "python") {
		root = filepath.ToSlash(filepath.Dir(root))
	}
	if b := filepath.Base(root); b == "lib" || b == "Lib" {
		root = filepath.ToSlash(filepath.Dir(root))
	}
	if isVirtualenv(root) {
		return root, true
	}
	return sp, false
}

// isVirtualenv recognizes the usual names and homes of virtual environments.
func isVirtualenv(root string) bool {
	switch filepath.Base(root) {
	case ".venv", "venv", "env", ".virtualenv":
		return true
	}
	for _, marker := range []string{"/pipx/venvs/", "/uv/tools/", "/virtualenvs/", "/.tox/", "/pypoetry/virtualenvs/"} {
		if strings.Contains(root+"/", marker) {
			return true
		}
	}
	return false
}

func (w textWriter) dontRun() string {
	env := w.env()
	eco := ""
	if c := w.d.compromise; c != nil {
		eco = c.Ecosystem
	}
	if w.f.Item != nil && w.f.Item.Ecosystem != "" {
		eco = w.f.Item.Ecosystem
	}
	switch {
	case w.f.Item != nil && w.f.Item.Kind == model.KindContainerImage:
		return "Stop: don't start containers from this image, and stop any that are running."
	case eco == "PyPI" && env != "":
		return fmt.Sprintf("Stop: don't run python or pip in %s until it's cleaned up. The malware runs every time Python starts there, including pip itself.", env)
	case eco == "npm" && env != "":
		return fmt.Sprintf("Stop: don't run npm, node or the project's scripts in %s until it's cleaned up.", env)
	case w.f.Item != nil:
		return fmt.Sprintf("Stop: don't run %s again until it's removed.", w.f.Item.Name)
	}
	return "Stop: don't run the affected software until it's cleaned up."
}

// iocSteps lists indicators found, or which ones to look for.
func (w textWriter) iocSteps() []string {
	if len(w.d.iocs) > 0 {
		var paths []string
		for _, e := range w.d.iocs {
			paths = append(paths, textsafe.Clean(e.Path, 300))
		}
		return []string{"Indicators of compromise found on disk: " + strings.Join(paths, ", ") + ". The malware most likely ran on this machine."}
	}
	c := w.d.compromise
	if c == nil || len(c.IoCs) == 0 {
		return []string{"Check whether this version was ever installed: look at the lockfile's history (`git log -p` on it) and your package caches."}
	}
	var names []string
	for _, ioc := range c.IoCs {
		names = append(names, textsafe.Clean(ioc.Path, 120))
	}
	return []string{
		"Look for these files (amipatched found none, but check anyway): " + strings.Join(names, ", ") + ".",
		"Check whether this version was ever installed: look at the lockfile's history (`git log -p` on it) and your package caches.",
	}
}

func (w textWriter) exposedStep() string {
	cats := []string{"environment variables", "SSH keys", "cloud credentials"}
	if c := w.d.compromise; c != nil && len(c.Exposed) > 0 {
		cats = cleanList(c.Exposed, 10, 120)
	}
	return "Assume these were exposed (amipatched never reads them): " + strings.Join(cats, "; ") +
		". Typical places: shell startup files with exported tokens, ~/.ssh, ~/.aws, ~/.config/gcloud, ~/.azure, ~/.kube, ~/.npmrc, ~/.pypirc and .env files in your projects."
}

// rotationStep is a fixed checklist with vendor links.
const rotationStep = "Rotate credentials from a clean machine: cloud keys (AWS https://console.aws.amazon.com/iam/, " +
	"Google Cloud https://console.cloud.google.com/iam-admin/serviceaccounts, Azure https://portal.azure.com), " +
	"GitHub tokens and SSH keys (https://github.com/settings/tokens, https://github.com/settings/keys), " +
	"npm tokens (https://www.npmjs.com/settings/~/tokens), PyPI tokens (https://pypi.org/manage/account/token/), " +
	"and every API key or password in .env files. Make new SSH keys and remove the old ones from servers."

func (w textWriter) cleanupStep() string {
	c := w.d.compromise
	safe, pkg := "", w.shortName()
	if c != nil {
		safe, pkg = textsafe.Clean(c.SafeVersion, 64), cleanName(c.Package)
	}
	env, venv := w.envInfo()
	prefix := "Clean up (amipatched shows this but never runs it): "
	switch {
	case w.f.Item != nil && w.f.Item.Kind == model.KindContainerImage:
		return prefix + fmt.Sprintf("remove the image (`docker image rm %s`) and switch to %s, pinned by digest.", w.subject(), orThis(safe, "a known-safe tag"))
	case c != nil && c.Ecosystem == "PyPI" && !venv && env != "":
		return prefix + fmt.Sprintf("this is a shared Python installation, so don't delete the folder. Remove %s and the files listed above from %s by hand (or reinstall that Python), then install %s from a pinned lockfile (%s) in a fresh virtual environment.", pkg, env, pkg, pinned(pkg, "==", safe))
	case c != nil && c.Ecosystem == "PyPI":
		return prefix + fmt.Sprintf("delete %s and recreate it with a Python you trust, then install %s from a pinned lockfile (%s).", orThis(env, "the environment"), pkg, pinned(pkg, "==", safe))
	case c != nil && c.Ecosystem == "npm":
		return prefix + fmt.Sprintf("delete node_modules in %s, pin %s in package.json and the lockfile (%s), then reinstall with `npm ci --ignore-scripts`.", orThis(env, "the project"), pkg, pinned(pkg, "@", safe))
	case safe != "":
		return prefix + fmt.Sprintf("remove %s and reinstall version %s from a verified source.", pkg, safe)
	}
	return prefix + fmt.Sprintf("remove %s completely; there is no known-safe version.", orThis(pkg, "it"))
}

// pinned writes "litellm==1.106.2" or explains that there's no safe version.
func pinned(pkg, sep, safe string) string {
	if safe == "" {
		return "no known-safe version: remove it"
	}
	return "`" + pkg + sep + safe + "`"
}

func orThis(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func managerOr(manager, fallback string) string {
	if manager == "" {
		return fallback
	}
	return managerDisplay(manager)
}
