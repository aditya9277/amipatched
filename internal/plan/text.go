package plan

import (
	"fmt"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/registry"
	"github.com/amipatched/amipatched/internal/update/managers"
)

// Plain-language text written by amipatched itself. Nothing here copies
// upstream text into a summary (the consent dialog shows these strings).

var runtimeDisplay = map[string]string{
	model.RuntimeNode: "Node.js", model.RuntimePHP: "PHP", model.RuntimePython: "Python", model.RuntimeGo: "Go",
	model.RuntimeRuby: "Ruby", model.RuntimeJava: "Java", model.RuntimeRust: "Rust", model.RuntimeDotnet: ".NET",
	model.RuntimeDeno: "Deno", model.RuntimeBun: "Bun",
}

func display(name string) string {
	if d, ok := runtimeDisplay[name]; ok {
		return d
	}
	return name
}

var managerDisplay = map[string]string{"brew": "Homebrew", "apt": "apt-get", "go": "Go modules", "bundler": "Bundler", "composer": "Composer"}

func managerName(m string) string {
	if d, ok := managerDisplay[m]; ok {
		return d
	}
	return m
}

func riskWords(r model.RiskClass) string {
	switch r {
	case model.RiskPatch:
		return "Low risk (patch release)."
	case model.RiskMinor:
		return "Medium risk (minor release)."
	case model.RiskMajor:
		return "High risk (major upgrade): test your project afterwards."
	case model.RiskRuntime:
		return "Installed side by side; nothing switches over yet."
	case model.RiskSwitch:
		return "Changes which version is used, so test afterwards."
	case model.RiskSystem:
		return "System package: needs your sudo password and can't be undone."
	}
	return ""
}

func stepSummary(inv *model.Inventory, f model.Finding, st model.Step, spec managers.Spec, si stepInput) string {
	it := f.Item
	from, to := st.Target.From, st.Target.To
	var s string
	switch {
	case si.switchPin:
		s = fmt.Sprintf("Switch %s to %s %s (updates %s).", projectName(inv, si.dir), display(it.Name), to, si.pinFile)
	case it.Kind == model.KindPackage:
		s = fmt.Sprintf("Update %s %s → %s in %s (%s).", si.name, from, to, projectName(inv, si.dir), managerName(si.manager))
	case it.Kind == model.KindGlobalPackage:
		s = fmt.Sprintf("Update the globally installed %s %s → %s (%s).", si.name, from, to, managerName(si.manager))
	case si.manager == "brew":
		s = fmt.Sprintf("Upgrade %s %s → %s (Homebrew).", si.name, from, to)
	case it.Kind == model.KindRuntime && f.Kind == model.FindingEOL:
		s = fmt.Sprintf("Install %s %s next to %s %s, which no longer gets security fixes (%s).", display(it.Name), to, display(it.Name), from, managerName(si.manager))
	case it.Kind == model.KindRuntime:
		s = fmt.Sprintf("Install %s %s next to %s (%s).", display(it.Name), to, from, managerName(si.manager))
	case it.Kind == model.KindOSPackage:
		s = fmt.Sprintf("Upgrade the system package %s %s → %s with sudo %s.", si.name, from, to, managerName(si.manager))
	}
	if w := riskWords(st.Risk); w != "" {
		s += " " + w
	}
	if spec.Note != "" {
		s += " " + spec.Note
	}
	return s
}

// planSummary: "3 updates: 2 low-risk patch updates and 1 major Node.js upgrade".
func planSummary(p *model.Plan) string {
	type phrase struct{ one, many string }
	var order []phrase
	count := map[phrase]int{}
	blocked := 0
	for _, s := range p.Steps {
		if s.Blocked != "" {
			blocked++
		}
		var ph phrase
		switch s.Risk {
		case model.RiskPatch:
			ph = phrase{"low-risk patch update", "low-risk patch updates"}
		case model.RiskMinor:
			ph = phrase{"minor update", "minor updates"}
		case model.RiskMajor:
			if managers.Runtime[s.Manager] != nil && runtimeDisplay[s.Target.Name] != "" {
				d := runtimeDisplay[s.Target.Name]
				ph = phrase{"major " + d + " upgrade", "major " + d + " upgrades"}
			} else {
				ph = phrase{"major upgrade", "major upgrades"}
			}
		case model.RiskRuntime:
			ph = phrase{"side-by-side runtime install", "side-by-side runtime installs"}
		case model.RiskSwitch:
			ph = phrase{"runtime switch", "runtime switches"}
		case model.RiskSystem:
			ph = phrase{"system package upgrade (needs sudo)", "system package upgrades (need sudo)"}
		}
		if count[ph] == 0 {
			order = append(order, ph)
		}
		count[ph]++
	}
	var parts []string
	for _, ph := range order {
		if count[ph] == 1 {
			parts = append(parts, "1 "+ph.one)
		} else {
			parts = append(parts, fmt.Sprintf("%d %s", count[ph], ph.many))
		}
	}
	var out string
	switch n := len(p.Steps); n {
	case 0:
		out = "Nothing amipatched can do automatically"
	case 1:
		out = "1 update: " + joinAnd(parts)
	default:
		out = fmt.Sprintf("%d updates: %s", n, joinAnd(parts))
	}
	if blocked > 0 {
		out += fmt.Sprintf("; %d blocked (see why below)", blocked)
	}
	if k := len(p.Skipped); k == 1 {
		out += "; 1 fix you'll need to do yourself"
	} else if k > 1 {
		out += fmt.Sprintf("; %d fixes you'll need to do yourself", k)
	}
	return out + "."
}

func joinAnd(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// notPlannableReason explains, per finding kind, why there is no automated step.
func notPlannableReason(f model.Finding) string {
	switch f.Kind {
	case model.FindingCompromised:
		return "This is a compromised package: it needs incident response (check for signs of infection, rotate credentials), not just an update."
	case model.FindingNoFix:
		return "There's no fixed version yet. amipatched will keep checking."
	case model.FindingTrust:
		return "This is a certificate-trust problem; the fix is rebuilding or updating the affected tool."
	case model.FindingPosture:
		return "This is a settings change, which amipatched explains but doesn't make for you."
	case model.FindingHeadsUp:
		return "This is an announced, upcoming security release; there's nothing to install yet."
	case model.FindingEOL:
		return "Moving off an end-of-life version is a migration; amipatched can only plan it for side-by-side version managers (fnm, volta, mise, asdf, pyenv, rbenv)."
	}
	if f.Item != nil {
		switch m := normalizeManager(f.Item.Manager); {
		case m == "nvm":
			return "nvm is a shell function, not a program, and amipatched never runs commands through a shell."
		case f.Item.Kind == model.KindPackage && (projectManager(f.Item, "") == "pip"):
			return "This project lists its dependencies in requirements.txt, and amipatched doesn't edit files."
		case f.Item.Kind == model.KindPackage && (projectManager(f.Item, "") == "pipenv"):
			return "pipenv can't pin an exact version without editing your Pipfile, and resolving may run package build scripts."
		}
	}
	if !f.FixAvailable || f.FixedVersion == "" {
		return "There's no fixed version to update to."
	}
	return "amipatched doesn't know how to update this automatically yet."
}

// manualFor gives the human instructions for a finding we won't automate.
// Versions and names are validated before they go into a suggested command.
func manualFor(f model.Finding) []string {
	it := f.Item
	if it != nil {
		ver := f.FixedVersion
		okVer := registry.ValidVersion(ver)
		switch m := normalizeManager(it.Manager); {
		case m == "nvm" && okVer:
			return []string{"In your terminal, run: nvm install " + ver, "To make it your default: nvm alias default " + ver}
		case f.Kind == model.FindingTrust && it.Kind == model.KindBinary:
			mod := it.Meta["module"]
			if mod == "" {
				mod = it.Meta["main_module"]
			}
			if mod == "" {
				mod = it.Name
			}
			if registry.ValidName("Go", mod) {
				return append([]string{"Rebuild it with a current Go toolchain: go install " + mod + "@latest"}, f.Advice...)
			}
		case it.Kind == model.KindPackage && projectManager(it, "") == "pip" && okVer && registry.ValidName("PyPI", it.Name):
			return []string{
				"In requirements.txt, change the " + it.Name + " line to: " + it.Name + "==" + ver,
				"Then reinstall in your virtual environment: python -m pip install --only-binary=:all: -r requirements.txt",
			}
		}
	}
	return append([]string{}, f.Advice...)
}
