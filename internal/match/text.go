package match

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/textsafe"
	"github.com/amipatched/amipatched/internal/version"
)

// textWriter writes a finding's Title and Explanation (this file) and Advice
// (advice.go). Every sentence comes from a template filled with structured,
// sanitized fields. Upstream prose (advisory summaries, announcement titles)
// is never pasted in: it stays in AdvisoryRef.Summary, labelled as untrusted.
type textWriter struct {
	d *draft
	f *model.Finding
}

// --- names ---

// runtimeNames are the names people know runtimes by.
var runtimeNames = map[string]string{
	model.RuntimeNode: "Node.js", model.RuntimePHP: "PHP", model.RuntimePython: "Python",
	model.RuntimeGo: "Go", model.RuntimeRuby: "Ruby", model.RuntimeJava: "Java",
	model.RuntimeRust: "Rust", model.RuntimeDotnet: ".NET", model.RuntimeDeno: "Deno", model.RuntimeBun: "Bun",
}

// runtimeDisplay returns "Node.js" for "node".
func runtimeDisplay(name string) string {
	if n, ok := runtimeNames[name]; ok {
		return n
	}
	return cleanName(name)
}

// managerNames are display names for installers.
var managerNames = map[string]string{"brew": "Homebrew", "system": "system install", "apt": "apt", "dnf": "dnf"}

func managerDisplay(manager string) string {
	if n, ok := managerNames[manager]; ok {
		return n
	}
	return cleanName(manager)
}

// cleanName sanitizes a name from the inventory for use inside our sentences.
func cleanName(s string) string { return textsafe.Clean(s, 80) }

// subject names the primary item: "PHP 8.3.30 (Homebrew)", "lodash 4.17.20".
func (w textWriter) subject() string {
	if w.f.Item == nil {
		return "this software"
	}
	it := w.f.Item
	switch it.Kind {
	case model.KindRuntime:
		s := runtimeDisplay(it.Name) + " " + it.Version
		if it.Manager != "" {
			s += " (" + managerDisplay(it.Manager) + ")"
		}
		return s
	case model.KindBinary:
		return it.Name
	case model.KindContainerImage:
		repo, tag := imageRef(*it)
		if tag == "" {
			return cleanName(repo)
		}
		return cleanName(repo) + ":" + cleanName(tag)
	case model.KindBrewFormula, model.KindBrewCask:
		return it.Name + " " + it.Version + " (Homebrew)"
	case model.KindOSPackage:
		return it.Name + " " + it.Version + " (system package)"
	}
	return it.Name + " " + it.Version
}

// shortName is what a person would type: "php", "lodash".
func (w textWriter) shortName() string {
	if w.f.Item == nil {
		return ""
	}
	return w.f.Item.Name
}

// --- titles ---

func (w textWriter) title() string {
	d, f := w.d, w.f
	switch f.Kind {
	case model.FindingCompromised:
		return w.compromisedTitle()
	case model.FindingHeadsUp:
		return fmt.Sprintf("A %s security release was announced", runtimeDisplay(d.headsUp.Product))
	case model.FindingPosture:
		return textsafe.Clean(d.obs.Title, 160)
	case model.FindingTrust:
		if d.obs != nil {
			return textsafe.Clean(d.obs.Title, 160)
		}
		return w.subject() + ": " + textsafe.Clean(d.trust[0].floor.Title, 160) + w.usedIn()
	case model.FindingEOL:
		s := w.subject() + " is end-of-life: it gets no security fixes"
		if len(d.hits) > 0 {
			s += ", including " + plural(len(d.hits), "known vulnerability", "known vulnerabilities")
		}
		return s + w.usedIn()
	case model.FindingNoFix:
		return w.subject() + " has " + bugPhrase(d.hits) + " with no fix yet" + w.usedIn()
	}
	if d.latest != nil {
		return fmt.Sprintf("%s %s is older than the latest security update (%s)", runtimeDisplay(f.Item.Name), f.Item.Version, f.FixedVersion)
	}
	if d.goBinary {
		return fmt.Sprintf("%s was built with Go %s, which has %s", f.Item.Name, goVersion(f.Item.Meta["go_toolchain"]), bugPhrase(d.hits))
	}
	return w.subject() + " has " + bugPhrase(d.hits) + w.usedIn()
}

func (w textWriter) compromisedTitle() string {
	d, f := w.d, w.f
	when := ""
	if d.compromise != nil {
		if t, err := time.Parse("2006-01-02", d.compromise.Date); err == nil {
			when = " (published by attackers on " + day(t) + ")"
		}
	}
	switch {
	case f.Item == nil && d.compromise != nil:
		return fmt.Sprintf("Files left by the %s malware were found (%s)", cleanName(d.compromise.Package), strings.Join(iocNames(d.iocs), ", "))
	case f.Item == nil:
		return "Signs of known malware were found"
	case f.Item.Kind == model.KindContainerImage:
		return w.subject() + " is a malicious container image" + when
	case when != "":
		return w.subject() + " is malware" + when
	}
	return w.subject() + " is a known malicious release"
}

// usedIn adds " (used in 6 projects)" when a finding spans several projects.
func (w textWriter) usedIn() string {
	if n := len(w.f.Projects); n > 1 {
		return fmt.Sprintf(" (used in %d projects)", n)
	}
	return ""
}

// bugPhrase counts advisories in words: "2 critical remote-code-execution
// bugs", "a high-severity bug", "3 security bugs (worst: critical)".
func bugPhrase(hits []hit) string {
	allRCE, sameLabel := true, true
	worst := ""
	for i, h := range hits {
		label, _ := severityOf(h.adv)
		if i == 0 {
			worst = label
		} else if label != worst {
			sameLabel = false
		}
		if severityRank(label) > severityRank(worst) {
			worst = label
		}
		allRCE = allRCE && isRCE(h.adv)
	}
	noun := "security bug"
	if allRCE {
		noun = "remote-code-execution bug"
	}
	sev := severityWord(worst)
	switch {
	case len(hits) == 1 && sev != "":
		return "a " + sev + " " + noun
	case len(hits) == 1:
		return "a " + noun
	case sameLabel && sev != "":
		return fmt.Sprintf("%d %s %ss", len(hits), sev, noun)
	case sev != "":
		return fmt.Sprintf("%d %ss (worst: %s)", len(hits), noun, worst)
	}
	return fmt.Sprintf("%d %ss", len(hits), noun)
}

func severityWord(label string) string {
	switch label {
	case "critical":
		return "critical"
	case "high", "medium", "low":
		return label + "-severity"
	}
	return ""
}

// --- explanations ---

// explanation is 2–4 short sentences: what it is (defining jargon), who it
// affects here, and what the fix is and how risky it is. Notes collected
// while matching (Bitnami lag, upcoming EOL, trust) follow.
func (w textWriter) explanation() string {
	var s []string
	switch w.f.Kind {
	case model.FindingCompromised:
		s = w.compromisedExplanation()
	case model.FindingHeadsUp:
		s = w.headsUpExplanation()
	case model.FindingPosture, model.FindingTrust:
		if w.d.obs != nil {
			s = []string{textsafe.Clean(w.d.obs.Detail, 600), w.who()}
		} else {
			s = append(s, w.trustDetails()...)
			s = append(s, w.who(), w.fixSentence())
		}
	case model.FindingEOL:
		s = w.eolExplanation()
	default:
		s = w.vulnerableExplanation()
	}
	if w.f.Kind != model.FindingTrust {
		s = append(s, w.trustDetails()...)
	}
	s = append(s, w.d.notes...)
	return joinSentences(s)
}

func (w textWriter) vulnerableExplanation() []string {
	d, f := w.d, w.f
	if d.latest != nil {
		return []string{
			fmt.Sprintf("%s publishes security fixes as regular updates without machine-readable version ranges, so amipatched compares your version with the newest security release of the %s line.", runtimeDisplay(f.Item.Name), d.latest.Cycle),
			w.who(), w.fixSentence(),
		}
	}
	var s []string
	if d.goBinary {
		s = append(s, fmt.Sprintf("%s was built with Go %s, and the standard library in that Go version is affected by %s.", f.Item.Name, goVersion(f.Item.Meta["go_toolchain"]), idList(d.hits)),
			"Go programs carry their own copy of the standard library, so updating Go doesn't fix programs that were already built.")
	} else {
		s = append(s, fmt.Sprintf("%s is affected by %s.", w.subject(), idList(d.hits)))
	}
	s = append(s, w.teach()...)
	s = append(s, w.who())
	if f.Kind == model.FindingNoFix {
		s = append(s, "No fixed version exists yet; amipatched checks again on every scan and will tell you when one appears.")
	} else {
		s = append(s, w.fixSentence())
		if n := noFixCount(d.hits); n > 0 {
			s = append(s, plural(n, "of these issues has", "of these issues have")+" no fix yet.")
		}
	}
	if d.goBinary {
		s = append(s, "Binaries don't come with call-graph data, so it may not use the vulnerable code; rebuilding is still the safe choice.")
	}
	return s
}

// teach defines the jargon this finding depends on.
func (w textWriter) teach() []string {
	var s []string
	rce, kev, poc := 0, 0, false
	for _, ref := range w.f.Advisories {
		if ref.KEV {
			kev++
		}
	}
	for _, h := range w.d.hits {
		if isRCE(h.adv) {
			rce++
		}
	}
	if w.f.Exploitation == model.ExploitPoC {
		poc = true
	}
	if rce > 0 {
		s = append(s, "Remote code execution (RCE) means an attacker who can reach it could run their own commands on the machine.")
	}
	switch {
	case kev == 1 && len(w.f.Advisories) == 1:
		s = append(s, "CISA lists it as actively exploited: attackers are using it right now.")
	case kev > 0:
		s = append(s, fmt.Sprintf("CISA lists %d of them as actively exploited: attackers are using them right now.", kev))
	case poc:
		s = append(s, "Public exploit code exists, so attacks are easy to attempt.")
	}
	return s
}

func (w textWriter) eolExplanation() []string {
	d, f := w.d, w.f
	line := runtimeDisplay(f.Item.Name) + " " + d.eol.Cycle
	first := fmt.Sprintf("End-of-life (EOL) means the %s line no longer gets security fixes, so new vulnerabilities in it will never be fixed.", line)
	if d.eol.EOL != nil {
		first = fmt.Sprintf("End-of-life (EOL) means the %s line stopped getting security fixes on %s, so new vulnerabilities in it will never be fixed.", line, day(*d.eol.EOL))
	}
	s := []string{first}
	if len(d.hits) > 0 {
		s = append(s, fmt.Sprintf("Known issues already affect it: %s.", idList(d.hits)))
	}
	s = append(s, w.who())
	if d.upgradeTo != nil {
		lts := ""
		if d.upgradeTo.LTS {
			lts = "long-term support, "
		}
		s = append(s, fmt.Sprintf("Moving to %s %s (%scurrently %s) is a major upgrade, so test your projects after switching.",
			runtimeDisplay(f.Item.Name), textsafe.Clean(d.upgradeTo.Cycle, 20), lts, f.FixedVersion))
	} else {
		s = append(s, "Move to a release line that is still supported.")
	}
	return s
}

func (w textWriter) compromisedExplanation() []string {
	d := w.d
	var s []string
	if c := d.compromise; c != nil {
		s = append(s, textsafe.Clean(c.Title, 200)+".", textsafe.Clean(c.Payload, 500))
	} else {
		s = append(s, fmt.Sprintf("%s is listed as malicious (%s): attackers published it to steal data or take over machines.", w.subject(), idList(d.hits)))
	}
	s = append(s, "This isn't a normal bug: updating isn't enough, because the malware may already have run and taken credentials.")
	if len(d.iocs) > 0 {
		s = append(s, fmt.Sprintf("Signs of it were found on this machine: %s.", strings.Join(iocNames(d.iocs), ", ")))
	}
	if w.f.Item != nil {
		s = append(s, w.who())
	}
	return s
}

func (w textWriter) headsUpExplanation() []string {
	h := w.d.headsUp
	var have []string
	for _, it := range w.d.items {
		have = append(have, runtimeDisplay(it.Name)+" "+cleanName(it.Version))
	}
	return []string{
		fmt.Sprintf("%s's maintainers announced an upcoming security release (%s, %s).", runtimeDisplay(h.Product), textsafe.Clean(h.Source, 40), day(h.Published)),
		fmt.Sprintf("You have %s installed.", listNames(have, 3)),
		"There's nothing to install yet: once the release is out, a new scan shows whether your version is affected and what to update to.",
	}
}

// trustDetails explains trust floors attached to this finding.
func (w textWriter) trustDetails() []string {
	var s []string
	for _, th := range w.d.trust {
		s = append(s, textsafe.Clean(th.floor.Detail, 600))
	}
	return s
}

// who says which projects (or what role on this machine) the finding touches.
func (w textWriter) who() string {
	f := w.f
	var deployed, others []string
	for _, p := range f.Projects {
		if p.Deployed {
			deployed = append(deployed, fmt.Sprintf("%s (looks deployed: %s)", p.Name, deployHint(p)))
		} else {
			others = append(others, p.Name)
		}
	}
	switch {
	case len(deployed) > 0:
		return "It is used by " + listNames(append(deployed, others...), 3) + "."
	case len(others) > 0 && f.Exposure == model.ExposureDormant:
		return "It is only used by " + listNames(others, 3) + ", which hasn't been touched in months."
	case len(others) > 3:
		return fmt.Sprintf("It is used in %d projects: %s.", len(others), listNames(others, 3))
	case len(others) > 0:
		return "It is used by " + listNames(others, 3) + "."
	}
	if f.Item == nil {
		return ""
	}
	switch f.Item.Kind {
	case model.KindRuntime:
		if f.Item.OnPath {
			return fmt.Sprintf("It is the default %s on your PATH.", f.Item.Name)
		}
		if f.Exposure == model.ExposureDormant {
			return "No project seems to use it and it isn't the default on your PATH."
		}
	case model.KindGlobalPackage:
		return "It is installed globally, outside any project."
	case model.KindBinary:
		return "It is a program installed on this machine (for example with `go install`)."
	case model.KindOSPackage:
		return "It is a system package on this machine."
	case model.KindContainerImage:
		return "The image is stored locally."
	}
	return ""
}

// deployHint names the file that makes a project look deployed.
func deployHint(p model.ProjectRef) string {
	if len(p.Deploy) == 0 {
		return "deploy config"
	}
	e := p.Deploy[0]
	if e.Path != "" {
		rel := e.Path
		if p.Path != "" && hasPathPrefix(e.Path, p.Path) {
			rel = strings.TrimLeft(strings.TrimPrefix(e.Path, p.Path), `/\`)
		}
		if rel != "" {
			return filepath.ToSlash(rel)
		}
	}
	return e.Note
}

// fixSentence says what fixes it and how risky the update is.
func (w textWriter) fixSentence() string {
	f := w.f
	if !f.FixAvailable || f.FixedVersion == "" || f.Item == nil {
		return ""
	}
	if w.d.goBinary || (f.Item.Kind == model.KindBinary && len(w.d.trust) > 0) {
		return fmt.Sprintf("Rebuilding it with Go %s or newer fixes it.", f.FixedVersion)
	}
	current := f.Item.Version
	switch version.Bump(current, f.FixedVersion) {
	case "patch":
		return fmt.Sprintf("Updating to %s fixes it. That's a patch release in the same line, so the risk of breaking something is low.", f.FixedVersion)
	case "minor":
		return fmt.Sprintf("Updating to %s fixes it. That's a minor release: usually compatible, but run your tests.", f.FixedVersion)
	}
	return fmt.Sprintf("Updating to %s fixes it, but that's a major version change, so expect breaking changes and test carefully.", f.FixedVersion)
}

// --- small helpers ---

// idList names advisories by their most recognizable IDs: "CVE-1, CVE-2 and 3 more".
func idList(hits []hit) string {
	var ids []string
	for _, h := range hits {
		ids = append(ids, displayID(h.adv))
	}
	return listNames(ids, 3)
}

// listNames joins names as "a, b and c" or "a, b, c and 4 more".
func listNames(names []string, max int) string {
	switch {
	case len(names) == 0:
		return ""
	case len(names) == 1:
		return names[0]
	case len(names) <= max:
		return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
	}
	return strings.Join(names[:max], ", ") + fmt.Sprintf(" and %d more", len(names)-max)
}

// iocNames returns the file names of IoC evidence.
func iocNames(ev []model.Evidence) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range ev {
		n := textsafe.Clean(filepath.Base(e.Path), 80)
		if n != "" && n != "." && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

func noFixCount(hits []hit) int {
	n := 0
	for _, h := range hits {
		if h.noFix() {
			n++
		}
	}
	return n
}

// goVersion turns "go1.26.4" into "1.26.4".
func goVersion(tc string) string { return cleanName(strings.TrimPrefix(tc, "go")) }

// day formats a date the way people write it: "21 Oct 2026".
func day(t time.Time) string { return t.UTC().Format("2 Jan 2006") }

// joinSentences joins non-empty sentences with single spaces.
func joinSentences(parts []string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}
