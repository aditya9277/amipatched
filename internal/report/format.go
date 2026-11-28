package report

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/textsafe"
	"github.com/aditya9277/amipatched/internal/version"
)

// defaultWidth is used when the terminal width is unknown.
const defaultWidth = 100

// ANSI styles. They are only ever written by us, and only when Options.Color
// is set; data passes through clean() first, which strips any escape codes.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[1;31m"
	ansiYellow = "\x1b[33m"
)

// clean makes data safe for a terminal: no control or escape characters.
func clean(s string) string { return textsafe.Clean(s, 0) }

// style wraps s in an ANSI style when color is on.
func style(opt Options, code, s string) string {
	if !opt.Color || s == "" {
		return s
	}
	return code + s + ansiReset
}

func width(opt Options) int {
	if opt.Width <= 0 {
		return defaultWidth
	}
	if opt.Width < 40 {
		return 40
	}
	return opt.Width
}

// bucketLabel is the short label shown before a finding.
func bucketLabel(b model.Bucket) string {
	switch b {
	case model.BucketActNow:
		return "ACT NOW"
	case model.BucketThisWeek:
		return "THIS WEEK"
	case model.BucketWhenConv:
		return "WHEN CONVENIENT"
	}
	return "FYI"
}

// bucketTitle is the heading for a bucket section.
func bucketTitle(b model.Bucket) string {
	switch b {
	case model.BucketActNow:
		return "Act now"
	case model.BucketThisWeek:
		return "This week"
	case model.BucketWhenConv:
		return "When convenient"
	}
	return "FYI"
}

func bucketStyle(b model.Bucket) string {
	switch b {
	case model.BucketActNow:
		return ansiRed
	case model.BucketThisWeek:
		return ansiYellow
	}
	return ansiDim
}

// allBuckets in display order.
var allBuckets = []model.Bucket{model.BucketActNow, model.BucketThisWeek, model.BucketWhenConv, model.BucketFYI}

// wrap breaks text into lines of at most w runes (words longer than w are
// kept whole).
func wrap(text string, w int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= w:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// ago writes how long before now t was: "2h ago", "9 days ago".
func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

// oldestSync returns the oldest successful sync among sources that have one.
func oldestSync(fresh []model.SourceStatus) time.Time {
	var oldest time.Time
	for _, s := range fresh {
		if s.LastSuccess.IsZero() {
			continue
		}
		if oldest.IsZero() || s.LastSuccess.Before(oldest) {
			oldest = s.LastSuccess
		}
	}
	return oldest
}

// dataTrustworthy reports whether the advisory data is complete and fresh
// enough to claim "nothing needs attention".
func dataTrustworthy(r *model.Report) bool {
	if len(r.Freshness) == 0 {
		return false
	}
	for _, s := range r.Freshness {
		if s.Stale || s.LastSuccess.IsZero() || s.LastError != "" {
			return false
		}
	}
	return true
}

// isDataWarning reports warnings about advisory data freshness.
func isDataWarning(w string) bool { return strings.HasPrefix(w, dataWarningPrefix) }

// attention counts findings outside FYI.
func attention(r *model.Report) []model.Finding {
	var out []model.Finding
	for _, f := range r.Findings {
		if f.Bucket != model.BucketFYI {
			out = append(out, f)
		}
	}
	return out
}

// planTarget is what to type after `amipatched plan`.
func planTarget(f *model.Finding) string {
	if f.Item != nil && f.Item.Name != "" {
		return clean(f.Item.Name)
	}
	return f.ID
}

// nextCommand is the one command to run next for a finding.
func nextCommand(f *model.Finding) string {
	if f.Plannable && f.Kind != model.FindingCompromised {
		return "amipatched plan " + shellQuote(planTarget(f))
	}
	return "amipatched explain " + f.ID
}

// riskWords describes an update from the installed to the fixed version.
func riskWords(f *model.Finding) string {
	if f.Item == nil || f.FixedVersion == "" {
		return ""
	}
	switch f.Kind {
	case model.FindingEOL:
		return "Major upgrade: test your projects."
	case model.FindingCompromised:
		return ""
	}
	if f.Item.Kind == model.KindBinary {
		return "Rebuild with a newer Go; low risk."
	}
	switch version.Bump(f.Item.Version, f.FixedVersion) {
	case "patch":
		return "Low risk (patch release)."
	case "minor":
		return "Medium risk (minor release): run your tests."
	}
	return "High risk (major version): expect breaking changes."
}

// reversibilityHint tells people up front whether they can go back.
func reversibilityHint(f *model.Finding) string {
	if f.Item == nil || !f.FixAvailable {
		return ""
	}
	switch f.Item.Kind {
	case model.KindRuntime:
		return "Installs side by side, so you can switch back."
	case model.KindPackage:
		return "Lockfile change: can be undone."
	case model.KindOSPackage:
		return "System package: hard to undo."
	case model.KindBrewFormula:
		return "Homebrew upgrades may not be reversible."
	}
	return ""
}

// fixLine is the one-line fix summary used by the terminal view.
func fixLine(f *model.Finding) string {
	switch f.Kind {
	case model.FindingCompromised:
		return "Incident response, not an update. See the steps:"
	case model.FindingEOL:
		if f.FixedVersion != "" {
			return "Move to " + clean(f.FixedVersion) + " (a supported line). " + riskWords(f)
		}
		return "Move to a supported release line."
	case model.FindingNoFix:
		return "No fix yet. amipatched re-checks on every scan."
	case model.FindingHeadsUp:
		return "Nothing to install yet."
	case model.FindingPosture:
		if len(f.Advice) > 0 {
			return clean(f.Advice[0])
		}
		return ""
	}
	if !f.FixAvailable || f.FixedVersion == "" {
		if len(f.Advice) > 0 {
			return clean(f.Advice[0])
		}
		return ""
	}
	// FixedVersion is the first fixed release; the plan picks the exact one
	// (it skips releases their publisher withdrew), hence "or newer".
	return strings.TrimSpace(fmt.Sprintf("update to %s or newer. %s %s", clean(f.FixedVersion), riskWords(f), reversibilityHint(f)))
}

// excludedLine says which directories were skipped at the user's request.
// It is always shown, so an exclusion (yours, or one an agent asked for) is
// never silent.
func excludedLine(r *model.Report, home string) string {
	if len(r.Excluded) == 0 {
		return ""
	}
	var ps []string
	for _, e := range r.Excluded {
		ps = append(ps, clean(textsafe.RedactHome(home, e)))
	}
	return "Skipped at your request: " + strings.Join(ps, ", ")
}

// usedBy summarizes projects for one line: "shop-api (looks deployed: fly.toml), blog".
func usedBy(f *model.Finding) string {
	if len(f.Projects) == 0 {
		return ""
	}
	// Deployed projects first: they are the reason a finding is urgent.
	projects := append([]model.ProjectRef{}, f.Projects...)
	sort.SliceStable(projects, func(i, j int) bool { return projects[i].Deployed && !projects[j].Deployed })
	var parts []string
	for i, p := range projects {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("and %d more", len(f.Projects)-3))
			break
		}
		s := clean(p.Name)
		if p.Deployed {
			s += " (looks deployed: " + clean(p.DeployHint()) + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// shellQuote quotes an argument for display (never executed).
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=:@+,%", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// argvLine renders a command for display, one quoted argument at a time.
func argvLine(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = shellQuote(clean(a))
	}
	return strings.Join(parts, " ")
}

// day formats a date as "21 Oct 2026".
func day(t time.Time) string { return t.UTC().Format("2 Jan 2006") }

// confidenceWords explains a confidence level.
func confidenceWords(c model.Confidence) string {
	switch c {
	case model.Confirmed:
		return "confirmed (direct evidence and authoritative data)"
	case model.Likely:
		return "likely (strong evidence, but not a direct version-range match)"
	case model.Possible:
		return "possible (weak evidence or lagging data; check the vendor's advisory)"
	}
	return string(c)
}

// exploitWords describes exploitation for people.
func exploitWords(f *model.Finding) string {
	switch f.Exploitation {
	case model.ExploitActive:
		if f.KEV {
			return "actively exploited (CISA KEV)"
		}
		return "actively exploited"
	case model.ExploitPoC:
		return "public exploit code exists"
	}
	return "not known to be exploited"
}

// riskClassWords explains a plan risk class.
func riskClassWords(r model.RiskClass) string {
	switch r {
	case model.RiskPatch:
		return "patch: same release line, low risk"
	case model.RiskMinor:
		return "minor: new features in the same major version, medium risk"
	case model.RiskMajor:
		return "major: may break your project, high risk"
	case model.RiskRuntime:
		return "runtime install: installed side by side, the old version stays"
	case model.RiskSwitch:
		return "runtime switch: changes which version your project uses, high risk"
	case model.RiskSystem:
		return "system: changes system packages and needs sudo, high risk"
	}
	return string(r)
}

// reversibilityWords explains whether a step can be undone.
func reversibilityWords(r model.Reversibility) string {
	switch r {
	case model.Reversible:
		return "can be undone with `amipatched undo`"
	case model.ReversibleOnline:
		return "can be undone with `amipatched undo` (needs internet to reinstall the old version)"
	}
	return "cannot be undone automatically"
}
