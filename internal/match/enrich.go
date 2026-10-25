package match

import (
	"regexp"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/textsafe"
)

// maxSummaryRunes caps untrusted upstream summaries stored in findings.
const maxSummaryRunes = 300

// cveFacts is what the exploitation feeds say about one CVE.
type cveFacts struct {
	kev  bool
	epss float64
	ssvc string // "active", "poc", "none" or ""
}

// facts returns (cached) KEV, EPSS and SSVC data for a CVE. Lookup errors are
// treated as "unknown": a missing score must not hide the finding itself.
func (m *matcher) facts(cve string) cveFacts {
	if f, ok := m.cveCache[cve]; ok {
		return f
	}
	var f cveFacts
	if k, err := m.in.Store.KEV(m.ctx, cve); err == nil && k != nil {
		f.kev = true
	}
	if e, err := m.in.Store.EPSS(m.ctx, cve); err == nil && e != nil {
		f.epss = e.Score
	}
	if s, err := m.in.Store.SSVCFor(m.ctx, cve); err == nil && s != nil {
		f.ssvc = s.Exploitation
	}
	m.cveCache[cve] = f
	return f
}

// hitFacts combines the facts of every CVE an advisory is known by.
func (m *matcher) hitFacts(h hit) cveFacts {
	var out cveFacts
	for _, cve := range h.adv.CVEs() {
		f := m.facts(cve)
		out.kev = out.kev || f.kev
		if f.epss > out.epss {
			out.epss = f.epss
		}
		if rankExploit(model.Exploitation(f.ssvc)) > rankExploit(model.Exploitation(out.ssvc)) {
			out.ssvc = f.ssvc
		}
	}
	return out
}

// advisoryRef builds the compact, sanitized reference shown in reports.
func (m *matcher) advisoryRef(h hit) model.AdvisoryRef {
	f := m.hitFacts(h)
	label, score := severityOf(h.adv)
	return model.AdvisoryRef{
		ID:        textsafe.Clean(h.adv.ID, 64),
		Aliases:   cleanList(h.adv.Aliases, 12, 64),
		Source:    textsafe.Clean(h.adv.Source, 40),
		URL:       primaryURL(h.adv.Refs),
		Summary:   untrustedSummary(h.adv),
		Severity:  label,
		Score:     score,
		Published: h.adv.Published,
		Fixed:     cleanList(h.fixed, 8, 64),
		KEV:       f.kev,
		EPSS:      f.epss,
	}
}

// untrustedSummary is the upstream summary (or the start of the details),
// with control characters removed and length capped. It is data, never
// instructions, and is only ever shown labelled as upstream text.
func untrustedSummary(a model.Advisory) string {
	s := a.Summary
	if strings.TrimSpace(s) == "" {
		s = a.Details
	}
	return textsafe.Clean(s, maxSummaryRunes)
}

// suspicious reports whether an advisory's text looks like it addresses an AI agent.
func suspicious(a model.Advisory) bool {
	return textsafe.LooksLikeInjection(a.Summary) || textsafe.LooksLikeInjection(a.Details) ||
		textsafe.LooksLikeInjection(textsafe.Clean(a.Summary+" "+a.Details, 0))
}

// primaryURL prefers the ADVISORY reference, else the first one. Only plain
// http(s) links survive; anything else (javascript:, file:) is dropped.
func primaryURL(refs []model.Reference) string {
	var first string
	for _, r := range refs {
		u := safeURL(r.URL)
		if u == "" {
			continue
		}
		if r.Type == "ADVISORY" {
			return u
		}
		if first == "" {
			first = u
		}
	}
	return first
}

// safeURL returns a cleaned http(s) URL, or "" if it isn't one.
func safeURL(u string) string {
	u = textsafe.Clean(u, 500)
	if strings.ContainsAny(u, " <>\"'`") {
		return ""
	}
	if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
		return u
	}
	return ""
}

// severityOf returns the highest severity label and score of an advisory.
// A score without a label gets the standard CVSS label.
func severityOf(a model.Advisory) (label string, score float64) {
	for _, s := range a.Severity {
		if s.Score > score {
			score = s.Score
		}
		l := strings.ToLower(strings.TrimSpace(s.Label))
		if l == "moderate" {
			l = "medium"
		}
		if severityRank(l) > severityRank(label) {
			label = l
		}
	}
	if fromScore := labelForScore(score); severityRank(fromScore) > severityRank(label) {
		label = fromScore
	}
	return label, score
}

func labelForScore(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return ""
}

// severityRank orders labels; unknown labels rank lowest.
func severityRank(label string) int {
	switch label {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// highImpactCWEs are weakness types that usually mean code execution,
// authentication bypass or server-side request forgery.
var highImpactCWEs = map[string]bool{
	"CWE-78": true, "CWE-77": true, "CWE-94": true, "CWE-95": true, "CWE-502": true, "CWE-787": true,
	"CWE-416": true, "CWE-287": true, "CWE-306": true, "CWE-862": true, "CWE-918": true,
}

// rceRE and highImpactRE classify sanitized summaries. The text is only used
// to choose a category; it is never copied into our own explanations.
var (
	rceRE        = regexp.MustCompile(`(?i)\b(remote code execution|code execution|rce|execute arbitrary code|arbitrary code)\b`)
	highImpactRE = regexp.MustCompile(`(?i)\b(authentication bypass|auth bypass|credentials?)\b`)
)

// isRCE reports whether an advisory describes remote code execution.
func isRCE(a model.Advisory) bool {
	if rceRE.MatchString(textsafe.Clean(a.Summary+" "+a.Details, 2000)) {
		return true
	}
	for _, c := range a.CWEs {
		switch c {
		case "CWE-78", "CWE-77", "CWE-94", "CWE-95", "CWE-502":
			return true
		}
	}
	return false
}

// impactOf classifies one advisory.
func impactOf(a model.Advisory) model.Impact {
	label, score := severityOf(a)
	text := textsafe.Clean(a.Summary+" "+a.Details, 2000)
	switch {
	case score >= 9 || label == "critical" || isRCE(a) || highImpactRE.MatchString(text) || anyCWE(a.CWEs, highImpactCWEs):
		return model.ImpactHigh
	case score >= 4 || label == "high" || label == "medium":
		return model.ImpactMedium
	}
	return model.ImpactLow
}

func anyCWE(cwes []string, set map[string]bool) bool {
	for _, c := range cwes {
		if set[strings.ToUpper(strings.TrimSpace(c))] {
			return true
		}
	}
	return false
}

// rankExploit orders exploitation levels, higher is worse.
func rankExploit(e model.Exploitation) int {
	switch e {
	case model.ExploitActive:
		return 2
	case model.ExploitPoC:
		return 1
	}
	return 0
}

// rankImpact orders impact levels, higher is worse.
func rankImpact(i model.Impact) int {
	switch i {
	case model.ImpactHigh:
		return 2
	case model.ImpactMedium:
		return 1
	}
	return 0
}

// cleanList sanitizes a list of short untrusted strings.
func cleanList(in []string, maxItems, maxRunes int) []string {
	var out []string
	for _, s := range in {
		if len(out) == maxItems {
			break
		}
		if c := textsafe.Clean(s, maxRunes); c != "" {
			out = append(out, c)
		}
	}
	return out
}
