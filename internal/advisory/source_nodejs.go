package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
)

// nodejsSource syncs Node.js core advisories, releases and the release
// schedule. All three verified 2026-10-26:
//
//   - https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json
//     {"194": {"cve": [...], "vulnerable": "22.x || 24.x || 26.x",
//     "patched": "^22.23.2 || ^24.18.1 || ^26.5.1", "severity": "high", ...}}
//     Note: this index lags the blog; the Oct 2026 release wasn't in it yet.
//   - https://nodejs.org/dist/index.json  [{version: "v26.12.1", date, lts, security}]
//     The "security" flag on the newest release of a line tells the matcher a
//     security release exists even before the index above catches up.
//   - https://raw.githubusercontent.com/nodejs/Release/main/schedule.json
//     {"v20": {start, lts, maintenance, end, codename}}
type nodejsSource struct {
	coreIndexURL string
	distIndexURL string
	scheduleURL  string
}

func newNodejsSource() *nodejsSource {
	return &nodejsSource{
		coreIndexURL: "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json",
		distIndexURL: "https://nodejs.org/dist/index.json",
		scheduleURL:  "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json",
	}
}

func (s *nodejsSource) Name() string { return "nodejs" }

// MaxAge is 24h, shorter than other vendors: dist/index.json is where a
// fresh security release shows up first.
func (s *nodejsSource) MaxAge() time.Duration { return 24 * time.Hour }

func (s *nodejsSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	var cache httpCache
	loadCursor(d.prev.Cursor, &cache)
	bodies, next, nm, err := d.getAll(ctx, []fetch.Request{
		{URL: s.coreIndexURL, MaxBody: 16 << 20},
		{URL: s.distIndexURL, MaxBody: 16 << 20},
		{URL: s.scheduleURL, MaxBody: 1 << 20},
	}, cache)
	if err != nil {
		return syncResult{}, err
	}
	if nm {
		return syncResult{NotModified: true}, nil
	}
	advs, skipped, err := parseNodeCoreIndex(bodies[s.coreIndexURL])
	if err != nil {
		return syncResult{}, err
	}
	if skipped > 0 {
		d.logf("nodejs: skipped %d entries with unparseable ranges", skipped)
	}
	cycles, err := buildNodeCycles(bodies[s.distIndexURL], bodies[s.scheduleURL], d.now)
	if err != nil {
		return syncResult{}, err
	}
	if err := writeAll(ctx, d.store, advs); err != nil {
		return syncResult{}, err
	}
	if err := d.store.ReplaceEOL(ctx, "nodejs", cycles); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(advs), Cursor: saveCursor(next)}, nil
}

type nodeCoreEntry struct {
	CVE         []string `json:"cve"`
	Vulnerable  string   `json:"vulnerable"`
	Patched     string   `json:"patched"`
	Ref         string   `json:"ref"`
	Description string   `json:"description"`
	Overview    string   `json:"overview"`
	Severity    string   `json:"severity"`
	PublishDate string   `json:"publish_date"`
	CVSS        string   `json:"cvss"` // e.g. "3.0/AV:N/AC:H/..." (no "CVSS:" prefix)
	CVSSScore   any      `json:"cvss_score"`
}

// parseNodeCoreIndex converts the security-wg core index.
func parseNodeCoreIndex(body []byte) (advs []model.Advisory, skipped int, err error) {
	var index map[string]json.RawMessage
	if err := json.Unmarshal(body, &index); err != nil {
		return nil, 0, fmt.Errorf("decoding node core index: %w", err)
	}
	keys := make([]string, 0, len(index))
	for k := range index {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return naturalLess(keys[i], keys[j]) })
	for _, k := range keys {
		var e nodeCoreEntry
		if json.Unmarshal(index[k], &e) != nil || !validID.MatchString(k) {
			skipped++
			continue
		}
		a, ok := nodeAdvisory(k, e)
		if !ok {
			skipped++
			continue
		}
		advs = append(advs, a)
	}
	if len(advs) == 0 && len(index) > 0 {
		return nil, skipped, fmt.Errorf("no usable entries in node core index (format change?)")
	}
	return advs, skipped, nil
}

func nodeAdvisory(key string, e nodeCoreEntry) (model.Advisory, bool) {
	lines, ok := nodeLines(e.Vulnerable, e.Patched)
	if !ok {
		return model.Advisory{}, false
	}
	a := model.Advisory{
		ID:        "NODE-CORE-" + key, // index keys are plain numbers
		Source:    "nodejs",
		Summary:   e.Description,
		Details:   e.Overview,
		Published: parseTime(e.PublishDate),
		Affected:  runtimeAffected(model.RuntimeNode, "semver", lines),
	}
	for _, c := range e.CVE {
		if validID.MatchString(c) {
			a.Aliases = append(a.Aliases, c)
		}
	}
	if a.Summary == "" && len(a.Aliases) > 0 {
		a.Summary = "Node.js security vulnerability " + strings.Join(a.Aliases, ", ")
	}
	if l := normalizeLabel(e.Severity); l != "" {
		a.Severity = append(a.Severity, model.Severity{Type: "CNA", Label: l, Source: "nodejs"})
	}
	if e.CVSS != "" {
		vec := e.CVSS
		if !strings.HasPrefix(vec, "CVSS:") {
			vec = "CVSS:" + vec
		}
		sev := model.Severity{Type: "CVSS_V3", Vector: vec, Source: "nodejs"}
		if score, ok := cvss3BaseScore(vec); ok {
			sev.Score, sev.Label = score, model.SeverityLabel(score)
		}
		a.Severity = append(a.Severity, sev)
	}
	if e.Ref != "" {
		a.Refs = []model.Reference{{Type: "ADVISORY", URL: e.Ref}}
	}
	return a, true
}

var (
	reMajorX      = regexp.MustCompile(`^(\d+)\.x$`)                 // 22.x
	reMinorX      = regexp.MustCompile(`^(\d+)\.(\d+)\.x$`)          // 9.7.x
	reCaret       = regexp.MustCompile(`^\^(\d+)\.(\d+)\.(\d+)$`)    // ^22.23.2
	reExact       = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`)      // 8.5.0
	reGreaterEq   = regexp.MustCompile(`^>=\s*(\d+)\.(\d+)\.(\d+)$`) // >= 10.9.0
	reBoundedSpan = regexp.MustCompile(`^>=\s*(\S+)\s+<\s*(\S+)$`)   // >=6.0.0 <6.2.0
	reUpToMajor   = regexp.MustCompile(`^<=\s*(\d+)$`)               // <= 10
)

// nodeLines turns "vulnerable"/"patched" range strings into per-major lines.
//
//	vulnerable "20.x || 22.x", patched "^22.23.2"
//	-> 20: introduced 20.0.0, limit 21.0.0 (no fix: 20 is end-of-life)
//	   22: introduced 22.0.0, fixed 22.23.2
func nodeLines(vulnerable, patched string) ([]lineFix, bool) {
	fixes := map[int]string{} // major -> first patched version
	for _, term := range splitOr(patched) {
		var m []string
		switch {
		case reCaret.MatchString(term):
			m = reCaret.FindStringSubmatch(term)
		case reExact.MatchString(term):
			m = reExact.FindStringSubmatch(term)
		case reGreaterEq.MatchString(term):
			m = reGreaterEq.FindStringSubmatch(term)
		default:
			continue // unknown patched syntax: that line just shows no fix
		}
		major, _ := strconv.Atoi(m[1])
		fixes[major] = m[1] + "." + m[2] + "." + m[3]
	}

	var lines []lineFix
	for _, term := range splitOr(vulnerable) {
		l, major, ok := nodeVulnerableTerm(term)
		if !ok {
			return nil, false
		}
		if l.Fixed == "" && major >= 0 {
			if f, ok := fixes[major]; ok {
				l.Fixed, l.Limit = f, ""
			}
		}
		lines = append(lines, l)
	}
	return lines, len(lines) > 0
}

// nodeVulnerableTerm parses one vulnerable term. major is -1 when the term
// spans several majors.
func nodeVulnerableTerm(term string) (lineFix, int, bool) {
	switch {
	case reMajorX.MatchString(term):
		m := reMajorX.FindStringSubmatch(term)
		major, _ := strconv.Atoi(m[1])
		return lineFix{Introduced: m[1] + ".0.0", Limit: strconv.Itoa(major+1) + ".0.0"}, major, true
	case reMinorX.MatchString(term):
		m := reMinorX.FindStringSubmatch(term)
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		return lineFix{Introduced: m[1] + "." + m[2] + ".0", Limit: fmt.Sprintf("%d.%d.0", major, minor+1)}, major, true
	case reCaret.MatchString(term):
		m := reCaret.FindStringSubmatch(term)
		major, _ := strconv.Atoi(m[1])
		return lineFix{Introduced: m[1] + "." + m[2] + "." + m[3], Limit: strconv.Itoa(major+1) + ".0.0"}, major, true
	case reExact.MatchString(term):
		m := reExact.FindStringSubmatch(term)
		major, _ := strconv.Atoi(m[1])
		v := m[1] + "." + m[2] + "." + m[3]
		return lineFix{Introduced: v, LastAffected: v}, major, true
	case reBoundedSpan.MatchString(term):
		m := reBoundedSpan.FindStringSubmatch(term)
		return lineFix{Introduced: m[1], Fixed: m[2]}, -1, true
	case reUpToMajor.MatchString(term):
		m := reUpToMajor.FindStringSubmatch(term)
		major, _ := strconv.Atoi(m[1])
		return lineFix{Introduced: "0", Limit: strconv.Itoa(major+1) + ".0.0"}, -1, true
	}
	return lineFix{}, 0, false
}

// splitOr splits "a || b" into trimmed, non-empty terms.
func splitOr(s string) []string {
	var out []string
	for _, t := range strings.Split(s, "||") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// naturalLess orders "2" before "10".
func naturalLess(a, b string) bool {
	na, ea := strconv.Atoi(a)
	nb, eb := strconv.Atoi(b)
	if ea == nil && eb == nil {
		return na < nb
	}
	return a < b
}

type nodeRelease struct {
	Version  string `json:"version"`
	Date     string `json:"date"`
	LTS      any    `json:"lts"` // false or a codename string
	Security bool   `json:"security"`
}

type nodeScheduleEntry struct {
	Start       string `json:"start"`
	LTS         string `json:"lts"`
	Maintenance string `json:"maintenance"`
	End         string `json:"end"`
	Codename    string `json:"codename"`
}

// buildNodeCycles merges dist/index.json (latest per line) with
// schedule.json (dates) into EOL cycles.
func buildNodeCycles(distBody, scheduleBody []byte, now time.Time) ([]model.EOLCycle, error) {
	var releases []nodeRelease
	if err := json.Unmarshal(distBody, &releases); err != nil {
		return nil, fmt.Errorf("decoding node dist index: %w", err)
	}
	var schedule map[string]nodeScheduleEntry
	if err := json.Unmarshal(scheduleBody, &schedule); err != nil {
		return nil, fmt.Errorf("decoding node schedule: %w", err)
	}
	cycles := map[string]*model.EOLCycle{}
	get := func(line string) *model.EOLCycle {
		if c, ok := cycles[line]; ok {
			return c
		}
		c := &model.EOLCycle{Product: model.RuntimeNode, Cycle: line, Source: "nodejs", Link: "https://nodejs.org/en/about/previous-releases"}
		cycles[line] = c
		return c
	}
	for key, e := range schedule {
		line := strings.TrimPrefix(key, "v")
		c := get(line)
		c.ReleaseDate = timePtr(parseTime(e.Start))
		c.ActiveEnd = timePtr(parseTime(e.Maintenance))
		c.EOL = timePtr(parseTime(e.End))
		lts := parseTime(e.LTS)
		c.LTS = !lts.IsZero() && !lts.After(now)
		c.IsEOL = c.EOL != nil && !c.EOL.After(now)
	}
	for _, r := range releases {
		v := strings.TrimPrefix(r.Version, "v")
		line := nodeLine(v)
		if line == "" {
			continue
		}
		c := get(line)
		if c.Latest == "" || lessVersion("semver", c.Latest, v) {
			c.Latest, c.LatestDate, c.LatestIsSec = v, timePtr(parseTime(r.Date)), r.Security
		}
	}
	out := make([]model.EOLCycle, 0, len(cycles))
	for _, c := range cycles {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return lessVersion("semver", out[i].Cycle, out[j].Cycle) })
	return out, nil
}

// nodeLine returns the release line of a Node version: "22" for 22.1.0,
// "0.12" for the pre-io.js 0.x lines.
func nodeLine(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) < 3 {
		return ""
	}
	if parts[0] == "0" {
		return "0." + parts[1]
	}
	return parts[0]
}
