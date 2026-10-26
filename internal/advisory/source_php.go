package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// phpSource syncs PHP advisories, releases and support dates. Verified 2026-10-26:
//
//   - GitHub repository advisories of php/php-src (not in OSV or the global
//     GHSA database): https://api.github.com/repos/php/php-src/security-advisories
//     Each vulnerability is one branch: {"vulnerable_version_range": "< 8.3.36",
//     "patched_versions": "8.3.36"}, free-form ("ecosystem": "php" or "other").
//   - https://www.php.net/releases/?json&max=1000&version=8 (and 7): every
//     release with "tags": ["security"] and a "date" like "21 Oct 2026".
//   - https://www.php.net/releases/states.php: JSON, per branch
//     {state, initial_release, active_support_end, security_support_end}.
//
// php.net sends no ETag/Last-Modified, so those are fetched in full.
type phpSource struct {
	apiBase     string // GitHub API
	releasesURL string // without the version parameter
	statesURL   string
}

func newPHPSource() *phpSource {
	return &phpSource{
		apiBase:     githubAPI,
		releasesURL: "https://www.php.net/releases/?json&max=1000&version=",
		statesURL:   "https://www.php.net/releases/states.php",
	}
}

func (s *phpSource) Name() string          { return "php" }
func (s *phpSource) MaxAge() time.Duration { return 7 * 24 * time.Hour }

// phpMajors are the major versions whose release lists we fetch.
var phpMajors = []string{"7", "8"}

const phpMaxPages = 20 // 100 advisories per page; php-src has 66 today

func (s *phpSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	ghsas, err := s.fetchAdvisories(ctx, d)
	if err != nil {
		return syncResult{}, err
	}
	advs, skipped := convertPHPAdvisories(ghsas)
	if skipped > 0 {
		d.logf("php: skipped %d advisories without usable version data", skipped)
	}
	if len(advs) == 0 && len(ghsas) > 0 {
		return syncResult{}, fmt.Errorf("no usable php-src advisories (format change?)")
	}
	cycles, err := s.fetchCycles(ctx, d)
	if err != nil {
		return syncResult{}, err
	}
	if err := writeAll(ctx, d.store, advs); err != nil {
		return syncResult{}, err
	}
	if err := d.store.ReplaceEOL(ctx, "php", cycles); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(advs)}, nil
}

// phpGHSA is the subset of the repository advisory API we use
// (https://docs.github.com/en/rest/security-advisories/repository-advisories).
type phpGHSA struct {
	GHSAID          string `json:"ghsa_id"`
	CVEID           string `json:"cve_id"`
	HTMLURL         string `json:"html_url"`
	Summary         string `json:"summary"`
	Description     string `json:"description"`
	Severity        string `json:"severity"`
	PublishedAt     string `json:"published_at"`
	UpdatedAt       string `json:"updated_at"`
	WithdrawnAt     string `json:"withdrawn_at"`
	Vulnerabilities []struct {
		VulnerableRange string `json:"vulnerable_version_range"`
		Patched         string `json:"patched_versions"`
	} `json:"vulnerabilities"`
	CVSSSeverities struct {
		V3 struct {
			Vector string  `json:"vector_string"`
			Score  float64 `json:"score"`
		} `json:"cvss_v3"`
		V4 struct {
			Vector string  `json:"vector_string"`
			Score  float64 `json:"score"`
		} `json:"cvss_v4"`
	} `json:"cvss_severities"`
	CWEIDs []string `json:"cwe_ids"`
}

// fetchAdvisories pages through the php-src advisories. fetch doesn't
// expose the Link header, so we page with ?page=N until a short page.
// No conditional request here: php.net sends no validators, so the source
// rebuilds everything each run anyway (a handful of small requests a week).
func (s *phpSource) fetchAdvisories(ctx context.Context, d *deps) ([]phpGHSA, error) {
	var all []phpGHSA
	for page := 1; page <= phpMaxPages; page++ {
		url := fmt.Sprintf("%s/repos/php/php-src/security-advisories?per_page=100&page=%d", s.apiBase, page)
		resp, err := d.fetch.Do(ctx, githubRequest(s.apiBase, url))
		if err != nil {
			return nil, fmt.Errorf("php-src advisories: %w", err)
		}
		var batch []phpGHSA
		if err := json.Unmarshal(resp.Body, &batch); err != nil {
			return nil, fmt.Errorf("decoding php-src advisories: %w", err)
		}
		all = append(all, batch...)
		if len(batch) < 100 {
			return all, nil
		}
	}
	return nil, fmt.Errorf("php-src advisories: more than %d pages", phpMaxPages)
}

// convertPHPAdvisories maps php-src GHSAs to runtime "php" advisories.
func convertPHPAdvisories(ghsas []phpGHSA) (advs []model.Advisory, skipped int) {
	for _, g := range ghsas {
		a, ok := convertPHPAdvisory(g)
		if !ok {
			skipped++
			continue
		}
		advs = append(advs, a)
	}
	return advs, skipped
}

func convertPHPAdvisory(g phpGHSA) (model.Advisory, bool) {
	if !validID.MatchString(g.GHSAID) {
		return model.Advisory{}, false
	}
	var ranges, patched []string
	for _, v := range g.Vulnerabilities {
		ranges = append(ranges, v.VulnerableRange)
		patched = append(patched, v.Patched)
	}
	lines := phpLines(ranges, patched)
	if len(lines) == 0 {
		return model.Advisory{}, false
	}
	a := model.Advisory{
		ID:        g.GHSAID,
		Source:    "php",
		Summary:   g.Summary,
		Details:   g.Description,
		Published: parseTime(g.PublishedAt),
		Modified:  parseTime(g.UpdatedAt),
		Withdrawn: timePtr(parseTime(g.WithdrawnAt)),
		Affected:  runtimeAffected(model.RuntimePHP, "semver", lines),
		CWEs:      dedupe(g.CWEIDs),
	}
	if validID.MatchString(g.CVEID) {
		a.Aliases = []string{g.CVEID}
	}
	if g.HTMLURL != "" {
		a.Refs = []model.Reference{{Type: "ADVISORY", URL: g.HTMLURL}}
	}
	if v := g.CVSSSeverities.V4; v.Vector != "" {
		a.Severity = append(a.Severity, model.Severity{Type: "CVSS_V4", Vector: v.Vector, Score: v.Score, Label: model.SeverityLabel(v.Score), Source: "CNA"})
	}
	if v := g.CVSSSeverities.V3; v.Vector != "" {
		a.Severity = append(a.Severity, model.Severity{Type: "CVSS_V3", Vector: v.Vector, Score: v.Score, Label: model.SeverityLabel(v.Score), Source: "CNA"})
	}
	if l := normalizeLabel(g.Severity); l != "" {
		a.Severity = append(a.Severity, model.Severity{Type: "GHSA", Label: l, Source: "CNA"})
	}
	return a, true
}

var (
	rePHPVersion = regexp.MustCompile(`\d+\.\d+\.\d+`)
	rePHPSpan    = regexp.MustCompile(`^(\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+)$`) // "8.1.0 - 8.1.28"
	rePHPBound   = regexp.MustCompile(`^(<=|<|>=|>)\s*(\d+\.\d+\.\d+)$`)
)

// phpLines derives one line per PHP branch from the free-form GHSA fields.
//
// The patched versions drive it: each patched version X.Y.Z is the fix for
// branch X.Y, introduced at X.Y.0 unless the vulnerable range states a
// lower bound. The lowest fixed branch starts at "0", because "< 8.2.35"
// literally includes every older (end-of-life) branch too. Spans without a
// patched version ("7.4.15 - 7.4.33") become lines with no fix.
//
// Seen in the wild: "< 8.3.36", "<8.2.34", "<= 8.0.27", ">=8.1.0, <=8.1.15",
// "> 8.1.11, < 8.1.28", "7.3.27 - 7.3.33, 7.4.15 - 7.4.33", "8.3.6",
// patched "8.1.29, 8.2.20, 8.3.8." and an empty patched field.
func phpLines(ranges, patched []string) []lineFix {
	fixes := map[string]string{} // branch -> fixed version
	for _, p := range patched {
		for _, v := range rePHPVersion.FindAllString(p, -1) {
			b := majorMinor(v)
			fixes[b] = maxVersion("semver", fixes[b], v)
		}
	}
	lower := map[string]string{} // branch -> explicit first affected version
	var noFix []lineFix
	for i, r := range ranges {
		for _, part := range strings.Split(r, ",") {
			part = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(part), "."))
			if m := rePHPSpan.FindStringSubmatch(part); m != nil {
				b := majorMinor(m[1])
				lower[b] = m[1]
				if _, ok := fixes[b]; !ok {
					noFix = append(noFix, lineFix{Introduced: m[1], LastAffected: m[2]})
				}
				continue
			}
			m := rePHPBound.FindStringSubmatch(part)
			if m == nil {
				if rePHPVersion.MatchString(part) && len(patched) > i && !rePHPVersion.MatchString(patched[i]) {
					v := rePHPVersion.FindString(part) // a single affected version, no fix listed
					noFix = append(noFix, lineFix{Introduced: v, LastAffected: v})
				}
				continue
			}
			b := majorMinor(m[2])
			switch m[1] {
			case ">=":
				lower[b] = m[2]
			case ">":
				if next, err := bumpLast(m[2]); err == nil {
					lower[b] = next
				}
			case "<":
				if _, ok := fixes[b]; !ok && (len(patched) <= i || patched[i] == "") {
					fixes[b] = m[2] // no patched field: the bound is the fix
				}
			}
		}
	}

	branches := make([]string, 0, len(fixes))
	for b := range fixes {
		branches = append(branches, b)
	}
	sort.Slice(branches, func(i, j int) bool { return lessVersion("semver", branches[i], branches[j]) })
	var lines []lineFix
	for i, b := range branches {
		intro := b + ".0"
		if lo, ok := lower[b]; ok {
			intro = lo
		} else if i == 0 && len(noFix) == 0 {
			intro = "0"
		}
		lines = append(lines, lineFix{Introduced: intro, Fixed: fixes[b]})
	}
	return append(lines, noFix...)
}

// majorMinor returns "8.3" for "8.3.36" (a PHP branch, a Ruby series).
func majorMinor(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

// phpRelease is one entry of the php.net releases API.
type phpRelease struct {
	Date string   `json:"date"`
	Tags []string `json:"tags"`
}

type phpState struct {
	State              string `json:"state"`
	InitialRelease     string `json:"initial_release"`
	ActiveSupportEnd   string `json:"active_support_end"`
	SecuritySupportEnd string `json:"security_support_end"`
}

// fetchCycles builds EOL cycles from states.php and the release lists.
func (s *phpSource) fetchCycles(ctx context.Context, d *deps) ([]model.EOLCycle, error) {
	resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.statesURL, MaxBody: 1 << 20})
	if err != nil {
		return nil, err
	}
	var states map[string]map[string]phpState
	if err := json.Unmarshal(resp.Body, &states); err != nil {
		return nil, fmt.Errorf("decoding states.php: %w", err)
	}
	releases := map[string]phpRelease{}
	for _, major := range phpMajors {
		resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.releasesURL + major, MaxBody: 8 << 20})
		if err != nil {
			return nil, err
		}
		var rs map[string]phpRelease
		if err := json.Unmarshal(resp.Body, &rs); err != nil {
			return nil, fmt.Errorf("decoding php %s releases: %w", major, err)
		}
		for v, r := range rs {
			releases[v] = r
		}
	}
	return buildPHPCycles(states, releases, d.now), nil
}

func buildPHPCycles(states map[string]map[string]phpState, releases map[string]phpRelease, now time.Time) []model.EOLCycle {
	latest := map[string]string{} // branch -> newest version
	for v := range releases {
		if !reExact.MatchString(v) {
			continue
		}
		b := majorMinor(v)
		latest[b] = maxVersion("semver", latest[b], v)
	}
	var out []model.EOLCycle
	for _, branches := range states {
		for branch, st := range branches {
			c := model.EOLCycle{
				Product:     model.RuntimePHP,
				Cycle:       branch,
				ReleaseDate: timePtr(parseTime(st.InitialRelease)),
				ActiveEnd:   timePtr(parseTime(st.ActiveSupportEnd)),
				EOL:         timePtr(parseTime(st.SecuritySupportEnd)),
				Source:      "php",
				Link:        "https://www.php.net/supported-versions.php",
			}
			c.IsEOL = st.State == "eol" || (c.EOL != nil && !c.EOL.After(now))
			if v := latest[branch]; v != "" {
				r := releases[v]
				c.Latest, c.LatestDate = v, timePtr(parseTime(r.Date))
				for _, t := range r.Tags {
					c.LatestIsSec = c.LatestIsSec || t == "security"
				}
			}
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return lessVersion("semver", out[i].Cycle, out[j].Cycle) })
	return out
}
