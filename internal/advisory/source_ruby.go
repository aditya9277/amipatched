package advisory

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// rubySource syncs Ruby interpreter advisories from rubysec and support
// data from ruby-lang.org. Verified 2026-10-26:
//
//   - Listing: https://api.github.com/repos/rubysec/ruby-advisory-db/git/trees/master?recursive=1
//   - Records: https://raw.githubusercontent.com/rubysec/ruby-advisory-db/master/rubies/ruby/CVE-2025-61594.yml
//     YAML with cve, ghsa, title, date, description, cvss_v3,
//     patched_versions ["~> 3.3.10", ">= 3.4.7"], unaffected_versions ["< 4.0"].
//   - https://raw.githubusercontent.com/ruby/www.ruby-lang.org/master/_data/branches.yml
//     name, status (normal maintenance | security maintenance | eol | preview),
//     date, security_maintenance_date, eol_date, expected_eol_date.
//   - https://raw.githubusercontent.com/ruby/www.ruby-lang.org/master/_data/releases.yml
//     version, date (for the latest release per branch).
type rubySource struct {
	apiBase     string
	rawBase     string // raw file base of the advisory repo
	branchesURL string
	releasesURL string
}

func newRubySource() *rubySource {
	return &rubySource{
		apiBase:     githubAPI,
		rawBase:     "https://raw.githubusercontent.com/rubysec/ruby-advisory-db/master",
		branchesURL: "https://raw.githubusercontent.com/ruby/www.ruby-lang.org/master/_data/branches.yml",
		releasesURL: "https://raw.githubusercontent.com/ruby/www.ruby-lang.org/master/_data/releases.yml",
	}
}

func (s *rubySource) Name() string          { return "ruby" }
func (s *rubySource) MaxAge() time.Duration { return 7 * 24 * time.Hour }

var reRubyFile = regexp.MustCompile(`^rubies/ruby/[A-Za-z0-9._-]+\.yml$`)

func (s *rubySource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	var cur treeCursor
	if !d.force {
		loadCursor(d.prev.Cursor, &cur)
	}
	files, treeV, treeNM, err := listTree(ctx, d, s.apiBase, "rubysec/ruby-advisory-db", "master", cur.Tree, reRubyFile.MatchString)
	if err != nil {
		return syncResult{}, err
	}
	reqs := []fetch.Request{{URL: s.branchesURL, MaxBody: 1 << 20}, {URL: s.releasesURL, MaxBody: 8 << 20}}
	bodies, extra, eolNM, err := d.getAll(ctx, reqs, cur.Extra)
	if err != nil {
		return syncResult{}, err
	}
	if treeNM && eolNM {
		return syncResult{NotModified: true}, nil
	}
	if treeNM {
		files = cur.Files
	}
	changed, removed := diffFiles(files, cur.Files)
	advs, err := s.fetchRecords(ctx, d, changed)
	if err != nil {
		return syncResult{}, err
	}

	bw := newBatchWriter(ctx, d.store)
	defer bw.abort()
	for i := range advs {
		if err := bw.put(&advs[i]); err != nil {
			return syncResult{}, err
		}
	}
	for _, p := range removed {
		if err := bw.delete("rubysec", rubyID(p)); err != nil {
			return syncResult{}, err
		}
	}
	if err := bw.commit(); err != nil {
		return syncResult{}, err
	}
	if !eolNM {
		cycles, err := buildRubyCycles(bodies[s.branchesURL], bodies[s.releasesURL], d.now)
		if err != nil {
			return syncResult{}, err
		}
		if err := d.store.ReplaceEOL(ctx, "ruby", cycles); err != nil {
			return syncResult{}, err
		}
	}
	return syncResult{Records: len(files), Cursor: saveCursor(treeCursor{Tree: treeV, Files: files, Extra: extra})}, nil
}

// rubyID is the file name without extension: "CVE-2025-61594".
func rubyID(p string) string { return strings.TrimSuffix(path.Base(p), ".yml") }

func (s *rubySource) fetchRecords(ctx context.Context, d *deps, paths []string) ([]model.Advisory, error) {
	advs := make([]*model.Advisory, len(paths))
	errs := make([]error, len(paths))
	forEachLimit(len(paths), 8, func(i int) {
		resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.rawBase + "/" + paths[i], MaxBody: 1 << 20})
		if err != nil {
			errs[i] = fmt.Errorf("%s: %w", paths[i], err)
			return
		}
		a, err := parseRubysec(rubyID(paths[i]), resp.Body)
		if err != nil {
			d.logf("ruby: skipping %s: %v", paths[i], err)
			return
		}
		advs[i] = a
	})
	var out []model.Advisory
	for i := range paths {
		if errs[i] != nil {
			return nil, errs[i]
		}
		if advs[i] != nil {
			out = append(out, *advs[i])
		}
	}
	return out, nil
}

// rubysecRecord is a rubies/ruby/*.yml file
// (schema: https://github.com/rubysec/ruby-advisory-db#schema).
type rubysecRecord struct {
	Engine      string   `yaml:"engine"`
	CVE         string   `yaml:"cve"`
	GHSA        string   `yaml:"ghsa"`
	URL         string   `yaml:"url"`
	Title       string   `yaml:"title"`
	Date        string   `yaml:"date"`
	Description string   `yaml:"description"`
	CVSSv3      float64  `yaml:"cvss_v3"`
	CVSSv4      float64  `yaml:"cvss_v4"`
	Patched     []string `yaml:"patched_versions"`
	Unaffected  []string `yaml:"unaffected_versions"`
	Related     struct {
		URL []string `yaml:"url"`
	} `yaml:"related"`
}

// parseRubysec converts one rubysec YAML file.
func parseRubysec(id string, body []byte) (*model.Advisory, error) {
	var rec rubysecRecord
	if err := yaml.Unmarshal(body, &rec); err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	if !validID.MatchString(id) {
		return nil, fmt.Errorf("%w: bad id", errMalformed)
	}
	events, err := vulnerableEvents(append(append([]string(nil), rec.Patched...), rec.Unaffected...))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	a := &model.Advisory{
		ID:        id,
		Source:    "rubysec",
		Summary:   rec.Title,
		Details:   rec.Description,
		Published: parseTime(rec.Date),
		Affected: []model.Affected{{
			Ecosystem: model.RuntimeEcosystem, Package: model.RuntimeRuby, Scheme: "semver",
			Ranges: []model.Range{{Type: model.RangeSemver, Events: events}},
		}},
	}
	if rec.CVE != "" {
		a.Aliases = append(a.Aliases, "CVE-"+strings.TrimPrefix(rec.CVE, "CVE-"))
	}
	if rec.GHSA != "" {
		a.Aliases = append(a.Aliases, "GHSA-"+strings.TrimPrefix(rec.GHSA, "GHSA-"))
	}
	var aliases []string
	for _, al := range a.Aliases {
		if validID.MatchString(al) && al != id {
			aliases = append(aliases, al)
		}
	}
	a.Aliases = dedupe(aliases)
	if rec.CVSSv4 > 0 {
		a.Severity = append(a.Severity, model.Severity{Type: "CVSS_V4", Score: rec.CVSSv4, Label: model.SeverityLabel(rec.CVSSv4)})
	}
	if rec.CVSSv3 > 0 {
		a.Severity = append(a.Severity, model.Severity{Type: "CVSS_V3", Score: rec.CVSSv3, Label: model.SeverityLabel(rec.CVSSv3)})
	}
	for _, u := range append([]string{rec.URL}, rec.Related.URL...) {
		if u != "" {
			a.Refs = append(a.Refs, model.Reference{Type: "WEB", URL: u})
		}
	}
	return a, nil
}

type rubyBranch struct {
	Name                    string `yaml:"name"`
	Status                  string `yaml:"status"`
	Date                    string `yaml:"date"`
	SecurityMaintenanceDate string `yaml:"security_maintenance_date"`
	EOLDate                 string `yaml:"eol_date"`
	ExpectedEOLDate         string `yaml:"expected_eol_date"`
}

type rubyRelease struct {
	Version string `yaml:"version"`
	Date    string `yaml:"date"`
}

func buildRubyCycles(branchesBody, releasesBody []byte, now time.Time) ([]model.EOLCycle, error) {
	var branches []rubyBranch
	if err := yaml.Unmarshal(branchesBody, &branches); err != nil {
		return nil, fmt.Errorf("decoding branches.yml: %w", err)
	}
	var releases []rubyRelease
	if err := yaml.Unmarshal(releasesBody, &releases); err != nil {
		return nil, fmt.Errorf("decoding releases.yml: %w", err)
	}
	latest := map[string]rubyRelease{}
	for _, r := range releases {
		if !reExact.MatchString(r.Version) { // skip previews and RCs
			continue
		}
		b := majorMinor(r.Version)
		if latest[b].Version == "" || lessVersion("semver", latest[b].Version, r.Version) {
			latest[b] = r
		}
	}
	var out []model.EOLCycle
	for _, b := range branches {
		if b.Name == "" || b.Status == "preview" {
			continue
		}
		eol := parseTime(b.EOLDate)
		if eol.IsZero() {
			eol = parseTime(b.ExpectedEOLDate)
		}
		c := model.EOLCycle{
			Product:     model.RuntimeRuby,
			Cycle:       b.Name,
			ReleaseDate: timePtr(parseTime(b.Date)),
			ActiveEnd:   timePtr(parseTime(b.SecurityMaintenanceDate)),
			EOL:         timePtr(eol),
			IsEOL:       b.Status == "eol" || (!eol.IsZero() && !eol.After(now)),
			Source:      "ruby",
			Link:        "https://www.ruby-lang.org/en/downloads/branches/",
		}
		if r := latest[b.Name]; r.Version != "" {
			c.Latest, c.LatestDate = r.Version, timePtr(parseTime(r.Date))
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return lessVersion("semver", out[i].Cycle, out[j].Cycle) })
	return out, nil
}
