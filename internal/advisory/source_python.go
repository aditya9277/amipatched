package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
)

// pythonSource syncs CPython advisories from the PSF advisory database and
// CPython release/support data. Verified 2026-10-26:
//
//   - Listing: https://api.github.com/repos/psf/advisory-database/git/trees/main?recursive=1
//     (files advisories/python/PSF-YYYY-N.json, with blob SHAs).
//   - Records: https://api.osv.dev/v1/vulns/PSF-2026-1. The raw PSF files only
//     have GIT commit ranges, which can't be evaluated offline. OSV expands
//     them into affected cpython tags ("v3.12.1", "v3.13.0a1"). These are
//     lookups of public advisory IDs, not inventory data.
//   - Releases: https://www.python.org/api/v2/downloads/release/ (every
//     release, with pre_release and release_date).
//   - Support: https://peps.python.org/api/release-cycle.json
//     {"3.12": {"status": "security", "end_of_life": "2028-10", ...}}
//
// The tag list says which versions are affected but not which one fixed
// it. We derive the fix per line from the release list: the first final
// release in that line after the newest affected tag. A line with no such
// release yet keeps only its version list, so version.Evaluate correctly
// reports "no fix known" for it.
type pythonSource struct {
	apiBase     string // GitHub API
	osvBase     string
	releasesURL string
	cycleURL    string
}

func newPythonSource() *pythonSource {
	return &pythonSource{
		apiBase:     githubAPI,
		osvBase:     "https://api.osv.dev",
		releasesURL: "https://www.python.org/api/v2/downloads/release/",
		cycleURL:    "https://peps.python.org/api/release-cycle.json",
	}
}

func (s *pythonSource) Name() string          { return "python" }
func (s *pythonSource) MaxAge() time.Duration { return 7 * 24 * time.Hour }

var rePSFFile = regexp.MustCompile(`^advisories/python/PSF-\d{4}-\d+\.json$`)

func (s *pythonSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	var cur treeCursor
	if !d.force {
		loadCursor(d.prev.Cursor, &cur)
	}
	files, treeV, treeNM, err := listTree(ctx, d, s.apiBase, "psf/advisory-database", "main", cur.Tree, rePSFFile.MatchString)
	if err != nil {
		return syncResult{}, err
	}
	reqs := []fetch.Request{{URL: s.releasesURL, MaxBody: 16 << 20}, {URL: s.cycleURL, MaxBody: 1 << 20}}
	bodies, extra, relNM, err := d.getAll(ctx, reqs, cur.Extra)
	if err != nil {
		return syncResult{}, err
	}
	if treeNM && relNM {
		return syncResult{NotModified: true}, nil
	}
	if relNM { // the tree changed; we still need the release list
		if bodies, extra, _, err = d.getAll(ctx, reqs, nil); err != nil {
			return syncResult{}, err
		}
	}
	if treeNM {
		files = cur.Files
	}
	releases, err := parsePythonReleases(bodies[s.releasesURL])
	if err != nil {
		return syncResult{}, err
	}
	cycles, err := buildPythonCycles(bodies[s.cycleURL], releases)
	if err != nil {
		return syncResult{}, err
	}

	// A new release can turn "no fix known" into "fixed in 3.12.14" for any
	// advisory, so when the release list changed we re-read every record.
	changed, removed := diffFiles(files, cur.Files)
	if !relNM || cur.Files == nil {
		changed, _ = diffFiles(files, nil)
	}
	advs, err := s.fetchRecords(ctx, d, changed, releases)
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
		if err := bw.delete("python-psf", psfID(p)); err != nil {
			return syncResult{}, err
		}
	}
	if err := bw.commit(); err != nil {
		return syncResult{}, err
	}
	if err := d.store.ReplaceEOL(ctx, "python", cycles); err != nil {
		return syncResult{}, err
	}
	next := treeCursor{Tree: treeV, Files: files, Extra: extra}
	return syncResult{Records: len(files), Cursor: saveCursor(next)}, nil
}

// psfID returns "PSF-2026-1" for "advisories/python/PSF-2026-1.json".
func psfID(p string) string { return strings.TrimSuffix(path.Base(p), ".json") }

// fetchRecords gets the OSV-expanded PSF records and converts them.
// Any fetch failure fails the sync (the cursor then stays where it was);
// records without usable versions are skipped and counted.
func (s *pythonSource) fetchRecords(ctx context.Context, d *deps, paths []string, releases []pythonRelease) ([]model.Advisory, error) {
	advs := make([]*model.Advisory, len(paths))
	errs := make([]error, len(paths))
	forEachLimit(len(paths), 8, func(i int) {
		resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.osvBase + "/v1/vulns/" + psfID(paths[i]), MaxBody: 8 << 20})
		if err != nil {
			errs[i] = fmt.Errorf("%s: %w", psfID(paths[i]), err)
			return
		}
		if a, err := convertPSF(resp.Body, releases); err == nil {
			advs[i] = a
		}
	})
	var out []model.Advisory
	for i := range paths {
		if errs[i] != nil {
			return nil, errs[i]
		}
		if advs[i] == nil {
			d.logf("python: skipping %s: no usable version data", psfID(paths[i]))
			continue
		}
		out = append(out, *advs[i])
	}
	return out, nil
}

// reCPythonTag matches release tags we can compare: "3.12.1", "3.13.0a1",
// "2.5c1" (after stripping the "v").
var reCPythonTag = regexp.MustCompile(`^\d+(\.\d+)+((a|b|c|rc)\d+)?$`)

// convertPSF turns an OSV-expanded PSF record into a runtime "python"
// advisory. Its affected entries have no package (GIT ranges on the
// cpython repo), so we read the version lists from the raw record.
func convertPSF(body []byte, releases []pythonRelease) (*model.Advisory, error) {
	var rec osvRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	a, err := convertOSV(&rec, "python-psf")
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, af := range rec.Affected {
		for _, v := range af.Versions {
			if v = strings.TrimPrefix(v, "v"); reCPythonTag.MatchString(v) {
				tags = append(tags, v)
			}
		}
	}
	tags = dedupe(tags)
	if len(tags) == 0 {
		return nil, fmt.Errorf("%w: %s has no affected versions", errMalformed, rec.ID)
	}
	a.Affected = psfAffected(tags, releases)
	return a, nil
}

// psfAffected groups affected tags by line and derives fixes from the
// final release list.
func psfAffected(tags []string, releases []pythonRelease) []model.Affected {
	byLine := map[string][]string{}
	for _, t := range tags {
		byLine[pythonLine(t)] = append(byLine[pythonLine(t)], t)
	}
	finals := map[string][]string{}
	for _, r := range releases {
		finals[pythonLine(r.Version)] = append(finals[pythonLine(r.Version)], r.Version)
	}
	var lines []lineFix
	var unfixed []string
	for line, vs := range byLine {
		sort.Slice(vs, func(i, j int) bool { return lessVersion("pep440", vs[i], vs[j]) })
		fix := firstReleaseAfter(finals[line], vs[len(vs)-1], vs)
		if fix == "" {
			unfixed = append(unfixed, vs...)
			continue
		}
		lines = append(lines, lineFix{Introduced: vs[0], Fixed: fix})
	}
	out := runtimeAffected(model.RuntimePython, "pep440", lines)
	if len(unfixed) > 0 {
		sort.Slice(unfixed, func(i, j int) bool { return lessVersion("pep440", unfixed[i], unfixed[j]) })
		out = append(out, model.Affected{Ecosystem: model.RuntimeEcosystem, Package: model.RuntimePython, Scheme: "pep440", Versions: unfixed})
	}
	return out
}

// firstReleaseAfter returns the smallest release greater than after that
// isn't itself affected.
func firstReleaseAfter(releases []string, after string, affected []string) string {
	isAffected := map[string]bool{}
	for _, v := range affected {
		isAffected[v] = true
	}
	best := ""
	for _, r := range releases {
		if isAffected[r] || !lessVersion("pep440", after, r) {
			continue
		}
		if best == "" || lessVersion("pep440", r, best) {
			best = r
		}
	}
	return best
}

// pythonLine returns "3.12" for "3.12.1" or "3.13.0a1".
func pythonLine(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	minor := parts[1]
	if i := strings.IndexAny(minor, "abcr"); i > 0 {
		minor = minor[:i]
	}
	return parts[0] + "." + minor
}

type pythonOrgRelease struct {
	Name        string `json:"name"` // "Python 3.12.13"
	IsPublished bool   `json:"is_published"`
	PreRelease  bool   `json:"pre_release"`
	ReleaseDate string `json:"release_date"`
}

var rePythonFinal = regexp.MustCompile(`^Python (\d+\.\d+(?:\.\d+)?)$`)

// pythonRelease is one final CPython release.
type pythonRelease struct {
	Version string
	Date    time.Time
}

// parsePythonReleases returns the published final CPython releases.
func parsePythonReleases(body []byte) ([]pythonRelease, error) {
	var rs []pythonOrgRelease
	if err := json.Unmarshal(body, &rs); err != nil {
		return nil, fmt.Errorf("decoding python.org releases: %w", err)
	}
	var out []pythonRelease
	for _, r := range rs {
		if m := rePythonFinal.FindStringSubmatch(r.Name); m != nil && r.IsPublished && !r.PreRelease {
			out = append(out, pythonRelease{Version: m[1], Date: parseTime(r.ReleaseDate)})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("python.org release list has no final releases (format change?)")
	}
	return out, nil
}

type pythonCycle struct {
	Status       string `json:"status"` // feature, prerelease, bugfix, security, end-of-life
	FirstRelease string `json:"first_release"`
	EndOfLife    string `json:"end_of_life"` // "2028-10" or a full date
}

// buildPythonCycles merges the PEP release cycle with the newest release
// per line.
func buildPythonCycles(body []byte, releases []pythonRelease) ([]model.EOLCycle, error) {
	var cycles map[string]pythonCycle
	if err := json.Unmarshal(body, &cycles); err != nil {
		return nil, fmt.Errorf("decoding release-cycle.json: %w", err)
	}
	latest := map[string]pythonRelease{}
	for _, r := range releases {
		l := pythonLine(r.Version)
		if latest[l].Version == "" || lessVersion("pep440", latest[l].Version, r.Version) {
			latest[l] = r
		}
	}
	var out []model.EOLCycle
	for line, c := range cycles {
		out = append(out, model.EOLCycle{
			Product:     model.RuntimePython,
			Cycle:       line,
			ReleaseDate: timePtr(parseTime(c.FirstRelease)),
			EOL:         timePtr(parseTime(c.EndOfLife)), // month precision: first day of that month
			IsEOL:       c.Status == "end-of-life",
			Latest:      latest[line].Version,
			LatestDate:  timePtr(latest[line].Date),
			Source:      "python",
			Link:        "https://devguide.python.org/versions/",
		})
	}
	sort.Slice(out, func(i, j int) bool { return lessVersion("pep440", out[i].Cycle, out[j].Cycle) })
	return out, nil
}
