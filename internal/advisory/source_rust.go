package advisory

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// rustSource syncs the Rust toolchain's latest stable release and the
// RustSec advisories about the toolchain itself. Verified 2026-10-26:
//
//   - https://static.rust-lang.org/dist/channel-rust-stable.toml (~1 MB):
//     `date = "2026-10-15"` and, under [pkg.rust], `version = "1.99.1 (58cf8f9c3 2026-10-13)"`.
//     Only the newest stable release is supported; every older line is EOL.
//   - RustSec: https://api.github.com/repos/rustsec/advisory-db/git/trees/main?recursive=1
//     files rust/{std,cargo,rustdoc,...}/CVE-*.md, each a ```toml front
//     matter block ([advisory] id, package, aliases, date, url, cvss;
//     [versions] patched, unaffected; [affected.functions]) followed by a
//     Markdown "# Title" and description. Raw files from raw.githubusercontent.com.
type rustSource struct {
	channelURL string
	apiBase    string
	rawBase    string
}

func newRustSource() *rustSource {
	return &rustSource{
		channelURL: "https://static.rust-lang.org/dist/channel-rust-stable.toml",
		apiBase:    githubAPI,
		rawBase:    "https://raw.githubusercontent.com/rustsec/advisory-db/main",
	}
}

func (s *rustSource) Name() string          { return "rust" }
func (s *rustSource) MaxAge() time.Duration { return 7 * 24 * time.Hour }

var reRustsecFile = regexp.MustCompile(`^rust/[a-z0-9_-]+/[A-Za-z0-9._-]+\.md$`)

func (s *rustSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	var cur treeCursor
	if !d.force {
		loadCursor(d.prev.Cursor, &cur)
	}
	files, treeV, treeNM, err := listTree(ctx, d, s.apiBase, "rustsec/advisory-db", "main", cur.Tree, reRustsecFile.MatchString)
	if err != nil {
		return syncResult{}, err
	}
	resp, chanNM, err := d.get(ctx, fetch.Request{URL: s.channelURL, MaxBody: 16 << 20}, cur.Extra[s.channelURL])
	if err != nil {
		return syncResult{}, err
	}
	if treeNM && chanNM {
		return syncResult{NotModified: true}, nil
	}
	extra := httpCache{s.channelURL: cur.Extra[s.channelURL]}
	if !chanNM {
		cycles, err := rustCycles(resp.Body)
		if err != nil {
			return syncResult{}, err
		}
		if err := d.store.ReplaceEOL(ctx, "rust", cycles); err != nil {
			return syncResult{}, err
		}
		extra[s.channelURL] = validator{ETag: resp.ETag, LastModified: resp.LastModified}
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
		if err := bw.delete("rust", strings.TrimSuffix(path.Base(p), ".md")); err != nil {
			return syncResult{}, err
		}
	}
	if err := bw.commit(); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(files), Cursor: saveCursor(treeCursor{Tree: treeV, Files: files, Extra: extra})}, nil
}

func (s *rustSource) fetchRecords(ctx context.Context, d *deps, paths []string) ([]model.Advisory, error) {
	advs := make([]*model.Advisory, len(paths))
	errs := make([]error, len(paths))
	forEachLimit(len(paths), 8, func(i int) {
		resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.rawBase + "/" + paths[i], MaxBody: 1 << 20})
		if err != nil {
			errs[i] = fmt.Errorf("%s: %w", paths[i], err)
			return
		}
		a, err := parseRustsec(resp.Body)
		if err != nil {
			d.logf("rust: skipping %s: %v", paths[i], err)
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

// rustsecFront is the TOML front matter of a RustSec advisory
// (https://github.com/rustsec/advisory-db#advisory-format).
type rustsecFront struct {
	Advisory struct {
		ID        string   `toml:"id"`
		Package   string   `toml:"package"`
		Aliases   []string `toml:"aliases"`
		Date      string   `toml:"date"`
		URL       string   `toml:"url"`
		CVSS      string   `toml:"cvss"`
		Withdrawn string   `toml:"withdrawn"`
	} `toml:"advisory"`
	Versions struct {
		Patched    []string `toml:"patched"`
		Unaffected []string `toml:"unaffected"`
	} `toml:"versions"`
	Affected struct {
		Functions map[string][]string `toml:"functions"`
	} `toml:"affected"`
}

// parseRustsec converts one rust/*.md advisory to a runtime "rust" advisory.
func parseRustsec(body []byte) (*model.Advisory, error) {
	front, rest, err := splitTOMLFront(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	var f rustsecFront
	if _, err := toml.Decode(front, &f); err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	if !validID.MatchString(f.Advisory.ID) {
		return nil, fmt.Errorf("%w: bad id", errMalformed)
	}
	events, err := vulnerableEvents(append(append([]string(nil), f.Versions.Patched...), f.Versions.Unaffected...))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	title, details := splitMarkdownTitle(rest)
	a := &model.Advisory{
		ID:        f.Advisory.ID,
		Source:    "rust",
		Summary:   title,
		Details:   details,
		Published: parseTime(f.Advisory.Date),
		Withdrawn: timePtr(parseTime(f.Advisory.Withdrawn)),
		Affected: []model.Affected{{
			// std, cargo and rustdoc all ship with the toolchain and share its version.
			Ecosystem: model.RuntimeEcosystem, Package: model.RuntimeRust, Scheme: "semver",
			Ranges: []model.Range{{Type: model.RangeSemver, Events: events}},
		}},
	}
	for _, al := range f.Advisory.Aliases {
		if validID.MatchString(al) && al != a.ID {
			a.Aliases = append(a.Aliases, al)
		}
	}
	for fn := range f.Affected.Functions {
		a.Affected[0].Imports = append(a.Affected[0].Imports, fn)
	}
	a.Affected[0].Imports = dedupeSorted(a.Affected[0].Imports)
	if f.Advisory.CVSS != "" {
		sev := model.Severity{Type: "CVSS_V3", Vector: f.Advisory.CVSS}
		if score, ok := cvss3BaseScore(f.Advisory.CVSS); ok {
			sev.Score, sev.Label = score, model.SeverityLabel(score)
		}
		a.Severity = []model.Severity{sev}
	}
	if f.Advisory.URL != "" {
		a.Refs = []model.Reference{{Type: "ADVISORY", URL: f.Advisory.URL}}
	}
	return a, nil
}

// splitTOMLFront returns the ```toml ... ``` block and the text after it.
func splitTOMLFront(body []byte) (front, rest string, err error) {
	s := strings.ReplaceAll(string(body), "\r\n", "\n")
	s = strings.TrimLeft(s, " \n")
	if !strings.HasPrefix(s, "```toml\n") {
		return "", "", fmt.Errorf("no ```toml front matter")
	}
	s = strings.TrimPrefix(s, "```toml\n")
	end := strings.Index(s, "\n```")
	if end < 0 {
		return "", "", fmt.Errorf("unterminated front matter")
	}
	return s[:end], s[end+len("\n```"):], nil
}

// splitMarkdownTitle takes the first "# " heading as the title.
func splitMarkdownTitle(md string) (title, details string) {
	sc := bufio.NewScanner(strings.NewReader(md))
	var lines []string
	for sc.Scan() {
		line := sc.Text()
		if title == "" && strings.HasPrefix(line, "# ") {
			title = strings.TrimSpace(strings.TrimPrefix(line, "# "))
			continue
		}
		lines = append(lines, line)
	}
	return title, strings.TrimSpace(strings.Join(lines, "\n"))
}

var reRustVersion = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

// rustCycles reads the stable manifest and emits one supported cycle (the
// newest) plus every older 1.x line as end-of-life.
//
// We read just two keys, line by line, rather than decoding the whole
// 1 MB manifest.
func rustCycles(manifest []byte) ([]model.EOLCycle, error) {
	date, ver := "", ""
	inRust := false
	sc := bufio.NewScanner(bytes.NewReader(manifest))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "["):
			inRust = line == "[pkg.rust]"
		case strings.HasPrefix(line, "date = ") && date == "":
			date = strings.Trim(strings.TrimPrefix(line, "date = "), `"`)
		case inRust && strings.HasPrefix(line, "version = ") && ver == "":
			ver = strings.Trim(strings.TrimPrefix(line, "version = "), `"`)
		}
	}
	m := reRustVersion.FindStringSubmatch(ver)
	if m == nil {
		return nil, fmt.Errorf("no [pkg.rust] version in stable manifest")
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	latest := m[1] + "." + m[2] + "." + m[3]
	out := []model.EOLCycle{{
		Product: model.RuntimeRust, Cycle: fmt.Sprintf("%d.%d", major, minor),
		Latest: latest, LatestDate: timePtr(parseTime(date)), Source: "rust",
		Link: "https://forge.rust-lang.org/",
	}}
	for old := minor - 1; old >= 0; old-- {
		out = append(out, model.EOLCycle{Product: model.RuntimeRust, Cycle: fmt.Sprintf("%d.%d", major, old), IsEOL: true, Source: "rust"})
	}
	return out, nil
}
