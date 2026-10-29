package advisory

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// osvSource syncs the OSV dump of one package ecosystem ("osv:npm").
//
// Data layout (https://google.github.io/osv.dev/data/#data-dumps), verified
// 2026-10-26:
//
//	https://osv-vulnerabilities.storage.googleapis.com/<eco>/all.zip          every record
//	https://osv-vulnerabilities.storage.googleapis.com/<eco>/modified_id.csv  "timestamp,ID", newest first
//	https://osv-vulnerabilities.storage.googleapis.com/<eco>/<ID>.json        one record
//
// First sync downloads all.zip. Later syncs read modified_id.csv down to
// the saved cursor and fetch only the changed records.
//
// Distro quirk: per-release dumps such as "Debian:12/all.zip" and
// "Ubuntu:22.04:LTS/all.zip" still exist but stopped updating in October
// 2024 and have no modified_id.csv. Current distro data is in the base
// dump ("Debian/all.zip", "Ubuntu/all.zip"), whose records name the release
// in affected[].package.ecosystem. So "osv:Ubuntu:22.04:LTS" downloads the
// Ubuntu dump and keeps the records that affect Ubuntu:22.04:LTS.
type osvSource struct {
	ecosystem string // as in the inventory: "npm", "Ubuntu:22.04:LTS"
	base      string
}

const osvDumpBase = "https://osv-vulnerabilities.storage.googleapis.com"

const (
	// maxDumpBytes: Chainguard's all.zip is 1036 MB, Ubuntu's 755 MB (2026-10-26).
	// The download streams to a temp file, so this bounds disk use, not RAM.
	maxDumpBytes = 1280 << 20
	// osvMaxIncremental: above this many changed records one zip is cheaper
	// than thousands of single requests.
	osvMaxIncremental = 3000
	// osvCSVRange: the first 256 KiB of modified_id.csv hold ~5000 lines,
	// more than osvMaxIncremental, so we never need the whole 8 MB file.
	osvCSVRange   = 256 << 10
	osvRecWorkers = 8
)

// approxDumpMB are dump sizes measured on 2026-10-26, for the one-time
// "first sync downloads ~N MB" note.
var approxDumpMB = map[string]int{
	"npm": 209, "PyPI": 35, "Go": 12, "Maven": 10, "Packagist": 10, "RubyGems": 5,
	"crates.io": 3, "NuGet": 3, "Hex": 1, "Debian": 75, "Ubuntu": 755, "Alpine": 4,
	"Red Hat": 26, "SUSE": 46, "openSUSE": 21, "Wolfi": 289, "Chainguard": 1036,
	"AlmaLinux": 6, "Rocky Linux": 5,
}

func newOSVSource(eco string) *osvSource { return &osvSource{ecosystem: eco, base: osvDumpBase} }

func (s *osvSource) Name() string          { return "osv:" + s.ecosystem }
func (s *osvSource) MaxAge() time.Duration { return 48 * time.Hour }

// dumpEcosystem is the dump to download: the part before the first ":".
func (s *osvSource) dumpEcosystem() string {
	base, _, _ := strings.Cut(s.ecosystem, ":")
	return base
}

// releaseFilter is the distro release to keep ("" keeps everything).
func (s *osvSource) releaseFilter() string {
	if strings.Contains(s.ecosystem, ":") {
		return s.ecosystem
	}
	return ""
}

func (s *osvSource) url(file string) string {
	return s.base + "/" + url.PathEscape(s.dumpEcosystem()) + "/" + file
}

func (s *osvSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	if d.force || d.prev.Cursor == "" {
		return s.full(ctx, d)
	}
	return s.incremental(ctx, d)
}

// keep reports whether an advisory belongs to this source's ecosystem.
func (s *osvSource) keep(a *model.Advisory) bool {
	filter := s.releaseFilter()
	if filter == "" {
		return true
	}
	for _, af := range a.Affected {
		if af.Ecosystem == filter {
			return true
		}
	}
	return false
}

// full downloads and loads all.zip.
func (s *osvSource) full(ctx context.Context, d *deps) (syncResult, error) {
	if d.prev.LastSuccess.IsZero() {
		if mb, ok := approxDumpMB[s.dumpEcosystem()]; ok {
			d.logf("first sync of %s downloads ~%d MB once; later syncs fetch only changes", s.ecosystem, mb)
		} else {
			d.logf("first sync of %s downloads its full OSV dump once; later syncs fetch only changes", s.ecosystem)
		}
	}
	f, size, _, err := downloadToTemp(ctx, d.fetch, fetch.Request{URL: s.url("all.zip"), MaxBody: maxDumpBytes})
	if err != nil {
		return syncResult{}, err
	}
	defer removeTemp(f)

	bw := newBatchWriter(ctx, d.store)
	defer bw.abort()
	var newest time.Time
	malformed := 0
	stats, err := eachZipJSON(f, size, dumpLimits, func(name string, data []byte) error {
		a, err := parseOSV(data, model.SourceOSVDump)
		if err != nil {
			malformed++
			return nil
		}
		if a.Modified.After(newest) {
			newest = a.Modified
		}
		if !s.keep(a) {
			return nil
		}
		return bw.put(a)
	})
	if err != nil {
		return syncResult{}, err
	}
	if err := bw.commit(); err != nil {
		return syncResult{}, err
	}
	if malformed > 0 || stats.Oversized > 0 {
		d.logf("%s: skipped %d malformed and %d oversized records", s.Name(), malformed, stats.Oversized)
	}
	if stats.Entries > 0 && malformed == stats.Entries {
		return syncResult{}, fmt.Errorf("could not parse any of %d records (schema change?)", stats.Entries)
	}
	if stats.Entries == 0 {
		return syncResult{}, errors.New("dump contained no records")
	}
	return syncResult{Records: bw.written, Cursor: formatCursorTime(newest)}, nil
}

// incremental reads modified_id.csv down to the cursor and fetches the
// changed records one by one.
func (s *osvSource) incremental(ctx context.Context, d *deps) (syncResult, error) {
	cursor := parseTime(d.prev.Cursor)
	resp, nm, err := d.get(ctx, fetch.Request{
		URL:     s.url("modified_id.csv"),
		Headers: map[string]string{"Range": fmt.Sprintf("bytes=0-%d", osvCSVRange-1)},
		MaxBody: 32 << 20, // in case a server ignores Range (npm's full file is 8.7 MB)
	}, validator{ETag: d.prev.ETag})
	if err != nil {
		return syncResult{}, err
	}
	if nm {
		return syncResult{NotModified: true}, nil
	}
	changed, newest, reachedCursor := parseModifiedCSV(resp.Body, cursor)
	if (!reachedCursor && resp.Status == 206) || len(changed) > osvMaxIncremental {
		d.logf("%s: many changes since last sync, downloading the full dump", s.Name())
		return s.full(ctx, d)
	}

	advs, gone, err := s.fetchRecords(ctx, d, changed)
	if err != nil {
		return syncResult{}, err
	}
	if err := writeAndDelete(ctx, d.store, advs, model.SourceOSVDump, gone); err != nil {
		return syncResult{}, err
	}
	next := d.prev.Cursor
	if newest.After(cursor) {
		next = formatCursorTime(newest)
	}
	// Records stays the size of the last full load; updates don't change it much.
	return syncResult{Records: d.prev.Records, ETag: resp.ETag, LastModified: resp.LastModified, Cursor: next}, nil
}

// parseModifiedCSV returns IDs modified after cursor, the newest timestamp,
// and whether a line at or before the cursor was reached (proving the list
// is complete). A partial last line (from the Range request) is ignored.
func parseModifiedCSV(body []byte, cursor time.Time) (ids []string, newest time.Time, reachedCursor bool) {
	if i := bytes.LastIndexByte(body, '\n'); i >= 0 && i < len(body)-1 {
		body = body[:i+1]
	}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		tsText, id, ok := strings.Cut(strings.TrimSpace(sc.Text()), ",")
		if !ok {
			continue
		}
		ts := parseTime(tsText)
		if ts.IsZero() || !validID.MatchString(id) {
			continue
		}
		if ts.After(newest) {
			newest = ts
		}
		if !ts.After(cursor) {
			reachedCursor = true
			break
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, newest, reachedCursor
}

// fetchRecords fetches changed records. It also returns the IDs to delete
// locally: records removed upstream (404) and records that no longer affect
// this ecosystem release. Any other failure fails the sync so the cursor
// doesn't move past records we never saw.
func (s *osvSource) fetchRecords(ctx context.Context, d *deps, ids []string) ([]model.Advisory, []string, error) {
	results := make([]*model.Advisory, len(ids))
	drop := make([]bool, len(ids))
	var mu sync.Mutex
	var firstErr error
	failed, malformed := 0, 0
	forEachLimit(len(ids), osvRecWorkers, func(i int) {
		resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.url(url.PathEscape(ids[i]) + ".json"), MaxBody: dumpLimits.MaxEntryBytes})
		if err != nil {
			if fetch.IsNotFound(err) {
				drop[i] = true // removed upstream: remove our copy too
				return
			}
			mu.Lock()
			failed++
			if firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
			return
		}
		a, err := parseOSV(resp.Body, model.SourceOSVDump)
		if err != nil {
			mu.Lock()
			malformed++
			mu.Unlock()
			return
		}
		if s.keep(a) {
			results[i] = a
		} else {
			drop[i] = true // no longer affects this release
		}
	})
	if malformed > 0 {
		d.logf("%s: skipped %d malformed records", s.Name(), malformed)
	}
	if failed > 0 {
		return nil, nil, fmt.Errorf("%d of %d changed records could not be fetched: %w", failed, len(ids), firstErr)
	}
	var out []model.Advisory
	var gone []string
	for i, a := range results {
		if a != nil {
			out = append(out, *a)
		} else if drop[i] {
			gone = append(gone, ids[i])
		}
	}
	return out, gone, nil
}

// formatCursorTime stores a timestamp cursor ("" for the zero time).
func formatCursorTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
