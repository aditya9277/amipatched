package advisory

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// epssSource syncs FIRST EPSS scores (probability of exploitation in the
// next 30 days) as one daily CSV instead of per-CVE API calls.
//
// https://epss.empiricalsecurity.com/epss_scores-current.csv.gz answers 302
// with a relative Location (epss_scores-2026-10-25.csv.gz) on the same host,
// which is on the allowlist (verified 2026-10-26, ~2.7 MB). The file is
// gzip; the first line is a comment "#model_version:...,score_date:...",
// then a header "cve,epss,percentile".
type epssSource struct {
	url string
}

func newEPSSSource() *epssSource {
	return &epssSource{url: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"}
}

func (s *epssSource) Name() string          { return "epss" }
func (s *epssSource) MaxAge() time.Duration { return 48 * time.Hour }

// epssMaxUncompressed bounds the gunzipped CSV (about 12 MB today).
const epssMaxUncompressed = 256 << 20

func (s *epssSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	resp, nm, err := d.get(ctx, fetch.Request{URL: s.url, MaxBody: 64 << 20}, validator{ETag: d.prev.ETag, LastModified: d.prev.LastModified})
	if err != nil {
		return syncResult{}, err
	}
	if nm {
		return syncResult{NotModified: true}, nil
	}
	scores, skipped, err := parseEPSS(resp.Body)
	if err != nil {
		return syncResult{}, err
	}
	if skipped > 0 {
		d.logf("epss: skipped %d malformed rows", skipped)
	}
	if err := d.store.ReplaceEPSS(ctx, scores); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(scores), ETag: resp.ETag, LastModified: resp.LastModified}, nil
}

// parseEPSS reads the gzipped CSV.
func parseEPSS(gz []byte) (scores []model.EPSSScore, skipped int, err error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, 0, fmt.Errorf("EPSS file is not gzip: %w", err)
	}
	defer zr.Close()
	sc := bufio.NewScanner(io.LimitReader(zr, epssMaxUncompressed))
	sawHeader := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ",")
		if !sawHeader && len(fields) > 0 && fields[0] == "cve" {
			sawHeader = true
			continue
		}
		if len(fields) < 3 || !strings.HasPrefix(fields[0], "CVE-") || !validID.MatchString(fields[0]) {
			skipped++
			continue
		}
		score, err1 := strconv.ParseFloat(fields[1], 64)
		pct, err2 := strconv.ParseFloat(fields[2], 64)
		if err1 != nil || err2 != nil || score < 0 || score > 1 || pct < 0 || pct > 1 {
			skipped++
			continue
		}
		scores = append(scores, model.EPSSScore{CVE: fields[0], Score: score, Percentile: pct})
	}
	if err := sc.Err(); err != nil {
		return nil, skipped, fmt.Errorf("reading EPSS CSV: %w", err)
	}
	if len(scores) == 0 {
		return nil, skipped, fmt.Errorf("EPSS file has no usable rows (format change?)")
	}
	return scores, skipped, nil
}
