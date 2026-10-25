package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// kevSource syncs CISA's Known Exploited Vulnerabilities catalog
// (https://www.cisa.gov/known-exploited-vulnerabilities-catalog), verified
// 2026-10-26: {"catalogVersion", "count", "vulnerabilities": [{"cveID",
// "dateAdded", "knownRansomwareCampaignUse": "Known"|"Unknown",
// "vulnerabilityName", ...}]}. The schema drifts (a "forensicTriage" field
// appeared in 2026), so we decode only the fields we need and ignore the rest.
type kevSource struct {
	url string
}

func newKEVSource() *kevSource {
	return &kevSource{url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}
}

func (s *kevSource) Name() string          { return "kev" }
func (s *kevSource) MaxAge() time.Duration { return 48 * time.Hour }

type kevCatalog struct {
	Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
}

type kevRecord struct {
	CVEID      string `json:"cveID"`
	DateAdded  string `json:"dateAdded"`
	Ransomware string `json:"knownRansomwareCampaignUse"`
	Name       string `json:"vulnerabilityName"`
}

func (s *kevSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	resp, nm, err := d.get(ctx, fetch.Request{URL: s.url, MaxBody: 64 << 20}, validator{ETag: d.prev.ETag, LastModified: d.prev.LastModified})
	if err != nil {
		return syncResult{}, err
	}
	if nm {
		return syncResult{NotModified: true}, nil
	}
	entries, skipped, err := parseKEV(resp.Body)
	if err != nil {
		return syncResult{}, err
	}
	if skipped > 0 {
		d.logf("kev: skipped %d malformed entries", skipped)
	}
	if err := d.store.ReplaceKEV(ctx, entries); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(entries), ETag: resp.ETag, LastModified: resp.LastModified}, nil
}

// parseKEV decodes the catalog one entry at a time, so a single entry whose
// fields changed type doesn't sink the whole catalog.
func parseKEV(body []byte) (entries []model.KEVEntry, skipped int, err error) {
	var cat kevCatalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return nil, 0, fmt.Errorf("decoding KEV catalog: %w", err)
	}
	for _, raw := range cat.Vulnerabilities {
		var r kevRecord
		if json.Unmarshal(raw, &r) != nil || !strings.HasPrefix(r.CVEID, "CVE-") || !validID.MatchString(r.CVEID) {
			skipped++
			continue
		}
		entries = append(entries, model.KEVEntry{
			CVE:        r.CVEID,
			DateAdded:  parseTime(r.DateAdded),
			Ransomware: strings.EqualFold(r.Ransomware, "Known"),
			Name:       r.Name,
		})
	}
	// An empty catalog would wipe the table and silently claim "nothing is
	// exploited". Treat it as a failure instead (guarantee G7).
	if len(entries) == 0 {
		return nil, skipped, fmt.Errorf("KEV catalog has no usable entries (format change?)")
	}
	return entries, skipped, nil
}
