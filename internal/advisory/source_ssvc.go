package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// ssvcSource enriches runtime CVEs with CISA Vulnrichment SSVC decision
// points (Exploitation: none/poc/active, Automatable, Technical Impact).
//
// Records come from the CVE Services API, https://cveawg.mitre.org/api/cve/CVE-2025-61594
// (verified 2026-10-26): containers.adp[] with providerMetadata.shortName
// "CISA-ADP" holds metrics[].other {type: "ssvc", content: {options:
// [{"Exploitation": "none"}, {"Automatable": "yes"}, {"Technical Impact": "partial"}]}}.
//
// Only CVEs of runtime advisories are looked up (a few hundred, not the
// whole CVE list), at most ssvcPerSync per run. The cursor is a rotating
// offset into the sorted CVE list, so every CVE gets refreshed in turn and
// exploitation status changes ("none" -> "active") are picked up.
type ssvcSource struct {
	base string
}

func newSSVCSource() *ssvcSource { return &ssvcSource{base: "https://cveawg.mitre.org/api/cve/"} }

func (s *ssvcSource) Name() string          { return "ssvc" }
func (s *ssvcSource) MaxAge() time.Duration { return 48 * time.Hour }

const ssvcPerSync = 200

func (s *ssvcSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	cves, err := runtimeCVEs(ctx, d)
	if err != nil {
		return syncResult{}, err
	}
	if len(cves) == 0 {
		return syncResult{Records: 0, Cursor: d.prev.Cursor}, nil
	}
	offset, _ := strconv.Atoi(d.prev.Cursor)
	if offset < 0 || offset >= len(cves) {
		offset = 0
	}
	batch := make([]string, 0, ssvcPerSync)
	for i := 0; i < len(cves) && i < ssvcPerSync; i++ {
		batch = append(batch, cves[(offset+i)%len(cves)])
	}

	results := make([]*model.SSVC, len(batch))
	errs := make([]error, len(batch))
	forEachLimit(len(batch), 4, func(i int) {
		results[i], errs[i] = s.lookup(ctx, d, batch[i])
	})
	var found []model.SSVC
	failed := 0
	for i := range batch {
		switch {
		case errs[i] != nil:
			failed++
		case results[i] != nil:
			found = append(found, *results[i])
		}
	}
	if failed == len(batch) {
		return syncResult{}, fmt.Errorf("all %d CVE lookups failed: %w", failed, firstError(errs))
	}
	if failed > 0 {
		d.logf("ssvc: %d of %d CVE lookups failed; they'll be retried on a later pass", failed, len(batch))
	}
	if err := d.store.UpsertSSVC(ctx, found); err != nil {
		return syncResult{}, err
	}
	next := (offset + len(batch)) % len(cves)
	return syncResult{Records: len(found), Cursor: strconv.Itoa(next)}, nil
}

// runtimeCVEs lists the CVE aliases of stored runtime advisories, sorted
// newest first (newer CVEs are likelier to change status).
func runtimeCVEs(ctx context.Context, d *deps) ([]string, error) {
	var cves []string
	for _, rt := range model.RuntimeNames {
		advs, err := d.store.AdvisoriesFor(ctx, model.RuntimeEcosystem, rt)
		if err != nil {
			return nil, err
		}
		for i := range advs {
			if advs[i].Source == "bitnami" {
				continue // lagging copies of the vendor CVEs
			}
			cves = append(cves, advs[i].CVEs()...)
		}
	}
	cves = dedupe(cves)
	sort.Slice(cves, func(i, j int) bool { return cveNewer(cves[i], cves[j]) })
	return cves, nil
}

// cveNewer orders CVE-2026-10 before CVE-2025-99999.
func cveNewer(a, b string) bool {
	ya, na := cveParts(a)
	yb, nb := cveParts(b)
	if ya != yb {
		return ya > yb
	}
	if na != nb {
		return na > nb
	}
	return a < b
}

func cveParts(id string) (year, num int) {
	parts := strings.Split(id, "-")
	if len(parts) == 3 {
		year, _ = strconv.Atoi(parts[1])
		num, _ = strconv.Atoi(parts[2])
	}
	return year, num
}

type cveRecord struct {
	Containers struct {
		ADP []struct {
			ProviderMetadata struct {
				ShortName string `json:"shortName"`
			} `json:"providerMetadata"`
			Metrics []struct {
				Other struct {
					Type    string `json:"type"`
					Content struct {
						Options []map[string]string `json:"options"`
					} `json:"content"`
				} `json:"other"`
			} `json:"metrics"`
		} `json:"adp"`
	} `json:"containers"`
}

// lookup fetches one CVE record. A CVE without CISA SSVC data returns nil.
func (s *ssvcSource) lookup(ctx context.Context, d *deps, cve string) (*model.SSVC, error) {
	resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.base + cve, MaxBody: 4 << 20})
	if fetch.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseSSVC(cve, resp.Body)
}

func parseSSVC(cve string, body []byte) (*model.SSVC, error) {
	var rec cveRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", cve, err)
	}
	for _, adp := range rec.Containers.ADP {
		if adp.ProviderMetadata.ShortName != "CISA-ADP" {
			continue
		}
		for _, m := range adp.Metrics {
			if m.Other.Type != "ssvc" {
				continue
			}
			out := &model.SSVC{CVE: cve}
			for _, opt := range m.Other.Content.Options {
				for k, v := range opt {
					v = strings.ToLower(strings.TrimSpace(v))
					switch strings.ToLower(k) {
					case "exploitation":
						out.Exploitation = v
					case "automatable":
						out.Automatable = v
					case "technical impact":
						out.TechnicalImpact = v
					}
				}
			}
			if out.Exploitation == "" {
				return nil, nil
			}
			return out, nil
		}
	}
	return nil, nil
}

func firstError(errs []error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
