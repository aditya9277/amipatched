package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"sync"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
)

// govulndbSource syncs Go toolchain advisories from the Go vulnerability
// database (https://go.dev/doc/security/vuln/database#api), verified 2026-10-26:
//
//	https://vuln.go.dev/index/modules.json   [{path, vulns:[{id, modified, fixed}]}]
//	https://vuln.go.dev/ID/GO-2026-6809.json one OSV record
//
// Only the pseudo-modules "stdlib" and "toolchain" are taken here and
// become runtime "go" advisories. Go *modules* come from osv:Go.
// Versions in these records have no "go" prefix; pre-releases use "-0"
// ("introduced": "1.27.0-0"), which the version package handles.
type govulndbSource struct {
	base string
}

func newGovulndbSource() *govulndbSource { return &govulndbSource{base: "https://vuln.go.dev"} }

func (s *govulndbSource) Name() string          { return "govulndb" }
func (s *govulndbSource) MaxAge() time.Duration { return 48 * time.Hour }

type goModuleIndex []struct {
	Path  string `json:"path"`
	Vulns []struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
	} `json:"vulns"`
}

func (s *govulndbSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	resp, nm, err := d.get(ctx, fetch.Request{URL: s.base + "/index/modules.json", MaxBody: 32 << 20},
		validator{ETag: d.prev.ETag, LastModified: d.prev.LastModified})
	if err != nil {
		return syncResult{}, err
	}
	if nm {
		return syncResult{NotModified: true}, nil
	}
	var index goModuleIndex
	if err := json.Unmarshal(resp.Body, &index); err != nil {
		return syncResult{}, fmt.Errorf("decoding modules.json: %w", err)
	}

	cursor := time.Time{}
	if !d.force {
		cursor = parseTime(d.prev.Cursor)
	}
	all := map[string]bool{}
	var changed []string
	var newest time.Time
	for _, m := range index {
		if m.Path != "stdlib" && m.Path != "toolchain" {
			continue
		}
		for _, v := range m.Vulns {
			if !validID.MatchString(v.ID) || all[v.ID] {
				continue
			}
			all[v.ID] = true
			mod := parseTime(v.Modified)
			if mod.After(newest) {
				newest = mod
			}
			if cursor.IsZero() || mod.After(cursor) {
				changed = append(changed, v.ID)
			}
		}
	}
	if len(all) == 0 {
		return syncResult{}, fmt.Errorf("modules.json lists no stdlib/toolchain entries (format change?)")
	}
	sort.Strings(changed)

	advs, err := s.fetchEntries(ctx, d, changed)
	if err != nil {
		return syncResult{}, err
	}
	if err := writeAll(ctx, d.store, advs); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(all), ETag: resp.ETag, LastModified: resp.LastModified, Cursor: formatCursorTime(newest)}, nil
}

// fetchEntries downloads and converts the given vulndb entries.
func (s *govulndbSource) fetchEntries(ctx context.Context, d *deps, ids []string) ([]model.Advisory, error) {
	results := make([]*model.Advisory, len(ids))
	var mu sync.Mutex
	var firstErr error
	forEachLimit(len(ids), 8, func(i int) {
		a, err := s.fetchEntry(ctx, d, ids[i])
		if err != nil {
			mu.Lock()
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", ids[i], err)
			}
			mu.Unlock()
			return
		}
		results[i] = a
	})
	if firstErr != nil {
		return nil, firstErr
	}
	var out []model.Advisory
	for _, a := range results {
		if a != nil {
			out = append(out, *a)
		}
	}
	return out, nil
}

func (s *govulndbSource) fetchEntry(ctx context.Context, d *deps, id string) (*model.Advisory, error) {
	resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.base + "/ID/" + url.PathEscape(id) + ".json", MaxBody: 8 << 20})
	if err != nil {
		return nil, err
	}
	a, err := parseOSV(resp.Body, "govulndb")
	if err != nil {
		d.logf("govulndb: skipping %s: %v", id, err)
		return nil, nil
	}
	if !goToolchainToRuntime(a) {
		return nil, nil
	}
	return a, nil
}

// goToolchainToRuntime keeps the stdlib/toolchain affected entries and
// rewrites them as runtime "go".
func goToolchainToRuntime(a *model.Advisory) bool {
	return toRuntime(a, func(eco, pkg string) (string, bool) {
		return model.RuntimeGo, eco == "Go" && (pkg == "stdlib" || pkg == "toolchain")
	}, schemeFor)
}
