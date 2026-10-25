package advisory

import (
	"context"
	"fmt"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// bitnamiSource takes runtime advisories from the Bitnami OSV dump
// (https://osv-vulnerabilities.storage.googleapis.com/Bitnami/all.zip,
// ~9.5 MB, ~9900 records, verified 2026-10-26). Bitnami packages its own
// builds of node, php, python, ruby, dotnet, golang and java, and records
// ranges for them.
//
// It lags upstream by one to three weeks and sometimes over-reaches
// ("introduced": "0"), so these advisories are marked Confidence Possible
// and the matcher uses them only when no authoritative source matched.
// The data is stored as published; the matcher handles the quirks.
type bitnamiSource struct {
	url string
}

func newBitnamiSource() *bitnamiSource {
	return &bitnamiSource{url: osvDumpBase + "/Bitnami/all.zip"}
}

func (s *bitnamiSource) Name() string          { return "bitnami" }
func (s *bitnamiSource) MaxAge() time.Duration { return 48 * time.Hour }

// bitnamiRuntimes maps Bitnami package names to canonical runtime names.
var bitnamiRuntimes = map[string]string{
	"node":   model.RuntimeNode,
	"php":    model.RuntimePHP,
	"python": model.RuntimePython,
	"ruby":   model.RuntimeRuby,
	"dotnet": model.RuntimeDotnet,
	"golang": model.RuntimeGo,
	"java":   model.RuntimeJava,
}

func (s *bitnamiSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	req := fetch.Request{URL: s.url, MaxBody: 256 << 20}
	if !d.force {
		req.ETag, req.LastModified = d.prev.ETag, d.prev.LastModified
	}
	f, size, resp, err := downloadToTemp(ctx, d.fetch, req)
	if isNotModified(err) {
		return syncResult{NotModified: true}, nil
	}
	if err != nil {
		return syncResult{}, err
	}
	defer removeTemp(f)

	bw := newBatchWriter(ctx, d.store)
	defer bw.abort()
	malformed := 0
	stats, err := eachZipJSON(f, size, dumpLimits, func(name string, data []byte) error {
		a, err := parseOSV(data, "bitnami")
		if err != nil {
			malformed++
			return nil
		}
		if !bitnamiToRuntime(a) {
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
	if stats.Entries == 0 || malformed == stats.Entries {
		return syncResult{}, fmt.Errorf("could not parse the Bitnami dump (%d entries, %d malformed)", stats.Entries, malformed)
	}
	if malformed > 0 {
		d.logf("bitnami: skipped %d malformed records", malformed)
	}
	return syncResult{Records: bw.written, ETag: resp.ETag, LastModified: resp.LastModified}, nil
}

// bitnamiToRuntime keeps the runtime packages and marks the advisory as
// low-confidence.
func bitnamiToRuntime(a *model.Advisory) bool {
	ok := toRuntime(a, func(eco, pkg string) (string, bool) {
		rt, known := bitnamiRuntimes[pkg]
		return rt, known && eco == "Bitnami"
	}, schemeFor)
	a.Confidence = model.Possible
	return ok
}
