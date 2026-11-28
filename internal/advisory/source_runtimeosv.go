package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
)

// runtimeOSVSource covers runtimes whose advisories are published under a
// package ecosystem: Deno as the crates.io crate "deno", Bun as the npm
// package "bun". Verified 2026-10-26 with
//
//	POST https://api.osv.dev/v1/query {"package":{"name":"deno","ecosystem":"crates.io"}}
//
// (38 Deno and 2 Bun advisories). The query names a public package, not
// anything from the user's machine. Results become runtime "deno"/"bun"
// advisories; other packages in the same record (e.g. "deno_node") are dropped.
type runtimeOSVSource struct {
	apiBase string
}

func newRuntimeOSVSource() *runtimeOSVSource {
	return &runtimeOSVSource{apiBase: "https://api.osv.dev"}
}

func (s *runtimeOSVSource) Name() string          { return "runtime-osv" }
func (s *runtimeOSVSource) MaxAge() time.Duration { return 48 * time.Hour }

// runtimePackages maps a runtime to the OSV package that tracks it.
var runtimePackages = []struct {
	runtime, ecosystem, name string
}{
	{model.RuntimeDeno, "crates.io", "deno"},
	{model.RuntimeBun, "npm", "bun"},
}

type osvQueryResponse struct {
	Vulns         []json.RawMessage `json:"vulns"`
	NextPageToken string            `json:"next_page_token"`
}

func (s *runtimeOSVSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	var all []model.Advisory
	for _, rp := range runtimePackages {
		advs, err := s.query(ctx, d, rp.runtime, rp.ecosystem, rp.name)
		if err != nil {
			return syncResult{}, fmt.Errorf("%s: %w", rp.runtime, err)
		}
		all = append(all, advs...)
	}
	if err := writeAll(ctx, d.store, all); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(all)}, nil
}

// query fetches every page of advisories for one package.
func (s *runtimeOSVSource) query(ctx context.Context, d *deps, runtime, eco, name string) ([]model.Advisory, error) {
	var out []model.Advisory
	token := ""
	for page := 0; page < onlineMaxPages; page++ {
		body, _ := json.Marshal(osvQuery{Package: osvQueryPackage{Name: name, Ecosystem: eco}, PageToken: token})
		resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.apiBase + "/v1/query", Method: "POST", Body: body, ContentType: "application/json", MaxBody: 32 << 20})
		if err != nil {
			return nil, err
		}
		var qr osvQueryResponse
		if err := json.Unmarshal(resp.Body, &qr); err != nil {
			return nil, fmt.Errorf("decoding OSV query response: %w", err)
		}
		for _, raw := range qr.Vulns {
			a, err := parseOSV(raw, "runtime-osv")
			if err != nil {
				d.logf("runtime-osv: skipping a malformed record: %v", err)
				continue
			}
			match := func(e, p string) (string, bool) { return runtime, e == eco && p == name }
			if toRuntime(a, match, schemeFor) {
				out = append(out, *a)
			}
		}
		if qr.NextPageToken == "" {
			return out, nil
		}
		token = qr.NextPageToken
	}
	return nil, fmt.Errorf("too many result pages")
}
