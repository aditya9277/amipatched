package advisory

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/amipatched/amipatched/internal/model"
)

func TestQueryOnline(t *testing.T) {
	var batches int
	srv := newFeedServer(t, map[string]route{
		"/v1/vulns/GHSA-jf85-cpcp-j695": {file: "osv_npm_ghsa.json"},
		"/v1/vulns/MAL-2026-18295":      {file: "osv_npm_mal.json"},
	})
	files := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			files.ServeHTTP(w, r)
			return
		}
		batches++
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("bad querybatch body: %v", err)
		}
		// First page: one result per query, the first one paginated.
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			switch {
			case q.PageToken == "p2":
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "MAL-2026-18295"}}}
			case i == 0:
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-jf85-cpcp-j695"}}, "next_page_token": "p2"}
			default:
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-jf85-cpcp-j695"}}}
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	old := osvAPIBase
	osvAPIBase = srv.URL
	t.Cleanup(func() { osvAPIBase = old })

	items := []model.Item{
		{Name: "lodash", Version: "4.17.11", Ecosystem: "npm"},
		{Name: "lodash", Version: "4.17.11", Ecosystem: "npm"}, // duplicate query
		{Name: "left-pad", Version: "1.0.0", Ecosystem: "npm"},
		{Name: "node", Version: "22.1.0", Ecosystem: model.RuntimeEcosystem}, // never sent
		{Name: "nover", Ecosystem: "npm"},                                    // never sent
	}
	advs, err := queryOnline(context.Background(), testClient(t, srv.Server), items)
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 2 || batches != 2 {
		t.Fatalf("got %d advisories in %d batches", len(advs), batches)
	}
	for _, a := range advs {
		if a.Source != "osv-online" {
			t.Errorf("source %q", a.Source)
		}
	}
	if n := srv.hitCount("/v1/vulns/GHSA-jf85-cpcp-j695"); n != 1 {
		t.Errorf("each ID fetched once, got %d", n)
	}
}

func TestOnlineQueries(t *testing.T) {
	qs := onlineQueries([]model.Item{{Name: "a", Version: "1", Ecosystem: "PyPI"}, {Name: "a", Version: "1", Ecosystem: "PyPI"}, {Name: "b", Ecosystem: "PyPI"}})
	if len(qs) != 1 {
		t.Fatalf("%+v", qs)
	}
	if advs, err := queryOnline(context.Background(), nil, nil); advs != nil || err != nil {
		t.Error("no items: no request")
	}
}
