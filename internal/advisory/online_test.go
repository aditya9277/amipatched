package advisory

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/model"
)

// Modified times of the two fixtures, as querybatch reports them.
var (
	ghsaModified = "2026-09-10T03:47:55.238868631Z"
	malModified  = "2026-10-25T19:30:04.019750907Z"
)

// onlineServer fakes api.osv.dev. The first query is paginated, so a full
// query takes two querybatch calls. ghsaMod overrides the modified time it
// reports for the GHSA record, and failBatch makes querybatch fail.
type onlineServer struct {
	*feedServer
	batches   atomic.Int32
	ghsaMod   atomic.Value // string
	failBatch atomic.Bool
}

func newOnlineServer(t *testing.T) *onlineServer {
	t.Helper()
	srv := &onlineServer{feedServer: newFeedServer(t, map[string]route{
		"/v1/vulns/GHSA-jf85-cpcp-j695": {file: "osv_npm_ghsa.json"},
		"/v1/vulns/MAL-2026-18295":      {file: "osv_npm_mal.json"},
	})}
	srv.ghsaMod.Store(ghsaModified)
	files := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			files.ServeHTTP(w, r)
			return
		}
		srv.batches.Add(1)
		if srv.failBatch.Load() {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("bad querybatch body: %v", err)
		}
		ghsa := map[string]string{"id": "GHSA-jf85-cpcp-j695", "modified": srv.ghsaMod.Load().(string)}
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Ecosystem == "Homebrew" || q.Package.Ecosystem == model.RuntimeEcosystem {
				t.Errorf("sent a query OSV can't answer: %+v", q)
			}
			switch {
			case q.PageToken == "p2":
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "MAL-2026-18295", "modified": malModified}}}
			case i == 0:
				results[i] = map[string]any{"vulns": []map[string]string{ghsa}, "next_page_token": "p2"}
			default:
				results[i] = map[string]any{"vulns": []map[string]string{ghsa}}
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	old := osvAPIBase
	osvAPIBase = srv.URL
	t.Cleanup(func() { osvAPIBase = old })
	return srv
}

var onlineItems = []model.Item{
	{Name: "lodash", Version: "4.17.11", Ecosystem: "npm"},
	{Name: "lodash", Version: "4.17.11", Ecosystem: "npm"}, // duplicate query
	{Name: "left-pad", Version: "1.0.0", Ecosystem: "npm"},
	{Name: "node", Version: "22.1.0", Ecosystem: model.RuntimeEcosystem}, // never sent
	{Name: "php", Version: "8.3.30", Ecosystem: "Homebrew"},              // never sent
	{Name: "nover", Ecosystem: "npm"},                                    // never sent
}

func TestQueryOnline(t *testing.T) {
	srv := newOnlineServer(t)
	st, fc := testStore(t), testClient(t, srv.Server)
	ctx := context.Background()

	res, err := queryOnline(ctx, st, fc, onlineItems, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Advisories) != 2 || srv.batches.Load() != 2 || res.Queried != 2 || res.Cached {
		t.Fatalf("got %d advisories in %d batches for %d queries (cached %v)", len(res.Advisories), srv.batches.Load(), res.Queried, res.Cached)
	}
	for _, a := range res.Advisories {
		if a.Source != OnlineSource {
			t.Errorf("source %q", a.Source)
		}
	}
	if n := srv.hitCount("/v1/vulns/GHSA-jf85-cpcp-j695"); n != 1 {
		t.Errorf("each ID fetched once, got %d", n)
	}
	src, _ := st.GetSource(ctx, OnlineSource)
	if !src.LastSuccess.Equal(testNow) || src.Records != 2 || src.LastError != "" {
		t.Errorf("freshness entry not recorded: %+v", src)
	}

	// Unchanged records come from the cache.
	if res, err = queryOnline(ctx, st, fc, onlineItems, testNow.Add(time.Hour)); err != nil || len(res.Advisories) != 2 {
		t.Fatalf("second query: %v, %d advisories", err, len(res.Advisories))
	}
	if n := srv.hitCount("/v1/vulns/GHSA-jf85-cpcp-j695"); n != 1 {
		t.Errorf("unchanged record fetched again (%d fetches)", n)
	}

	// A newer modified time means the cached copy is out of date.
	srv.ghsaMod.Store("2026-10-29T00:00:00Z")
	if _, err = queryOnline(ctx, st, fc, onlineItems, testNow.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := srv.hitCount("/v1/vulns/GHSA-jf85-cpcp-j695"); n != 2 {
		t.Errorf("updated record should be fetched again, got %d fetches", n)
	}
	if n := srv.hitCount("/v1/vulns/MAL-2026-18295"); n != 1 {
		t.Errorf("unchanged record fetched again (%d fetches)", n)
	}

	last, err := lastOnline(ctx, st)
	if err != nil || len(last) != 2 {
		t.Fatalf("lastOnline: %v, %d advisories", err, len(last))
	}
}

func TestQueryOnlineFailureKeepsLastResult(t *testing.T) {
	srv := newOnlineServer(t)
	st, fc := testStore(t), testClient(t, srv.Server)
	ctx := context.Background()
	if _, err := queryOnline(ctx, st, fc, onlineItems, testNow); err != nil {
		t.Fatal(err)
	}

	srv.failBatch.Store(true)
	later := testNow.Add(time.Hour)
	res, err := queryOnline(ctx, st, fc, onlineItems, later)
	if err == nil {
		t.Fatal("a failed query must return an error")
	}
	if !res.Cached || len(res.Advisories) != 2 {
		t.Fatalf("want the last result (2 advisories, cached), got %d cached=%v", len(res.Advisories), res.Cached)
	}
	src, _ := st.GetSource(ctx, OnlineSource)
	if src.LastError == "" || !src.LastSuccess.Equal(testNow) || !src.LastAttempt.Equal(later) {
		t.Errorf("failure must show in freshness without moving last success: %+v", src)
	}
}

func TestQueryOnlineNothingToSend(t *testing.T) {
	st := testStore(t)
	// No fetch client: any request would panic.
	res, err := queryOnline(context.Background(), st, nil, []model.Item{{Name: "php", Version: "8.3.30", Ecosystem: "Homebrew"}}, testNow)
	if err != nil || res.Queried != 0 || len(res.Advisories) != 0 {
		t.Fatalf("got %+v, %v", res, err)
	}
	if src, _ := st.GetSource(context.Background(), OnlineSource); !src.LastSuccess.Equal(testNow) {
		t.Errorf("an empty check is still a successful one: %+v", src)
	}
}

func TestOnlineQueries(t *testing.T) {
	qs := onlineQueries([]model.Item{{Name: "a", Version: "1", Ecosystem: "PyPI"}, {Name: "a", Version: "1", Ecosystem: "PyPI"}, {Name: "b", Ecosystem: "PyPI"}, {Name: "c", Version: "1", Ecosystem: "Homebrew"}})
	if len(qs) != 1 {
		t.Fatalf("%+v", qs)
	}
	private := model.Item{Name: "@acme/ui", Version: "2.0.0", Ecosystem: "npm", Meta: map[string]string{model.MetaPrivateSource: "true"}}
	if len(onlineQueries([]model.Item{private})) != 0 {
		t.Error("a private-registry package name must never be sent")
	}
	if OnlineQueryCount([]model.Item{{Name: "a", Version: "1", Ecosystem: "PyPI"}, {Name: "a", Version: "1", Ecosystem: "PyPI"}}) != 1 {
		t.Error("the notice must count unique queries, not items")
	}
}

// Distro advisories are keyed by source package, so libssl3 is asked about
// as openssl, with the source version.
func TestOnlineQueriesUseSourcePackage(t *testing.T) {
	qs := onlineQueries([]model.Item{
		{Kind: model.KindOSPackage, Name: "libssl3", Version: "3.0.2-0ubuntu1.18+b1", Ecosystem: "Ubuntu:22.04:LTS",
			Meta: map[string]string{"source_name": "openssl", "source_version": "3.0.2-0ubuntu1.18"}},
		{Kind: model.KindOSPackage, Name: "musl-utils", Version: "1.2.4-r2", Ecosystem: "Alpine:v3.20", Meta: map[string]string{"source_name": "musl"}},
	})
	want := []osvQuery{
		{Package: osvQueryPackage{Name: "openssl", Ecosystem: "Ubuntu:22.04:LTS"}, Version: "3.0.2-0ubuntu1.18"},
		{Package: osvQueryPackage{Name: "musl", Ecosystem: "Alpine:v3.20"}, Version: "1.2.4-r2"},
	}
	if len(qs) != len(want) || qs[0] != want[0] || qs[1] != want[1] {
		t.Fatalf("got %+v", qs)
	}
}
