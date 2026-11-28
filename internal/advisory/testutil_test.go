package advisory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/store"
	"github.com/aditya9277/amipatched/internal/version"
)

// Tests never touch the network: every feed is served from testdata/ by an
// httptest server, and sources are pointed at it through their URL fields.

// testNow is the fixed clock for all tests (the day fixtures were recorded).
var testNow = time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)

// route is one canned response.
type route struct {
	file   string // testdata file name; or
	body   string // literal body
	status int    // default 200
	etag   string // when set, If-None-Match with this value gets 304
}

// feedServer serves routes keyed by "METHOD path?query" or "path?query" or "path".
type feedServer struct {
	*httptest.Server
	t      *testing.T
	mu     sync.Mutex
	routes map[string]route
	hits   map[string]int
	header map[string]http.Header // last request headers per path
}

func newFeedServer(t *testing.T, routes map[string]route) *feedServer {
	t.Helper()
	fs := &feedServer{t: t, routes: routes, hits: map[string]int{}, header: map[string]http.Header{}}
	fs.Server = httptest.NewServer(http.HandlerFunc(fs.serve))
	t.Cleanup(fs.Close)
	return fs
}

func (fs *feedServer) serve(w http.ResponseWriter, r *http.Request) {
	key := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		key += "?" + r.URL.RawQuery
	}
	fs.mu.Lock()
	rt, ok := fs.routes[r.Method+" "+key]
	if !ok {
		rt, ok = fs.routes[key]
	}
	if !ok {
		rt, ok = fs.routes[r.URL.EscapedPath()]
	}
	fs.hits[key]++
	fs.header[r.URL.EscapedPath()] = r.Header.Clone()
	fs.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rt.etag != "" {
		w.Header().Set("ETag", rt.etag)
		if r.Header.Get("If-None-Match") == rt.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	body := []byte(rt.body)
	if rt.file != "" {
		b, err := os.ReadFile(filepath.Join("testdata", rt.file))
		if err != nil {
			fs.t.Errorf("fixture %s: %v", rt.file, err)
			http.Error(w, "missing fixture", 500)
			return
		}
		body = b
	}
	if rt.status != 0 {
		w.WriteHeader(rt.status)
	}
	w.Write(body)
}

// hitCount returns how often a path (with query) was requested.
func (fs *feedServer) hitCount(key string) int {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.hits[key]
}

// testClient is a fetch client allowed to talk to the test server only.
func testClient(t *testing.T, srv *httptest.Server) *fetch.Client {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	fc := fetch.New()
	fc.AllowHTTP = true
	fc.Extra = map[string]bool{u.Host: true}
	return fc
}

func testStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// syncOne runs one source through the real orchestration (state
// bookkeeping included) and returns its result.
func syncOne(t *testing.T, st *store.Store, fc *fetch.Client, src Source, force bool) SourceResult {
	t.Helper()
	rep, err := runSources(context.Background(), st, fc, []Source{src}, SyncOptions{Force: force, Now: func() time.Time { return testNow }, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Sources) != 1 {
		t.Fatalf("want 1 result, got %+v", rep.Sources)
	}
	return rep.Sources[0]
}

// mustSync is syncOne that fails the test on a source error.
func mustSync(t *testing.T, st *store.Store, fc *fetch.Client, src Source) SourceResult {
	t.Helper()
	res := syncOne(t, st, fc, src, false)
	if res.Error != "" {
		t.Fatalf("%s: %s", res.Name, res.Error)
	}
	return res
}

// advisoryByID finds one stored advisory by ID and source.
func advisoryByID(t *testing.T, st *store.Store, source, id string) model.Advisory {
	t.Helper()
	advs, err := st.AdvisoryByAlias(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range advs {
		if a.Source == source && a.ID == id {
			return a
		}
	}
	t.Fatalf("advisory %s/%s not stored", source, id)
	return model.Advisory{}
}

// evalAll evaluates every affected entry for a runtime and merges the
// results the way a matcher would: affected if any entry says so.
func evalAll(t *testing.T, a model.Advisory, runtime, v string) (affected bool, fixed []string, noFix bool) {
	t.Helper()
	for _, af := range a.Affected {
		if af.Ecosystem != model.RuntimeEcosystem || af.Package != runtime {
			continue
		}
		res, err := version.Evaluate(af, v)
		if err != nil {
			t.Fatalf("evaluate %s %s: %v", a.ID, v, err)
		}
		if res.Affected {
			affected = true
			fixed = append(fixed, res.Fixed...)
			noFix = noFix || len(res.Fixed) == 0
		}
	}
	return affected, fixed, noFix
}

// eolCycle finds a stored cycle.
func eolCycle(t *testing.T, st *store.Store, product, cycle, source string) model.EOLCycle {
	t.Helper()
	cs, err := st.EOLCycles(context.Background(), product)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Cycle == cycle && c.Source == source {
			return c
		}
	}
	t.Fatalf("no EOL cycle %s %s from %s (have %d)", product, cycle, source, len(cs))
	return model.EOLCycle{}
}

func sourceState(t *testing.T, st *store.Store, name string) store.SourceState {
	t.Helper()
	s, err := st.GetSource(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ageSource moves a source's LastSuccess back a month so it is no longer
// fresh and the next sync really runs.
func ageSource(t *testing.T, st *store.Store, name string) {
	t.Helper()
	s := sourceState(t, st, name)
	s.LastSuccess = testNow.Add(-30 * 24 * time.Hour)
	if err := st.PutSource(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// postByPackage answers OSV /v1/query POSTs with a fixture chosen by the
// package name in the request body.
func postByPackage(t *testing.T, files map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q osvQuery
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || r.Method != http.MethodPost {
			http.Error(w, "bad request", 400)
			return
		}
		f, ok := files[q.Package.Name]
		if !ok {
			w.Write([]byte(`{}`))
			return
		}
		w.Write(readFixture(t, f))
	})
}

// redirectHandler answers path with a 302 to a relative location, like
// the EPSS endpoint, and passes everything else to next.
func redirectHandler(path, location string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}
