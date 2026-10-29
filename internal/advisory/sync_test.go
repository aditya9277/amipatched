package advisory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/model"
)

// fakeSource is a scripted source for orchestration tests.
type fakeSource struct {
	name  string
	calls int
	run   func(d *deps) (syncResult, error)
}

func (f *fakeSource) Name() string          { return f.name }
func (f *fakeSource) MaxAge() time.Duration { return 48 * time.Hour }
func (f *fakeSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	f.calls++
	return f.run(d)
}

func TestRunSourcesBookkeeping(t *testing.T) {
	st := testStore(t)
	fc := testClient(t, newFeedServer(t, nil).Server)
	ok := &fakeSource{name: "ok", run: func(d *deps) (syncResult, error) {
		return syncResult{Records: 7, ETag: `"v1"`, Cursor: "c1"}, nil
	}}

	// First sync stores the result.
	if res := syncOne(t, st, fc, ok, false); res.Error != "" || res.Records != 7 {
		t.Fatalf("first sync: %+v", res)
	}
	s := sourceState(t, st, "ok")
	if s.ETag != `"v1"` || s.Cursor != "c1" || s.Records != 7 || !s.LastSuccess.Equal(testNow) || s.MaxAge != 48*time.Hour {
		t.Fatalf("state not saved: %+v", s)
	}

	// Within MaxAge/4 it is skipped; Force runs it anyway and sees the old validators.
	if res := syncOne(t, st, fc, ok, false); !res.NotModified || ok.calls != 1 {
		t.Fatalf("fresh source should be skipped: %+v calls=%d", res, ok.calls)
	}
	ok.run = func(d *deps) (syncResult, error) {
		if !d.force || d.prev.ETag != `"v1"` {
			t.Errorf("deps: force=%v prev=%+v", d.force, d.prev)
		}
		return syncResult{NotModified: true}, nil
	}
	if res := syncOne(t, st, fc, ok, true); !res.NotModified || res.Records != 7 || ok.calls != 2 {
		t.Fatalf("forced not-modified: %+v", res)
	}
	if s := sourceState(t, st, "ok"); s.Cursor != "c1" || s.Records != 7 {
		t.Fatalf("not-modified must keep validators: %+v", s)
	}
}

func TestRunSourcesFailureIsStaleness(t *testing.T) {
	st := testStore(t)
	fc := testClient(t, newFeedServer(t, nil).Server)
	src := &fakeSource{name: "flaky", run: func(d *deps) (syncResult, error) {
		return syncResult{Records: 3, Cursor: "good"}, nil
	}}
	mustSync(t, st, fc, src)

	src.run = func(d *deps) (syncResult, error) {
		return syncResult{Records: 0, Cursor: "bad"}, errors.New("schema drift")
	}
	res := syncOne(t, st, fc, src, true)
	if res.Error != "schema drift" {
		t.Fatalf("error not reported: %+v", res)
	}
	s := sourceState(t, st, "flaky")
	if s.LastError != "schema drift" || s.Cursor != "good" || s.Records != 3 || !s.LastSuccess.Equal(testNow) {
		t.Fatalf("failure must keep the last good state and record the error: %+v", s)
	}
	// A source with a recorded error is never "fresh".
	if isFresh(s, time.Hour, testNow) {
		t.Fatal("errored source counted as fresh")
	}
}

func TestRunSourcesRecoversPanics(t *testing.T) {
	st := testStore(t)
	fc := testClient(t, newFeedServer(t, nil).Server)
	boom := &fakeSource{name: "boom", run: func(d *deps) (syncResult, error) { panic("parser bug") }}
	res := syncOne(t, st, fc, boom, false)
	if res.Error == "" {
		t.Fatal("panic should become an error")
	}
}

func TestSelectSources(t *testing.T) {
	all := []Source{newOSVSource("npm"), newOSVSource("PyPI"), newKEVSource(), newEPSSSource()}
	names := func(ss []Source) []string {
		var out []string
		for _, s := range ss {
			out = append(out, s.Name())
		}
		return out
	}
	tests := []struct {
		filter      []string
		want        []string
		wantUnknown []string
	}{
		{nil, []string{"osv:npm", "osv:PyPI", "kev", "epss"}, nil},
		{[]string{"osv"}, []string{"osv:npm", "osv:PyPI"}, nil},
		{[]string{"osv:PyPI", "kev"}, []string{"osv:PyPI", "kev"}, nil},
		{[]string{"nope"}, nil, []string{"nope"}},
	}
	for _, tt := range tests {
		got, unknown := selectSources(all, tt.filter)
		if g := names(got); len(g) != len(tt.want) || (len(g) > 0 && g[0] != tt.want[0]) {
			t.Errorf("filter %v: got %v want %v", tt.filter, g, tt.want)
		}
		if len(unknown) != len(tt.wantUnknown) {
			t.Errorf("filter %v: unknown %v want %v", tt.filter, unknown, tt.wantUnknown)
		}
	}
}

func TestSourceNames(t *testing.T) {
	names := sourceNames()
	for _, want := range []string{"osv", "govulndb", "nodejs", "php", "python", "dotnet", "ruby", "java", "rust", "runtime-osv", "bitnami", "kev", "epss", "eol", "headsup", "ssvc"} {
		if !contains(names, want) {
			t.Errorf("sourceNames missing %q: %v", want, names)
		}
	}
	for _, n := range names {
		if len(n) > 4 && n[:4] == "osv:" {
			t.Errorf("per-ecosystem name %q leaked into sourceNames", n)
		}
	}
}

func TestEcosystemsFor(t *testing.T) {
	inv := &model.Inventory{Items: []model.Item{
		{Ecosystem: "npm"}, {Ecosystem: "PyPI"}, {Ecosystem: "npm"},
		{Ecosystem: model.RuntimeEcosystem, Name: "node"}, {Ecosystem: ""},
		{Ecosystem: "Ubuntu:22.04:LTS"},
		{Ecosystem: "Homebrew", Name: "php"}, // no OSV dump: delegated to `brew vulns`
	}}
	got := ecosystemsFor(inv)
	want := []string{"PyPI", "Ubuntu:22.04:LTS", "npm"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if ecosystemsFor(nil) != nil {
		t.Error("nil inventory")
	}
}

func TestSyncAllAddsExplicitOSVSource(t *testing.T) {
	// "--source osv:Maven" must sync Maven even if it isn't in Ecosystems.
	// The client is offline, so the source fails fast without network.
	st := testStore(t)
	fc := testClient(t, newFeedServer(t, nil).Server)
	fc.Offline = true
	rep, err := syncAll(context.Background(), st, fc, SyncOptions{Sources: []string{"osv:Maven"}, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Sources) != 1 || rep.Sources[0].Name != "osv:Maven" || rep.Sources[0].Error == "" {
		t.Fatalf("unexpected report: %+v", rep.Sources)
	}
}

// TestRunSourcesConcurrently runs several real adapters at once against one
// SQLite store (one connection), to catch batch-writer deadlocks.
func TestRunSourcesConcurrently(t *testing.T) {
	srv := newFeedServer(t, map[string]route{
		"/npm/all.zip":     {file: "osv_npm_all.zip"},
		"/Bitnami/all.zip": {file: "bitnami_all.zip"},
		"/kev.json":        {file: "kev.json"},
		"/core.json":       {file: "node_core.json"},
		"/dist.json":       {file: "node_dist.json"},
		"/schedule.json":   {file: "node_schedule.json"},
		"/full":            {file: "eol_products_full.json"},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	osv := newOSVSource("npm")
	osv.base = srv.URL
	sources := []Source{
		osv,
		&bitnamiSource{url: srv.URL + "/Bitnami/all.zip"},
		&kevSource{url: srv.URL + "/kev.json"},
		&nodejsSource{coreIndexURL: srv.URL + "/core.json", distIndexURL: srv.URL + "/dist.json", scheduleURL: srv.URL + "/schedule.json"},
		&eolSource{url: srv.URL + "/full"},
		&ssvcSource{base: srv.URL + "/cve/"}, // no records served: lookups 404 and are skipped
	}
	done := make(chan *SyncReport, 1)
	go func() {
		rep, err := runSources(context.Background(), st, fc, sources, SyncOptions{Now: func() time.Time { return testNow }})
		if err != nil {
			t.Error(err)
		}
		done <- rep
	}()
	select {
	case rep := <-done:
		for _, r := range rep.Sources {
			if r.Error != "" {
				t.Errorf("%s: %s", r.Name, r.Error)
			}
		}
		if len(rep.Sources) != len(sources) || rep.Sources[len(rep.Sources)-1].Name != "ssvc" {
			t.Errorf("ssvc must run last: %+v", rep.Sources)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("sync deadlocked")
	}
}
