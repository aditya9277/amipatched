package advisory

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestOSVSourceFullThenIncremental(t *testing.T) {
	srv := newFeedServer(t, map[string]route{
		"/npm/all.zip": {file: "osv_npm_all.zip"},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := newOSVSource("npm")
	src.base = srv.URL

	// First sync: full dump.
	res := mustSync(t, st, fc, src)
	if res.Records != 3 {
		t.Fatalf("full load wrote %d records, want 3", res.Records)
	}
	mal := advisoryByID(t, st, "osv", "MAL-2026-18295")
	if !mal.Malicious {
		t.Error("MAL- record not marked malicious")
	}
	// Withdrawn records are stored but never returned for matching.
	advs, err := st.AdvisoriesFor(context.Background(), "npm", mal.Affected[0].Package)
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 1 {
		t.Errorf("AdvisoriesFor returned %d", len(advs))
	}
	state := sourceState(t, st, "osv:npm")
	if state.Cursor == "" {
		t.Fatal("full load must set a cursor")
	}

	// Second sync: modified_id.csv lists one changed record newer than the
	// cursor, then an older line (which proves the list is complete).
	csv := fmt.Sprintf("2099-01-01T00:00:00.123Z,GHSA-jf85-cpcp-j695\n%s,MAL-2026-18295\n2020-01-01T00:00:00Z,OLD-1\n", state.Cursor)
	srv.routes["/npm/modified_id.csv"] = route{body: csv, etag: `"csv1"`}
	srv.routes["/npm/GHSA-jf85-cpcp-j695.json"] = route{file: "osv_npm_ghsa.json"}
	// Right after a sync the source is fresh and skipped...
	if res := mustSync(t, st, fc, src); !res.NotModified || srv.hitCount("/npm/modified_id.csv") != 0 {
		t.Fatalf("fresh source should be skipped: %+v", res)
	}
	// ...so pretend the last sync was long ago.
	ageSource(t, st, "osv:npm")
	mustSync(t, st, fc, src)
	if srv.hitCount("/npm/GHSA-jf85-cpcp-j695.json") != 1 || srv.hitCount("/npm/MAL-2026-18295.json") != 0 {
		t.Fatalf("incremental fetched the wrong records: %v", srv.hits)
	}
	if got := sourceState(t, st, "osv:npm"); !strings.HasPrefix(got.Cursor, "2099-01-01") || got.ETag != `"csv1"` {
		t.Fatalf("cursor/etag not advanced: %+v", got)
	}

	// Third sync: csv unchanged (ETag) -> not modified.
	ageSource(t, st, "osv:npm")
	if res := mustSync(t, st, fc, src); !res.NotModified {
		t.Fatalf("want not modified, got %+v", res)
	}
}

func TestOSVSourceManyChangesTriggersFullDownload(t *testing.T) {
	var csv strings.Builder
	for i := 0; i < osvMaxIncremental+1; i++ {
		fmt.Fprintf(&csv, "2099-01-01T00:00:00Z,GHSA-%04d\n", i)
	}
	srv := newFeedServer(t, map[string]route{
		"/npm/all.zip":         {file: "osv_npm_all.zip"},
		"/npm/modified_id.csv": {body: csv.String()},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := newOSVSource("npm")
	src.base = srv.URL
	mustSync(t, st, fc, src)
	ageSource(t, st, "osv:npm")
	mustSync(t, st, fc, src)
	if n := srv.hitCount("/npm/all.zip"); n != 2 {
		t.Fatalf("want a second full download, all.zip hits = %d", n)
	}
}

func TestOSVSourceDistroRelease(t *testing.T) {
	// "Ubuntu:22.04:LTS" reads the base Ubuntu dump and keeps only records
	// that affect that release.
	srv := newFeedServer(t, map[string]route{
		"/Ubuntu/all.zip": {file: "osv_ubuntu_all.zip"},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := newOSVSource("Ubuntu:22.04:LTS")
	src.base = srv.URL
	res := mustSync(t, st, fc, src)
	if res.Records != 1 {
		t.Fatalf("want 1 record for Ubuntu:22.04:LTS, got %d", res.Records)
	}
	a := advisoryByID(t, st, "osv", "UBUNTU-CVE-2026-90439")
	if len(a.CVEs()) == 0 {
		t.Error("upstream CVE alias missing")
	}
}

func TestOSVSourceAllMalformedFails(t *testing.T) {
	bad := zipOf(t, map[string]string{"a.json": "{", "b.json": `{"id":""}`})
	srv := newFeedServer(t, map[string]route{"/npm/all.zip": {body: string(bad)}})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := newOSVSource("npm")
	src.base = srv.URL
	if res := syncOne(t, st, fc, src, false); res.Error == "" {
		t.Fatal("a dump with no parseable records must fail, not report zero vulnerabilities")
	}
}

func TestParseModifiedCSV(t *testing.T) {
	cursor := parseTime("2026-10-25T10:00:00Z")
	body := []byte("2026-10-25T19:30:04.019750907Z,MAL-2026-18295\nnot,a valid line\n2026-10-25T18:30:04Z,MAL-2026-18294\n2026-10-25T10:00:00Z,MAL-1\n2026-10-25T09:00:00Z,MAL-0\n2026-10-25T08:0")
	ids, newest, reached := parseModifiedCSV(body, cursor)
	if len(ids) != 2 || ids[0] != "MAL-2026-18295" || !reached {
		t.Fatalf("ids=%v reached=%v", ids, reached)
	}
	if formatCursorTime(newest) != "2026-10-25T19:30:04.019750907Z" {
		t.Errorf("newest = %s", formatCursorTime(newest))
	}
}

// A record deleted upstream (404 on its JSON) must be deleted locally too,
// or it would keep producing a false finding forever.
func TestOSVIncrementalDeletesRemovedRecords(t *testing.T) {
	srv := newFeedServer(t, map[string]route{"/npm/all.zip": {file: "osv_npm_all.zip"}})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := newOSVSource("npm")
	src.base = srv.URL
	mustSync(t, st, fc, src)
	state := sourceState(t, st, "osv:npm")
	advisoryByID(t, st, "osv", "MAL-2026-18295") // present after the full load

	csv := fmt.Sprintf("2099-01-01T00:00:00Z,MAL-2026-18295\n%s,OLD-1\n", state.Cursor)
	srv.routes["/npm/modified_id.csv"] = route{body: csv, etag: `"csv2"`}
	// No route for MAL-2026-18295.json: the feed server answers 404.
	ageSource(t, st, "osv:npm")
	mustSync(t, st, fc, src)
	got, err := st.AdvisoryByAlias(context.Background(), "MAL-2026-18295")
	if err != nil || len(got) != 0 {
		t.Fatalf("removed record still stored: %v %v", got, err)
	}
}
