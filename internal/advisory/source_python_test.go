package advisory

import (
	"strings"
	"testing"
)

func newPythonTestServer(t *testing.T) (*feedServer, *pythonSource) {
	srv := newFeedServer(t, map[string]route{
		"/repos/psf/advisory-database/git/trees/main?recursive=1": {file: "psf_tree.json", etag: `"tree1"`},
		"/v1/vulns/PSF-2026-1":       {file: "psf_PSF-2026-1.json"},
		"/api/v2/downloads/release/": {file: "python_releases.json", etag: `"rel1"`},
		"/api/release-cycle.json":    {file: "python_release_cycle.json", etag: `"cyc1"`},
	})
	src := &pythonSource{apiBase: srv.URL, osvBase: srv.URL, releasesURL: srv.URL + "/api/v2/downloads/release/", cycleURL: srv.URL + "/api/release-cycle.json"}
	return srv, src
}

func TestPythonSource(t *testing.T) {
	srv, src := newPythonTestServer(t)
	st, fc := testStore(t), testClient(t, srv.Server)
	res := mustSync(t, st, fc, src)
	if res.Records != 1 {
		t.Fatalf("records = %d", res.Records)
	}
	a := advisoryByID(t, st, "python-psf", "PSF-2026-1")
	if !contains(a.Aliases, "CVE-2025-11468") {
		t.Errorf("aliases: %v", a.Aliases)
	}
	for _, af := range a.Affected {
		if af.Scheme != "pep440" || af.Package != "python" {
			t.Fatalf("affected entry: %+v", af)
		}
		for _, r := range af.Ranges {
			if r.Type == "GIT" {
				t.Fatal("GIT ranges can't be evaluated offline and must not be stored")
			}
		}
	}

	// 3.12: affected tags + a later 3.12 release in the fixture -> a real fix.
	affected, fixed, noFix := evalAll(t, a, "python", "3.12.0")
	if !affected || noFix || len(fixed) == 0 || !strings.HasPrefix(fixed[0], "3.12.") {
		t.Fatalf("3.12.0: affected=%v fixed=%v noFix=%v", affected, fixed, noFix)
	}
	if again, _, _ := evalAll(t, a, "python", fixed[0]); again {
		t.Errorf("the derived fix %s must not itself be affected", fixed[0])
	}
	// 3.9 has affected tags but no release in the (trimmed) list: no fix known.
	if affected, _, noFix := evalAll(t, a, "python", "3.9.0a3"); !affected || !noFix {
		t.Errorf("3.9.0a3: affected=%v noFix=%v", affected, noFix)
	}

	c := eolCycle(t, st, "python", "3.12", "python")
	if c.IsEOL || c.Latest == "" || c.EOL == nil || c.EOL.Year() != 2028 {
		t.Errorf("3.12 cycle: %+v", c)
	}
	if c := eolCycle(t, st, "python", "2.7", "python"); !c.IsEOL {
		t.Errorf("2.7: %+v", c)
	}

	// Nothing changed: tree and release files answer 304.
	ageSource(t, st, "python")
	if res := mustSync(t, st, fc, src); !res.NotModified {
		t.Fatalf("want not modified, got %+v", res)
	}
	if n := srv.hitCount("/v1/vulns/PSF-2026-1"); n != 1 {
		t.Errorf("record fetched %d times", n)
	}

	// A file disappearing from the tree deletes its advisory.
	srv.routes["/repos/psf/advisory-database/git/trees/main?recursive=1"] = route{body: `{"sha":"x","truncated":false,"tree":[]}`, etag: `"tree2"`}
	ageSource(t, st, "python")
	mustSync(t, st, fc, src)
	if advs, _ := st.AdvisoryByAlias(t.Context(), "PSF-2026-1"); len(advs) != 0 {
		t.Errorf("removed advisory still stored: %d", len(advs))
	}
}

func TestPythonSourceTruncatedTreeFails(t *testing.T) {
	srv, src := newPythonTestServer(t)
	srv.routes["/repos/psf/advisory-database/git/trees/main?recursive=1"] = route{body: `{"sha":"x","truncated":true,"tree":[]}`}
	st, fc := testStore(t), testClient(t, srv.Server)
	if res := syncOne(t, st, fc, src, false); res.Error == "" {
		t.Fatal("a truncated listing must fail visibly")
	}
}
