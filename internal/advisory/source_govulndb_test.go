package advisory

import "testing"

func TestGovulndbSource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{
		"/index/modules.json":   {file: "go_modules.json", etag: `"m1"`},
		"/ID/GO-2026-6809.json": {file: "go_GO-2026-6809.json"},
		"/ID/GO-2026-6602.json": {file: "go_GO-2026-6602.json"},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := newGovulndbSource()
	src.base = srv.URL
	mustSync(t, st, fc, src)

	a := advisoryByID(t, st, "govulndb", "GO-2026-6809")
	if !contains(a.Aliases, "CVE-2026-111943") {
		t.Errorf("aliases: %v", a.Aliases)
	}
	tests := []struct {
		version  string
		affected bool
		fix      string
	}{
		{"1.27.2", true, "1.27.3"},
		{"go1.27.2", true, "1.27.3"}, // "go" prefix is normalized
		{"1.27.3", false, ""},
		{"1.26.9", true, "1.26.10"},
		{"1.26.10", false, ""},
		{"1.27.0-rc.1", true, "1.27.3"},
	}
	for _, tt := range tests {
		affected, fixed, _ := evalAll(t, a, "go", tt.version)
		if affected != tt.affected || (tt.fix != "" && (len(fixed) == 0 || fixed[0] != tt.fix)) {
			t.Errorf("go %s: affected=%v fixed=%v, want %v %s", tt.version, affected, fixed, tt.affected, tt.fix)
		}
	}

	// Unchanged index: 304, no entry fetches.
	ageSource(t, st, "govulndb")
	if res := mustSync(t, st, fc, src); !res.NotModified {
		t.Fatalf("want not modified: %+v", res)
	}
	if n := srv.hitCount("/ID/GO-2026-6809.json"); n != 1 {
		t.Errorf("entry fetched %d times", n)
	}

	// The toolchain pseudo-module also becomes runtime "go".
	tc := advisoryByID(t, st, "govulndb", "GO-2026-6602")
	if len(tc.Affected) == 0 || tc.Affected[0].Package != "go" {
		t.Errorf("toolchain entry: %+v", tc.Affected)
	}
}
