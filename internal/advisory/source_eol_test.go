package advisory

import (
	"testing"
	"time"
)

func TestEOLSource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{"/api/v1/products/full": {file: "eol_products_full.json", etag: `"x"`}})
	st, fc := testStore(t), testClient(t, srv.Server)
	mustSync(t, st, fc, &eolSource{url: srv.URL + "/api/v1/products/full"})

	// nodejs -> node
	if c := eolCycle(t, st, "node", "26", "endoflife.date"); c.IsEOL || c.Latest != "26.12.1" {
		t.Errorf("node 26: %+v", c)
	}
	// Go: only the two newest lines are supported; older EOL dates derived.
	if c := eolCycle(t, st, "go", "1.27", "endoflife.date"); c.IsEOL {
		t.Errorf("go 1.27: %+v", c)
	}
	if c := eolCycle(t, st, "go", "1.26", "endoflife.date"); c.IsEOL {
		t.Errorf("go 1.26: %+v", c)
	}
	c125 := eolCycle(t, st, "go", "1.25", "endoflife.date")
	if !c125.IsEOL || c125.EOL == nil {
		t.Errorf("go 1.25: %+v", c125)
	}
	if c := eolCycle(t, st, "go", "1.24", "endoflife.date"); !c.IsEOL || c.EOL == nil {
		t.Errorf("go 1.24: %+v", c)
	}
	// eclipse-temurin -> java (wins over oracle-jdk for the same cycle).
	if c := eolCycle(t, st, "java", "27", "endoflife.date"); c.Link == "" || c.Latest == "" {
		t.Errorf("java 27: %+v", c)
	}
	// Other products keep their names.
	if cs, _ := st.EOLCycles(t.Context(), "ubuntu"); len(cs) == 0 {
		t.Error("ubuntu cycles missing")
	}
}

func TestDeriveGoEOL(t *testing.T) {
	d := func(s string) *time.Time { v := parseTime(s); return &v }
	cycles := eolCycles("go", []eolRelease{
		{Name: "1.25", ReleaseDate: "2025-08-12"},
		{Name: "1.27", ReleaseDate: "2026-08-19"},
		{Name: "1.26", ReleaseDate: "2026-02-10"},
		{Name: "1.24", ReleaseDate: "2025-02-11"},
	}, testNow)
	deriveGoEOL(cycles)
	want := map[string]*time.Time{"1.27": nil, "1.26": nil, "1.25": d("2026-08-19"), "1.24": d("2026-02-10")}
	for _, c := range cycles {
		w := want[c.Cycle]
		if (w == nil) != !c.IsEOL || (w != nil && (c.EOL == nil || !c.EOL.Equal(*w))) {
			t.Errorf("%s: IsEOL=%v EOL=%v", c.Cycle, c.IsEOL, c.EOL)
		}
	}
}
