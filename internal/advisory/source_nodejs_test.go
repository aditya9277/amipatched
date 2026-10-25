package advisory

import (
	"testing"

	"github.com/amipatched/amipatched/internal/model"
)

func TestNodeLinesEvaluate(t *testing.T) {
	tests := []struct {
		vulnerable, patched string
		version             string
		affected            bool
		fix                 string // "" = no fix expected
		noFix               bool
	}{
		// The October-2026 shape: 20.x is end-of-life and gets no patch.
		{"20.x || 22.x", "^22.23.2", "20.20.2", true, "", true},
		{"20.x || 22.x", "^22.23.2", "22.1.0", true, "22.23.2", false},
		{"20.x || 22.x", "^22.23.2", "22.23.2", false, "", false},
		{"20.x || 22.x", "^22.23.2", "24.0.0", false, "", false}, // 20.x must not spill into 24
		{"22.x || 24.x || 26.x", "^22.23.2 || ^24.18.1 || ^26.5.1", "24.18.0", true, "24.18.1", false},
		{"^4.8.2 || ^6.10.2  || 8.x", "^4.8.5 || ^6.11.5 || ^8.8.0", "4.8.1", false, "", false},
		{"^4.8.2 || ^6.10.2  || 8.x", "^4.8.5 || ^6.11.5 || ^8.8.0", "6.10.3", true, "6.11.5", false},
		{">=6.0.0 <6.2.0", "", "6.1.0", true, "6.2.0", false},
		{"<= 10", "", "10.4.0", true, "", true},
		{"<= 10", "", "11.0.0", false, "", false},
	}
	for _, tt := range tests {
		lines, ok := nodeLines(tt.vulnerable, tt.patched)
		if !ok {
			t.Errorf("%q: not parsed", tt.vulnerable)
			continue
		}
		a := model.Advisory{Affected: runtimeAffected("node", "semver", lines)}
		affected, fixed, noFix := evalAll(t, a, "node", tt.version)
		if affected != tt.affected || noFix != tt.noFix || (tt.fix != "" && (len(fixed) == 0 || fixed[0] != tt.fix)) {
			t.Errorf("%q/%q @ %s: affected=%v fixed=%v noFix=%v", tt.vulnerable, tt.patched, tt.version, affected, fixed, noFix)
		}
	}
	if _, ok := nodeLines("something odd", ""); ok {
		t.Error("unparseable vulnerable range must be rejected, not guessed")
	}
}

func TestNodejsSource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{
		"/core.json":     {file: "node_core.json", etag: `"c"`},
		"/dist.json":     {file: "node_dist.json", etag: `"d"`},
		"/schedule.json": {file: "node_schedule.json", etag: `"s"`},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &nodejsSource{coreIndexURL: srv.URL + "/core.json", distIndexURL: srv.URL + "/dist.json", scheduleURL: srv.URL + "/schedule.json"}
	res := mustSync(t, st, fc, src)
	if res.Records != 5 {
		t.Fatalf("records = %d", res.Records)
	}

	a := advisoryByID(t, st, "nodejs", "NODE-CORE-193")
	if !contains(a.Aliases, "CVE-2026-58044") || a.Severity[0].Label != "low" || a.Summary == "" {
		t.Errorf("fields: %+v", a)
	}
	if affected, fixed, _ := evalAll(t, a, "node", "24.18.0"); !affected || fixed[0] != "24.18.1" {
		t.Errorf("24.18.0: %v %v", affected, fixed)
	}
	if affected, _, _ := evalAll(t, a, "node", "20.20.2"); affected {
		t.Error("20.x isn't listed for this entry")
	}
	if a := advisoryByID(t, st, "nodejs", "NODE-CORE-73"); len(a.Affected) == 0 {
		t.Error("leading-space ranges should parse")
	}

	c20 := eolCycle(t, st, "node", "20", "nodejs")
	if !c20.IsEOL || c20.Latest != "20.20.2" || !c20.LTS {
		t.Errorf("node 20: %+v", c20)
	}
	c26 := eolCycle(t, st, "node", "26", "nodejs")
	if c26.IsEOL || c26.Latest != "26.12.1" || !c26.LatestIsSec || c26.LTS {
		t.Errorf("node 26 (LTS only from 2026-10-28): %+v", c26)
	}
	if c := eolCycle(t, st, "node", "0.12", "nodejs"); !c.IsEOL {
		t.Errorf("0.12: %+v", c)
	}

	ageSource(t, st, "nodejs")
	if res := mustSync(t, st, fc, src); !res.NotModified {
		t.Errorf("all three files unchanged: want not modified, got %+v", res)
	}
}
