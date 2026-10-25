package advisory

import (
	"testing"
	"time"
)

func TestLastCPUDate(t *testing.T) {
	tests := []struct{ now, want string }{
		{"2026-10-26", "2026-10-20"},
		{"2026-10-19", "2026-07-21"},
		{"2026-01-05", "2025-10-21"},
		{"2026-04-21", "2026-04-21"},
	}
	for _, tt := range tests {
		got := lastCPUDate(parseTime(tt.now))
		if got.Format("2006-01-02") != tt.want {
			t.Errorf("lastCPUDate(%s) = %s, want %s", tt.now, got.Format("2006-01-02"), tt.want)
		}
		if got.Weekday() != time.Tuesday {
			t.Errorf("%s is not a Tuesday", got)
		}
	}
}

func TestJavaSource(t *testing.T) {
	routes := map[string]route{"/v3/info/available_releases": {file: "adoptium_available.json"}}
	for _, m := range []string{"8", "21", "25", "27"} {
		routes["/v3/assets/latest/"+m+"/hotspot?os=linux&architecture=x64&image_type=jdk"] = route{file: "adoptium_latest_" + m + ".json"}
	}
	routes["/v3/assets/latest/11/hotspot?os=linux&architecture=x64&image_type=jdk"] = route{file: "adoptium_latest_21.json"} // wrong major on purpose
	routes["/v3/assets/latest/17/hotspot?os=linux&architecture=x64&image_type=jdk"] = route{file: "adoptium_latest_25.json"}
	srv := newFeedServer(t, routes)
	st, fc := testStore(t), testClient(t, srv.Server)

	// Lines whose listing has no build of that major fail visibly.
	if res := syncOne(t, st, fc, &javaSource{base: srv.URL}, false); res.Error == "" {
		t.Fatal("a line with no matching build must be an error")
	}
	// Serve proper (synthetic) listings for 11 and 17.
	srv.routes["/v3/assets/latest/11/hotspot?os=linux&architecture=x64&image_type=jdk"] = route{body: `[{"version":{"major":11,"minor":0,"security":29},"binary":{"updated_at":"2026-10-22T10:00:00Z"}}]`}
	srv.routes["/v3/assets/latest/17/hotspot?os=linux&architecture=x64&image_type=jdk"] = route{body: `[{"version":{"major":17,"minor":0,"security":17},"binary":{"updated_at":"2026-10-01T10:00:00Z"}}]`}
	res := syncOne(t, st, fc, &javaSource{base: srv.URL}, true)
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	c21 := eolCycle(t, st, "java", "21", "java")
	if c21.Latest != "21.0.13" || !c21.LatestIsSec || !c21.LTS {
		t.Errorf("21 (released 22 Oct, after the 20 Oct CPU): %+v", c21)
	}
	if c := eolCycle(t, st, "java", "17", "java"); c.LatestIsSec {
		t.Errorf("17 build predates the CPU: %+v", c)
	}
	if c := eolCycle(t, st, "java", "8", "java"); c.Latest == "" || c.LatestIsSec {
		t.Errorf("8 (August build): %+v", c)
	}
	if c := eolCycle(t, st, "java", "26", "java"); !c.IsEOL {
		t.Errorf("26 (non-LTS, superseded): %+v", c)
	}
	if c := eolCycle(t, st, "java", "27", "java"); c.IsEOL || c.LTS {
		t.Errorf("27 (newest feature release): %+v", c)
	}
}
