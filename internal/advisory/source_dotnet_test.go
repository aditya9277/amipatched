package advisory

import (
	"strings"
	"testing"
)

func TestDotnetSource(t *testing.T) {
	// The real index points at builds.dotnet.microsoft.com; rewrite the
	// channel URLs to the test server.
	srv := newFeedServer(t, nil)
	index := strings.ReplaceAll(string(readFixture(t, "dotnet_index.json")), "https://builds.dotnet.microsoft.com", srv.URL)
	srv.routes = map[string]route{
		"/dotnet/release-metadata/releases-index.json": {body: index, etag: `"i1"`},
		"/dotnet/release-metadata/8.0/releases.json":   {file: "dotnet_8_releases.json"},
		"/dotnet/release-metadata/9.0/releases.json":   {file: "dotnet_9_releases.json"},
		"/dotnet/release-metadata/7.0/releases.json":   {body: `{"releases":[]}`},
	}
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &dotnetSource{indexURL: srv.URL + "/dotnet/release-metadata/releases-index.json"}
	mustSync(t, st, fc, src)

	// CVE-2026-70197 was listed in 8.0.32 and again in 8.0.33: the later wins.
	a := advisoryByID(t, st, "dotnet", "CVE-2026-70197")
	tests := map[string]string{"8.0.31": "8.0.33", "8.0.32": "8.0.33", "9.0.21": "9.0.22"}
	for v, fix := range tests {
		if affected, fixed, _ := evalAll(t, a, "dotnet", v); !affected || fixed[0] != fix {
			t.Errorf("dotnet %s: affected=%v fixed=%v want %s", v, affected, fixed, fix)
		}
	}
	for _, v := range []string{"8.0.33", "9.0.22", "10.0.1"} {
		if affected, _, _ := evalAll(t, a, "dotnet", v); affected {
			t.Errorf("dotnet %s should not be affected", v)
		}
	}
	if c := eolCycle(t, st, "dotnet", "8.0", "dotnet"); !c.LTS || c.Latest != "8.0.33" || c.IsEOL {
		t.Errorf("8.0: %+v", c)
	}
	if c := eolCycle(t, st, "dotnet", "7.0", "dotnet"); !c.IsEOL {
		t.Errorf("7.0: %+v", c)
	}
}

func TestDotnetSourceRefusesForeignURLs(t *testing.T) {
	srv := newFeedServer(t, map[string]route{
		"/idx/releases-index.json": {body: `{"releases-index":[{"channel-version":"8.0","releases.json":"https://evil.example/8.0/releases.json"}]}`},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	if res := syncOne(t, st, fc, &dotnetSource{indexURL: srv.URL + "/idx/releases-index.json"}, false); res.Error == "" {
		t.Fatal("data must not be able to send us to another host")
	}
}
