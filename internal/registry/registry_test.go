package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
)

// fixtureServer serves recorded registry responses (testdata/, fetched from
// the real registries on 2026-10-26) under the same paths the real hosts use.
func fixtureServer(t *testing.T) *Client {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// A crafted package: @sigstore/core with the attestation removed from its
	// newest release, as a token-theft publish would look.
	var evil map[string]any
	if err := json.Unmarshal(read("npm-sigstore-core.json"), &evil); err != nil {
		t.Fatal(err)
	}
	v := evil["versions"].(map[string]any)["4.0.1"].(map[string]any)
	delete(v["dist"].(map[string]any), "attestations")
	v["deprecated"] = "use something else"
	evilJSON, _ := json.Marshal(evil)

	var srv *httptest.Server
	routes := map[string][]byte{
		"/@sigstore%2fcore":              read("npm-sigstore-core.json"),
		"/@evil%2fcore":                  evilJSON,
		"/ms":                            read("npm-ms.json"),
		"/pypi/sampleproject/4.0.0/json": read("pypi-sampleproject.json"),
		"/pypi/requests/2.32.3/json":     read("pypi-requests.json"),
		"/integrity/sampleproject/4.0.0/sampleproject-4.0.0-py3-none-any.whl/provenance": read("pypi-sampleproject-4.0.0-whl-provenance.json"),
		"/integrity/sampleproject/4.0.0/sampleproject-4.0.0.tar.gz/provenance":           read("pypi-sampleproject-4.0.0-whl-provenance.json"),
		"/simple/sampleproject/":                                                    read("pypi-simple-sampleproject.json"),
		"/p2/monolog/monolog.json":                                                  read("packagist-monolog.json"),
		"/api/v1/crates/serde/1.0.200":                                              read("crates-serde-1.0.200.json"),
		"/api/v1/versions/rack.json":                                                read("rubygems-rack.json"),
		"/api/v1/attestations/rack-3.2.7.json":                                      []byte("[]"),
		"/api/v1/attestations/rack-3.2.6.json":                                      read("rubygems-attestations-sigstore-0.2.1.json"),
		"/github.com/!burnt!sushi/toml/@v/v1.6.0.info":                              read("goproxy-burntsushi-toml-v1.6.0.info"),
		"/v3/registration5-gz-semver2/newtonsoft.json/index.json":                   read("nuget-newtonsoft-index.json"),
		"/v3/registration5-gz-semver2/newtonsoft.json/page/3.5.8/12.0.1-beta2.json": read("nuget-newtonsoft-page1.json"),
	}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); ua != fetch.UserAgent {
			http.Error(w, "missing user agent", http.StatusForbidden) // crates.io policy
			return
		}
		body, ok := routes[r.URL.EscapedPath()]
		if !ok {
			if strings.HasPrefix(r.URL.Path, "/integrity/") {
				http.Error(w, `{"message":"No provenance available"}`, http.StatusNotFound)
				return
			}
			if strings.HasSuffix(r.URL.Path, ".info") {
				http.Error(w, "not found", http.StatusGone) // the Go proxy uses 410 too
				return
			}
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(strings.ReplaceAll(string(body), "{{BASE}}", srv.URL)))
	}))
	t.Cleanup(srv.Close)

	for _, p := range []*string{&npmBase, &pypiBase, &packagistBase, &cratesBase, &rubygemsBase, &goProxyBase, &nugetBase} {
		old := *p
		*p = srv.URL
		t.Cleanup(func() { *p = old })
	}
	u, _ := url.Parse(srv.URL)
	f := fetch.New()
	f.AllowHTTP = true
	f.Extra = map[string]bool{u.Host: true}
	return &Client{F: f}
}

func ts(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	t = t.UTC()
	return &t
}

func TestVersion(t *testing.T) {
	c := fixtureServer(t)
	tests := []struct {
		name      string
		eco, pkg  string
		ver       string
		want      VersionInfo
		wantError bool
	}{
		{"npm attested", "npm", "@sigstore/core", "4.0.1",
			VersionInfo{Exists: true, PublishedAt: ts("2026-06-25T22:33:24.869Z"), HasAttestation: true, AttestationKnown: true}, false},
		{"npm without provenance, deprecated", "npm", "@evil/core", "4.0.1",
			VersionInfo{Exists: true, PublishedAt: ts("2026-06-25T22:33:24.869Z"), AttestationKnown: true, Deprecated: true}, false},
		{"npm old unattested", "npm", "ms", "2.1.3",
			VersionInfo{Exists: true, PublishedAt: ts("2020-12-08T13:54:35.223Z"), AttestationKnown: true}, false},
		{"npm missing version", "npm", "ms", "9.9.9", VersionInfo{AttestationKnown: true}, false},
		{"npm missing package", "npm", "no-such-pkg", "1.0.0", VersionInfo{AttestationKnown: true}, false},
		{"pypi attested (PEP 740)", "PyPI", "sampleproject", "4.0.0",
			VersionInfo{Exists: true, PublishedAt: ts("2024-11-06T22:37:09.220617Z"), HasAttestation: true, AttestationKnown: true}, false},
		{"pypi normalized name", "PyPI", "SampleProject", "4.0.0",
			VersionInfo{Exists: true, PublishedAt: ts("2024-11-06T22:37:09.220617Z"), HasAttestation: true, AttestationKnown: true}, false},
		{"pypi no provenance", "PyPI", "requests", "2.32.3",
			VersionInfo{Exists: true, PublishedAt: ts("2024-05-29T15:37:47.027275Z"), AttestationKnown: true}, false},
		{"pypi missing", "PyPI", "requests", "99.0.0", VersionInfo{}, false},
		{"packagist minified expansion", "Packagist", "monolog/monolog", "3.11.0",
			VersionInfo{Exists: true, PublishedAt: ts("2026-09-02T12:39:56Z")}, false},
		{"packagist missing", "Packagist", "monolog/monolog", "0.0.1", VersionInfo{}, false},
		{"crates", "crates.io", "serde", "1.0.200",
			VersionInfo{Exists: true, PublishedAt: ts("2024-05-01T16:00:47.131059Z")}, false},
		{"crates missing", "crates.io", "serde", "1.0.999", VersionInfo{}, false},
		{"rubygems", "RubyGems", "rack", "3.2.7",
			VersionInfo{Exists: true, PublishedAt: ts("2026-08-13T06:57:35.545Z"), AttestationKnown: true}, false},
		{"rubygems attested", "RubyGems", "rack", "3.2.6",
			VersionInfo{Exists: true, PublishedAt: ts("2026-04-01T06:36:49.542Z"), AttestationKnown: true, HasAttestation: true}, false},
		{"go proxy with case escaping", "Go", "github.com/BurntSushi/toml", "1.6.0",
			VersionInfo{Exists: true, PublishedAt: ts("2025-12-18T12:15:22Z")}, false},
		{"go proxy 410", "Go", "github.com/BurntSushi/toml", "v9.9.9", VersionInfo{}, false},
		{"nuget inline page", "NuGet", "Newtonsoft.Json", "13.0.4",
			VersionInfo{Exists: true, PublishedAt: ts("2025-09-16T08:13:09.313Z")}, false},
		{"nuget unlisted", "NuGet", "Newtonsoft.Json", "13.0.4-beta1",
			VersionInfo{Exists: true, Yanked: true}, false},
		{"nuget external page", "NuGet", "Newtonsoft.Json", "11.0.2", VersionInfo{Exists: true}, false},
		{"invalid name refused before any request", "npm", "--registry=https://evil", "1.0.0", VersionInfo{}, true},
		{"invalid version refused", "npm", "ms", "^2.0.0", VersionInfo{}, true},
		{"unsupported ecosystem", "Hackage", "text", "1.0.0", VersionInfo{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := c.Version(context.Background(), tt.eco, tt.pkg, tt.ver)
			if tt.wantError {
				if err == nil {
					t.Fatalf("want error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.name == "nuget external page" {
				got.PublishedAt = nil // only existence matters here
			}
			if !sameInfo(*got, tt.want) {
				t.Errorf("got %+v (published %v), want %+v (published %v)", *got, got.PublishedAt, tt.want, tt.want.PublishedAt)
			}
		})
	}
}

func sameInfo(a, b VersionInfo) bool {
	ta, tb := a.PublishedAt, b.PublishedAt
	a.PublishedAt, b.PublishedAt = nil, nil
	if a != b {
		return false
	}
	if (ta == nil) != (tb == nil) {
		return false
	}
	return ta == nil || ta.Equal(*tb)
}

func TestPreviousAttested(t *testing.T) {
	c := fixtureServer(t)
	tests := []struct {
		name            string
		eco, pkg, ver   string
		attested, known bool
	}{
		{"npm previous had provenance (downgrade case)", "npm", "@evil/core", "4.0.1", true, true},
		{"npm first release", "npm", "@sigstore/core", "0.1.0", false, true},
		{"npm stable before ignores attested canaries", "npm", "ms", "2.1.3", false, true},
		{"pypi previous release attested", "PyPI", "sampleproject", "4.0.0", false, true},
		{"rubygems previous attested", "RubyGems", "rack", "3.2.7", true, true},
		{"crates: not knowable", "crates.io", "serde", "1.0.200", false, false},
		{"go: not knowable", "Go", "github.com/BurntSushi/toml", "1.6.0", false, false},
		{"packagist: not knowable", "Packagist", "monolog/monolog", "3.12.0", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			att, known, err := c.PreviousAttested(context.Background(), tt.eco, tt.pkg, tt.ver)
			if err != nil {
				t.Fatal(err)
			}
			if att != tt.attested || known != tt.known {
				t.Errorf("got attested=%v known=%v, want %v %v", att, known, tt.attested, tt.known)
			}
		})
	}
}

func TestOfflineIsAnError(t *testing.T) {
	f := fetch.New()
	f.Offline = true
	c := &Client{F: f}
	if _, err := c.Version(context.Background(), "npm", "ms", "2.1.3"); err == nil {
		t.Fatal("offline lookup must fail, not report 'missing'")
	}
	var nilClient *Client
	if _, err := nilClient.Version(context.Background(), "npm", "ms", "2.1.3"); err == nil {
		t.Fatal("nil client must fail")
	}
}

func TestPyPIFileVersion(t *testing.T) {
	versions := []string{"1.0", "1.0.1", "1.0.10"}
	tests := map[string]string{
		"pkg-1.0.tar.gz":                "1.0",
		"pkg-1.0.1-py3-none-any.whl":    "1.0.1",
		"pkg-1.0.10.tar.gz":             "1.0.10",
		"pkg-1.0.10-cp312-abi3-any.whl": "1.0.10",
		"other-1.0.tar.gz":              "",
	}
	for file, want := range tests {
		if got := pypiFileVersion("pkg", file, versions); got != want {
			t.Errorf("%s: got %q want %q", file, got, want)
		}
	}
}

func TestIsPrereleasePerEcosystem(t *testing.T) {
	cases := []struct {
		eco, v string
		want   bool
	}{
		{"PyPI", "2.0.0rc1", true}, {"PyPI", "1.0b2", true}, {"PyPI", "1.0.dev0", true}, {"PyPI", "2.0.0", false}, {"PyPI", "1.0.post1", false},
		{"RubyGems", "1.0.0.pre", true}, {"RubyGems", "2.0.0.rc1", true}, {"RubyGems", "1.2.3", false},
		{"npm", "1.0.0-beta.1", true}, {"npm", "1.0.0", false},
		{"Packagist", "6.4.0-RC1", true}, {"Packagist", "6.4.4", false},
	}
	for _, c := range cases {
		if got := isPrerelease(c.eco, c.v); got != c.want {
			t.Errorf("%s %s: got %v want %v", c.eco, c.v, got, c.want)
		}
	}
}

func TestPreviousReleaseSkipsPyPIRCs(t *testing.T) {
	rels := []release{{Version: "1.9.0", Attested: true}, {Version: "2.0.0rc1", Attested: false}}
	prev := previousRelease("PyPI", rels, "2.0.0")
	if prev == nil || prev.Version != "1.9.0" {
		t.Fatalf("previous of 2.0.0 should be 1.9.0, got %+v", prev)
	}
}
