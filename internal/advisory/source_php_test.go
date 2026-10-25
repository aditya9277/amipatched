package advisory

import (
	"testing"

	"github.com/amipatched/amipatched/internal/model"
)

func TestPHPLines(t *testing.T) {
	tests := []struct {
		name     string
		ranges   []string
		patched  []string
		version  string
		affected bool
		fix      string
	}{
		{"branch fix", []string{"< 8.2.35", "< 8.3.36"}, []string{"8.2.35", "8.3.36"}, "8.3.30", true, "8.3.36"},
		{"fixed", []string{"< 8.2.35", "< 8.3.36"}, []string{"8.2.35", "8.3.36"}, "8.3.36", false, ""},
		{"older EOL branch is covered by the lowest '<'", []string{"< 8.2.35", "< 8.3.36"}, []string{"8.2.35", "8.3.36"}, "8.1.20", true, "8.2.35"},
		{"no space", []string{"<8.4.26"}, []string{"8.4.26"}, "8.4.25", true, "8.4.26"},
		{"bounded", []string{"<=8.0.27", ">=8.1.0, <=8.1.15"}, []string{"8.0.28", "8.1.16"}, "8.1.15", true, "8.1.16"},
		{"bounded fixed", []string{"<=8.0.27", ">=8.1.0, <=8.1.15"}, []string{"8.0.28", "8.1.16"}, "8.1.16", false, ""},
		{"exclusive lower bound", []string{"> 8.1.11, < 8.1.28"}, []string{"8.1.28"}, "8.1.11", false, ""},
		{"exclusive lower bound affected", []string{"> 8.1.11, < 8.1.28"}, []string{"8.1.28"}, "8.1.12", true, "8.1.28"},
		{"spans, trailing dot", []string{"7.3.27 - 7.3.33, 8.1.0 - 8.1.28, 8.2.0 - 8.2.19"}, []string{"8.1.29, 8.2.20."}, "8.2.19", true, "8.2.20"},
		{"span without patch", []string{"7.3.27 - 7.3.33, 8.1.0 - 8.1.28"}, []string{"8.1.29"}, "7.3.30", true, ""},
		{"single version, no patch", []string{"8.2.12"}, []string{""}, "8.2.12", true, ""},
		{"single version, no patch, other", []string{"8.2.12"}, []string{""}, "8.2.13", false, ""},
	}
	for _, tt := range tests {
		lines := phpLines(tt.ranges, tt.patched)
		a := model.Advisory{Affected: runtimeAffected("php", "semver", lines)}
		affected, fixed, _ := evalAll(t, a, "php", tt.version)
		if affected != tt.affected || (tt.fix != "" && (len(fixed) == 0 || fixed[0] != tt.fix)) {
			t.Errorf("%s @ %s: affected=%v fixed=%v lines=%+v", tt.name, tt.version, affected, fixed, lines)
		}
	}
}

func TestPHPSource(t *testing.T) {
	t.Setenv(githubTokenEnv, "test-token-123")
	srv := newFeedServer(t, map[string]route{
		"/repos/php/php-src/security-advisories?per_page=100&page=1": {file: "php_ghsa.json"},
		"/releases/?json&max=1000&version=8":                         {file: "php_releases_8.json"},
		"/releases/?json&max=1000&version=7":                         {file: "php_releases_7.json"},
		"/releases/states.php":                                       {file: "php_states.json"},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &phpSource{apiBase: srv.URL, releasesURL: srv.URL + "/releases/?json&max=1000&version=", statesURL: srv.URL + "/releases/states.php"}
	res := mustSync(t, st, fc, src)
	if res.Records != 5 {
		t.Fatalf("records = %d", res.Records)
	}
	if got := srv.header["/repos/php/php-src/security-advisories"].Get("Authorization"); got != "Bearer test-token-123" {
		t.Errorf("token not sent to the GitHub API: %q", got)
	}
	if got := srv.header["/releases/states.php"].Get("Authorization"); got != "" {
		t.Errorf("token leaked to a non-GitHub URL: %q", got)
	}

	// The 21 Oct 2026 RCE (CVE-2026-109618).
	a := advisoryByID(t, st, "php", "GHSA-w8hw-w9fx-j79w")
	if !contains(a.Aliases, "CVE-2026-109618") {
		t.Errorf("aliases %v", a.Aliases)
	}
	for v, fix := range map[string]string{"8.3.30": "8.3.36", "8.4.26": "8.4.27", "8.5.11": "8.5.12", "8.2.34": "8.2.35", "7.4.33": "8.2.35"} {
		if affected, fixed, _ := evalAll(t, a, "php", v); !affected || fixed[0] != fix {
			t.Errorf("php %s: affected=%v fixed=%v want %s", v, affected, fixed, fix)
		}
	}
	if affected, _, _ := evalAll(t, a, "php", "8.5.12"); affected {
		t.Error("8.5.12 is fixed")
	}
	var v4 bool
	for _, s := range a.Severity {
		v4 = v4 || (s.Type == "CVSS_V4" && s.Score > 9)
	}
	if !v4 {
		t.Errorf("CVSS 4.0 score missing: %+v", a.Severity)
	}

	c82 := eolCycle(t, st, "php", "8.2", "php")
	if c82.IsEOL || c82.Latest != "8.2.35" || !c82.LatestIsSec || c82.EOL == nil || c82.EOL.Year() != 2026 {
		t.Errorf("php 8.2: %+v", c82)
	}
	if c := eolCycle(t, st, "php", "8.1", "php"); !c.IsEOL || c.Latest != "8.1.34" {
		t.Errorf("php 8.1: %+v", c)
	}
}
