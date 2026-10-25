package advisory

import (
	"errors"
	"testing"
)

func TestParseOSV(t *testing.T) {
	tests := []struct {
		name      string
		data      []byte
		wantErr   bool
		wantID    string
		malicious bool
	}{
		{name: "ghsa", data: readFixture(t, "osv_npm_ghsa.json"), wantID: "GHSA-jf85-cpcp-j695"},
		{name: "malicious", data: readFixture(t, "osv_npm_mal.json"), wantID: "MAL-2026-18295", malicious: true},
		{name: "not json", data: []byte("{"), wantErr: true},
		{name: "bad id", data: []byte(`{"id":"../../etc/passwd"}`), wantErr: true},
		{name: "control chars in id", data: []byte("{\"id\":\"GHSA-\\u001b[31m\"}"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := parseOSV(tt.data, "osv")
			if tt.wantErr {
				if !errors.Is(err, errMalformed) {
					t.Fatalf("want errMalformed, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if a.ID != tt.wantID || a.Malicious != tt.malicious || a.Source != "osv" {
				t.Fatalf("got id=%s malicious=%v source=%s", a.ID, a.Malicious, a.Source)
			}
		})
	}
}

func TestParseOSVFields(t *testing.T) {
	a, err := parseOSV(readFixture(t, "osv_npm_ghsa.json"), "osv")
	if err != nil {
		t.Fatal(err)
	}
	if !contains(a.CWEs, "CWE-1321") {
		t.Errorf("CWEs from database_specific: %v", a.CWEs)
	}
	var cvss, label bool
	for _, s := range a.Severity {
		if s.Type == "CVSS_V3" && s.Vector != "" && s.Score == 9.1 && s.Label == "critical" && s.Source == "GHSA" {
			cvss = true
		}
		if s.Type == "GHSA" && s.Label == "critical" {
			label = true
		}
	}
	if !cvss || !label {
		t.Errorf("severity: %+v", a.Severity)
	}
	if len(a.Affected) == 0 || a.Affected[0].Ecosystem != "npm" || len(a.Affected[0].Ranges) == 0 {
		t.Errorf("affected: %+v", a.Affected)
	}
	if a.Published.IsZero() || a.Modified.IsZero() || a.Withdrawn != nil {
		t.Errorf("dates: %v %v %v", a.Published, a.Modified, a.Withdrawn)
	}
}

func TestParseOSVDistroUpstreamAlias(t *testing.T) {
	data := []byte(`{"id":"UBUNTU-CVE-2026-1","upstream":["CVE-2026-1"],"severity":[{"type":"Ubuntu","score":"medium"}],
	 "affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"vips"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.12.1-1ubuntu0.1"}]}]}]}`)
	a, err := parseOSV(data, "osv")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.CVEs()) != 1 || a.CVEs()[0] != "CVE-2026-1" {
		t.Errorf("upstream CVE should become an alias: %v", a.Aliases)
	}
	if len(a.Severity) != 1 || a.Severity[0].Label != "medium" {
		t.Errorf("Ubuntu label severity: %+v", a.Severity)
	}
}

func TestGoImports(t *testing.T) {
	a, err := parseOSV(readFixture(t, "go_GO-2026-6809.json"), "govulndb")
	if err != nil {
		t.Fatal(err)
	}
	if !goToolchainToRuntime(a) {
		t.Fatal("stdlib entry dropped")
	}
	af := a.Affected[0]
	if af.Ecosystem != "runtime" || af.Package != "go" || af.Scheme != "semver" {
		t.Fatalf("not a runtime entry: %+v", af)
	}
	if !contains(af.Imports, "crypto/x509.Certificate.Verify") {
		t.Errorf("imports: %v", af.Imports)
	}
}

func TestCVSS3BaseScore(t *testing.T) {
	tests := []struct {
		vector string
		want   float64
		ok     bool
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, true},
		{"CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N", 4.8, true},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:H", 7.3, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 0, false},
		{"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 0, false},
		{"garbage", 0, false},
	}
	for _, tt := range tests {
		got, ok := cvss3BaseScore(tt.vector)
		if got != tt.want || ok != tt.ok {
			t.Errorf("%s: got %v,%v want %v,%v", tt.vector, got, ok, tt.want, tt.ok)
		}
	}
}
