package advisory

import (
	"context"
	"testing"
)

func TestKEVSource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{"/kev.json": {file: "kev.json", etag: `"k1"`}})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &kevSource{url: srv.URL + "/kev.json"}
	if res := mustSync(t, st, fc, src); res.Records != 5 {
		t.Fatalf("records = %d", res.Records)
	}
	e, err := st.KEV(context.Background(), "CVE-2026-114625")
	if err != nil || e == nil || e.DateAdded.Format("2006-01-02") != "2026-10-23" || e.Name == "" {
		t.Fatalf("KEV entry: %+v %v", e, err)
	}
}

func TestParseKEVDrift(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    int
		skipped int
		wantErr bool
	}{
		{"new fields ignored", `{"vulnerabilities":[{"cveID":"CVE-2026-1","dateAdded":"2026-10-01","knownRansomwareCampaignUse":"Known","forensicTriage":"Yes","newThing":{"a":1}}]}`, 1, 0, false},
		{"type drift in one entry", `{"vulnerabilities":[{"cveID":"CVE-2026-1"},{"cveID":42},{"cveID":"not-a-cve"}]}`, 1, 2, false},
		{"empty catalog is an error, not 'nothing exploited'", `{"vulnerabilities":[]}`, 0, 0, true},
		{"renamed top-level key", `{"vulns":[{"cveID":"CVE-2026-1"}]}`, 0, 0, true},
	}
	for _, tt := range tests {
		got, skipped, err := parseKEV([]byte(tt.body))
		if (err != nil) != tt.wantErr || len(got) != tt.want || skipped != tt.skipped {
			t.Errorf("%s: got %d entries, %d skipped, err %v", tt.name, len(got), skipped, err)
		}
	}
	got, _, _ := parseKEV([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-1","knownRansomwareCampaignUse":"Known"}]}`))
	if !got[0].Ransomware {
		t.Error("ransomware flag")
	}
}
