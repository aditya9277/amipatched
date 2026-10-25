package advisory

import (
	"context"
	"testing"

	"github.com/amipatched/amipatched/internal/model"
)

func TestParseSSVC(t *testing.T) {
	s, err := parseSSVC("CVE-2025-61594", readFixture(t, "cve_CVE-2025-61594.json"))
	if err != nil || s == nil {
		t.Fatalf("%+v %v", s, err)
	}
	if s.Exploitation != "none" || s.Automatable != "yes" || s.TechnicalImpact != "partial" {
		t.Errorf("%+v", s)
	}
	if s, err := parseSSVC("CVE-1", []byte(`{"containers":{"cna":{}}}`)); s != nil || err != nil {
		t.Errorf("record without ADP: %+v %v", s, err)
	}
}

func TestSSVCSource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{"/api/cve/CVE-2025-61594": {file: "cve_CVE-2025-61594.json"}})
	st, fc := testStore(t), testClient(t, srv.Server)
	// A stored runtime advisory with two CVEs; one has no record (404 -> skipped).
	err := writeAll(context.Background(), st, []model.Advisory{{
		ID: "CVE-2025-61594", Source: "rubysec", Aliases: []string{"CVE-2020-1"},
		Affected: []model.Affected{{Ecosystem: model.RuntimeEcosystem, Package: "ruby"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	res := mustSync(t, st, fc, &ssvcSource{base: srv.URL + "/api/cve/"})
	if res.Records != 1 {
		t.Fatalf("records = %d", res.Records)
	}
	s, err := st.SSVCFor(context.Background(), "CVE-2025-61594")
	if err != nil || s == nil || s.Exploitation != "none" {
		t.Fatalf("%+v %v", s, err)
	}
	if got := cveNewer("CVE-2026-10", "CVE-2025-99999"); !got {
		t.Error("cveNewer")
	}
}
