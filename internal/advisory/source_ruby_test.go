package advisory

import "testing"

func TestRubySource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{
		"/repos/rubysec/ruby-advisory-db/git/trees/master?recursive=1": {file: "rubysec_tree.json", etag: `"t1"`},
		"/raw/rubies/ruby/CVE-2025-61594.yml":                          {file: "rubysec_CVE-2025-61594.yml"},
		"/raw/rubies/ruby/CVE-2026-46727.yml":                          {file: "rubysec_CVE-2026-46727.yml"},
		"/branches.yml":                                                {file: "ruby_branches.yml"},
		"/releases.yml":                                                {file: "ruby_releases.yml"},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &rubySource{apiBase: srv.URL, rawBase: srv.URL + "/raw", branchesURL: srv.URL + "/branches.yml", releasesURL: srv.URL + "/releases.yml"}
	res := mustSync(t, st, fc, src)
	if res.Records != 2 {
		t.Fatalf("records = %d (gems/ files must be ignored)", res.Records)
	}

	a := advisoryByID(t, st, "rubysec", "CVE-2025-61594")
	if !contains(a.Aliases, "GHSA-j4pr-3wm6-xx2r") || a.Summary != "URI Credential Leakage Bypass" {
		t.Errorf("fields: %v %q", a.Aliases, a.Summary)
	}
	for v, fix := range map[string]string{"3.3.9": "3.3.10", "3.4.6": "3.4.7"} {
		if affected, fixed, _ := evalAll(t, a, "ruby", v); !affected || fixed[0] != fix {
			t.Errorf("ruby %s: %v %v", v, affected, fixed)
		}
	}
	b := advisoryByID(t, st, "rubysec", "CVE-2026-46727")
	if affected, _, _ := evalAll(t, b, "ruby", "3.4.9"); affected {
		t.Error("unaffected_versions '< 4.0' ignored")
	}
	if b.Severity[0].Score != 8.1 {
		t.Errorf("cvss_v3: %+v", b.Severity)
	}

	if c := eolCycle(t, st, "ruby", "3.2", "ruby"); !c.IsEOL {
		t.Errorf("3.2: %+v", c)
	}
	c33 := eolCycle(t, st, "ruby", "3.3", "ruby")
	if c33.IsEOL || c33.EOL == nil || c33.EOL.Year() != 2027 {
		t.Errorf("3.3 (expected_eol_date): %+v", c33)
	}
}
