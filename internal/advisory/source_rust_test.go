package advisory

import "testing"

func TestRustSource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{
		"/channel-rust-stable.toml":                             {file: "rust_channel_stable.toml", etag: `"r1"`},
		"/repos/rustsec/advisory-db/git/trees/main?recursive=1": {file: "rustsec_tree.json", etag: `"t1"`},
		"/raw/rust/std/CVE-2022-21658.md":                       {file: "rustsec_std_CVE-2022-21658.md"},
		"/raw/rust/cargo/CVE-2019-16760.md":                     {file: "rustsec_cargo_CVE-2019-16760.md"},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &rustSource{channelURL: srv.URL + "/channel-rust-stable.toml", apiBase: srv.URL, rawBase: srv.URL + "/raw"}
	res := mustSync(t, st, fc, src)
	if res.Records != 2 {
		t.Fatalf("records = %d (crates/ must be ignored)", res.Records)
	}

	a := advisoryByID(t, st, "rust", "CVE-2022-21658")
	if a.Summary == "" || !contains(a.Affected[0].Imports, "std::fs::remove_dir_all") || a.Severity[0].Vector == "" {
		t.Errorf("fields: %+v", a)
	}
	if affected, fixed, _ := evalAll(t, a, "rust", "1.58.0"); !affected || fixed[0] != "1.58.1" {
		t.Errorf("1.58.0: %v %v", affected, fixed)
	}
	if affected, _, _ := evalAll(t, a, "rust", "1.99.1"); affected {
		t.Error("1.99.1 is fixed")
	}
	cargo := advisoryByID(t, st, "rust", "CVE-2019-16760")
	if !contains(cargo.Aliases, "GHSA-phjm-8x66-qw4r") || cargo.Affected[0].Package != "rust" {
		t.Errorf("cargo advisory: %+v", cargo)
	}

	if c := eolCycle(t, st, "rust", "1.99", "rust"); c.IsEOL || c.Latest != "1.99.1" || c.LatestDate == nil {
		t.Errorf("1.99: %+v", c)
	}
	if c := eolCycle(t, st, "rust", "1.98", "rust"); !c.IsEOL {
		t.Errorf("1.98: %+v", c)
	}

	ageSource(t, st, "rust")
	if res := mustSync(t, st, fc, src); !res.NotModified {
		t.Errorf("want not modified: %+v", res)
	}
}

func TestParseRustsecMalformed(t *testing.T) {
	for _, body := range []string{"# no front matter", "```toml\n[advisory]\nid = \"X\"\n", "```toml\nnot = [toml\n```\n"} {
		if _, err := parseRustsec([]byte(body)); err == nil {
			t.Errorf("%q: want error", body)
		}
	}
}
