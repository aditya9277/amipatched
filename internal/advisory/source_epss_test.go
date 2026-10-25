package advisory

import (
	"bytes"
	"compress/gzip"
	"context"
	"testing"
)

func gz(t *testing.T, s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestEPSSSource(t *testing.T) {
	// The real endpoint redirects to a dated file on the same host.
	srv := newFeedServer(t, map[string]route{
		"/epss_scores-2026-10-25.csv.gz": {file: "epss.csv.gz", etag: `"e1"`},
	})
	srv.Config.Handler = redirectHandler("/epss_scores-current.csv.gz", "epss_scores-2026-10-25.csv.gz", srv.Config.Handler)
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &epssSource{url: srv.URL + "/epss_scores-current.csv.gz"}
	res := mustSync(t, st, fc, src)
	if res.Records != 5 {
		t.Fatalf("records = %d", res.Records)
	}
	scores, _, _ := parseEPSS(readFixture(t, "epss.csv.gz"))
	e, err := st.EPSS(context.Background(), scores[0].CVE)
	if err != nil || e == nil || e.Score <= 0 {
		t.Fatalf("EPSS row: %+v %v", e, err)
	}
}

func TestParseEPSS(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		want    int
		wantErr bool
	}{
		{"comment and header", gz(t, "#model_version:v2025.03.14,score_date:2026-10-25T00:00:00+0000\ncve,epss,percentile\nCVE-2026-1,0.5,0.9\n"), 1, false},
		{"bad rows skipped", gz(t, "cve,epss,percentile\nCVE-2026-1,0.5,0.9\nCVE-2026-2,abc,0.1\nCVE-2026-3,7,0.1\nnope,0.1,0.1\n"), 1, false},
		{"not gzip", []byte("cve,epss,percentile\n"), 0, true},
		{"no rows", gz(t, "cve,epss,percentile\n"), 0, true},
	}
	for _, tt := range tests {
		got, _, err := parseEPSS(tt.data)
		if (err != nil) != tt.wantErr || len(got) != tt.want {
			t.Errorf("%s: %d rows, err %v", tt.name, len(got), err)
		}
	}
}
