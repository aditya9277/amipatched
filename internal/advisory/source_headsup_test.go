package advisory

import (
	"testing"
	"time"
)

func TestHeadsUpSource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{
		"/feed.atom":         {file: "php_news.atom", etag: `"p"`},
		"/vulnerability.xml": {file: "node_vulnerability.xml", etag: `"n"`},
	})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &headsUpSource{phpFeedURL: srv.URL + "/feed.atom", nodeFeedURL: srv.URL + "/vulnerability.xml"}
	mustSync(t, st, fc, src)

	got, err := st.HeadsUpSince(t.Context(), testNow.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var phpPre, phpRelease, node int
	for _, h := range got {
		switch {
		case h.Product == "php" && h.Title == "Upcoming Critical PHP Security Release":
			phpPre++
			if h.URL != "https://www.php.net/index.php#2026-10-20-1" || h.Published.Format("2006-01-02") != "2026-10-20" {
				t.Errorf("pre-announcement: %+v", h)
			}
		case h.Product == "php" && h.Title == "PHP 8.5.12 Released!":
			phpRelease++
		case h.Product == "node":
			node++
		}
	}
	if phpPre != 1 || phpRelease != 0 || node != 1 {
		t.Errorf("pre=%d release=%d node=%d (%+v)", phpPre, phpRelease, node, got)
	}

	ageSource(t, st, "headsup")
	if res := mustSync(t, st, fc, src); !res.NotModified {
		t.Errorf("want not modified: %+v", res)
	}
}

func TestNewHeadsUpDropsNonHTTPSLinks(t *testing.T) {
	h := newHeadsUp("php", "php.net", " title ", "javascript:alert(1)", testNow)
	if h.URL != "" || h.Title != "title" || h.ID == "" {
		t.Errorf("%+v", h)
	}
}
