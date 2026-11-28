package advisory

import (
	"testing"

	"github.com/aditya9277/amipatched/internal/model"
)

func TestBitnamiSource(t *testing.T) {
	srv := newFeedServer(t, map[string]route{"/Bitnami/all.zip": {file: "bitnami_all.zip", etag: `"b1"`}})
	st, fc := testStore(t), testClient(t, srv.Server)
	src := &bitnamiSource{url: srv.URL + "/Bitnami/all.zip"}
	res := mustSync(t, st, fc, src)
	if res.Records != 3 {
		t.Fatalf("records = %d (abantecart must be skipped)", res.Records)
	}
	g := advisoryByID(t, st, "bitnami", "BIT-golang-2020-0601")
	if g.Confidence != model.Possible || g.Affected[0].Package != model.RuntimeGo {
		t.Errorf("golang -> go, possible: %+v", g)
	}
	if affected, fixed, _ := evalAll(t, g, "go", "1.13.6"); !affected || fixed[0] != "1.13.7" {
		t.Errorf("go 1.13.6: %v %v", affected, fixed)
	}
	ageSource(t, st, "bitnami")
	if res := mustSync(t, st, fc, src); !res.NotModified {
		t.Errorf("ETag unchanged: %+v", res)
	}
}
