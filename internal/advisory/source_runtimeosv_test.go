package advisory

import (
	"testing"

	"github.com/aditya9277/amipatched/internal/model"
)

func TestRuntimeOSVSource(t *testing.T) {
	srv := newFeedServer(t, nil)
	// One handler for both POSTs: answer by the package named in the body.
	srv.Config.Handler = postByPackage(t, map[string]string{"deno": "osv_query_deno.json", "bun": "osv_query_bun.json"})
	st, fc := testStore(t), testClient(t, srv.Server)
	res := mustSync(t, st, fc, &runtimeOSVSource{apiBase: srv.URL})
	if res.Records != 4 {
		t.Fatalf("records = %d", res.Records)
	}
	a := advisoryByID(t, st, "runtime-osv", "GHSA-2x3r-hwv5-p32x")
	if len(a.Affected) != 1 || a.Affected[0].Package != model.RuntimeDeno || a.Affected[0].Ecosystem != model.RuntimeEcosystem {
		t.Fatalf("deno_node must be dropped, deno kept: %+v", a.Affected)
	}
	if affected, fixed, _ := evalAll(t, a, "deno", "2.1.6"); !affected || fixed[0] != "2.1.7" {
		t.Errorf("deno 2.1.6: %v %v", affected, fixed)
	}
	bun := advisoryByID(t, st, "runtime-osv", "GHSA-4j66-8f4r-3pjx")
	if affected, _, noFix := evalAll(t, bun, "bun", "1.1.39"); !affected || !noFix {
		t.Errorf("bun last_affected: %v %v", affected, noFix)
	}
}
