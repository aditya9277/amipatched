package match_test

import (
	"context"
	"testing"

	"github.com/amipatched/amipatched/internal/curated"
	"github.com/amipatched/amipatched/internal/match"
	"github.com/amipatched/amipatched/internal/match/matchtest"
	"github.com/amipatched/amipatched/internal/model"
)

// In online mode, OSV dump records left over from local mode are no longer
// synced and hidden from the freshness table, so they must not be matched
// either: only the fresh online result counts.
func TestSkipDumpsIgnoresLeftoverDumpRecords(t *testing.T) {
	b := matchtest.NewBuilder()
	b.Item(model.KindPackage, "npm", "lodash", "4.17.11", "/home/u/code/app/package-lock.json")
	stale := model.Advisory{ID: "GHSA-stale", Source: model.SourceOSVDump, Affected: []model.Affected{{Ecosystem: "npm", Package: "lodash",
		Ranges: []model.Range{{Type: model.RangeSemver, Events: []model.Event{{Introduced: "0"}, {Fixed: "4.17.12"}}}}}}}
	st, err := matchtest.Store(context.Background(), []model.Advisory{stale}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, skip := range []bool{false, true} {
		fs, err := match.Run(context.Background(), match.Input{Inv: b.Inventory(), Store: st, Curated: curated.MustLoad(), Now: matchtest.Now, SkipDumps: skip})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range fs {
			for _, a := range f.Advisories {
				found = found || a.ID == "GHSA-stale"
			}
		}
		if found == skip {
			t.Errorf("SkipDumps=%v: dump record matched=%v", skip, found)
		}
	}
}
