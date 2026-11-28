package match_test

import (
	"context"
	"strings"
	"testing"

	"github.com/aditya9277/amipatched/internal/curated"
	"github.com/aditya9277/amipatched/internal/match/matchtest"
	"github.com/aditya9277/amipatched/internal/model"
)

// A brew advisory fixed only by an upstream commit is fixable, but has no
// version to name: no commit hash as "update to", no "no fix yet" either.
func TestBrewCommitFixIsNotAVersion(t *testing.T) {
	b := matchtest.NewBuilder()
	formula := b.Item(model.KindBrewFormula, "", "libevent", "2.1.12", "/opt/homebrew/Cellar/libevent/2.1.12")
	inv := b.Inventory()
	inv.Delegated = append(inv.Delegated, model.DelegatedAdvisory{ItemID: formula.ID, Tool: "brew vulns", Advisory: model.Advisory{
		ID: "CVE-2026-63387", Source: "brew-vulns",
		Affected: []model.Affected{{Ecosystem: "Homebrew", Package: "libevent", Versions: []string{"2.1.12"},
			Ranges: []model.Range{{Type: model.RangeGit, Events: []model.Event{{Introduced: "0"}, {Fixed: "79ddfb460847999b807cba76d04e73891f29c6ee"}}}}}},
	}})
	st, err := matchtest.Store(context.Background(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fs := runWith(t, inv, st, curated.MustLoad())
	for _, f := range fs {
		if f.Item == nil || f.Item.Name != "libevent" {
			continue
		}
		if f.Kind != model.FindingVulnerable || f.FixedVersion != "" || f.Plannable {
			t.Fatalf("kind %s, fixed %q, plannable %v", f.Kind, f.FixedVersion, f.Plannable)
		}
		if len(f.Advice) == 0 || !strings.Contains(f.Advice[0], "Fixed upstream") || !strings.Contains(f.Advice[0], "brew upgrade libevent") {
			t.Errorf("advice: %q", f.Advice)
		}
		return
	}
	t.Fatal("no libevent finding")
}
