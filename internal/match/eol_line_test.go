package match_test

import (
	"context"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/curated"
	"github.com/aditya9277/amipatched/internal/match/matchtest"
	"github.com/aditya9277/amipatched/internal/model"
)

// An EOL Node 25 must be pointed forward (26), never "back" to the LTS line 24.
func TestEOLSuggestionNeverGoesBackwards(t *testing.T) {
	b := matchtest.NewBuilder()
	b.Item(model.KindRuntime, model.RuntimeEcosystem, "node", "25.2.0", "/home/u/.nvm/versions/node/v25.2.0")
	past := matchtest.Now.Add(-30 * 24 * time.Hour)
	future := matchtest.Now.Add(365 * 24 * time.Hour)
	eol := map[string][]model.EOLCycle{"nodejs": {
		{Product: "node", Cycle: "24", LTS: true, Latest: "24.22.1", EOL: &future},
		{Product: "node", Cycle: "25", Latest: "25.9.0", EOL: &past, IsEOL: true},
		{Product: "node", Cycle: "26", Latest: "26.12.1", EOL: &future},
	}}
	st, err := matchtest.Store(context.Background(), nil, eol)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fs := runWith(t, b.Inventory(), st, curated.MustLoad())
	f := find(fs, "node", model.FindingEOL)
	if f == nil {
		t.Fatal("no EOL finding for node 25")
	}
	if f.FixedVersion != "26.12.1" {
		t.Fatalf("suggested %q, want the newer 26 line (26.12.1)", f.FixedVersion)
	}
}
