package match_test

import (
	"context"
	"strings"
	"testing"

	"github.com/aditya9277/amipatched/internal/curated"
	"github.com/aditya9277/amipatched/internal/match/matchtest"
	"github.com/aditya9277/amipatched/internal/model"
)

// A `go install`ed binary with a vulnerable Go toolchain AND a vulnerable
// module version gets two findings with the right advice each: "rebuild with
// newer Go" for the toolchain, "update the program" for its own module.
func TestGoBinaryModuleAndToolchainFindingsAreSeparate(t *testing.T) {
	b := matchtest.NewBuilder()
	it := b.Item(model.KindBinary, "Go", "example.com/tool", "2.3.0", "/home/u/go/bin/tool")
	it.Meta = map[string]string{"go_toolchain": "go1.22.1"}
	advs := []model.Advisory{
		{ID: "GO-STD-1", Source: "govulndb", Affected: []model.Affected{{Ecosystem: model.RuntimeEcosystem, Package: "go", Scheme: "semver",
			Ranges: []model.Range{{Type: model.RangeSemver, Events: []model.Event{{Introduced: "0"}, {Fixed: "1.22.5"}}}}}}},
		{ID: "GO-MOD-1", Source: "osv", Affected: []model.Affected{{Ecosystem: "Go", Package: "example.com/tool",
			Ranges: []model.Range{{Type: model.RangeSemver, Events: []model.Event{{Introduced: "0"}, {Fixed: "2.3.4"}}}}}}},
	}
	st, err := matchtest.Store(context.Background(), advs, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fs := runWith(t, b.Inventory(), st, curated.MustLoad())
	var toolchain, module *model.Finding
	for i := range fs {
		f := &fs[i]
		if f.Kind != model.FindingVulnerable {
			continue
		}
		for _, a := range f.Advisories {
			switch a.ID {
			case "GO-STD-1":
				toolchain = f
			case "GO-MOD-1":
				module = f
			}
		}
	}
	if toolchain == nil || module == nil || toolchain.ID == module.ID {
		t.Fatalf("want two separate findings, got toolchain=%v module=%v", toolchain != nil, module != nil)
	}
	if module.FixedVersion != "2.3.4" || strings.Contains(module.Title, "built with Go") {
		t.Errorf("module finding mixed with toolchain advice: fixed=%s title=%q", module.FixedVersion, module.Title)
	}
	if !strings.Contains(toolchain.Title, "built with Go") {
		t.Errorf("toolchain finding title: %q", toolchain.Title)
	}
}
