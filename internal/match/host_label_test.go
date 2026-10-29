package match_test

import (
	"context"
	"strings"
	"testing"

	"github.com/amipatched/amipatched/internal/curated"
	"github.com/amipatched/amipatched/internal/match/matchtest"
	"github.com/amipatched/amipatched/internal/model"
)

// With five Pythons side by side, "installed globally" isn't enough: the
// title says which interpreter holds the vulnerable package.
func TestGlobalPackageTitleNamesItsPython(t *testing.T) {
	b := matchtest.NewBuilder()
	py := b.Item(model.KindRuntime, model.RuntimeEcosystem, "python", "3.14.4", "/Library/Frameworks/Python.framework/Versions/3.14")
	py.Manager = "python.org"
	pkg := b.Item(model.KindGlobalPackage, "PyPI", "starlette", "0.46.2", "/Library/Frameworks/Python.framework/Versions/3.14/lib/python3.14/site-packages")
	pkg.Manager, pkg.Meta = "pip", map[string]string{"site": "interpreter", "runtime_item": py.ID}
	adv := model.Advisory{ID: "GHSA-test-star-lett", Source: model.SourceOSVOnline, Affected: []model.Affected{{Ecosystem: "PyPI", Package: "starlette",
		Ranges: []model.Range{{Type: model.RangeEcosystem, Events: []model.Event{{Introduced: "0"}, {Fixed: "0.49.1"}}}}}}}
	st, err := matchtest.Store(context.Background(), []model.Advisory{adv}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, f := range runWith(t, b.Inventory(), st, curated.MustLoad()) {
		if f.Item != nil && f.Item.Name == "starlette" {
			if !strings.Contains(f.Title, "starlette 0.46.2 (in Python 3.14.4, python.org)") {
				t.Errorf("title %q doesn't say which Python", f.Title)
			}
			return
		}
	}
	t.Fatal("no starlette finding")
}
