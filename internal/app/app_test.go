package app

import (
	"slices"
	"testing"

	"github.com/aditya9277/amipatched/internal/advisory"
	"github.com/aditya9277/amipatched/internal/config"
	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
)

func TestNewestVersionOrdersNumerically(t *testing.T) {
	if got := newestVersion([]string{"8.3.9", "8.3.14", "8.3.10"}); got != "8.3.14" {
		t.Fatalf("got %s", got)
	}
	if got := newestVersion([]string{"9.9.0", "10.0.1"}); got != "10.0.1" {
		t.Fatalf("got %s", got)
	}
}

func TestKindsForManager(t *testing.T) {
	if k := kindsForManager("apt"); !k[model.KindOSPackage] || k[model.KindBrewFormula] {
		t.Fatal("apt steps must verify against OS packages only")
	}
	if kindsForManager("npm") != nil {
		t.Fatal("project managers are scoped by project, not kind")
	}
}

func TestWithoutStepsSkipsAppliedSteps(t *testing.T) {
	got := withoutSteps([][]string{{"a", "b"}, {"major"}}, map[string]bool{"a": true, "b": true})
	if len(got) != 1 || got[0][0] != "major" {
		t.Fatalf("got %v", got)
	}
}

func TestMatchModeAndDumps(t *testing.T) {
	inv := &model.Inventory{Items: []model.Item{{Name: "lodash", Version: "4.17.11", Ecosystem: "npm"}}}
	cases := []struct {
		online, offline, local bool
		want                   string
		dumps                  int
	}{
		{online: true, want: model.MatchOnline, dumps: 0}, // the default: no big download
		{online: true, local: true, want: model.MatchLocal, dumps: 1},
		{online: false, want: model.MatchLocal, dumps: 1},
		{online: true, offline: true, local: true, want: model.MatchOffline, dumps: 0},
	}
	for _, tc := range cases {
		a := &App{Cfg: config.Default(), Fetch: fetch.New()}
		a.Cfg.Online, a.Fetch.Offline = tc.online, tc.offline
		mode := a.MatchMode(tc.local)
		if mode != tc.want || len(dumpEcosystems(mode, inv)) != tc.dumps {
			t.Errorf("%+v: mode %s, dumps %v", tc, mode, dumpEcosystems(mode, inv))
		}
	}
}

func TestFreshnessForMode(t *testing.T) {
	all := []model.SourceStatus{{Name: "osv:npm"}, {Name: advisory.OnlineSource}, {Name: "kev"}}
	names := func(ss []model.SourceStatus) (out []string) {
		for _, s := range ss {
			out = append(out, s.Name)
		}
		return out
	}
	a := &App{Cfg: config.Default(), Fetch: fetch.New()}
	if got := names(a.freshnessFor(model.MatchOnline, all)); !slices.Equal(got, []string{advisory.OnlineSource, "kev"}) {
		t.Errorf("online: %v (leftover dumps must not raise staleness warnings)", got)
	}
	if got := names(a.freshnessFor(model.MatchLocal, all)); !slices.Equal(got, []string{"osv:npm", "kev"}) {
		t.Errorf("local: %v", got)
	}
	// Offline matches everything stored, so every age it relies on is shown:
	// dumps plus the last online result when online is configured.
	if got := names(a.freshnessFor(model.MatchOffline, all)); !slices.Equal(got, []string{"osv:npm", advisory.OnlineSource, "kev"}) {
		t.Errorf("offline, online configured: %v", got)
	}
	a.Cfg.Online = false
	if got := names(a.freshnessFor(model.MatchOffline, all)); !slices.Equal(got, []string{"osv:npm", "kev"}) {
		t.Errorf("offline, local configured: %v", got)
	}
	if len(all) != 3 {
		t.Error("input slice was modified")
	}
}

func TestUndoneByMarksTheOriginalChange(t *testing.T) {
	cs := []model.Change{
		{ID: "ch_undo", UndoOf: "ch_orig", Status: model.ChangeUndone},
		{ID: "ch_orig", Status: model.ChangeApplied},
		{ID: "ch_failed_undo", UndoOf: "ch_other", Status: model.ChangeFailed},
	}
	got := UndoneBy(cs)
	if got["ch_orig"] != "ch_undo" || got["ch_other"] != "" || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}
