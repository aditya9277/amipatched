package app

import (
	"testing"

	"github.com/amipatched/amipatched/internal/model"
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
