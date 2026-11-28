package version

import (
	"testing"

	"github.com/aditya9277/amipatched/internal/model"
)

func TestEvaluateSemverRanges(t *testing.T) {
	// PHP Oct 2026: fixed in 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35, per-branch.
	af := model.Affected{Ecosystem: model.RuntimeEcosystem, Package: "php", Scheme: "semver", Ranges: []model.Range{{
		Type: model.RangeEcosystem,
		Events: []model.Event{
			{Introduced: "8.2.0"}, {Fixed: "8.2.35"},
			{Introduced: "8.3.0"}, {Fixed: "8.3.36"},
			{Introduced: "8.4.0"}, {Fixed: "8.4.27"},
			{Introduced: "8.5.0"}, {Fixed: "8.5.12"},
		},
	}}}
	cases := []struct {
		v        string
		affected bool
		fixed    string
	}{
		{"8.3.30", true, "8.3.36"},
		{"8.3.36", false, ""},
		{"8.4.1", true, "8.4.27"},
		{"8.5.12", false, ""},
		{"8.1.2", false, ""}, // older lines not in this range
		{"8.2.34", true, "8.2.35"},
	}
	for _, c := range cases {
		r, err := Evaluate(af, c.v)
		if err != nil {
			t.Fatalf("%s: %v", c.v, err)
		}
		if r.Affected != c.affected {
			t.Errorf("%s: affected=%v want %v", c.v, r.Affected, c.affected)
		}
		if c.fixed != "" && (len(r.Fixed) == 0 || r.Fixed[0] != c.fixed) {
			t.Errorf("%s: fixed=%v want %s", c.v, r.Fixed, c.fixed)
		}
	}
}

func TestEvaluateGoPrefixAndPrerelease(t *testing.T) {
	af := model.Affected{Ecosystem: model.RuntimeEcosystem, Package: "go", Scheme: "semver", Ranges: []model.Range{{
		Type:   model.RangeSemver,
		Events: []model.Event{{Introduced: "0"}, {Fixed: "1.26.10"}, {Introduced: "1.27.0-0"}, {Fixed: "1.27.3"}},
	}}}
	for v, want := range map[string]bool{"go1.27.2": true, "go1.27.3": false, "1.26.9": true, "1.26.10": false, "go1.22.0": true} {
		r, err := Evaluate(af, v)
		if err != nil {
			t.Fatal(err)
		}
		if r.Affected != want {
			t.Errorf("%s: affected=%v want %v", v, r.Affected, want)
		}
	}
}

func TestEvaluateDebianBackport(t *testing.T) {
	// Ubuntu fixed in 8.1.2-1ubuntu2.20 even though upstream fix is 8.1.31.
	af := model.Affected{Ecosystem: "Ubuntu:22.04:LTS", Package: "php8.1", Ranges: []model.Range{{
		Type: model.RangeEcosystem, Events: []model.Event{{Introduced: "0"}, {Fixed: "8.1.2-1ubuntu2.20"}},
	}}}
	r, _ := Evaluate(af, "8.1.2-1ubuntu2.28")
	if r.Affected {
		t.Fatal("patched Ubuntu package reported as affected")
	}
	r, _ = Evaluate(af, "8.1.2-1ubuntu2.19")
	if !r.Affected {
		t.Fatal("unpatched Ubuntu package not reported")
	}
}

func TestEvaluateLastAffectedAndVersions(t *testing.T) {
	af := model.Affected{Ecosystem: "npm", Package: "axios", Versions: []string{"1.14.1", "0.30.4"}}
	if r, _ := Evaluate(af, "1.14.1"); !r.Affected {
		t.Fatal("listed malicious version not matched")
	}
	if r, _ := Evaluate(af, "1.14.0"); r.Affected {
		t.Fatal("safe version matched")
	}
	la := model.Affected{Ecosystem: "PyPI", Package: "x", Ranges: []model.Range{{Type: model.RangeEcosystem, Events: []model.Event{{Introduced: "0"}, {LastAffected: "2.0"}}}}}
	r, _ := Evaluate(la, "2.0")
	if !r.Affected || len(r.Fixed) != 0 {
		t.Fatalf("last_affected: %+v", r)
	}
	if r, _ := Evaluate(la, "2.0.1"); r.Affected {
		t.Fatal("version after last_affected matched")
	}
}

func TestJavaNormalize(t *testing.T) {
	for in, want := range map[string]string{"8u451": "8.0.451", "1.8.0_451": "8.0.451", "21.0.7+6": "21.0.7", "jdk-17.0.15": "17.0.15"} {
		if got := Normalize("java", in); got != want {
			t.Errorf("%s -> %s want %s", in, got, want)
		}
	}
}

func TestLineAndBump(t *testing.T) {
	if Line("node", "v20.19.1") != "20" || Line("php", "8.3.30") != "8.3" || Line("python", "3.12.1") != "3.12" {
		t.Fatal("Line")
	}
	if Bump("8.3.30", "8.3.36") != "patch" || Bump("1.2.3", "1.3.0") != "minor" || Bump("20.1.0", "24.0.0") != "major" || Bump("0.4.1", "0.5.0") != "major" {
		t.Fatal("Bump")
	}
}

func TestEvaluateDoesNotHideErrors(t *testing.T) {
	// Exact listed match counts even if the ecosystem has no ordering.
	af := model.Affected{Ecosystem: "VSCode", Package: "pub.ext", Versions: []string{"1.2.3"}}
	if r, _ := Evaluate(af, "1.2.3"); !r.Affected {
		t.Fatal("exact listed version must match without parsing")
	}
	// Ranges that can't be evaluated must surface an error, even with a versions list.
	af.Ranges = []model.Range{{Type: model.RangeEcosystem, Events: []model.Event{{Introduced: "0"}, {Fixed: "2.0.0"}}}}
	if r, err := Evaluate(af, "1.5.0"); err == nil && !r.Affected {
		t.Fatal("an unevaluable range was reported as 'not affected'")
	}
	// GIT ranges plus an explicit list: fine, the list decides.
	g := model.Affected{Ecosystem: "PyPI", Package: "x", Versions: []string{"1.0"}, Ranges: []model.Range{{Type: model.RangeGit, Events: []model.Event{{Introduced: "abc"}}}}}
	if r, err := Evaluate(g, "2.0"); err != nil || r.Affected {
		t.Fatalf("git+versions: %v %+v", err, r)
	}
}
