package curated

import (
	"strings"
	"testing"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/version"
)

// TestCuratedDataIsDataOnly enforces rule D-1 and the contribution rules:
// every entry has a primary-source https link, and nothing looks like a command.
func TestCuratedDataIsDataOnly(t *testing.T) {
	d := MustLoad()
	if len(d.Compromised) == 0 || len(d.Trust.Floors) == 0 {
		t.Fatal("curated data empty")
	}
	ids := map[string]bool{}
	for _, c := range d.Compromised {
		if ids[c.ID] {
			t.Errorf("duplicate id %s", c.ID)
		}
		ids[c.ID] = true
		if len(c.Refs) == 0 {
			t.Errorf("%s: needs a primary-source reference", c.ID)
		}
		for _, r := range c.Refs {
			if !strings.HasPrefix(r.URL, "https://") {
				t.Errorf("%s: non-https ref %s", c.ID, r.URL)
			}
		}
		if len(c.Versions) == 0 && len(c.Ranges) == 0 {
			t.Errorf("%s: no versions or ranges", c.ID)
		}
		for _, s := range append([]string{c.Title, c.Payload}, c.Exposed...) {
			for _, bad := range []string{"curl ", "wget ", "| sh", "rm -rf", "sudo ", "bash -c"} {
				if strings.Contains(s, bad) {
					t.Errorf("%s: text looks like a command (%q)", c.ID, bad)
				}
			}
		}
	}
	for _, f := range d.Trust.Floors {
		if len(f.Refs) == 0 || len(f.Floors) == 0 {
			t.Errorf("%s: incomplete", f.Code)
		}
	}
}

func TestCompromisedAdvisoriesMatch(t *testing.T) {
	advs := MustLoad().AsAdvisories()
	find := func(eco, pkg, ver string) bool {
		for _, a := range advs {
			for _, af := range a.Affected {
				if af.Ecosystem == eco && af.Package == pkg {
					if r, err := version.Evaluate(af, ver); err == nil && r.Affected {
						return a.Malicious
					}
				}
			}
		}
		return false
	}
	cases := []struct {
		eco, pkg, ver string
		want          bool
	}{
		{"PyPI", "litellm", "1.107.0", true},
		{"PyPI", "litellm", "1.106.2", false},
		{"PyPI", "litellm", "1.82.8", true},
		{"npm", "axios", "1.14.1", true},
		{"npm", "axios", "1.14.0", false},
		{"npm", "nx", "21.6.0", true},
		{"npm", "nx", "21.8.1", false},
		{"npm", "plain-crypto-js", "4.2.1", true},
	}
	for _, c := range cases {
		if got := find(c.eco, c.pkg, c.ver); got != c.want {
			t.Errorf("%s %s@%s: got %v want %v", c.eco, c.pkg, c.ver, got, c.want)
		}
	}
	_ = model.KindPackage
}
