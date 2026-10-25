package advisory

import (
	"testing"

	"github.com/amipatched/amipatched/internal/model"
)

func TestParseRequirement(t *testing.T) {
	tests := []struct {
		req    string
		lo, hi string
		bad    bool
	}{
		{">= 3.4.7", "3.4.7", "", false},
		{"~> 3.3.10", "3.3.10", "3.4", false},
		{"~> 3.3", "3.3", "4", false},
		{"< 4.0", "", "4.0", false},
		{"<= 8.1.15", "", "8.1.16", false},
		{"> 8.1.11", "8.1.12", "", false},
		{">= 2.6.0, < 2.6.5", "2.6.0", "2.6.5", false},
		{"^1.2.3", "1.2.3", "2.0.0", false},
		{"^0.2.3", "0.2.3", "0.3.0", false},
		{"~1.2.3", "1.2.3", "1.3", false},
		{"= 2.1.0", "2.1.0", "2.1.1", false},
		{"!= 1.0", "", "", true},
		{">= 3.3.0.preview1", "", "", false}, // lower bound only: no arithmetic needed
		{"~> 3.3.0.preview1", "", "", true},
	}
	for _, tt := range tests {
		iv, err := parseRequirement(tt.req)
		if tt.bad {
			if err == nil {
				t.Errorf("%q: want error", tt.req)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tt.req, err)
			continue
		}
		if tt.lo != "" && iv.lo != tt.lo || tt.hi != "" && iv.hi != tt.hi {
			t.Errorf("%q: got [%s,%s) want [%s,%s)", tt.req, iv.lo, iv.hi, tt.lo, tt.hi)
		}
	}
}

func TestVulnerableEventsEvaluate(t *testing.T) {
	tests := []struct {
		name  string
		safe  []string
		check map[string]string // version -> "" (safe) or expected fix ("none" = affected, no fix)
	}{
		{
			name:  "rubysec CVE-2025-61594",
			safe:  []string{"~> 3.3.10", ">= 3.4.7"},
			check: map[string]string{"3.2.9": "3.3.10", "3.3.9": "3.3.10", "3.3.10": "", "3.3.99": "", "3.4.0": "3.4.7", "3.4.7": "", "4.0.1": ""},
		},
		{
			name:  "unaffected + patched (CVE-2026-46727)",
			safe:  []string{"< 4.0", ">= 4.0.5"},
			check: map[string]string{"3.4.9": "", "4.0.0": "4.0.5", "4.0.4": "4.0.5", "4.0.5": ""},
		},
		{
			name:  "rustsec patched only",
			safe:  []string{">= 1.58.1"},
			check: map[string]string{"1.0.0": "1.58.1", "1.58.0": "1.58.1", "1.58.1": "", "1.99.1": ""},
		},
		{
			name:  "no safe versions",
			safe:  nil,
			check: map[string]string{"1.0.0": "none"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events, err := vulnerableEvents(tt.safe)
			if err != nil {
				t.Fatal(err)
			}
			a := model.Advisory{ID: "T", Affected: []model.Affected{{
				Ecosystem: model.RuntimeEcosystem, Package: "ruby", Scheme: "semver",
				Ranges: []model.Range{{Type: model.RangeSemver, Events: events}},
			}}}
			for v, want := range tt.check {
				affected, fixed, noFix := evalAll(t, a, "ruby", v)
				switch {
				case want == "" && affected:
					t.Errorf("%s should be safe (events %+v)", v, events)
				case want == "none" && (!affected || !noFix):
					t.Errorf("%s: want affected without fix, got affected=%v noFix=%v", v, affected, noFix)
				case want != "" && want != "none" && (!affected || len(fixed) == 0 || fixed[0] != want):
					t.Errorf("%s: want fix %s, got affected=%v fixed=%v (events %+v)", v, want, affected, fixed, events)
				}
			}
		})
	}
}
