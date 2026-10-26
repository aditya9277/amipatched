package inventory

import (
	"slices"
	"testing"

	"github.com/amipatched/amipatched/internal/model"
)

func TestSatisfies(t *testing.T) {
	tests := []struct {
		runtime, constraint, version string
		match, ok                    bool
	}{
		{"node", "20", "20.11.1", true, true},
		{"node", "20", "22.1.0", false, true},
		{"node", "v20.11.1", "20.11.1", true, true},
		{"node", "20.11", "20.11.9", true, true},
		{"node", ">=18", "22.1.0", true, true},
		{"node", ">= 18 <21", "20.0.0", true, true},
		{"node", ">=18 <21", "22.0.0", false, true},
		{"node", "^20.1.0", "20.9.0", true, true},
		{"node", "^20.1.0", "21.0.0", false, true},
		{"node", "~20.1", "20.1.9", true, true},
		{"node", "~20.1", "20.2.0", false, true},
		{"node", "18 - 20", "19.5.0", true, true},
		{"node", "20.x", "20.3.0", true, true},
		{"node", "*", "20.3.0", true, true},
		{"php", "^8.1", "8.3.12", true, true},
		{"php", "^8.1 || ^9.0", "9.1.0", true, true},
		{"php", "~8.1", "8.4.0", true, true}, // composer: ~8.1 means <9.0
		{"php", ">=8.1,<8.3", "8.3.0", false, true},
		{"python", ">=3.10,<3.13", "3.12.4", true, true},
		{"python", "~=3.10", "3.12.4", true, true},
		{"python", "~=3.10.1", "3.11.0", false, true},
		{"python", "3.12.*", "3.12.4", true, true},
		{"python", "!=3.11.*", "3.11.2", false, true},
		{"python", "miniconda3-latest", "3.12.4", false, false},
		{"java", "temurin-21.0.2+13.0.LTS", "21.0.2", true, true},
		{"java", "openjdk-21", "21.0.5", true, true},
		{"ruby", "ruby-3.3.0", "3.3.0", true, true},
		{"go", ">=1.22", "1.27.3", true, true},
		{"go", "go1.27.3", "1.27.3", true, true},
		{"rust", "1.80.0-aarch64-apple-darwin", "1.80.0", true, true},
		{"node", "lts/*", "20.1.0", false, false}, // aliases are resolved before satisfies
	}
	for _, tc := range tests {
		match, ok := satisfies(tc.runtime, tc.constraint, tc.version)
		if match != tc.match || ok != tc.ok {
			t.Errorf("satisfies(%s, %q, %s) = %v, %v; want %v, %v", tc.runtime, tc.constraint, tc.version, match, ok, tc.match, tc.ok)
		}
	}
}

func TestLinkRuntimes(t *testing.T) {
	rt := func(name, ver, manager string, meta map[string]string) model.Item {
		return model.Item{ID: name + ver, Kind: model.KindRuntime, Name: name, Version: ver, Manager: manager, Meta: meta}
	}
	items := []model.Item{
		rt("node", "18.20.4", "nvm", nil),
		rt("node", "20.19.1", "nvm", map[string]string{"lts": "iron"}),
		rt("node", "23.1.0", "nvm", nil),
		rt("python", "3.12.4", "system", nil),
		rt("rust", "1.80.0", "rustup", nil),
	}
	tests := []struct {
		pin      model.RuntimePin
		wantIDs  []string
		wantWarn bool
	}{
		{model.RuntimePin{Runtime: "node", Constraint: "20", File: ".nvmrc"}, []string{"node20.19.1"}, false},
		{model.RuntimePin{Runtime: "node", Constraint: "lts/*", File: ".nvmrc"}, []string{"node20.19.1"}, false},
		{model.RuntimePin{Runtime: "node", Constraint: "lts/iron", File: ".nvmrc"}, []string{"node20.19.1"}, false},
		{model.RuntimePin{Runtime: "node", Constraint: "lts/hydrogen", File: ".nvmrc"}, []string{"node18.20.4"}, false},
		{model.RuntimePin{Runtime: "node", Constraint: "node", File: ".nvmrc"}, []string{"node23.1.0"}, false},
		{model.RuntimePin{Runtime: "node", Constraint: "lts/unknownname", File: ".nvmrc"}, nil, true},
		{model.RuntimePin{Runtime: "python", Constraint: "system", File: ".python-version"}, []string{"python3.12.4"}, false},
		{model.RuntimePin{Runtime: "rust", Constraint: "stable", File: "rust-toolchain"}, []string{"rust1.80.0"}, false},
		{model.RuntimePin{Runtime: "rust", Constraint: "nightly", File: "rust-toolchain"}, nil, true},
		{model.RuntimePin{Runtime: "php", Constraint: "8.3", File: "Dockerfile"}, nil, false}, // not installed: no warning
	}
	for _, tc := range tests {
		t.Run(tc.pin.Constraint, func(t *testing.T) {
			inv := &model.Inventory{
				Items:    slices.Clone(items),
				Projects: []model.Project{{ID: "pr_1", Name: "app", RuntimePins: []model.RuntimePin{tc.pin}}},
			}
			for i := range inv.Items {
				inv.Items[i].Projects = nil
			}
			warns := linkRuntimes(inv)
			var got []string
			for _, it := range inv.Items {
				if slices.Contains(it.Projects, "pr_1") {
					got = append(got, it.ID)
				}
			}
			if !slices.Equal(got, tc.wantIDs) {
				t.Errorf("linked %v, want %v", got, tc.wantIDs)
			}
			if (len(warns) > 0) != tc.wantWarn {
				t.Errorf("warnings = %v", warns)
			}
		})
	}
}

func TestCaretUpperFollowsNpm(t *testing.T) {
	cases := map[string]string{"20": "21.0.0", "8.3.1": "9.0.0", "0.2.3": "0.3.0", "0.0.3": "0.0.4", "0.0": "0.1.0", "0": "1.0.0", "0.1": "0.2.0"}
	for in, want := range cases {
		if got := caretUpper(in); got != want {
			t.Errorf("^%s upper = %s, want %s", in, got, want)
		}
	}
}
