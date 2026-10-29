package registry

import "testing"

// lodash, October 2026: the first fixed release (4.18.0) was deprecated as a
// "Bad release" a day after publishing; 4.18.1 is the good one.
func TestPickUsableSkipsBadReleases(t *testing.T) {
	rels := []release{
		{Version: "4.17.21"}, {Version: "4.17.23"},
		{Version: "4.18.0", Deprecated: true},
		{Version: "4.18.1"},
		{Version: "4.19.0-beta.1"},
		{Version: "4.19.0", Yanked: true},
	}
	cases := []struct {
		min, want string
		ok        bool
	}{
		{"4.18.0", "4.18.1", true},   // deprecated: next good release
		{"4.17.23", "4.17.23", true}, // fine as is
		{"4.18.2", "4.18.2", false},  // nothing good at or above it
	}
	for _, tc := range cases {
		got, ok, err := pickUsable("npm", rels, tc.min)
		if err != nil || got != tc.want || ok != tc.ok {
			t.Errorf("pickUsable(%s) = %s, %v, %v; want %s, %v", tc.min, got, ok, err, tc.want, tc.ok)
		}
	}
}

func TestPickUsableKeepsComposerPrefix(t *testing.T) {
	got, ok, _ := pickUsable("Packagist", []release{{Version: "6.4.1"}}, "v6.4.1")
	if got != "v6.4.1" || !ok {
		t.Errorf("got %s %v", got, ok)
	}
}
