package advisory

import (
	"sort"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/version"
)

// Runtime vendors publish "fixed in 8.3.36 and 8.4.27" style data: one fix
// per release line. lineFix captures one line, and runtimeAffected turns a
// set of lines into model.Affected entries that version.Evaluate
// understands.

// lineFix is one release line's affected interval.
type lineFix struct {
	Introduced   string // first affected version, or "0" for "everything before"
	Fixed        string // first fixed version in this line ("" if none)
	LastAffected string // last known affected version, when no fix exists
	Limit        string // upper bound for an unfixed line (e.g. "21.0.0" for node 20.x)
}

// runtimeAffected builds affected entries for a runtime.
//
// Lines with a fix share one entry (one range per line). Each line without
// a fix gets its own entry, because version.Evaluate reports fixed versions
// per entry: a fix for 22.x must not hide that 20.x (end-of-life) has none.
// Unfixed lines carry a Limit or LastAffected so "20.x has no fix" doesn't
// spill over into 22.x.
func runtimeAffected(runtime, scheme string, lines []lineFix) []model.Affected {
	rangeType := model.RangeEcosystem
	if scheme == "semver" {
		rangeType = model.RangeSemver
	}
	sortLines(scheme, lines)
	fixed := model.Affected{Ecosystem: model.RuntimeEcosystem, Package: runtime, Scheme: scheme}
	var out []model.Affected
	for _, l := range lines {
		events := []model.Event{{Introduced: orZero(l.Introduced)}}
		switch {
		case l.Fixed != "":
			events = append(events, model.Event{Fixed: l.Fixed})
			fixed.Ranges = append(fixed.Ranges, model.Range{Type: rangeType, Events: events})
			continue
		case l.LastAffected != "":
			events = append(events, model.Event{LastAffected: l.LastAffected})
		case l.Limit != "":
			events = append(events, model.Event{Limit: l.Limit})
		}
		out = append(out, model.Affected{
			Ecosystem: model.RuntimeEcosystem, Package: runtime, Scheme: scheme,
			Ranges: []model.Range{{Type: rangeType, Events: events}},
		})
	}
	if len(fixed.Ranges) > 0 {
		out = append([]model.Affected{fixed}, out...)
	}
	return out
}

func orZero(v string) string {
	if v == "" {
		return "0"
	}
	return v
}

// sortLines orders lines by their introduced version so output is stable.
func sortLines(scheme string, lines []lineFix) {
	sort.SliceStable(lines, func(i, j int) bool {
		return lessVersion(scheme, orZero(lines[i].Introduced), orZero(lines[j].Introduced))
	})
}

// lessVersion compares runtime versions; "0" sorts first and unparseable
// versions fall back to string order so sorting never fails.
func lessVersion(scheme, a, b string) bool {
	if a == "0" || b == "0" {
		return a == "0" && b != "0"
	}
	c, err := version.Compare(model.RuntimeEcosystem, scheme, a, b)
	if err != nil {
		return a < b
	}
	return c < 0
}

// maxVersion returns the larger of two runtime versions ("" counts as smallest).
func maxVersion(scheme, a, b string) string {
	if a == "" {
		return b
	}
	if b == "" || lessVersion(scheme, b, a) {
		return a
	}
	return b
}
