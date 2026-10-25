package inventory

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/version"
)

// nodeLTSCodenames maps Node.js LTS codenames to major versions
// (github.com/nodejs/Release, "Release schedule"). Runtime items may also
// carry the codename in Meta["lts"], which is checked first.
var nodeLTSCodenames = map[string]string{
	"argon": "4", "boron": "6", "carbon": "8", "dubnium": "10", "erbium": "12",
	"fermium": "14", "gallium": "16", "hydrogen": "18", "iron": "20", "jod": "22", "krypton": "24",
}

// linkRuntimes adds each project's ID to the runtime items its pins match,
// so a report can say "Node 20.19.1, used by 3 projects (.nvmrc)". Pins we
// can't interpret become warnings; they never fail the scan.
func linkRuntimes(inv *model.Inventory) []string {
	byName := map[string][]int{}
	for i, it := range inv.Items {
		if it.Kind == model.KindRuntime {
			byName[it.Name] = append(byName[it.Name], i)
		}
	}
	var warnings []string
	for _, p := range inv.Projects {
		for _, pin := range p.RuntimePins {
			idx := byName[pin.Runtime]
			if len(idx) == 0 {
				continue // that runtime isn't installed; nothing to link
			}
			matched, ok := matchPin(inv.Items, idx, pin)
			if !ok {
				warnings = append(warnings, fmt.Sprintf("project %s: can't interpret %s pin %q in %s", p.Name, pin.Runtime, pin.Constraint, pin.File))
				continue
			}
			for _, i := range matched {
				if !slices.Contains(inv.Items[i].Projects, p.ID) {
					inv.Items[i].Projects = append(inv.Items[i].Projects, p.ID)
				}
			}
		}
	}
	return warnings
}

// matchPin returns the indexes (into items) of runtime items matching pin.
func matchPin(items []model.Item, idx []int, pin model.RuntimePin) ([]int, bool) {
	c := strings.ToLower(strings.TrimSpace(pin.Constraint))
	if c == "system" {
		return filter(idx, func(i int) bool { return items[i].Manager == "system" }), true
	}
	c, ok := resolveAlias(items, idx, pin.Runtime, c)
	if !ok {
		return nil, false
	}
	var out []int
	for _, i := range idx {
		m, ok := satisfies(pin.Runtime, c, items[i].Version)
		if !ok {
			return nil, false
		}
		if m {
			out = append(out, i)
		}
	}
	return out, true
}

// resolveAlias turns version-manager aliases into a concrete constraint:
// "lts/*" -> newest installed LTS major, "lts/iron" -> "20",
// "latest"/"node"/"stable" -> newest installed. Other constraints pass through.
func resolveAlias(items []model.Item, idx []int, runtime, c string) (string, bool) {
	switch {
	case c == "latest" || c == "current" || c == "stable" || (runtime == model.RuntimeNode && c == "node"):
		newest := newestVersion(items, idx, runtime)
		if runtime == model.RuntimeNode {
			return version.Line(runtime, newest), true
		}
		return newest, true
	case runtime == model.RuntimeRust && (c == "nightly" || c == "beta"):
		return "", false // channel builds can't be matched to installed versions
	case runtime == model.RuntimeNode && (c == "lts" || c == "lts/*"):
		lts := filter(idx, func(i int) bool { return isNodeLTS(items[i]) })
		if len(lts) == 0 {
			return "", false
		}
		return version.Line(runtime, newestVersion(items, lts, runtime)), true
	case runtime == model.RuntimeNode && strings.HasPrefix(c, "lts/"):
		name := strings.TrimPrefix(c, "lts/")
		for _, i := range idx {
			if strings.EqualFold(items[i].Meta["lts"], name) {
				return version.Line(runtime, items[i].Version), true
			}
		}
		major, ok := nodeLTSCodenames[name]
		return major, ok
	}
	return c, true
}

// isNodeLTS uses the runtime reader's Meta["lts"] when present, otherwise
// the Node rule that even-numbered majors become LTS.
func isNodeLTS(it model.Item) bool {
	if v, ok := it.Meta["lts"]; ok && v != "" {
		return v != "false"
	}
	major := version.Line(model.RuntimeNode, it.Version)
	return len(major) > 0 && strings.ContainsAny(major[len(major)-1:], "02468")
}

func newestVersion(items []model.Item, idx []int, runtime string) string {
	vs := make([]string, 0, len(idx))
	for _, i := range idx {
		vs = append(vs, items[i].Version)
	}
	sort.SliceStable(vs, func(a, b int) bool {
		c, err := version.Compare(model.RuntimeEcosystem, scheme(runtime), vs[a], vs[b])
		return err == nil && c > 0
	})
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

func filter(idx []int, keep func(int) bool) []int {
	var out []int
	for _, i := range idx {
		if keep(i) {
			out = append(out, i)
		}
	}
	return out
}
