package advisory

import "github.com/amipatched/amipatched/internal/model"

// ecosystemsFor returns the sorted, unique OSV ecosystems of the inventory's
// package items ("npm", "PyPI", "Ubuntu:22.04:LTS", ...). Runtime items are
// left out: runtime sources always sync, whatever is installed.
func ecosystemsFor(inv *model.Inventory) []string {
	if inv == nil {
		return nil
	}
	var ecos []string
	for _, it := range inv.Items {
		if it.Ecosystem != "" && it.Ecosystem != model.RuntimeEcosystem {
			ecos = append(ecos, it.Ecosystem)
		}
	}
	return dedupeSorted(ecos)
}
