package advisory

import "github.com/amipatched/amipatched/internal/model"

// ecosystemsFor returns the sorted, unique OSV ecosystems of the inventory's
// package items ("npm", "PyPI", "Ubuntu:22.04:LTS", ...). Runtime items are
// left out (runtime sources always sync, whatever is installed), and so is
// Homebrew, which OSV has no dump for.
func ecosystemsFor(inv *model.Inventory) []string {
	if inv == nil {
		return nil
	}
	var ecos []string
	for _, it := range inv.Items {
		if model.IsOSVEcosystem(it.Ecosystem) {
			ecos = append(ecos, it.Ecosystem)
		}
	}
	return dedupeSorted(ecos)
}
