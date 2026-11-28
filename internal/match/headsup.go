package match

import (
	"time"

	"github.com/aditya9277/amipatched/internal/model"
)

// headsUpWindow is how long a pre-announcement stays relevant.
const headsUpWindow = 7 * 24 * time.Hour

// addHeadsUps reports pre-announced security releases (php.net's "release
// on 21 Oct 14:00 UTC") for runtimes that are installed here. Once the
// release is out and its advisories are synced, every install already has a
// vulnerable or end-of-life finding, and the heads-up is dropped as noise.
func (m *matcher) addHeadsUps(items []model.Item) error {
	notes, err := m.in.Store.HeadsUpSince(m.ctx, m.in.Now.Add(-headsUpWindow))
	if err != nil {
		return err
	}
	for i := range notes {
		h := notes[i]
		installed := runtimesNamed(items, h.Product)
		if len(installed) == 0 || m.allCovered(installed) {
			continue
		}
		key := "headsup|" + h.Product + "|" + h.ID
		d := &draft{idKind: model.FindingHeadsUp, key: key, headsUp: &h}
		for _, it := range installed {
			d.addItem(it)
		}
		m.drafts[string(model.FindingHeadsUp)+"|"+key] = d
	}
	return nil
}

// runtimesNamed returns the installed runtime items of one product.
func runtimesNamed(items []model.Item, product string) []model.Item {
	var out []model.Item
	for _, it := range items {
		if it.Kind == model.KindRuntime && it.Name == product {
			out = append(out, it)
		}
	}
	return out
}

// allCovered reports whether every item already has a finding that tells the
// user what to do (vulnerable, no-fix or end-of-life).
func (m *matcher) allCovered(items []model.Item) bool {
	for _, it := range items {
		if m.existingDraft(it, model.FindingVulnerable, model.FindingEOL) == nil {
			return false
		}
	}
	return true
}
