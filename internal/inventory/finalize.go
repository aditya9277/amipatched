package inventory

import (
	"cmp"
	"slices"
	"sort"

	"github.com/aditya9277/amipatched/internal/model"
)

// finalize makes the inventory deterministic: items get IDs and are merged
// by ID, and every list is sorted. Running it twice is harmless.
func finalize(inv *model.Inventory) {
	inv.Items = dedupeItems(inv.Items)
	slices.SortFunc(inv.Items, func(a, b model.Item) int {
		return cmp.Or(
			cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version),
			cmp.Compare(a.Location, b.Location), cmp.Compare(a.ID, b.ID))
	})
	inv.Projects = dedupeProjects(inv.Projects)
	inv.Observations = dedupeObservations(inv.Observations)
	slices.SortFunc(inv.Listening, func(a, b model.ListeningPort) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Proto, b.Proto))
	})
	slices.SortFunc(inv.Delegated, func(a, b model.DelegatedAdvisory) int {
		return cmp.Or(cmp.Compare(a.ItemID, b.ItemID), cmp.Compare(a.Advisory.ID, b.Advisory.ID))
	})
	inv.Warnings = sortedUnique(inv.Warnings)
}

// dedupeItems drops nameless items (e.g. a reader with nothing to report),
// fills in missing IDs, and merges items with the same ID: the same package
// can be reported by two readers or linked to several projects.
func dedupeItems(items []model.Item) []model.Item {
	byID := map[string]int{}
	var out []model.Item
	for _, it := range items {
		if it.Name == "" {
			continue
		}
		if it.ID == "" {
			it.ID = model.NewItemID(it.Kind, it.Ecosystem, it.Name, it.Version, it.Location)
		}
		if i, ok := byID[it.ID]; ok {
			out[i] = mergeItems(out[i], it)
			continue
		}
		byID[it.ID] = len(out)
		it.Projects = sortedUnique(it.Projects)
		out = append(out, it)
	}
	return out
}

func mergeItems(a, b model.Item) model.Item {
	a.Projects = sortedUnique(append(a.Projects, b.Projects...))
	for _, e := range b.Evidence {
		if !slices.Contains(a.Evidence, e) {
			a.Evidence = append(a.Evidence, e)
		}
	}
	a.Direct = a.Direct || b.Direct
	a.OnPath = a.OnPath || b.OnPath
	for k, v := range b.Meta {
		if a.Meta == nil {
			a.Meta = map[string]string{}
		}
		if _, ok := a.Meta[k]; !ok {
			a.Meta[k] = v
		}
	}
	return a
}

func dedupeProjects(ps []model.Project) []model.Project {
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].Path < ps[j].Path })
	return slices.CompactFunc(ps, func(a, b model.Project) bool { return a.ID == b.ID })
}

// dedupeObservations removes repeats (the same IoC found by the global sweep
// and a project scan) and sorts by kind, code, subject and evidence.
func dedupeObservations(obs []model.Observation) []model.Observation {
	key := func(o model.Observation) string {
		k := string(o.Kind) + "\x00" + o.Code + "\x00" + o.Subject
		if len(o.Evidence) > 0 {
			k += "\x00" + o.Evidence[0].Path
		}
		return k
	}
	slices.SortStableFunc(obs, func(a, b model.Observation) int { return cmp.Compare(key(a), key(b)) })
	return slices.CompactFunc(obs, func(a, b model.Observation) bool { return key(a) == key(b) })
}

func sortedUnique(s []string) []string {
	if len(s) == 0 {
		return s
	}
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}
