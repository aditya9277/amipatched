package match

import (
	"sort"

	"github.com/aditya9277/amipatched/internal/curated"
	"github.com/aditya9277/amipatched/internal/model"
)

// hit is one advisory that affects one item version.
type hit struct {
	adv   model.Advisory
	fixed []string // fixed versions above the installed one, ascending
	// upstreamFix: fixed in an upstream commit, but no release version is
	// known (brew vulns passes OSV GIT ranges through). There is a fix, just
	// not a version number we can name.
	upstreamFix bool
}

// noFix reports whether this advisory has no fix at all.
func (h hit) noFix() bool { return len(h.fixed) == 0 && !h.upstreamFix }

// trustHit is a curated trust floor that an item is below.
type trustHit struct {
	floor   curated.TrustFloor
	minimum string // first version that has the trust fix
}

// draft is a finding under construction. Many items can feed one draft (the
// same lodash version in six projects); finalize turns it into a Finding.
type draft struct {
	idKind model.FindingKind // kind used for the stable ID
	key    string            // grouping key used for the stable ID
	items  []model.Item      // items[0] is the primary item
	hits   []hit

	eol        *model.EOLCycle // set when the release line is end-of-life
	upgradeTo  *model.EOLCycle // supported line suggested for EOL migrations
	latest     *model.EOLCycle // set for "older than the latest security update"
	compromise *curated.Compromise
	iocs       []model.Evidence
	trust      []trustHit
	obs        *model.Observation
	headsUp    *model.HeadsUp
	goBinary   bool             // a Go binary built with a vulnerable toolchain
	notes      []string         // extra explanation sentences, written by us
	confidence model.Confidence // forced confidence (empty: computed)
}

// itemKey groups items that are "the same thing" for reporting purposes:
// one finding per (item kind, ecosystem, name, version).
func itemKey(it model.Item) string {
	return string(it.Kind) + "|" + it.Ecosystem + "|" + it.Name + "|" + it.Version
}

// draftFor returns the draft for (kind, item group, extra), creating it if
// needed, and records the item on it.
func (m *matcher) draftFor(kind model.FindingKind, it model.Item, extra string) *draft {
	key := itemKey(it)
	if extra != "" {
		key += "|" + extra
	}
	full := string(kind) + "|" + key
	d, ok := m.drafts[full]
	if !ok {
		d = &draft{idKind: kind, key: key}
		m.drafts[full] = d
	}
	d.addItem(it)
	return d
}

// existingDraft returns a draft of one of the given kinds for an item group.
func (m *matcher) existingDraft(it model.Item, kinds ...model.FindingKind) *draft {
	for _, k := range kinds {
		if d, ok := m.drafts[string(k)+"|"+itemKey(it)]; ok {
			return d
		}
	}
	return nil
}

// addItem records an item once.
func (d *draft) addItem(it model.Item) {
	for _, have := range d.items {
		if have.ID == it.ID {
			return
		}
	}
	d.items = append(d.items, it)
}

// addHit adds an advisory, merging it with an existing one that describes the
// same vulnerability (their IDs and aliases overlap). The record from the more
// authoritative source wins; aliases are combined.
func (d *draft) addHit(h hit) {
	for i := range d.hits {
		if !sameVulnerability(d.hits[i].adv, h.adv) {
			continue
		}
		keep, other := d.hits[i], h
		if sourceRank(h.adv.Source) < sourceRank(keep.adv.Source) {
			keep, other = h, keep
		}
		keep.adv.Aliases = mergeAliases(keep.adv, other.adv)
		if len(keep.fixed) == 0 {
			keep.fixed = other.fixed
		}
		if other.adv.Malicious {
			keep.adv.Malicious = true
		}
		d.hits[i] = keep
		return
	}
	d.hits = append(d.hits, h)
}

// addTrust records a trust floor once.
func (d *draft) addTrust(th trustHit) {
	for _, have := range d.trust {
		if have.floor.Code == th.floor.Code {
			return
		}
	}
	d.trust = append(d.trust, th)
}

// note adds an explanation sentence once.
func (d *draft) note(s string) {
	for _, have := range d.notes {
		if have == s {
			return
		}
	}
	d.notes = append(d.notes, s)
}

// allIDs returns an advisory's ID and aliases.
func allIDs(a model.Advisory) []string {
	return append([]string{a.ID}, a.Aliases...)
}

// sameVulnerability reports whether two advisories share any ID or alias.
func sameVulnerability(a, b model.Advisory) bool {
	ids := map[string]bool{}
	for _, id := range allIDs(a) {
		ids[id] = true
	}
	for _, id := range allIDs(b) {
		if ids[id] {
			return true
		}
	}
	return false
}

// mergeAliases returns the union of both advisories' IDs and aliases, minus
// the kept advisory's own ID, sorted for stable output.
func mergeAliases(keep, other model.Advisory) []string {
	seen := map[string]bool{keep.ID: true}
	var out []string
	for _, id := range append(keep.Aliases, allIDs(other)...) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// sourceBitnami is Bitnami's vulnerability database: broad runtime coverage,
// but it lags vendor advisories by 1–3 weeks and over-reaches with
// "introduced: 0" ranges, so it only counts when nobody better has data.
const sourceBitnami = "bitnami"

// sourceRank orders advisory sources, lower is more authoritative.
func sourceRank(source string) int {
	switch source {
	case "amipatched-curated":
		return 0
	case "govulndb", "nodejs", "php", "python-psf", "dotnet", "rubysec", "rust", "rustsec", "java", "runtime-osv":
		return 1
	case model.SourceOSVOnline: // fetched at scan time, so newer than a stored dump
		return 2
	case model.SourceOSVDump:
		return 3
	case sourceBitnami:
		return 5
	}
	return 4
}
