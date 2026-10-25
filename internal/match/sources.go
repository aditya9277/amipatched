package match

import (
	"sort"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/model"
)

// sourceHomepages are where a reader can check a source themselves.
var sourceHomepages = map[string]string{
	"osv":            "https://osv.dev",
	"govulndb":       "https://pkg.go.dev/vuln/",
	"nodejs":         "https://nodejs.org/en/blog/vulnerability",
	"php":            "https://www.php.net/releases/",
	"python-psf":     "https://github.com/psf/advisory-database",
	"dotnet":         "https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core",
	"rubysec":        "https://github.com/rubysec/ruby-advisory-db",
	"rustsec":        "https://rustsec.org",
	"bitnami":        "https://github.com/bitnami/vulndb",
	"kev":            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
	"epss":           "https://www.first.org/epss/",
	"endoflife.date": "https://endoflife.date",
	"brew-vulns":     "https://docs.brew.sh/Manpage",
	sourceCurated:    "https://github.com/amipatched/amipatched/tree/main/internal/curated/data",
	"vulnrichment":   "https://github.com/cisagov/vulnrichment",
	"java":           "https://adoptium.net/support/",
	"rust":           "https://rustsec.org",
	"runtime-osv":    "https://osv.dev",
}

// sourceAliases lists other names a source may be stored under in the sync
// bookkeeping (e.g. "kev" vs "cisa-kev").
var sourceAliases = map[string][]string{
	"kev":  {"cisa-kev"},
	"epss": {"first-epss"},
}

// sourcesFor credits every source used for a finding, with fetch dates.
func (m *matcher) sourcesFor(d *draft, kev, epss bool) []model.SourceRef {
	names := map[string]bool{}
	for _, h := range d.hits {
		names[h.adv.Source] = true
	}
	if kev {
		names["kev"] = true
	}
	if epss {
		names["epss"] = true
	}
	if d.eol != nil {
		names[d.eol.Source] = true
	}
	if d.latest != nil {
		names[d.latest.Source] = true
	}
	if len(d.trust) > 0 || d.compromise != nil {
		names[sourceCurated] = true
	}
	var out []model.SourceRef
	for name := range names {
		if name == "" {
			continue
		}
		out = append(out, model.SourceRef{Name: name, URL: sourceHomepages[name], FetchedAt: m.fetchedAt(name)})
	}
	if d.headsUp != nil {
		out = append(out, model.SourceRef{Name: d.headsUp.Source, URL: safeURL(d.headsUp.URL), FetchedAt: m.fetchedAt(d.headsUp.Source)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// fetchedAt returns when a source last synced successfully. Sync state may be
// kept per ecosystem ("osv:npm"), so the oldest matching entry is used: the
// claim is only as fresh as its stalest part.
func (m *matcher) fetchedAt(name string) time.Time {
	var oldest time.Time
	for _, cand := range append([]string{name}, sourceAliases[name]...) {
		for _, s := range m.sources {
			if !sourceNameMatches(s.Name, cand) || s.LastSuccess.IsZero() {
				continue
			}
			if oldest.IsZero() || s.LastSuccess.Before(oldest) {
				oldest = s.LastSuccess
			}
		}
	}
	return oldest
}

func sourceNameMatches(stored, name string) bool {
	if stored == name {
		return true
	}
	for _, sep := range []string{":", "/", "-"} {
		if strings.HasPrefix(stored, name+sep) {
			return true
		}
	}
	return false
}

// sortedDrafts returns drafts in key order, for deterministic attachment.
func (m *matcher) sortedDrafts() []*draft {
	keys := make([]string, 0, len(m.drafts))
	for k := range m.drafts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*draft, 0, len(keys))
	for _, k := range keys {
		out = append(out, m.drafts[k])
	}
	return out
}
