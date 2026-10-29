package match

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/store"
)

// defaultDormantDays applies when the caller passes 0.
const defaultDormantDays = 90

// matcher holds the state of one match run: the input, caches of store
// lookups, and the findings under construction ("drafts").
type matcher struct {
	ctx     context.Context
	in      Input
	sources []model.SourceStatus
	// curated holds curated compromise entries as advisories, by package key.
	curated map[string][]model.Advisory
	// extra holds online-mode advisories by package key.
	extra map[string][]model.Advisory
	// cveCache avoids asking the store about the same CVE twice.
	cveCache map[string]cveFacts
	// drafts are findings under construction, keyed by their grouping key.
	drafts map[string]*draft
	// unevaluable counts advisory ranges we could not evaluate (bad versions).
	unevaluable int
}

// run is the matcher's entry point. The order of the passes matters: item
// findings first, then things that attach to them (IoCs, trust floors,
// Homebrew context, heads-ups), then plain-language text and exposure.
func run(ctx context.Context, in Input) ([]model.Finding, error) {
	if in.Inv == nil || in.Store == nil {
		return nil, fmt.Errorf("match: inventory and store are required")
	}
	if in.DormantDays <= 0 {
		in.DormantDays = defaultDormantDays
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	m := &matcher{ctx: ctx, in: in, extra: indexByPackage(in.Extra), cveCache: map[string]cveFacts{}, drafts: map[string]*draft{}}
	if err := m.prepare(); err != nil {
		return nil, err
	}

	items := sortedItems(in.Inv.Items)
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := m.matchItem(it); err != nil {
			return nil, fmt.Errorf("matching %s %s: %w", it.Name, it.Version, err)
		}
	}
	// Homebrew formulae go last so they can fold into runtime findings.
	for _, it := range items {
		if it.Kind == model.KindBrewFormula {
			m.matchBrewFormula(it)
		}
	}
	m.attachIoCs()
	m.matchTrustFloors(items)
	m.addObservations()
	if err := m.addHeadsUps(items); err != nil {
		return nil, err
	}
	m.warnUnevaluable()

	out := make([]model.Finding, 0, len(m.drafts))
	for _, d := range m.drafts {
		out = append(out, m.finalize(d))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// prepare loads data used for every item.
func (m *matcher) prepare() error {
	srcs, err := m.in.Store.Sources(m.ctx, m.in.Now)
	if err != nil {
		return fmt.Errorf("reading source freshness: %w", err)
	}
	m.sources = srcs
	m.curated = map[string][]model.Advisory{}
	if m.in.Curated != nil {
		for _, a := range m.in.Curated.AsAdvisories() {
			for _, af := range a.Affected {
				k := packageKey(af.Ecosystem, af.Package)
				m.curated[k] = append(m.curated[k], a)
			}
		}
	}
	return nil
}

// matchItem dispatches on the item kind.
func (m *matcher) matchItem(it model.Item) error {
	switch it.Kind {
	case model.KindRuntime:
		return m.matchRuntime(it)
	case model.KindPackage, model.KindGlobalPackage, model.KindExtension:
		return m.matchPackage(it)
	case model.KindOSPackage:
		return m.matchOSPackage(it)
	case model.KindBinary:
		return m.matchBinary(it)
	case model.KindContainerImage:
		m.matchCompromisedArtifact(it)
	}
	return nil
}

// warnUnevaluable surfaces advisory ranges we skipped, so a parse problem is
// visible instead of silently looking like "no vulnerabilities" (G7).
// The warning goes into the inventory because that is what the report shows.
func (m *matcher) warnUnevaluable() {
	if m.unevaluable == 0 {
		return
	}
	m.in.Inv.Warnings = append(m.in.Inv.Warnings, fmt.Sprintf(
		"%d advisory version ranges could not be evaluated (unrecognized version formats); some issues may be missing", m.unevaluable))
}

// sortedItems returns the items ordered by ID so runs are deterministic.
func sortedItems(items []model.Item) []model.Item {
	out := append([]model.Item(nil), items...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// packageKey is the lookup key for an ecosystem + package name.
func packageKey(eco, name string) string {
	return eco + "\x00" + store.NormalizePackage(eco, name)
}
