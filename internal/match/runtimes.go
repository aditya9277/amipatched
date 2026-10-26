package match

import (
	"fmt"
	"sort"
	"time"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/version"
)

// upcomingEOLWindow: vulnerable findings mention an end-of-life date this close.
const upcomingEOLWindow = 90 * 24 * time.Hour

// sourceEOLDate is the community EOL database; vendor schedules override it.
const sourceEOLDate = "endoflife.date"

// matchRuntime checks one installed runtime: vulnerabilities from runtime
// advisory sources, end-of-life status, and (for Java and Rust, which publish
// no version ranges) whether it's behind the latest security update.
func (m *matcher) matchRuntime(it model.Item) error {
	hits, err := m.runtimeHits(it)
	if err != nil {
		return err
	}
	cycles, err := m.in.Store.EOLCycles(m.ctx, it.Name)
	if err != nil {
		return err
	}
	cycle := pickCycle(cycles, version.Line(it.Name, it.Version))

	if cycle != nil && m.isEOL(cycle) {
		// One finding per install: known vulnerabilities fold into the EOL
		// finding, because moving to a supported line fixes them all.
		d := m.draftFor(model.FindingEOL, it, "")
		d.eol = cycle
		d.upgradeTo = m.suggestLine(cycles, it.Name, cycle.Cycle)
		for _, h := range hits {
			d.addHit(h)
		}
		return nil
	}
	if len(hits) > 0 {
		d := m.draftFor(model.FindingVulnerable, it, "")
		for _, h := range hits {
			d.addHit(h)
		}
		if cycle != nil && cycle.EOL != nil && cycle.EOL.Sub(m.in.Now) < upcomingEOLWindow {
			d.note(fmt.Sprintf("The %s %s line stops getting security fixes on %s, so plan a move to a newer line soon.",
				runtimeDisplay(it.Name), cycle.Cycle, day(*cycle.EOL)))
		}
		return nil
	}
	if behindLatestSecurity(it, cycle) {
		d := m.draftFor(model.FindingVulnerable, it, "")
		d.latest = cycle
		d.confidence = model.Likely
	}
	return nil
}

// runtimeHits evaluates runtime advisories for an installed runtime and
// applies source precedence: a Bitnami advisory is dropped when an
// authoritative source covers the same vulnerability (alias overlap), because
// the vendor's ranges are the accurate ones. Bitnami-only advisories are kept;
// finalize marks them as lower confidence.
func (m *matcher) runtimeHits(it model.Item) ([]hit, error) {
	if it.Name == model.RuntimeDotnet && it.Meta["dotnet_kind"] == "sdk" {
		// SDK versions (8.0.404) are numbered differently from the runtime
		// (8.0.11) that runtime advisories describe; comparing them would be wrong.
		return nil, nil
	}
	advs, err := m.in.Store.AdvisoriesFor(m.ctx, model.RuntimeEcosystem, it.Name)
	if err != nil {
		return nil, err
	}
	advs = append(advs, m.extraFor(model.RuntimeEcosystem, it.Name)...)
	hits := m.evaluate(withoutShadowedBitnami(advs), targetFor(it))
	if it.Name == model.RuntimeGo {
		goHits, err := m.goModuleHits(it.Version, "stdlib", "toolchain")
		if err != nil {
			return nil, err
		}
		hits = append(hits, goHits...)
	}
	return hits, nil
}

// goModuleHits evaluates Go vulndb entries published under the OSV "Go"
// ecosystem (modules "stdlib" and "toolchain") against a Go version.
func (m *matcher) goModuleHits(goVersion string, modules ...string) ([]hit, error) {
	var hits []hit
	for _, mod := range modules {
		advs, err := m.in.Store.AdvisoriesFor(m.ctx, "Go", mod)
		if err != nil {
			return nil, err
		}
		hits = append(hits, m.evaluate(advs, target{ecosystem: "Go", pkg: mod, version: goVersion})...)
	}
	return hits, nil
}

// withoutShadowedBitnami drops Bitnami advisories that share an ID or alias
// with any advisory from another source.
func withoutShadowedBitnami(advs []model.Advisory) []model.Advisory {
	var authoritative []model.Advisory
	for _, a := range advs {
		if a.Source != sourceBitnami {
			authoritative = append(authoritative, a)
		}
	}
	var out []model.Advisory
	for _, a := range advs {
		if a.Source == sourceBitnami && overlapsAny(a, authoritative) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func overlapsAny(a model.Advisory, others []model.Advisory) bool {
	for _, o := range others {
		if sameVulnerability(a, o) {
			return true
		}
	}
	return false
}

// pickCycle chooses the EOL record for a release line, preferring the
// vendor's own schedule over endoflife.date.
func pickCycle(cycles []model.EOLCycle, line string) *model.EOLCycle {
	var best *model.EOLCycle
	for i := range cycles {
		c := &cycles[i]
		if c.Cycle != line {
			continue
		}
		if best == nil || eolSourceRank(c.Source) < eolSourceRank(best.Source) ||
			(eolSourceRank(c.Source) == eolSourceRank(best.Source) && c.Source < best.Source) {
			best = c
		}
	}
	return best
}

func eolSourceRank(source string) int {
	if source == sourceEOLDate {
		return 1
	}
	return 0
}

// isEOL reports whether a release line no longer gets security fixes.
func (m *matcher) isEOL(c *model.EOLCycle) bool {
	return c.IsEOL || (c.EOL != nil && c.EOL.Before(m.in.Now))
}

// suggestLine picks the supported release line to migrate to: the newest
// long-term-support line newer than the installed one, or else the newest
// supported line newer than it. It never suggests going backwards (Node 25 →
// 24 would be a downgrade, even though 24 is LTS).
func (m *matcher) suggestLine(cycles []model.EOLCycle, runtime, installedLine string) *model.EOLCycle {
	byLine := map[string]*model.EOLCycle{}
	for i := range cycles {
		c := &cycles[i]
		if m.isEOL(c) || c.Latest == "" {
			continue
		}
		if have, ok := byLine[c.Cycle]; !ok || eolSourceRank(c.Source) < eolSourceRank(have.Source) {
			byLine[c.Cycle] = c
		}
	}
	t := target{ecosystem: model.RuntimeEcosystem, scheme: schemeFor(runtime)}
	var supported []*model.EOLCycle
	for _, c := range byLine {
		if installedLine == "" || compare(t, c.Cycle, installedLine) > 0 {
			supported = append(supported, c)
		}
	}
	sort.Slice(supported, func(i, j int) bool { return compare(t, supported[i].Cycle, supported[j].Cycle) > 0 })
	for _, c := range supported {
		if c.LTS {
			return c
		}
	}
	if len(supported) > 0 {
		return supported[0]
	}
	return nil
}

// behindLatestSecurity is the fallback for runtimes without vulnerability
// ranges (Java, Rust): the line's latest release is a security release and
// the installed version is older.
func behindLatestSecurity(it model.Item, c *model.EOLCycle) bool {
	if it.Name != model.RuntimeJava && it.Name != model.RuntimeRust {
		return false
	}
	if c == nil || c.Latest == "" || !c.LatestIsSec {
		return false
	}
	cmp, err := version.Compare(model.RuntimeEcosystem, schemeFor(it.Name), it.Version, c.Latest)
	return err == nil && cmp < 0
}
