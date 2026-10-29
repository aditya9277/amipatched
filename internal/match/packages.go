package match

import (
	"github.com/amipatched/amipatched/internal/model"
)

// matchPackage handles project dependencies, global packages and editor
// extensions: stored OSV advisories, online results and curated compromise
// entries for the item's ecosystem and name.
func (m *matcher) matchPackage(it model.Item) error {
	return m.matchPackageKeyed(it, "")
}

// matchPackageKeyed is matchPackage with a draft key, so one item can carry
// separate vulnerable findings (a Go binary's own modules vs its toolchain).
func (m *matcher) matchPackageKeyed(it model.Item, key string) error {
	if it.Ecosystem == "" || it.Ecosystem == model.RuntimeEcosystem || it.Version == "" {
		return nil // nothing to match on (e.g. a browser extension without an OSV ecosystem)
	}
	advs, err := m.stored(it.Ecosystem, it.Name)
	if err != nil {
		return err
	}
	advs = append(advs, m.extraFor(it.Ecosystem, it.Name)...)
	advs = append(advs, m.curated[packageKey(it.Ecosystem, it.Name)]...)
	m.addHitsKeyed(it, m.evaluate(advs, targetFor(it)), key)
	return nil
}

// matchOSPackage handles distro packages. Distros backport fixes without
// changing the upstream version (Ubuntu's php8.1 8.1.2-1ubuntu2.20 fixes a bug
// upstream fixed in 8.1.31), so we only ever compare against advisories for
// this exact distro release, by source package, with distro version ordering.
func (m *matcher) matchOSPackage(it model.Item) error {
	if it.Ecosystem == "" || it.Version == "" {
		return nil
	}
	name := it.Meta["source_name"]
	if name == "" {
		name = it.Name
	}
	advs, err := m.stored(it.Ecosystem, name)
	if err != nil {
		return err
	}
	advs = append(advs, m.extraFor(it.Ecosystem, name)...)
	t := target{ecosystem: it.Ecosystem, pkg: name, version: it.Version}
	m.addHits(it, m.evaluate(advs, t))
	return nil
}

// matchBrewFormula turns `brew vulns` results into findings. When the formula
// is a language runtime (php@8.3), the runtime matcher already covered the
// same install from the Cellar; we then add the formula to that finding as
// context instead of reporting the same problem twice.
func (m *matcher) matchBrewFormula(it model.Item) {
	var hits []hit
	for _, del := range m.in.Inv.Delegated {
		if del.ItemID != it.ID {
			continue
		}
		a := del.Advisory
		if a.Source == "" {
			a.Source = "brew-vulns"
		}
		fixed := fixedFromDelegate(a, it)
		hits = append(hits, hit{adv: a, fixed: fixed, upstreamFix: len(fixed) == 0 && hasGitFix(a)})
	}
	// A known-compromised release is always its own finding, whatever else applies.
	m.matchCompromisedArtifact(it)
	if rt := m.runtimeForFormula(it); rt != nil {
		if d := m.existingDraft(*rt, model.FindingVulnerable, model.FindingEOL); d != nil {
			d.addItem(it)
			d.note("Homebrew's own check (`brew vulns`) covers this install too, as formula " + cleanName(it.Name) + ".")
			return
		}
	}
	m.addHits(it, hits)
}

// runtimeForFormula finds the runtime item installed by a formula: same
// upstream runtime, and the same Cellar path or version.
func (m *matcher) runtimeForFormula(f model.Item) *model.Item {
	upstream := f.Meta["upstream_runtime"]
	if upstream == "" {
		return nil
	}
	for i := range m.in.Inv.Items {
		rt := &m.in.Inv.Items[i]
		if rt.Kind != model.KindRuntime || rt.Name != upstream {
			continue
		}
		samePath := f.Location != "" && rt.Location != "" && (hasPathPrefix(rt.Location, f.Location) || hasPathPrefix(f.Location, rt.Location))
		sameBrewVersion := rt.Manager == "brew" && rt.Version == f.Version
		if samePath || sameBrewVersion {
			return rt
		}
	}
	return nil
}

// hasGitFix reports whether an advisory names an upstream fixing commit.
func hasGitFix(a model.Advisory) bool {
	for _, af := range a.Affected {
		for _, r := range af.Ranges {
			if r.Type != model.RangeGit {
				continue
			}
			for _, e := range r.Events {
				if e.Fixed != "" {
					return true
				}
			}
		}
	}
	return false
}

// fixedFromDelegate extracts fixed versions from a delegated advisory where
// its ranges can be evaluated; brew already decided the item is affected.
func fixedFromDelegate(a model.Advisory, it model.Item) []string {
	t := target{ecosystem: model.RuntimeEcosystem, pkg: it.Name, version: it.Version, scheme: "semver"}
	var fixed []string
	for _, af := range a.Affected {
		for _, r := range af.Ranges {
			if r.Type == model.RangeGit {
				continue
			}
			for _, e := range r.Events {
				if e.Fixed != "" && compare(t, e.Fixed, it.Version) > 0 {
					fixed = append(fixed, e.Fixed)
				}
			}
		}
	}
	return sortedUnique(t, fixed)
}

// addHits files hits under the item: malicious advisories become a
// compromised finding (incident response), everything else a vulnerable one.
func (m *matcher) addHits(it model.Item, hits []hit) { m.addHitsKeyed(it, hits, "") }

// addHitsKeyed is addHits with a draft key for the vulnerable finding.
func (m *matcher) addHitsKeyed(it model.Item, hits []hit, key string) {
	for _, h := range hits {
		if h.adv.Malicious {
			d := m.draftFor(model.FindingCompromised, it, "")
			d.addHit(h)
			if d.compromise == nil {
				d.compromise = m.compromiseFor(h.adv, it)
			}
			continue
		}
		m.draftFor(model.FindingVulnerable, it, key).addHit(h)
	}
}

// stored returns the stored advisories for a package, without leftover OSV
// dump records when SkipDumps is set.
func (m *matcher) stored(eco, name string) ([]model.Advisory, error) {
	advs, err := m.in.Store.AdvisoriesFor(m.ctx, eco, name)
	if err != nil || !m.in.SkipDumps {
		return advs, err
	}
	out := advs[:0]
	for _, a := range advs {
		if a.Source != model.SourceOSVDump {
			out = append(out, a)
		}
	}
	return out, nil
}

// extraFor returns online-mode advisories that mention a package.
func (m *matcher) extraFor(eco, name string) []model.Advisory {
	return m.extra[packageKey(eco, name)]
}

// indexByPackage indexes advisories by every package they affect, once per
// package, so lookups don't rescan the whole list for each item.
func indexByPackage(advs []model.Advisory) map[string][]model.Advisory {
	out := map[string][]model.Advisory{}
	for _, a := range advs {
		seen := map[string]bool{}
		for _, af := range a.Affected {
			k := packageKey(af.Ecosystem, af.Package)
			if !seen[k] {
				seen[k] = true
				out[k] = append(out[k], a)
			}
		}
	}
	return out
}
