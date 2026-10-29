package match

import (
	"fmt"
	"sort"
	"strconv"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/plan"
	"github.com/amipatched/amipatched/internal/textsafe"
	"github.com/amipatched/amipatched/internal/version"
)

// finalize turns a draft into a Finding: kind, fix, confidence, the
// decision-tree inputs (exploitation, exposure, impact), sources, and finally
// the plain-language text, which is generated from those structured fields.
func (m *matcher) finalize(d *draft) model.Finding {
	if len(d.items) > 1 { // keep the primary item first, order the rest
		rest := d.items[1:]
		sort.SliceStable(rest, func(i, j int) bool { return rest[i].ID < rest[j].ID })
	}
	f := model.Finding{
		ID:   model.NewFindingID(d.idKind, d.key, ""),
		Kind: kindOf(d),
	}
	if len(d.items) > 0 {
		primary := cleanItem(d.items[0])
		f.Item = &primary
		for _, it := range d.items[1:] {
			f.OtherItems = append(f.OtherItems, it.ID)
		}
	}
	for _, h := range sortedHits(d.hits, m) {
		f.Advisories = append(f.Advisories, m.advisoryRef(h))
		if suspicious(h.adv) {
			f.Suspicious = true
		}
	}
	m.setFix(d, &f)
	m.setConfidence(d, &f)
	m.setExploitation(d, &f)
	f.Projects = m.projectRefs(d)
	var exposureEvidence []model.Evidence
	f.Exposure, exposureEvidence = m.exposure(d, f.Projects)
	f.Impact = impactFor(d, f.Exposure)
	f.Evidence = evidenceFor(d, exposureEvidence)
	f.Sources = m.sourcesFor(d, f.KEV, f.EPSS > 0)
	f.Code = codeFor(d)
	if h := d.headsUp; h != nil {
		// The announcement title is upstream text: it goes only into the
		// untrusted summary, never into our own title or explanation.
		f.Advisories = append(f.Advisories, model.AdvisoryRef{
			ID: textsafe.Clean(h.ID, 64), Source: textsafe.Clean(h.Source, 40), URL: safeURL(h.URL),
			Summary: textsafe.Clean(h.Title, maxSummaryRunes), Published: h.Published,
		})
		f.Suspicious = f.Suspicious || textsafe.LooksLikeInjection(h.Title)
	}

	w := textWriter{d: d, f: &f, host: m.hostLabel(d)}
	f.Title = w.title()
	f.Explanation = w.explanation()
	f.Advice = w.advice()
	f.Plannable = plan.Supports(f)
	if f.Plannable {
		f.Advice = append([]string{w.planHint()}, f.Advice...)
	}
	return f
}

// kindOf decides the finding kind from what the draft collected.
func kindOf(d *draft) model.FindingKind {
	switch {
	case d.idKind == model.FindingCompromised:
		return model.FindingCompromised
	case d.headsUp != nil:
		return model.FindingHeadsUp
	case d.obs != nil:
		return d.idKind
	case d.eol != nil:
		return model.FindingEOL
	case d.latest != nil:
		return model.FindingVulnerable
	case len(d.hits) > 0:
		for _, h := range d.hits {
			if !h.noFix() {
				return model.FindingVulnerable
			}
		}
		return model.FindingNoFix
	}
	return model.FindingTrust
}

// target returns how versions of the draft's subject compare. For a Go
// binary the subject is the toolchain that built it.
func (d *draft) target() target {
	if len(d.items) == 0 {
		return target{}
	}
	it := d.items[0]
	if d.goBinary {
		return target{ecosystem: model.RuntimeEcosystem, pkg: model.RuntimeGo, version: it.Meta["go_toolchain"], scheme: "semver"}
	}
	if it.Kind == model.KindOSPackage && it.Meta["source_name"] != "" {
		return target{ecosystem: it.Ecosystem, pkg: it.Meta["source_name"], version: it.Version}
	}
	return targetFor(it)
}

// setFix picks the version that fixes everything: for each advisory the
// smallest fix (preferring the installed release line), then the largest of
// those, so one update resolves all of them.
func (m *matcher) setFix(d *draft, f *model.Finding) {
	t := d.target()
	switch f.Kind {
	case model.FindingCompromised:
		if d.compromise != nil {
			f.FixedVersion = textsafe.Clean(d.compromise.SafeVersion, 64)
		}
		return // never a regular update: see the playbook
	case model.FindingEOL:
		if d.upgradeTo != nil {
			f.FixedVersion = textsafe.Clean(d.upgradeTo.Latest, 64)
		}
		return // no in-line update exists
	}
	if d.latest != nil {
		f.FixedVersion, f.FixAvailable = textsafe.Clean(d.latest.Latest, 64), true
		return
	}
	best := ""
	for _, h := range d.hits {
		if fix := fixFor(h, t); fix != "" && (best == "" || compare(t, fix, best) > 0) {
			best = fix
		}
	}
	for _, th := range d.trust {
		sameLine := best == "" || version.Line(t.pkg, th.minimum) == version.Line(t.pkg, best)
		if th.minimum != "" && sameLine && (best == "" || compare(t, th.minimum, best) > 0) {
			best = th.minimum
		}
	}
	f.FixedVersion = textsafe.Clean(best, 64)
	f.FixAvailable = best != ""
}

// hostLabel names the runtimes the draft's global packages are installed in:
// "Python 3.14.4, python.org", or "... and 1 more" when the same package
// version sits in several interpreters.
func (m *matcher) hostLabel(d *draft) string {
	var labels []string
	seen := map[string]bool{}
	for _, it := range d.items {
		id := it.Meta["runtime_item"]
		if it.Kind != model.KindGlobalPackage || id == "" || seen[id] {
			continue
		}
		seen[id] = true
		for _, rt := range m.in.Inv.Items {
			if rt.ID == id && rt.Kind == model.KindRuntime {
				l := runtimeDisplay(rt.Name) + " " + cleanName(rt.Version)
				if rt.Manager != "" {
					l += ", " + managerDisplay(rt.Manager)
				}
				labels = append(labels, l)
				break
			}
		}
	}
	switch len(labels) {
	case 0:
		return ""
	case 1:
		return labels[0]
	}
	return fmt.Sprintf("%s and %d more", labels[0], len(labels)-1)
}

// fixFor returns an advisory's smallest fix, preferring the installed line.
func fixFor(h hit, t target) string {
	if len(h.fixed) == 0 {
		return ""
	}
	line := version.Line(t.pkg, t.version)
	for _, v := range h.fixed {
		if version.Line(t.pkg, v) == line {
			return v
		}
	}
	return h.fixed[0]
}

// setConfidence starts from "confirmed" and lowers it for weak evidence: an
// uncertain item version, lagging Bitnami data, or a forced level.
func (m *matcher) setConfidence(d *draft, f *model.Finding) {
	conf := model.Confirmed
	if d.confidence != "" {
		conf = d.confidence
	}
	if len(d.items) > 0 && d.items[0].Confidence != "" {
		conf = lowerConfidence(conf, d.items[0].Confidence)
	}
	bitnami := 0
	for _, h := range d.hits {
		if h.adv.Source == sourceBitnami {
			bitnami++
		}
		if h.adv.Confidence != "" {
			conf = lowerConfidence(conf, h.adv.Confidence)
		}
	}
	switch {
	case bitnami > 0 && bitnami == len(d.hits) && (f.Kind == model.FindingVulnerable || f.Kind == model.FindingNoFix):
		conf = model.Possible
		d.note("This is based on Bitnami data, which can lag 1–3 weeks behind the vendor, so treat it as \"possibly affected\" until the vendor confirms.")
	case bitnami > 0:
		d.note(plural(bitnami, "of these issues comes", "of these issues come") + " only from Bitnami data, which can lag 1–3 weeks behind the vendor.")
	}
	f.Confidence = conf
}

// lowerConfidence returns the weaker of two confidence levels.
func lowerConfidence(a, b model.Confidence) model.Confidence {
	rank := map[model.Confidence]int{model.Confirmed: 2, model.Likely: 1, model.Possible: 0}
	ra, okA := rank[a]
	rb, okB := rank[b]
	switch {
	case !okA:
		return b
	case !okB || ra <= rb:
		return a
	}
	return b
}

// setExploitation sets Exploitation, KEV and EPSS from the advisories.
func (m *matcher) setExploitation(d *draft, f *model.Finding) {
	f.Exploitation = model.ExploitNone
	if f.Kind == model.FindingCompromised {
		f.Exploitation = model.ExploitActive
	}
	for _, h := range d.hits {
		facts := m.hitFacts(h)
		level := model.Exploitation(facts.ssvc)
		if facts.kev || h.adv.Malicious {
			level = model.ExploitActive
		}
		if model.ExploitationRank(level) > model.ExploitationRank(f.Exploitation) {
			f.Exploitation = level
		}
		f.KEV = f.KEV || facts.kev
		if facts.epss > f.EPSS {
			f.EPSS = facts.epss
		}
	}
}

// impactFor classifies how bad the problem is if exploited.
func impactFor(d *draft, exp model.Exposure) model.Impact {
	impact := model.ImpactLow
	raise := func(i model.Impact) {
		if model.ImpactRank(i) > model.ImpactRank(impact) {
			impact = i
		}
	}
	for _, h := range d.hits {
		raise(impactOf(h.adv))
	}
	switch {
	case d.idKind == model.FindingCompromised:
		raise(model.ImpactHigh)
	case d.obs != nil:
		raise(d.obs.Impact)
	case d.eol != nil:
		raise(model.ImpactMedium)
		if exp == model.ExposureInternet {
			raise(model.ImpactHigh) // unpatchable software facing the internet
		}
	case d.latest != nil:
		raise(model.ImpactMedium)
	}
	if len(d.trust) > 0 {
		raise(model.ImpactMedium) // a stale trust list allows interception (MITM)
	}
	return impact
}

// evidenceFor collects what proves the finding: IoC files, item and
// observation evidence, and exposure facts.
func evidenceFor(d *draft, exposure []model.Evidence) []model.Evidence {
	var raw []model.Evidence
	raw = append(raw, d.iocs...)
	for _, it := range d.items {
		raw = append(raw, it.Evidence...)
	}
	if d.obs != nil {
		raw = append(raw, d.obs.Evidence...)
	}
	raw = append(raw, exposure...)
	seen := map[model.Evidence]bool{}
	var out []model.Evidence
	for _, e := range cleanEvidence(raw) {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

// codeFor returns the machine code of incident, trust and posture findings.
func codeFor(d *draft) string {
	switch {
	case d.compromise != nil:
		return d.compromise.ID
	case d.obs != nil:
		return textsafe.Clean(d.obs.Code, 80)
	case d.idKind == model.FindingTrust && len(d.trust) > 0:
		return d.trust[0].floor.Code
	}
	return ""
}

// cleanItem returns a sanitized copy of an item for display and JSON output.
func cleanItem(it model.Item) model.Item {
	out := it
	out.Name = textsafe.Clean(it.Name, 200)
	out.Version = textsafe.Clean(it.Version, 100)
	out.Location = textsafe.Clean(it.Location, 500)
	out.PURL = textsafe.Clean(it.PURL, 300)
	out.Evidence = cleanEvidence(it.Evidence)
	out.Projects = append([]string(nil), it.Projects...)
	if it.Meta != nil {
		out.Meta = map[string]string{}
		for k, v := range it.Meta {
			out.Meta[textsafe.Clean(k, 60)] = textsafe.Clean(v, 200)
		}
	}
	return out
}

// sortedHits orders advisories for display: actively exploited first, then
// by severity, then by ID.
func sortedHits(hits []hit, m *matcher) []hit {
	out := append([]hit(nil), hits...)
	sort.SliceStable(out, func(i, j int) bool {
		ki, kj := m.hitFacts(out[i]).kev, m.hitFacts(out[j]).kev
		if ki != kj {
			return ki
		}
		li, _ := severityOf(out[i].adv)
		lj, _ := severityOf(out[j].adv)
		if severityRank(li) != severityRank(lj) {
			return severityRank(li) > severityRank(lj)
		}
		return displayID(out[i].adv) < displayID(out[j].adv)
	})
	return out
}

// displayID is the most recognizable identifier: the CVE if there is one.
func displayID(a model.Advisory) string {
	if cves := a.CVEs(); len(cves) > 0 {
		sort.Strings(cves)
		return textsafe.Clean(cves[0], 64)
	}
	return textsafe.Clean(a.ID, 64)
}

// plural writes "1 thing" / "3 things" style counts.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
