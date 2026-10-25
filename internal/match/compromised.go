package match

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/curated"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/store"
	"github.com/amipatched/amipatched/internal/version"
)

// sourceCurated names amipatched's own reviewed incident data.
const sourceCurated = "amipatched-curated"

// compromiseFor finds the curated incident entry behind a malicious advisory:
// directly by ID for curated advisories, otherwise by alias or by package and
// version (an OSV MAL- record for the same release).
func (m *matcher) compromiseFor(a model.Advisory, it model.Item) *curated.Compromise {
	if m.in.Curated == nil {
		return nil
	}
	if c := m.in.Curated.CompromiseByID(a.ID); c != nil {
		return c
	}
	for i := range m.in.Curated.Compromised {
		c := &m.in.Curated.Compromised[i]
		for _, al := range c.Aliases {
			for _, id := range allIDs(a) {
				if al == id {
					return c
				}
			}
		}
	}
	return m.curatedMatch(it)
}

// curatedMatch returns the curated entry covering an item's name and version.
func (m *matcher) curatedMatch(it model.Item) *curated.Compromise {
	if m.in.Curated == nil {
		return nil
	}
	for i := range m.in.Curated.Compromised {
		c := &m.in.Curated.Compromised[i]
		if compromiseCovers(c, it) {
			return c
		}
	}
	return nil
}

// compromiseCovers reports whether a curated entry names this item's release.
func compromiseCovers(c *curated.Compromise, it model.Item) bool {
	kind := it.Kind
	if kind == model.KindGlobalPackage {
		kind = model.KindPackage
	}
	if c.ItemKind != kind {
		return false
	}
	name, ver := it.Name, it.Version
	switch kind {
	case model.KindContainerImage:
		name, ver = imageRef(it)
	case model.KindPackage:
		if c.Ecosystem != it.Ecosystem || store.NormalizePackage(c.Ecosystem, c.Package) != store.NormalizePackage(it.Ecosystem, it.Name) {
			return false
		}
		af := model.Affected{Ecosystem: c.Ecosystem, Package: c.Package, Versions: c.Versions, Ranges: c.Ranges}
		res, err := version.Evaluate(af, ver)
		return err == nil && res.Affected
	}
	if !strings.EqualFold(name, c.Package) {
		return false
	}
	for _, v := range c.Versions {
		if strings.TrimPrefix(v, "v") == strings.TrimPrefix(ver, "v") {
			return true
		}
	}
	return false
}

// matchCompromisedArtifact checks binaries, container images and Homebrew
// formulae against curated compromise entries (these have no OSV ecosystem).
func (m *matcher) matchCompromisedArtifact(it model.Item) {
	c := m.curatedMatch(it)
	if c == nil {
		return
	}
	d := m.draftFor(model.FindingCompromised, it, "")
	d.compromise = c
	d.addHit(hit{adv: curatedAdvisory(c)})
}

// curatedAdvisory presents a curated entry as an advisory so it renders like
// every other advisory reference.
func curatedAdvisory(c *curated.Compromise) model.Advisory {
	pub, _ := time.Parse("2006-01-02", c.Date)
	return model.Advisory{
		ID: c.ID, Aliases: c.Aliases, Source: sourceCurated, Summary: c.Title,
		Published: pub, Refs: c.Refs, Malicious: true, Confidence: model.Confirmed,
	}
}

// imageRef splits a container image reference into a normalized repository
// and tag: "docker.io/library/nginx:1.27" -> ("nginx", "1.27"),
// "ghcr.io/berriai/litellm:v1.107.0" -> ("berriai/litellm", "v1.107.0").
func imageRef(it model.Item) (repo, tag string) {
	repo = it.Name
	if i := strings.Index(repo, "@"); i >= 0 { // digest
		repo = repo[:i]
	}
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo, tag = repo[:i], repo[i+1:]
	}
	for _, prefix := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/", "ghcr.io/"} {
		repo = strings.TrimPrefix(repo, prefix)
	}
	repo = strings.TrimPrefix(repo, "library/")
	if it.Version != "" {
		tag = it.Version
	}
	return repo, tag
}

// attachIoCs adds indicator-of-compromise observations to the compromised
// finding for the same incident and environment. An IoC whose package is
// already gone (cook.pth left behind after uninstalling litellm) still gets
// its own compromised finding: the malware may have run.
func (m *matcher) attachIoCs() {
	for i := range m.in.Inv.Observations {
		obs := m.in.Inv.Observations[i]
		if obs.Kind != model.ObsIoC {
			continue
		}
		if d := m.compromisedDraftFor(obs); d != nil {
			d.iocs = append(d.iocs, obs.Evidence...)
			continue
		}
		m.orphanIoC(obs)
	}
}

// compromisedDraftFor finds the compromised finding an IoC belongs to: same
// incident code, and either a shared item or a path inside one of its projects.
func (m *matcher) compromisedDraftFor(obs model.Observation) *draft {
	for _, d := range m.sortedDrafts() {
		if d.compromise == nil || d.compromise.ID != obs.Code {
			continue
		}
		for _, it := range d.items {
			if contains(obs.Items, it.ID) || m.evidenceInProjects(obs.Evidence, it.Projects) {
				return d
			}
		}
	}
	return nil
}

// orphanIoC creates a compromised finding from IoCs alone.
func (m *matcher) orphanIoC(obs model.Observation) {
	if m.in.Curated == nil {
		return
	}
	c := m.in.Curated.CompromiseByID(obs.Code)
	if c == nil || onlyNeedsPackage(c, obs.Evidence) {
		// Unknown code, or only files like sitecustomize.py that are normal
		// unless the compromised package is installed next to them.
		return
	}
	env := ""
	if len(obs.Evidence) > 0 {
		env = filepath.Dir(obs.Evidence[0].Path)
	}
	key := "ioc|" + c.ID + "|" + env
	full := string(model.FindingCompromised) + "|" + key
	d, ok := m.drafts[full]
	if !ok {
		d = &draft{idKind: model.FindingCompromised, key: key, compromise: c}
		d.addHit(hit{adv: curatedAdvisory(c)})
		m.drafts[full] = d
	}
	d.iocs = append(d.iocs, obs.Evidence...)
	for _, id := range obs.Items {
		if it := m.in.Inv.ItemByID(id); it != nil {
			d.addItem(*it)
		}
	}
}

// onlyNeedsPackage reports whether every piece of evidence matches an IoC
// that only counts when the compromised package is present.
func onlyNeedsPackage(c *curated.Compromise, ev []model.Evidence) bool {
	if len(ev) == 0 {
		return false
	}
	for _, e := range ev {
		conditional := false
		for _, ioc := range c.IoCs {
			if ioc.RequiresPackage != "" && filepath.Base(e.Path) == ioc.Path {
				conditional = true
			}
		}
		if !conditional {
			return false
		}
	}
	return true
}

// evidenceInProjects reports whether any evidence path is inside one of the projects.
func (m *matcher) evidenceInProjects(ev []model.Evidence, projectIDs []string) bool {
	for _, pid := range projectIDs {
		p := m.in.Inv.ProjectByID(pid)
		if p == nil {
			continue
		}
		for _, e := range ev {
			if hasPathPrefix(e.Path, p.Path) {
				return true
			}
		}
	}
	return false
}
