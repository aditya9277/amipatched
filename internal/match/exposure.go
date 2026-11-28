package match

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/textsafe"
)

// projectRefs returns the projects linked to a draft (through its items or
// its observation), sorted by name.
func (m *matcher) projectRefs(d *draft) []model.ProjectRef {
	seen := map[string]bool{}
	var out []model.ProjectRef
	add := func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		p := m.in.Inv.ProjectByID(id)
		if p == nil {
			return
		}
		out = append(out, model.ProjectRef{
			ID:       p.ID,
			Name:     textsafe.Clean(p.Name, 80),
			Path:     textsafe.Clean(p.Path, 500),
			Deployed: len(p.Deploy) > 0,
			Deploy:   cleanEvidence(p.Deploy),
			Active:   m.projectActive(p),
		})
	}
	for _, it := range d.items {
		for _, id := range it.Projects {
			add(id)
		}
	}
	if d.obs != nil {
		for _, id := range d.obs.Projects {
			add(id)
		}
	}
	for _, e := range d.iocs { // IoC findings: the project the infected env lives in
		for _, p := range m.in.Inv.Projects {
			if hasPathPrefix(e.Path, p.Path) {
				add(p.ID)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// projectActive reports whether a project was touched within DormantDays.
// Unknown activity counts as active: we'd rather show a finding than hide it
// on a guess.
func (m *matcher) projectActive(p *model.Project) bool {
	if p.LastActivity.IsZero() {
		return true
	}
	return m.in.Now.Sub(p.LastActivity) <= time.Duration(m.in.DormantDays)*24*time.Hour
}

// machineWideKinds are installed for the whole user account, so they count
// as in use even without a project pointing at them.
var machineWideKinds = map[model.ItemKind]bool{
	model.KindGlobalPackage: true, model.KindBrewFormula: true, model.KindBrewCask: true,
	model.KindExtension: true, model.KindOSPackage: true, model.KindBinary: true,
	model.KindOS: true, model.KindCABundle: true, model.KindContainerImage: true,
}

// exposure decides internet-facing / in-use / dormant, returning evidence for
// the listening-socket case (deploy evidence is already on the projects).
func (m *matcher) exposure(d *draft, projects []model.ProjectRef) (model.Exposure, []model.Evidence) {
	for _, p := range projects {
		if p.Deployed {
			return model.ExposureInternet, nil
		}
	}
	for _, it := range d.items {
		if it.Kind != model.KindRuntime || !it.OnPath {
			continue
		}
		if port := m.publicListener(it.Name); port != nil {
			return model.ExposureInternet, []model.Evidence{{
				Note: fmt.Sprintf("listening on a public port: %s:%d (%s)", textsafe.Clean(port.Address, 60), port.Port, textsafe.Clean(port.Process, 60)),
			}}
		}
	}
	if d.obs != nil && len(d.items) == 0 && len(projects) == 0 {
		return model.ExposureInUse, nil // machine-wide setting
	}
	if d.compromise != nil && len(d.items) == 0 {
		return model.ExposureInUse, nil // malware files on disk: always relevant
	}
	for _, p := range projects {
		if p.Active {
			return model.ExposureInUse, nil
		}
	}
	for _, it := range d.items {
		if machineWideKinds[it.Kind] || (it.Kind == model.KindRuntime && it.OnPath) {
			return model.ExposureInUse, nil
		}
	}
	return model.ExposureDormant, nil
}

// publicListener finds a socket on a non-loopback address whose process looks
// like this runtime ("php-fpm" for php, "python3.12" for python).
func (m *matcher) publicListener(runtime string) *model.ListeningPort {
	for i := range m.in.Inv.Listening {
		l := &m.in.Inv.Listening[i]
		if !l.Public {
			continue
		}
		proc := strings.ToLower(filepath.Base(l.Process))
		if runtime == model.RuntimeGo {
			// Go programs don't run as "go"; only an exact match is meaningful.
			if proc == "go" {
				return l
			}
			continue
		}
		if strings.HasPrefix(proc, runtime) {
			return l
		}
	}
	return nil
}

// cleanEvidence sanitizes evidence from the inventory (paths can contain
// anything a file name can).
func cleanEvidence(in []model.Evidence) []model.Evidence {
	var out []model.Evidence
	for _, e := range in {
		out = append(out, model.Evidence{Path: textsafe.Clean(e.Path, 500), Note: textsafe.Clean(e.Note, 200)})
	}
	return out
}

// hasPathPrefix reports whether path is dir or inside it.
func hasPathPrefix(path, dir string) bool {
	if dir == "" {
		return false
	}
	dir = strings.TrimRight(dir, `/\`)
	return path == dir || strings.HasPrefix(path, dir+"/") || strings.HasPrefix(path, dir+`\`)
}

// contains reports whether list has s.
func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
