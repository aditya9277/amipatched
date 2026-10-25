package match

import (
	"github.com/amipatched/amipatched/internal/curated"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/store"
	"github.com/amipatched/amipatched/internal/version"
)

// matchTrustFloors checks components that ship their own trusted CA list or
// certificate denylist (Go toolchains, Node.js, certifi, uv) against curated
// "first fixed version" floors. When the same install already has a
// vulnerable or end-of-life finding, the trust problem is folded into it:
// one finding per install, with the trust explanation included.
func (m *matcher) matchTrustFloors(items []model.Item) {
	if m.in.Curated == nil {
		return
	}
	for _, fl := range m.in.Curated.Trust.Floors {
		for _, it := range items {
			v, t, ok := trustSubject(fl, it)
			if !ok {
				continue
			}
			minimum, below := belowFloor(fl, v, t)
			if !below {
				continue
			}
			th := trustHit{floor: fl, minimum: minimum}
			d := m.existingDraft(it, model.FindingVulnerable, model.FindingEOL)
			if d == nil {
				d = m.draftFor(model.FindingTrust, it, fl.Code)
			}
			d.addTrust(th)
		}
	}
}

// trustSubject returns the version of an item that a trust floor applies to,
// and how to compare it.
func trustSubject(fl curated.TrustFloor, it model.Item) (string, target, bool) {
	switch fl.Component {
	case "go-toolchain":
		if it.Kind == model.KindRuntime && it.Name == model.RuntimeGo {
			return it.Version, targetFor(it), true
		}
		if tc := it.Meta["go_toolchain"]; it.Kind == model.KindBinary && tc != "" {
			return tc, target{ecosystem: model.RuntimeEcosystem, pkg: model.RuntimeGo, scheme: "semver"}, true
		}
	case "node":
		if it.Kind == model.KindRuntime && it.Name == model.RuntimeNode {
			return it.Version, targetFor(it), true
		}
	default:
		// Packaged components such as certifi and uv (PyPI), also uv from Homebrew.
		isPkg := (it.Kind == model.KindPackage || it.Kind == model.KindGlobalPackage) && it.Ecosystem == fl.Ecosystem &&
			store.NormalizePackage(fl.Ecosystem, it.Name) == store.NormalizePackage(fl.Ecosystem, fl.Package)
		if isPkg {
			return it.Version, targetFor(it), true
		}
		if it.Kind == model.KindBrewFormula && it.Name == fl.Package {
			return it.Version, target{ecosystem: model.RuntimeEcosystem, pkg: it.Name, scheme: "semver"}, true
		}
	}
	return "", target{}, false
}

// belowFloor compares a version with the floor for its release line. A line
// that isn't listed and is older than every floor is an unsupported line that
// never received the fix, so it counts as below (minimum: the newest floor).
func belowFloor(fl curated.TrustFloor, v string, t target) (minimum string, below bool) {
	if v == "" {
		return "", false
	}
	line := version.Line(t.pkg, v)
	if f, ok := fl.Floors[line]; ok {
		return f, compare(t, v, f) < 0
	}
	if f, ok := fl.Floors["*"]; ok {
		return f, compare(t, v, f) < 0
	}
	newest := ""
	for _, f := range fl.Floors {
		if compare(t, v, f) >= 0 {
			return "", false // a newer line than some fixed line: not covered by this floor
		}
		if newest == "" || compare(t, f, newest) > 0 {
			newest = f
		}
	}
	return newest, newest != ""
}

// addObservations turns posture and trust observations from the inventory
// into findings. Their titles and details were written by amipatched's own
// inventory code; they are still sanitized because they embed file names.
func (m *matcher) addObservations() {
	for i := range m.in.Inv.Observations {
		obs := m.in.Inv.Observations[i]
		var kind model.FindingKind
		switch obs.Kind {
		case model.ObsPosture:
			kind = model.FindingPosture
		case model.ObsTrust:
			kind = model.FindingTrust
		default:
			continue
		}
		key := "obs|" + obs.Code + "|" + obs.Subject
		full := string(kind) + "|" + key
		d, ok := m.drafts[full]
		if !ok {
			d = &draft{idKind: kind, key: key, obs: &obs}
			m.drafts[full] = d
		}
		for _, id := range obs.Items {
			if it := m.in.Inv.ItemByID(id); it != nil {
				d.addItem(*it)
			}
		}
	}
}
