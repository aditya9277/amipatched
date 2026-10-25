package match

import (
	"errors"
	"strings"

	"github.com/google/osv-scalibr/semantic"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/store"
	"github.com/amipatched/amipatched/internal/version"
)

// target says which Affected entries of an advisory apply to an item and
// which version to evaluate them against.
type target struct {
	ecosystem string // Affected.Ecosystem must equal this exactly
	pkg       string // Affected.Package must equal this after normalization
	version   string // installed version
	scheme    string // runtime version scheme (RuntimeEcosystem only)
}

// evaluate returns the hits among advs for one target. Advisories that are
// withdrawn, or whose only applicable ranges are GIT commit ranges (which need
// repository data we don't have), produce no hit.
func (m *matcher) evaluate(advs []model.Advisory, t target) []hit {
	var out []hit
	for _, a := range advs {
		if a.Withdrawn != nil {
			continue
		}
		if h, ok := m.evaluateOne(a, t); ok {
			out = append(out, h)
		}
	}
	return out
}

// evaluateOne checks every Affected entry of a for t and merges the results.
func (m *matcher) evaluateOne(a model.Advisory, t target) (hit, bool) {
	want := store.NormalizePackage(t.ecosystem, t.pkg)
	h := hit{adv: a}
	affected := false
	for _, af := range a.Affected {
		if af.Ecosystem != t.ecosystem || store.NormalizePackage(af.Ecosystem, af.Package) != want {
			continue
		}
		res, ok := m.evaluateAffected(af, t)
		if !ok || !res.Affected {
			continue
		}
		affected = true
		h.fixed = append(h.fixed, res.Fixed...)
	}
	if !affected {
		return hit{}, false
	}
	h.fixed = sortedUnique(t, h.fixed)
	return h, true
}

// evaluateAffected runs version.Evaluate, handling the cases it can't.
func (m *matcher) evaluateAffected(af model.Affected, t target) (version.Result, bool) {
	v := t.version
	if af.Ecosystem == model.RuntimeEcosystem && af.Scheme == "" {
		af.Scheme = t.scheme
	}
	if af.Ecosystem == "Go" {
		v = strings.TrimPrefix(v, "go") // the Go ecosystem writes "1.26.4", toolchains "go1.26.4"
	}
	res, err := version.Evaluate(af, v)
	if errors.Is(err, semantic.ErrUnsupportedEcosystem) {
		// Some OSV ecosystems (e.g. VSCode) have no ordering in the version
		// library; extension versions are semver-like, so compare them leniently.
		af.Ecosystem, af.Scheme = model.RuntimeEcosystem, "semver"
		res, err = version.Evaluate(af, v)
	}
	switch {
	case errors.Is(err, version.ErrGitRange):
		return res, false // commit ranges can't be checked offline: skip, don't guess
	case err != nil:
		m.unevaluable++
		return res, false
	}
	return res, true
}

// compare orders two versions of a target, falling back to string order when
// a version can't be parsed (only used for picking display values).
func compare(t target, a, b string) int {
	eco, scheme := t.ecosystem, t.scheme
	c, err := version.Compare(eco, scheme, a, b)
	if errors.Is(err, semantic.ErrUnsupportedEcosystem) {
		c, err = version.Compare(model.RuntimeEcosystem, "semver", a, b)
	}
	if err != nil {
		return strings.Compare(a, b)
	}
	return c
}

// sortedUnique sorts versions ascending and drops duplicates.
func sortedUnique(t target, vs []string) []string {
	var out []string
	for _, v := range vs {
		dup := false
		for _, have := range out {
			if have == v {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, v)
		}
	}
	for i := 1; i < len(out); i++ { // insertion sort: lists are tiny
		for j := i; j > 0 && compare(t, out[j-1], out[j]) > 0; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// schemeFor returns the version scheme of a runtime.
func schemeFor(runtime string) string {
	switch runtime {
	case model.RuntimePython:
		return "pep440"
	case model.RuntimeJava:
		return "java"
	}
	return "semver"
}

// targetFor builds the evaluation target for an item.
func targetFor(it model.Item) target {
	if it.Kind == model.KindRuntime {
		return target{ecosystem: model.RuntimeEcosystem, pkg: it.Name, version: it.Version, scheme: schemeFor(it.Name)}
	}
	return target{ecosystem: it.Ecosystem, pkg: it.Name, version: it.Version}
}
