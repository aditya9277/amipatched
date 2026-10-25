// Package version compares versions and evaluates OSV affected ranges.
//
// Package ecosystems use OSV-SCALIBR's semantic package, which implements each
// ecosystem's ordering (including Debian/Ubuntu epochs and backport suffixes).
// Runtimes use a scheme: "semver" (lenient numeric), "pep440" or "java".
package version

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/semantic"

	"github.com/amipatched/amipatched/internal/model"
)

// Normalize cleans a version string for a runtime scheme: strips "v"/"go"
// prefixes, converts Java "8u451" to "8.0.451", and Go "-0" pre-release
// markers stay as-is (valid semver pre-releases).
func Normalize(scheme, v string) string {
	v = strings.TrimSpace(v)
	switch scheme {
	case "java":
		return normalizeJava(v)
	case "pep440":
		return strings.TrimPrefix(v, "v")
	default:
		v = strings.TrimPrefix(v, "go")
		v = strings.TrimPrefix(v, "v")
		return v
	}
}

var javaOld = regexp.MustCompile(`^1\.(\d+)\.0(?:_(\d+))?`)
var javaU = regexp.MustCompile(`^(\d+)u(\d+)`)

func normalizeJava(v string) string {
	v = strings.TrimPrefix(v, "jdk-")
	v = strings.TrimPrefix(v, "jdk")
	if m := javaOld.FindStringSubmatch(v); m != nil { // 1.8.0_451
		u := m[2]
		if u == "" {
			u = "0"
		}
		return m[1] + ".0." + u
	}
	if m := javaU.FindStringSubmatch(v); m != nil { // 8u451
		return m[1] + ".0." + m[2]
	}
	if i := strings.IndexAny(v, "+-"); i > 0 { // 21.0.7+6 -> 21.0.7
		v = v[:i]
	}
	return v
}

// ecosystemFor maps a runtime scheme to a semantic ecosystem.
func ecosystemFor(ecosystem, scheme string) string {
	if ecosystem != model.RuntimeEcosystem {
		return ecosystem
	}
	switch scheme {
	case "pep440":
		return "PyPI"
	default:
		return "npm" // semver ordering
	}
}

// Compare returns -1, 0 or +1 comparing a and b in the given ecosystem.
func Compare(ecosystem, scheme, a, b string) (int, error) {
	eco := ecosystemFor(ecosystem, scheme)
	if ecosystem == model.RuntimeEcosystem {
		a, b = Normalize(scheme, a), Normalize(scheme, b)
		a, b = padSemver(a), padSemver(b)
	}
	va, err := semantic.Parse(a, eco)
	if err != nil {
		return 0, fmt.Errorf("parse %q (%s): %w", a, eco, err)
	}
	return va.CompareStr(b)
}

// padSemver turns "8.3" into "8.3.0" so lenient runtime versions compare correctly.
func padSemver(v string) string {
	core, rest := v, ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		core, rest = v[:i], v[i:]
	}
	parts := strings.Split(core, ".")
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	return strings.Join(parts, ".") + rest
}

// ErrGitRange is returned for GIT ranges, which need commit data we don't have.
var ErrGitRange = errors.New("GIT ranges cannot be evaluated locally")

// Result of evaluating one Affected entry against a version.
type Result struct {
	Affected bool
	// Fixed lists fixed versions greater than the evaluated version, sorted ascending.
	Fixed []string
	// LastAffectedOnly is set when the range has no fixed event (no fix known).
	NoFixKnown bool
}

// Evaluate checks whether v is affected by af. Version lists are checked first,
// then ranges per the OSV specification's evaluation algorithm.
func Evaluate(af model.Affected, v string) (Result, error) {
	eco := af.Ecosystem
	var res Result
	nv := v
	if eco == model.RuntimeEcosystem {
		nv = Normalize(af.Scheme, v)
	}
	for _, listed := range af.Versions {
		lv := listed
		if eco == model.RuntimeEcosystem {
			lv = Normalize(af.Scheme, listed)
		}
		if c, err := Compare(eco, af.Scheme, nv, lv); err == nil && c == 0 {
			res.Affected = true
		} else if err == nil && lv == nv {
			res.Affected = true
		}
	}
	hadFixed := false
	var evalErr error
	for _, r := range af.Ranges {
		if r.Type == model.RangeGit {
			evalErr = ErrGitRange
			continue
		}
		affected, fixed, anyFixed, err := evalRange(eco, af.Scheme, r.Events, nv)
		if err != nil {
			evalErr = err
			continue
		}
		if anyFixed {
			hadFixed = true
		}
		if affected {
			res.Affected = true
			res.Fixed = append(res.Fixed, fixed...)
		}
	}
	if res.Affected {
		sortVersions(eco, af.Scheme, res.Fixed)
		res.Fixed = dedupe(res.Fixed)
		res.NoFixKnown = len(res.Fixed) == 0 && !hadFixed
		return res, nil
	}
	if evalErr != nil && len(af.Versions) == 0 {
		return res, evalErr
	}
	return res, nil
}

// evalRange implements the OSV algorithm: sort events, then walk them,
// toggling affected on introduced/fixed/last_affected.
func evalRange(eco, scheme string, events []model.Event, v string) (affected bool, fixed []string, anyFixed bool, err error) {
	type ev struct {
		kind string
		ver  string
	}
	evs := make([]ev, 0, len(events))
	for _, e := range events {
		switch {
		case e.Introduced != "":
			evs = append(evs, ev{"i", e.Introduced})
		case e.Fixed != "":
			evs = append(evs, ev{"f", e.Fixed})
			anyFixed = true
		case e.LastAffected != "":
			evs = append(evs, ev{"l", e.LastAffected})
		case e.Limit != "":
			evs = append(evs, ev{"x", e.Limit})
		}
	}
	var sortErr error
	sort.SliceStable(evs, func(i, j int) bool {
		if evs[i].ver == "0" {
			return evs[j].ver != "0"
		}
		if evs[j].ver == "0" {
			return false
		}
		c, err := Compare(eco, scheme, evs[i].ver, evs[j].ver)
		if err != nil {
			sortErr = err
			return false
		}
		return c < 0
	})
	if sortErr != nil {
		return false, nil, anyFixed, sortErr
	}
	for i, e := range evs {
		var c int
		if e.ver == "0" {
			c = 1 // any version >= "0"
		} else {
			c, err = Compare(eco, scheme, v, e.ver)
			if err != nil {
				return false, nil, anyFixed, err
			}
		}
		switch e.kind {
		case "i":
			if c >= 0 {
				affected = true
				// The next fixed event after this introduced one is the fix for this line.
				for _, n := range evs[i+1:] {
					if n.kind == "i" {
						break
					}
					if n.kind == "f" {
						fixed = []string{n.ver}
						break
					}
				}
			}
		case "f":
			if c >= 0 {
				affected = false
				fixed = nil
			}
		case "l":
			if c > 0 {
				affected = false
				fixed = nil
			}
		case "x":
			if c >= 0 {
				affected = false
				fixed = nil
			}
		}
	}
	if !affected {
		fixed = nil
	}
	return affected, fixed, anyFixed, nil
}

func sortVersions(eco, scheme string, vs []string) {
	sort.SliceStable(vs, func(i, j int) bool {
		c, err := Compare(eco, scheme, vs[i], vs[j])
		return err == nil && c < 0
	})
}

func dedupe(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Line returns the release line of a version for a runtime: "20" for node,
// "8.3" for php/python/ruby/go/dotnet, "21" for java.
func Line(runtime, v string) string {
	scheme := "semver"
	if runtime == model.RuntimePython {
		scheme = "pep440"
	}
	if runtime == model.RuntimeJava {
		scheme = "java"
	}
	n := Normalize(scheme, v)
	if i := strings.IndexAny(n, "-+abrc"); i > 0 && runtime == model.RuntimePython {
		n = n[:i]
	}
	parts := strings.Split(n, ".")
	switch runtime {
	case model.RuntimeNode, model.RuntimeJava, model.RuntimeDeno, model.RuntimeBun:
		return parts[0]
	default:
		if len(parts) >= 2 {
			return parts[0] + "." + parts[1]
		}
		return parts[0]
	}
}

// Bump classifies the change from a to b: "patch", "minor" or "major" by
// semver-style components (lenient).
func Bump(a, b string) string {
	pa := strings.Split(padSemver(Normalize("semver", a)), ".")
	pb := strings.Split(padSemver(Normalize("semver", b)), ".")
	if pa[0] != pb[0] {
		return "major"
	}
	if len(pa) > 1 && len(pb) > 1 && pa[1] != pb[1] {
		if pa[0] == "0" { // 0.x minor bumps are breaking by semver convention
			return "major"
		}
		return "minor"
	}
	return "patch"
}
