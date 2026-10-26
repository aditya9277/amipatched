package inventory

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/version"
)

// This file decides whether an installed runtime version satisfies a pin
// such as "20", ">=18 <21", "^8.1 || ^8.2", "~=3.10" or "3.12.*". It covers
// the constraint styles found in .nvmrc, engines, composer.json,
// requires-python, .tool-versions and go.mod. Anything else is reported as
// unresolvable rather than guessed.

// scheme returns the version scheme package version uses for a runtime.
func scheme(runtime string) string {
	switch runtime {
	case model.RuntimePython:
		return "pep440"
	case model.RuntimeJava:
		return "java"
	}
	return "semver"
}

var (
	// javaVendor strips distribution prefixes: "temurin-21.0.2+13", "openjdk-21".
	javaVendor = regexp.MustCompile(`^(?:[a-z][a-z0-9.]*-)+`)
	// opSpace joins an operator with its version: ">= 18" -> ">=18".
	opSpace = regexp.MustCompile(`(>=|<=|~=|===|==|!=|>|<|=|\^|~)\s+`)
	// hyphenRange is npm's "1.2 - 2.3".
	hyphenRange = regexp.MustCompile(`(\S+)\s+-\s+(\S+)`)
	clause      = regexp.MustCompile(`^(>=|<=|~=|===|==|!=|>|<|=|\^|~)?v?([0-9][0-9A-Za-z.+_*-]*|\*|x|X)$`)
)

// normalizeConstraint removes runtime-specific decoration from a pin.
func normalizeConstraint(runtime, c string) string {
	c = strings.Trim(strings.TrimSpace(c), `"'`)
	switch runtime {
	case model.RuntimeJava:
		c = javaVendor.ReplaceAllString(strings.ToLower(c), "")
	case model.RuntimeRuby:
		c = strings.TrimPrefix(c, "ruby-")
	case model.RuntimeGo:
		c = strings.ReplaceAll(c, "go1", "1")
	case model.RuntimeRust:
		c, _, _ = strings.Cut(c, "-") // "1.80.0-aarch64-apple-darwin"
	}
	return c
}

// satisfies reports whether v satisfies constraint c. ok is false when the
// constraint can't be understood.
func satisfies(runtime, c, v string) (match, ok bool) {
	c = normalizeConstraint(runtime, c)
	if c == "" {
		return false, false
	}
	c = hyphenRange.ReplaceAllString(c, ">=$1 <=$2")
	c = opSpace.ReplaceAllString(c, "$1")
	for _, alt := range strings.Split(c, "||") {
		all, altOK := true, true
		for _, cl := range strings.FieldsFunc(alt, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			m, cok := clauseMatch(runtime, cl, v)
			if !cok {
				altOK = false
				break
			}
			all = all && m
		}
		if !altOK {
			return false, false
		}
		if all {
			return true, true
		}
	}
	return false, true
}

// clauseMatch evaluates one "<op><version>" clause.
func clauseMatch(runtime, cl, v string) (match, ok bool) {
	m := clause.FindStringSubmatch(cl)
	if m == nil {
		return false, false
	}
	op, bound := m[1], m[2]
	if bound == "*" || bound == "x" || bound == "X" {
		return op == "" || op == "=" || op == "==" || op == ">=", true
	}
	if base, wild := cutWildcard(bound); wild {
		switch op {
		case "", "=", "==":
			return prefixMatch(runtime, base, v), true
		case "!=":
			return !prefixMatch(runtime, base, v), true
		}
		return false, false
	}
	switch op {
	case "", "=", "==", "===":
		return prefixMatch(runtime, bound, v), true
	case "!=":
		return !prefixMatch(runtime, bound, v), true
	case ">=":
		return cmpOK(runtime, v, bound, func(c int) bool { return c >= 0 })
	case ">":
		return cmpOK(runtime, v, bound, func(c int) bool { return c > 0 })
	case "<=":
		return cmpOK(runtime, v, bound, func(c int) bool { return c <= 0 })
	case "<":
		return cmpOK(runtime, v, bound, func(c int) bool { return c < 0 })
	case "^":
		return between(runtime, v, bound, caretUpper(bound))
	case "~":
		return between(runtime, v, bound, tildeUpper(runtime, bound))
	case "~=":
		upper := compatibleUpper(bound)
		if upper == "" {
			return false, false
		}
		return between(runtime, v, bound, upper)
	}
	return false, false
}

// cutWildcard turns "3.12.*" or "20.x" into "3.12" / "20".
func cutWildcard(b string) (string, bool) {
	for _, suf := range []string{".*", ".x", ".X"} {
		if base, ok := strings.CutSuffix(b, suf); ok {
			return base, true
		}
	}
	return b, false
}

func cmpOK(runtime, v, bound string, pred func(int) bool) (bool, bool) {
	c, err := version.Compare(model.RuntimeEcosystem, scheme(runtime), v, bound)
	if err != nil {
		return false, false
	}
	return pred(c), true
}

// between checks lower <= v < upper.
func between(runtime, v, lower, upper string) (bool, bool) {
	lo, ok := cmpOK(runtime, v, lower, func(c int) bool { return c >= 0 })
	if !ok || !lo {
		return false, ok
	}
	return cmpOK(runtime, v, upper, func(c int) bool { return c < 0 })
}

// numericParts splits "8.3.1" into [8 3 1]; ok is false for non-numeric parts.
func numericParts(v string) ([]int, bool) {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func joinParts(parts []int) string {
	s := make([]string, len(parts))
	for i, p := range parts {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ".")
}

// caretUpper implements npm's "^" (https://github.com/npm/node-semver#caret-ranges-123-025-004):
// the first non-zero part may not change, counting only the parts written.
// ^20 -> <21.0.0, ^8.3.1 -> <9.0.0, ^0.2.3 -> <0.3.0, ^0.0.3 -> <0.0.4,
// ^0.0 -> <0.1.0, ^0 -> <1.0.0.
//
// It differs on purpose from package advisory's caretUpper (Cargo/RubyGems
// requirements in advisory data): runtime pins follow npm and Composer rules.
func caretUpper(b string) string {
	p, ok := numericParts(b)
	if !ok {
		return b
	}
	written := len(p)
	for len(p) < 3 {
		p = append(p, 0)
	}
	switch {
	case p[0] > 0 || written == 1:
		return joinParts([]int{p[0] + 1, 0, 0})
	case p[1] > 0 || written == 2:
		return joinParts([]int{0, p[1] + 1, 0})
	}
	return joinParts([]int{0, 0, p[2] + 1})
}

// tildeUpper: npm ~1.2.3 -> 1.3.0, ~1.2 -> 1.3.0, ~1 -> 2.0.0. Composer
// (used for php pins) differs for two parts: ~8.1 means >=8.1 <9.0.
func tildeUpper(runtime, b string) string {
	p, ok := numericParts(b)
	if !ok {
		return b
	}
	if len(p) == 1 || (runtime == model.RuntimePHP && len(p) == 2) {
		return joinParts([]int{p[0] + 1, 0, 0})
	}
	return joinParts([]int{p[0], p[1] + 1, 0})
}

// compatibleUpper implements PEP 440 "~=": ~=3.10 -> 4, ~=3.10.1 -> 3.11.
func compatibleUpper(b string) string {
	p, ok := numericParts(b)
	if !ok || len(p) < 2 {
		return ""
	}
	p = p[:len(p)-1]
	p[len(p)-1]++
	return joinParts(p)
}

// prefixMatch reports whether v starts with the components of bound:
// "20" matches 20.11.1, "3.12" matches 3.12.4, "20.11.1" matches only itself.
func prefixMatch(runtime, bound, v string) bool {
	nv := version.Normalize(scheme(runtime), v)
	if i := strings.IndexAny(nv, "-+"); i >= 0 {
		nv = nv[:i]
	}
	want := strings.Split(version.Normalize(scheme(runtime), bound), ".")
	have := strings.Split(nv, ".")
	if len(have) < len(want) {
		return false
	}
	for i, w := range want {
		wn, err1 := strconv.Atoi(w)
		hn, err2 := strconv.Atoi(have[i])
		if err1 == nil && err2 == nil {
			if wn != hn {
				return false
			}
		} else if w != have[i] {
			return false
		}
	}
	return true
}
