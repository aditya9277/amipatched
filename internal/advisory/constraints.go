package advisory

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
)

// rubysec and RustSec describe *safe* versions with requirement strings:
//
//	patched_versions: ["~> 3.3.10", ">= 3.4.7"]   (rubysec, RubyGems syntax)
//	patched = [">= 1.58.1"]                        (RustSec, Cargo syntax)
//
// OSV-style ranges describe *affected* versions. vulnerableEvents converts
// one into the other: every version not accepted by any safe requirement is
// vulnerable.

// interval is a half-open version interval [lo, hi). lo "" means "from the
// beginning"; hi "" means "no upper bound".
type interval struct{ lo, hi string }

// parseRequirement parses one requirement, which may AND several parts:
// ">= 2.6.0, < 2.6.5". Supported operators: = == != (rejected) > >= < <=
// ~> (RubyGems pessimistic), ^ and ~ (Cargo), * (anything), and a bare
// version (exact).
//
// Approximation: OSV events can't say "greater than X", so "> X" becomes
// ">= X with its last number +1" and "<= X" becomes "< X with its last
// number +1". That is exact for integer patch numbering, which is what
// Ruby and Rust use.
func parseRequirement(req string) (interval, error) {
	var iv interval
	for _, part := range strings.Split(req, ",") {
		part = strings.TrimSpace(part)
		if part == "" || part == "*" {
			continue
		}
		op, ver := splitOperator(part)
		if ver == "" {
			return iv, fmt.Errorf("empty version in %q", req)
		}
		var lo, hi string
		var err error
		switch op {
		case ">=":
			lo = ver
		case ">":
			lo, err = bumpLast(ver)
		case "<":
			hi = ver
		case "<=":
			hi, err = bumpLast(ver)
		case "=", "==", "":
			lo = ver
			hi, err = bumpLast(ver)
		case "~>":
			lo = ver
			hi, err = pessimisticUpper(ver)
		case "^":
			lo = ver
			hi, err = caretUpper(ver)
		case "~":
			lo = ver
			hi, err = tildeUpper(ver)
		default:
			return iv, fmt.Errorf("unsupported operator %q in %q", op, req)
		}
		if err != nil {
			return iv, err
		}
		iv = intersect(iv, interval{lo, hi})
	}
	return iv, nil
}

// splitOperator splits ">= 1.2.3" into (">=", "1.2.3").
func splitOperator(s string) (op, ver string) {
	for _, candidate := range []string{"~>", ">=", "<=", "==", "!=", ">", "<", "=", "^", "~"} {
		if strings.HasPrefix(s, candidate) {
			return candidate, strings.TrimSpace(s[len(candidate):])
		}
	}
	return "", s
}

// intersect narrows a to also satisfy b.
func intersect(a, b interval) interval {
	if b.lo != "" && (a.lo == "" || lessVersion("semver", a.lo, b.lo)) {
		a.lo = b.lo
	}
	if b.hi != "" && (a.hi == "" || lessVersion("semver", b.hi, a.hi)) {
		a.hi = b.hi
	}
	return a
}

// numericParts splits "3.3.10" into [3 3 10]; non-numeric parts fail.
func numericParts(v string) ([]int, error) {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("not a plain numeric version: %q", v)
		}
		out = append(out, n)
	}
	return out, nil
}

func joinParts(p []int) string {
	s := make([]string, len(p))
	for i, n := range p {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ".")
}

// bumpLast increments the last component: 1.2.3 -> 1.2.4.
func bumpLast(v string) (string, error) {
	p, err := numericParts(v)
	if err != nil {
		return "", err
	}
	p[len(p)-1]++
	return joinParts(p), nil
}

// pessimisticUpper is RubyGems "~>": ~> 3.3.10 -> < 3.4, ~> 3.3 -> < 4, ~> 3 -> < 4.
func pessimisticUpper(v string) (string, error) {
	p, err := numericParts(v)
	if err != nil {
		return "", err
	}
	if len(p) > 1 {
		p = p[:len(p)-1]
	}
	p[len(p)-1]++
	return joinParts(p), nil
}

// caretUpper is Cargo "^": ^1.2.3 -> < 2.0.0, ^0.2.3 -> < 0.3.0, ^0.0.3 -> < 0.0.4.
// (Runtime pins use npm/Composer rules instead: see inventory.caretUpper.)
func caretUpper(v string) (string, error) {
	p, err := numericParts(v)
	if err != nil {
		return "", err
	}
	for i, n := range p {
		if n != 0 || i == len(p)-1 {
			up := append([]int(nil), p[:i+1]...)
			up[i]++
			for len(up) < len(p) {
				up = append(up, 0)
			}
			return joinParts(up), nil
		}
	}
	return "", fmt.Errorf("bad caret version %q", v)
}

// tildeUpper is Cargo "~": ~1.2.3 -> < 1.3.0, ~1.2 -> < 1.3, ~1 -> < 2.
func tildeUpper(v string) (string, error) {
	p, err := numericParts(v)
	if err != nil {
		return "", err
	}
	if len(p) == 1 {
		return strconv.Itoa(p[0] + 1), nil
	}
	return joinParts([]int{p[0], p[1] + 1}), nil
}

// vulnerableEvents returns OSV events covering every version not accepted
// by any of the safe requirements. With no safe requirements at all,
// everything is vulnerable and no fix is known.
func vulnerableEvents(safe []string) ([]model.Event, error) {
	var ivs []interval
	for _, s := range safe {
		iv, err := parseRequirement(s)
		if err != nil {
			return nil, err
		}
		if iv.lo != "" && iv.hi != "" && !lessVersion("semver", iv.lo, iv.hi) {
			continue // empty interval
		}
		ivs = append(ivs, iv)
	}
	sort.SliceStable(ivs, func(i, j int) bool {
		if ivs[i].lo == "" || ivs[j].lo == "" {
			return ivs[i].lo == "" && ivs[j].lo != ""
		}
		return lessVersion("semver", ivs[i].lo, ivs[j].lo)
	})

	var events []model.Event
	cur := "0" // start of the current vulnerable stretch
	for _, iv := range ivs {
		lo := iv.lo
		if lo == "" {
			lo = "0"
		}
		if lessVersion("semver", cur, lo) {
			events = append(events, model.Event{Introduced: cur}, model.Event{Fixed: lo})
		}
		if iv.hi == "" {
			return events, nil // safe from here on
		}
		if lessVersion("semver", cur, iv.hi) {
			cur = iv.hi
		}
	}
	return append(events, model.Event{Introduced: cur}), nil
}
