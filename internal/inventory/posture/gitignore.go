package posture

import (
	"path"
	"strings"
)

// ignoreRule is one line of a .gitignore file. This is a small subset of
// git's rules (https://git-scm.com/docs/gitignore), enough to answer "would
// git ignore this file at the top of the repository?".
type ignoreRule struct {
	Pattern string
	Negate  bool // "!pattern" re-includes a file
	DirOnly bool // "pattern/" only matches directories
}

// parseIgnore turns .gitignore lines into rules, in order.
func parseIgnore(lines []string) []ignoreRule {
	var rules []ignoreRule
	for _, line := range lines {
		line = strings.TrimRight(line, " \t")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var r ignoreRule
		if strings.HasPrefix(line, "!") {
			r.Negate = true
			line = line[1:]
		}
		line = strings.TrimPrefix(line, `\`) // "\#file" and "\!file" are literal
		if strings.HasSuffix(line, "/") {
			r.DirOnly = true
			line = strings.TrimSuffix(line, "/")
		}
		line = strings.TrimPrefix(line, "**/")
		line = strings.TrimPrefix(line, "/")
		if line == "" {
			continue
		}
		r.Pattern = line
		rules = append(rules, r)
	}
	return rules
}

// isIgnored reports whether a regular file at the top of the repository is
// ignored. Later rules override earlier ones, as in git.
func isIgnored(rules []ignoreRule, name string) bool {
	ignored := false
	for _, r := range rules {
		if r.DirOnly {
			continue // we only ask about files
		}
		if ok, err := path.Match(r.Pattern, name); err == nil && ok {
			ignored = !r.Negate
		}
	}
	return ignored
}
