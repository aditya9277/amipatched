package posture

import (
	"strconv"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
)

// Config files read here (.npmrc, .yarnrc.yml, bunfig.toml, pnpm rc) can hold
// registry tokens. Every reader below scans line by line and returns only the
// value of the one key it was asked for. Nothing else from these files is
// stored, logged or copied into an observation.

// maxConfigBytes caps config file reads. Real ones are a few hundred bytes.
const maxConfigBytes = 1 << 20

// readLines returns a file's lines, or ok=false if it can't be read (missing,
// denied, too large). Unreadable config is treated as absent.
func readLines(env invenv.Env, path string) (lines []string, ok bool) {
	b, err := fsafe.ReadFile(env.Home, path, maxConfigBytes)
	if err != nil {
		return nil, false
	}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	return strings.Split(text, "\n"), true
}

// iniValue returns the last value set for any of keys in an npm-style ini
// file ("key=value"). npm and pnpm let later lines override earlier ones.
func iniValue(lines []string, keys ...string) (value string, found bool) {
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !matchesKey(strings.TrimSpace(k), keys) {
			continue
		}
		value, found = unquote(v), true
	}
	return value, found
}

// yamlTopValue returns the value of a top-level "key: value" line in a YAML
// file. Indented lines belong to nested maps and are ignored.
func yamlTopValue(lines []string, key string) (value string, found bool) {
	for _, line := range lines {
		if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		value, found = unquote(stripComment(v)), true
	}
	return value, found
}

// tomlValue returns the value of key inside [section] of a TOML file, also
// accepting the dotted form "section.key = value" at the top level. An empty
// section means top-level keys only.
func tomlValue(lines []string, section, key string) (value string, found bool) {
	current := ""
	dotted := key
	if section != "" {
		dotted = section + "." + key
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.HasPrefix(line, "[") {
			current = strings.Trim(strings.TrimSpace(stripComment(line)), "[] ")
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.Trim(strings.TrimSpace(k), `"`)
		if (current == section && k == key) || (current == "" && k == dotted) {
			value, found = unquote(stripComment(v)), true
		}
	}
	return value, found
}

func matchesKey(k string, keys []string) bool {
	for _, want := range keys {
		if k == want {
			return true
		}
	}
	return false
}

// stripComment removes a trailing " # comment" (not inside quotes, which is
// good enough for the numeric and duration values we read).
func stripComment(v string) string {
	if i := strings.Index(v, " #"); i >= 0 {
		return v[:i]
	}
	return v
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	v = strings.Trim(v, `"'`)
	return strings.TrimSpace(v)
}

// isPositiveSetting reports whether a cooldown value turns the gate on.
// Plain numbers must be > 0; durations like "1d", "3 days" or "P7D" count
// as on unless their number is zero.
func isPositiveSetting(v string) bool {
	v = strings.TrimSpace(strings.ToUpper(v))
	if strings.HasPrefix(v, "-") {
		return false // negative values are invalid; don't treat them as protection
	}
	v = strings.TrimPrefix(v, "P")
	digits := v
	for i, r := range v {
		if r < '0' || r > '9' {
			digits = v[:i]
			break
		}
	}
	if digits == "" {
		// A date or other non-numeric value (e.g. an exclude-newer timestamp)
		// still means the user configured a gate on purpose.
		return v != "" && v != "FALSE" && v != "NULL"
	}
	n, err := strconv.Atoi(digits)
	return err == nil && n > 0
}
