package runtimes

import (
	"bufio"
	"bytes"
	"strings"
)

// This file is a deliberately tiny reader for the few TOML facts we need
// (mise's [tools] table, rustup's settings and channel manifest). It reads
// `key = value` lines inside a `[section]` and understands the value shapes
// those files use: "string", ["array", ...] and { version = "..." }. It is
// not a general TOML parser, and it never needs to be.

// tomlTable returns the raw `key = value` pairs of one section ("" means the
// top level, before any section header). Keys keep their quotes stripped.
func tomlTable(b []byte, section string) map[string]string {
	out := map[string]string{}
	current := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			current = strings.Trim(strings.TrimSpace(strings.Trim(line, "[]")), `"`)
			continue
		}
		if current != section {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.Trim(strings.TrimSpace(k), `"'`)
		out[key] = strings.TrimSpace(v)
	}
	return out
}

// tomlValue returns one string value from a section.
func tomlValue(b []byte, section, key string) string {
	return tomlString(tomlTable(b, section)[key])
}

// tomlString extracts the first string from a raw TOML value:
// `"20"` → 20, `["20", "18"]` → 20, `{ version = "20" }` → 20.
func tomlString(raw string) string {
	raw = strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(raw, "["):
		return firstQuoted(raw)
	case strings.HasPrefix(raw, "{"):
		inner := strings.Trim(raw, "{} ")
		for _, part := range strings.Split(inner, ",") {
			k, v, ok := strings.Cut(part, "=")
			if ok && strings.TrimSpace(k) == "version" {
				return firstQuoted(v)
			}
		}
		return ""
	default:
		return firstQuoted(raw)
	}
}

// firstQuoted returns the contents of the first "..." or '...' string in s,
// or s itself (trimmed, comment removed) when it is unquoted.
func firstQuoted(s string) string {
	for i, r := range s {
		if r == '"' || r == '\'' {
			if end := strings.IndexRune(s[i+1:], r); end >= 0 {
				return s[i+1 : i+1+end]
			}
			return ""
		}
	}
	s, _, _ = strings.Cut(s, "#")
	return strings.TrimSpace(s)
}
