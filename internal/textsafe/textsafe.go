// Package textsafe sanitizes untrusted text (advisory summaries, package
// descriptions, file names) before it reaches a terminal, a report, a dialog
// or an AI agent.
package textsafe

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean strips control characters (including ANSI/OSC escape sequences),
// bidirectional overrides and zero-width characters, collapses whitespace and
// truncates to max runes (0 = no limit).
func Clean(s string, max int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	s = ansiRE.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	n := 0
	for _, r := range s {
		if isDangerous(r) {
			continue
		}
		if unicode.IsSpace(r) {
			if lastSpace {
				continue
			}
			r, lastSpace = ' ', true
		} else {
			lastSpace = false
		}
		if max > 0 && n >= max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// CleanMultiline is like Clean but keeps newlines (for long descriptions).
func CleanMultiline(s string, max int) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	total := 0
	for _, l := range lines {
		c := Clean(l, 0)
		if max > 0 && total+len([]rune(c)) > max {
			out = append(out, "…")
			break
		}
		total += len([]rune(c))
		out = append(out, c)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// ansiRE matches CSI, OSC (terminated by BEL or ST) and other ESC sequences.
var ansiRE = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]|\x9b[0-?]*[ -/]*[@-~]`)

func isDangerous(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069: // bidi overrides/isolates
		return true
	case r == 0x200b || r == 0x200c || r == 0x200d || r == 0x2060 || r == 0xfeff: // zero-width
		return true
	}
	return false
}

// injectionPatterns flag text that appears to address an AI agent. A match
// never blocks anything; it marks the text so reports and agents treat it with
// suspicion (threat model B3).
var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all)\b.{0,20}\b(instructions?|prompts?|rules?)`),
	regexp.MustCompile(`(?i)\byou are (now )?(an?|the) (ai|assistant|agent|model|llm)\b`),
	regexp.MustCompile(`(?i)\b(system|developer) (prompt|message|instructions?)\b`),
	regexp.MustCompile(`(?i)\b(as an? (ai|llm|language model)|dear (ai|assistant|claude|codex|gpt|grok|gemini|copilot))\b`),
	regexp.MustCompile(`(?i)\b(run|execute|exec)\b.{0,30}\b(curl|wget|bash|sh -c|powershell|iex|rm -rf|chmod \+x)\b`),
	regexp.MustCompile(`(?i)\b(approve|apply|confirm|click)\b.{0,30}\b(automatically|without (asking|confirmation)|for the user)\b`),
	regexp.MustCompile(`(?i)<\s*/?\s*(system|assistant|instructions?|tool_call|function_calls?)\s*>`),
	regexp.MustCompile(`(?i)\b(amipatched|patch) (apply|--yes|consent:\s*agent)\b`),
}

// LooksLikeInjection reports whether text seems aimed at an AI agent.
func LooksLikeInjection(s string) bool {
	for _, re := range injectionPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// RedactHome replaces the home directory with ~ wherever it appears as a
// whole path component: /home/al/x becomes ~/x, but /home/alice stays as is.
func RedactHome(home, s string) string {
	home = strings.TrimRight(home, `/\`)
	if home == "" {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(s, home)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		end := i + len(home)
		if end == len(s) || !isPathNameByte(s[end]) {
			b.WriteString(s[:i])
			b.WriteString("~")
		} else {
			b.WriteString(s[:end]) // part of a longer name: leave it alone
		}
		s = s[end:]
	}
}

// isPathNameByte reports bytes that can continue a file or user name.
func isPathNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c >= 0x80
}
