package consent

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/textsafe"
)

// Why amipatched writes every word of the dialog itself (threat model B3):
//
// A dialog is only worth something if it tells the truth about what will
// happen. If a caller could pass its own text ("Click Update to fix your
// Wi-Fi"), a prompt-injected agent could put a harmless story in front of a
// harmful plan. So there is no "message" parameter anywhere in this package:
// the text is generated here from the plan model (summary, target, risk,
// reversibility, exact commands, cooldown and provenance notes).
//
// Even those fields can carry text that came from outside (a package name
// from a lockfile, a project folder name), so every string is passed through
// textsafe.Clean (no control characters, no bidi tricks, no zero-width
// characters) and length-capped. In the "commands" view, anything that isn't
// plain printable ASCII is shown as [U+XXXX], so a Cyrillic "а" hiding in
// "lodаsh" is visible instead of looking exactly like the real package.

// Size limits. macOS dialogs get hard to read (and lose their buttons off
// screen) beyond roughly 900 characters, so the main text stays under that
// and long plans are summarized with "and N more".
const (
	maxMainText     = 900
	maxCommandsText = 1500
	maxTTYText      = 12000
	maxBullet       = 220
	maxNote         = 200
	maxCommandLine  = 400
	maxDialogNote   = 160 // notes are shorter in the dialog so bullets keep room
	maxDialogNotes  = 5
	maxTTYBullets   = 50
	maxTTYCommands  = 200
)

// prompt is everything a human sees when asked to approve something. It is
// built from the plan model by buildPlanPrompt or buildConfigPrompt, and then
// rendered for each channel (dialog, commands dialog, terminal).
type prompt struct {
	Headline string   // "amipatched wants to update 2 things"
	Intro    string   // optional line under the headline
	Bullets  []string // one plain-language line per step
	Notes    []string // warnings the human must see before deciding
	Commands []string // exact commands, one display line each
	Footer   []string // who asked, and the reminder to only approve if expected
	TTYHint  string   // footer reminder worded for the terminal
	Confirm  string   // label of the approve button: "Update", "Undo" or "Approve"
	Caution  bool     // show the caution icon (high-risk or settings change)
}

// Button labels. "Cancel" is always the default button, so pressing Enter or
// Escape never approves anything.
const (
	buttonCancel       = "Cancel"
	buttonShowCommands = "Show commands"
	buttonUpdate       = "Update"
	buttonUndo         = "Undo"
	buttonApprove      = "Approve"
)

// buildPlanPrompt describes the given steps of a plan in plain language.
// action is "apply" or "undo".
func buildPlanPrompt(p *model.Plan, steps []model.Step, action, home string, viaAgent bool) prompt {
	pr := prompt{Confirm: buttonUpdate}
	verb := "update"
	if action == "undo" {
		pr.Confirm, verb = buttonUndo, "undo"
	}
	noun := "things"
	if len(steps) == 1 {
		noun = "thing"
	}
	pr.Headline = fmt.Sprintf("amipatched wants to %s %d %s", verb, len(steps), noun)

	for _, s := range steps {
		pr.Bullets = append(pr.Bullets, stepSentence(s, verb, home))
		for _, n := range stepNotes(s) {
			// Say which package a warning is about when several are approved together.
			if len(steps) > 1 && s.Target.Name != "" {
				n = textsafe.Clean(s.Target.Name, 60) + ": " + n
			}
			pr.Notes = append(pr.Notes, n)
		}
		if model.HighRisk(s.Risk) {
			pr.Caution = true
		}
		pr.Commands = append(pr.Commands, stepCommandLines(s)...)
	}
	pr.Notes = dedupe(pr.Notes)

	planID := textsafe.Clean(p.ID, 40)
	switch {
	case viaAgent:
		pr.Footer = append(pr.Footer, "Requested by: your AI agent, through amipatched (plan "+planID+")")
	case action == "undo":
		pr.Footer = append(pr.Footer, "Requested by: amipatched undo (plan "+planID+")")
	default:
		pr.Footer = append(pr.Footer, "Requested by: amipatched apply "+planID)
	}
	pr.Footer = append(pr.Footer, "Only click "+pr.Confirm+" if you expected this.")
	pr.TTYHint = "Only type the code if you expected this."
	return pr
}

// buildConfigPrompt frames amipatched's own description of a settings change.
// summary is written by amipatched (app.ApproveConfig), but is still cleaned
// and capped like everything else.
func buildConfigPrompt(summary string) prompt {
	pr := prompt{
		Headline: "amipatched settings change",
		Intro:    "This lets amipatched do more without asking you each time:",
		Confirm:  buttonApprove,
		Caution:  true,
	}
	for _, line := range strings.Split(textsafe.CleanMultiline(summary, 2000), "\n") {
		if line = textsafe.Clean(line, maxBullet); line != "" && line != "…" {
			pr.Bullets = append(pr.Bullets, line)
		}
	}
	pr.Footer = []string{"Only click Approve if you changed these settings yourself."}
	pr.TTYHint = "Only type the code if you changed these settings yourself."
	return pr
}

// stepSentence is the one-line description of a step, for example
// "Update PHP 8.3.30 → 8.3.36 (Homebrew). Low risk. Can be undone."
func stepSentence(s model.Step, verb, home string) string {
	what := textsafe.Clean(s.Summary, 160)
	if what == "" {
		what = fallbackSummary(s, verb)
	}
	if proj := s.Target.Project; proj != "" && !strings.Contains(what, filepath.Base(proj)) {
		what += " in " + textsafe.Clean(textsafe.RedactHome(home, proj), 80)
	}
	what = strings.TrimRight(what, ". ")
	// The plan's summary may already name the risk ("Medium risk (minor
	// release)"); say it once.
	risk := riskPhrase(s.Risk) + ". "
	if strings.Contains(strings.ToLower(what), "risk") {
		risk = ""
	}
	return clip(what+". "+risk+undoPhrase(s.Reversibility)+".", maxBullet)
}

// fallbackSummary is used if a step has no summary (it always should).
func fallbackSummary(s model.Step, verb string) string {
	t := s.Target
	out := strings.ToUpper(verb[:1]) + verb[1:] + " " + textsafe.Clean(t.Name, 60)
	if t.From != "" && t.To != "" {
		out += " " + textsafe.Clean(t.From, 40) + " → " + textsafe.Clean(t.To, 40)
	} else if t.To != "" {
		out += " to " + textsafe.Clean(t.To, 40)
	}
	if s.Manager != "" {
		out += " (" + textsafe.Clean(s.Manager, 30) + ")"
	}
	return out
}

func riskPhrase(r model.RiskClass) string {
	switch r {
	case model.RiskPatch:
		return "Low risk"
	case model.RiskRuntime:
		return "Low risk: installed next to your current version"
	case model.RiskMinor:
		return "Medium risk"
	case model.RiskMajor, model.RiskSwitch:
		return "High risk"
	case model.RiskSystem:
		return "High risk: changes system software"
	}
	return "Unknown risk"
}

func undoPhrase(r model.Reversibility) string {
	switch r {
	case model.Reversible:
		return "Can be undone"
	case model.ReversibleOnline:
		return "Can be undone (needs internet)"
	}
	return "Cannot be undone"
}

// highRiskLine is the second, explicit warning the spec requires for classes
// that may break things. These steps are always approved on their own.
func highRiskLine(r model.RiskClass) string {
	switch r {
	case model.RiskMajor:
		return "This is a major upgrade and may break your project."
	case model.RiskSwitch:
		return "This changes which runtime version your project uses and may break your project."
	case model.RiskSystem:
		return "This changes system packages with administrator rights (sudo)."
	}
	return ""
}

// stepNotes are the warnings for one step, most important first.
func stepNotes(s model.Step) []string {
	var notes []string
	if l := highRiskLine(s.Risk); l != "" {
		notes = append(notes, l)
	}
	if c := s.Cooldown; c != nil {
		switch {
		case c.Bypassed:
			n := "This version is new"
			if c.AgeHours > 0 {
				n = "This version was published " + ageText(c.AgeHours) + " ago"
			}
			n += ". Proposed anyway"
			if r := textsafe.Clean(c.Reason, 120); r != "" {
				n += ": " + strings.TrimRight(r, ".")
			}
			notes = append(notes, n+".")
		case c.Unknown:
			notes = append(notes, "amipatched couldn't check when this version was published.")
		}
	}
	if s.Tests != nil && len(s.Tests.Argv) > 0 {
		notes = append(notes, "Afterwards it runs this project's own tests ("+displayArgv(trimArgv0(s.Tests.Argv))+"). That runs code from the project: only approve if you trust it.")
	}
	if pv := s.Provenance; pv != nil && pv.Downgrade {
		notes = append(notes, "Earlier versions were signed by their publisher, but this one isn't.")
	}
	if s.NeedsBuild {
		notes = append(notes, "This package has install scripts. amipatched doesn't run them, so you may need to rebuild it yourself afterwards.")
	}
	for i, w := range s.Warnings {
		if i == 2 {
			break
		}
		if w = textsafe.Clean(w, maxNote); w != "" {
			notes = append(notes, w)
		}
	}
	return notes
}

func ageText(hours float64) string {
	if hours < 48 {
		return fmt.Sprintf("%.0f hours", hours)
	}
	return fmt.Sprintf("%.0f days", hours/24)
}

// stepCommandLines renders a step's commands for the "Show commands" view.
func stepCommandLines(s model.Step) []string {
	var lines []string
	for _, c := range s.Commands {
		line := "$ " + displayArgv(c.Argv)
		if c.Dir != "" {
			line += "   (in " + visibleArg(c.Dir) + ")"
		}
		lines = append(lines, clip(line, maxCommandLine))
	}
	if t := s.Tests; t != nil && len(t.Argv) > 0 {
		line := "$ " + displayArgv(t.Argv) + "   (project tests"
		if t.Dir != "" {
			line += ", in " + visibleArg(t.Dir)
		}
		lines = append(lines, clip(line+")", maxCommandLine))
	}
	return lines
}

// trimArgv0 shows a command by its program name instead of its full path.
func trimArgv0(argv []string) []string {
	out := append([]string{}, argv...)
	if len(out) > 0 {
		out[0] = filepath.Base(out[0])
	}
	return out
}

// displayArgv shows an argv the way a shell user would read it: arguments
// separated by spaces, and any argument with spaces or special characters in
// single quotes, so it's obvious where one argument ends and the next begins
// (an injected "--registry=evil" is a separate, visible word). It is only for
// display: commands are never run through a shell.
func displayArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = quoteForDisplay(visibleArg(a))
	}
	return strings.Join(parts, " ")
}

// visibleArg replaces every rune that isn't printable ASCII with [U+XXXX].
// Package names are shown "verbatim" in this precise sense: nothing is
// hidden, normalized or dropped, and look-alike letters stand out.
func visibleArg(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "[U+%04X]", r)
		}
	}
	return b.String()
}

func quoteForDisplay(a string) string {
	if a == "" {
		return "''"
	}
	for _, r := range a {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-[]", r)) {
			return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return a
}

// mainText is the text of the first dialog. It fits in maxRunes: bullets
// that don't fit are summarized as "…and N more".
func (pr prompt) mainText(maxRunes int) string {
	head := pr.Headline
	if pr.Intro != "" {
		head += "\n\n" + pr.Intro
	}
	tail := ""
	if notes := limitLines(clipAll(pr.Notes, maxDialogNote), maxDialogNotes); len(notes) > 0 {
		tail += "\n\n⚠ " + strings.Join(notes, "\n⚠ ")
	}
	if len(pr.Footer) > 0 {
		tail += "\n\n" + strings.Join(pr.Footer, "\n")
	}
	budget := maxRunes - runeLen(head) - runeLen(tail) - 2
	return head + "\n\n" + fitLines(prefixAll("• ", pr.Bullets), budget, "more (see the commands)") + tail
}

// mainTextWithCommands is the first dialog for tools that can't offer a
// "Show commands" button (kdialog, Windows): the commands are listed inline.
func (pr prompt) mainTextWithCommands(maxRunes int) string {
	main := pr.mainText(maxMainText)
	if len(pr.Commands) == 0 {
		return main
	}
	budget := maxRunes - runeLen(main) - 20
	return main + "\n\nExact commands:\n" + fitLines(pr.Commands, budget, "more commands")
}

// commandsText is the second dialog: the exact commands, then every warning
// (the first dialog may have shortened the list), so nothing is hidden.
func (pr prompt) commandsText(maxRunes int) string {
	head := "These are the exact commands amipatched will run:"
	if len(pr.Notes) > maxDialogNotes {
		head = "Warnings:\n⚠ " + strings.Join(clipAll(pr.Notes, maxDialogNote), "\n⚠ ") + "\n\n" + head
	}
	foot := "\n\nOnly click " + pr.Confirm + " if you expected this."
	budget := maxRunes - runeLen(head) - runeLen(foot) - 2
	return head + "\n\n" + fitLines(pr.Commands, budget, "more commands") + foot
}

// ttyText is the full description printed on the terminal, which has room
// for everything: all steps, all warnings and all commands.
func (pr prompt) ttyText() string {
	var b strings.Builder
	b.WriteString(pr.Headline + "\n")
	if pr.Intro != "" {
		b.WriteString("\n" + pr.Intro + "\n")
	}
	b.WriteString("\n" + strings.Join(limitLines(prefixAll("  • ", pr.Bullets), maxTTYBullets), "\n") + "\n")
	if len(pr.Notes) > 0 {
		b.WriteString("\n" + strings.Join(prefixAll("  ! ", pr.Notes), "\n") + "\n")
	}
	if len(pr.Commands) > 0 {
		b.WriteString("\nExact commands:\n" + strings.Join(limitLines(prefixAll("  ", pr.Commands), maxTTYCommands), "\n") + "\n")
	}
	footer := pr.Footer
	if len(footer) > 0 {
		footer = append(append([]string{}, footer[:len(footer)-1]...), pr.TTYHint)
	}
	b.WriteString("\n" + strings.Join(footer, "\n") + "\n")
	return clip(b.String(), maxTTYText)
}

// fitLines joins lines with newlines, keeping as many as fit in budget runes
// and replacing the rest with "…and N <what>".
func fitLines(lines []string, budget int, what string) string {
	var kept []string
	used := 0
	for i, l := range lines {
		cost := runeLen(l) + 1
		rest := len(lines) - i - 1
		reserve := 0
		if rest > 0 {
			reserve = 30 // room for the "…and N more" line
		}
		if used+cost+reserve > budget && len(kept) > 0 {
			kept = append(kept, fmt.Sprintf("…and %d %s", len(lines)-i, what))
			return strings.Join(kept, "\n")
		}
		if used+cost > budget { // a single over-long first line: shorten it
			l = clip(l, max(budget-reserve-1, 20))
			cost = runeLen(l) + 1
		}
		kept = append(kept, l)
		used += cost
	}
	return strings.Join(kept, "\n")
}

// limitLines keeps the first n lines and summarizes the rest.
func limitLines(lines []string, n int) []string {
	if len(lines) <= n {
		return lines
	}
	out := append([]string{}, lines[:n-1]...)
	return append(out, fmt.Sprintf("…and %d more warnings: click Show commands to see them all", len(lines)-n+1))
}

func clipAll(lines []string, n int) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = clip(l, n)
	}
	return out
}

func prefixAll(prefix string, lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = prefix + l
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// clip shortens s to at most n runes, ending with "…" when it was cut.
func clip(s string, n int) string {
	if runeLen(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }
