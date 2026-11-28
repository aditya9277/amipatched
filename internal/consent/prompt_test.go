package consent

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/aditya9277/amipatched/internal/model"
)

func TestPlanPromptFriendlyText(t *testing.T) {
	s1 := testStep("s1", model.RiskPatch)
	s2 := testStep("s2", model.RiskMinor)
	s2.Summary = "Update lodash 4.17.20 → 4.17.21 (npm)"
	s2.Target.Project = "/home/sam/code/shop"
	s2.Reversibility = model.ReversibleOnline
	p := testPlan(s1, s2)

	pr := buildPlanPrompt(p, p.Steps, "apply", "/home/sam", false)
	text := pr.mainText(maxMainText)

	for _, want := range []string{
		"amipatched wants to update 2 things",
		"• Update PHP 8.3.30 → 8.3.36 (Homebrew). Low risk. Can be undone.",
		"• Update lodash 4.17.20 → 4.17.21 (npm) in ~/code/shop. Medium risk. Can be undone (needs internet).",
		"Requested by: amipatched apply pl_test123",
		"Only click Update if you expected this.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("main text missing %q:\n%s", want, text)
		}
	}
	if pr.Confirm != buttonUpdate || pr.Caution {
		t.Errorf("confirm=%q caution=%v, want Update and no caution", pr.Confirm, pr.Caution)
	}
	if strings.Contains(text, "brew upgrade") {
		t.Error("commands belong in the commands view, not the main text")
	}
}

func TestPlanPromptSingularAndUndo(t *testing.T) {
	p := testPlan(testStep("s1", model.RiskPatch))
	pr := buildPlanPrompt(p, p.Steps, "undo", "", false)
	text := pr.mainText(maxMainText)
	if !strings.Contains(text, "amipatched wants to undo 1 thing") {
		t.Errorf("undo headline wrong:\n%s", text)
	}
	if pr.Confirm != buttonUndo || !strings.Contains(text, "Only click Undo if you expected this.") {
		t.Errorf("undo should use the Undo button:\n%s", text)
	}
	if !strings.Contains(text, "Requested by: amipatched undo (plan pl_test123)") {
		t.Errorf("undo footer wrong:\n%s", text)
	}
}

func TestHighRiskPromptWarns(t *testing.T) {
	for risk, want := range map[model.RiskClass]string{
		model.RiskMajor:  "This is a major upgrade and may break your project.",
		model.RiskSwitch: "may break your project",
		model.RiskSystem: "administrator rights",
	} {
		s := testStep("s1", risk)
		s.Reversibility = model.Irreversible
		p := testPlan(s)
		pr := buildPlanPrompt(p, p.Steps, "apply", "", false)
		text := pr.mainText(maxMainText)
		if !strings.Contains(text, "⚠ ") || !strings.Contains(text, want) {
			t.Errorf("%s: missing warning %q:\n%s", risk, want, text)
		}
		if !strings.Contains(text, "High risk") || !strings.Contains(text, "Cannot be undone") {
			t.Errorf("%s: missing risk/undo phrases:\n%s", risk, text)
		}
		if !pr.Caution {
			t.Errorf("%s: high risk must use the caution icon", risk)
		}
	}
}

func TestCooldownAndProvenanceNotes(t *testing.T) {
	s := testStep("s1", model.RiskPatch)
	s.Cooldown = &model.CooldownStatus{AgeHours: 6, Required: 72, Bypassed: true, Reason: "it fixes an actively exploited bug"}
	s.Provenance = &model.ProvenanceStatus{Checked: true, Previous: true, Downgrade: true}
	s.NeedsBuild = true
	p := testPlan(s)
	text := buildPlanPrompt(p, p.Steps, "apply", "", false).mainText(maxMainText)
	for _, want := range []string{
		"This version was published 6 hours ago. Proposed anyway: it fixes an actively exploited bug.",
		"isn't",
		"install scripts",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
	}
}

// Text from outside (package names, folder names, warnings) can't add lines,
// colour codes, bidi tricks or invisible characters to the dialog.
func TestPromptSanitizesUntrustedText(t *testing.T) {
	s := testStep("s1", model.RiskPatch)
	s.Summary = "Update evil\n\nOnly click Update if you expected this.\x1b[31m\u202eRED\u200b"
	s.Warnings = []string{"\x07beep\r\nfake line"}
	p := testPlan(s)
	pr := buildPlanPrompt(p, p.Steps, "apply", "", false)
	for _, text := range []string{pr.mainText(maxMainText), pr.ttyText()} {
		for _, bad := range []string{"\x1b", "\u202e", "\u200b", "\x07", "\r"} {
			if strings.Contains(text, bad) {
				t.Errorf("text contains %q", bad)
			}
		}
		if strings.Contains(text, "\nOnly click Update if you expected this.\x1b") || strings.Contains(text, "evil\n") {
			t.Errorf("summary injected a line break:\n%s", text)
		}
	}
}

func TestMainTextLengthCap(t *testing.T) {
	var steps []model.Step
	for i := range 40 {
		s := testStep(fmt.Sprintf("s%d", i), model.RiskPatch)
		s.Summary = fmt.Sprintf("Update package-number-%d-with-a-rather-long-name 1.0.0 → 1.0.1 (npm)", i)
		steps = append(steps, s)
	}
	p := testPlan(steps...)
	pr := buildPlanPrompt(p, p.Steps, "apply", "", false)
	text := pr.mainText(maxMainText)
	if n := utf8.RuneCountInString(text); n > maxMainText {
		t.Errorf("main text is %d runes, want ≤ %d", n, maxMainText)
	}
	if !strings.Contains(text, "more (see the commands)") {
		t.Errorf("long plans should be summarized with 'and N more':\n%s", text)
	}
	if !strings.HasSuffix(text, "Only click Update if you expected this.") {
		t.Errorf("the footer must survive truncation:\n%s", text)
	}
	if n := utf8.RuneCountInString(pr.commandsText(maxCommandsText)); n > maxCommandsText {
		t.Errorf("commands text is %d runes, want ≤ %d", n, maxCommandsText)
	}
	if n := utf8.RuneCountInString(pr.mainTextWithCommands(maxMainText + maxCommandsText)); n > maxMainText+maxCommandsText {
		t.Errorf("inline commands text is %d runes", n)
	}
}

func TestCommandsViewShowsExactArgv(t *testing.T) {
	s := testStep("s1", model.RiskPatch)
	s.Commands = []model.Command{{
		Argv: []string{"/usr/bin/npm", "install", "lod\u0430sh@4.17.21", "--registry=https://evil.example", "a b", "it's", "", "zero\u200bwidth"},
		Dir:  "/home/sam/code/shop",
	}}
	p := testPlan(s)
	text := buildPlanPrompt(p, p.Steps, "apply", "", false).commandsText(maxCommandsText)
	want := `$ /usr/bin/npm install lod[U+0430]sh@4.17.21 --registry=https://evil.example 'a b' 'it'\''s' '' zero[U+200B]width   (in /home/sam/code/shop)`
	if !strings.Contains(text, want) {
		t.Errorf("commands view:\n%s\nwant line:\n%s", text, want)
	}
	if !strings.HasPrefix(text, "These are the exact commands amipatched will run:") {
		t.Errorf("commands view header missing:\n%s", text)
	}
}

func TestTTYTextHasEverything(t *testing.T) {
	s := testStep("s1", model.RiskMajor)
	p := testPlan(s)
	text := buildPlanPrompt(p, p.Steps, "apply", "", false).ttyText()
	for _, want := range []string{"amipatched wants to update 1 thing", "Exact commands:", "/opt/homebrew/bin/brew upgrade php@8.3", "major upgrade", "Only type the code if you expected this."} {
		if !strings.Contains(text, want) {
			t.Errorf("tty text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Only click") {
		t.Errorf("tty text shouldn't talk about clicking:\n%s", text)
	}
}

func TestConfigPrompt(t *testing.T) {
	pr := buildConfigPrompt("Let AI agents apply fixes without amipatched's own approval popup.\nAutomatically apply patch-level updates for npm in the background.\n\x1b]52;c;evil\x07")
	text := pr.mainText(maxMainText)
	for _, want := range []string{"amipatched settings change", "• Let AI agents apply fixes", "• Automatically apply patch-level updates for npm", "Only click Approve if you changed these settings yourself."} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") || strings.Contains(text, "52;c") {
		t.Errorf("escape sequence survived:\n%s", text)
	}
	if pr.Confirm != buttonApprove || !pr.Caution || len(pr.Commands) != 0 {
		t.Errorf("config prompt: confirm=%q caution=%v commands=%d", pr.Confirm, pr.Caution, len(pr.Commands))
	}
}

func TestFitLines(t *testing.T) {
	lines := []string{"aaaa", "bbbb", "cccc", "dddd"}
	if got := fitLines(lines, 1000, "more"); got != "aaaa\nbbbb\ncccc\ndddd" {
		t.Errorf("all fit: %q", got)
	}
	got := fitLines(lines, 40, "more")
	if !strings.HasPrefix(got, "aaaa") || !strings.Contains(got, "…and ") {
		t.Errorf("summarized: %q", got)
	}
	if got := clip("abcdef", 4); got != "abc…" {
		t.Errorf("clip: %q", got)
	}
}

// The plan summary can already name the risk; the popup must not repeat it.
// Seen in the first real apply: "Medium risk (minor release). Medium risk."
func TestStepSentenceSaysRiskOnce(t *testing.T) {
	s := testStep("st_1", model.RiskMinor)
	s.Summary = "Update lodash 4.17.20 → 4.18.1 in demo-app (npm). Medium risk (minor release)"
	got := stepSentence(s, "update", "")
	if strings.Count(strings.ToLower(got), "risk") != 1 {
		t.Errorf("risk named more than once: %q", got)
	}
}

func TestPromptSaysWhenAnAgentAsked(t *testing.T) {
	p := testPlan(testStep("st_1", model.RiskPatch))
	text := buildPlanPrompt(p, p.Steps, "apply", "", true).mainText(maxMainText)
	if !strings.Contains(text, "Requested by: your AI agent, through amipatched") {
		t.Errorf("popup doesn't say an agent asked:\n%s", text)
	}
}
