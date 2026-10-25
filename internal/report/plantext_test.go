package report_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/match/matchtest"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/report"
)

func samplePlan() *model.Plan {
	pub := matchtest.Now.Add(-6 * time.Hour)
	shop := matchtest.Home + "/code/shop-api"
	p := &model.Plan{
		Schema: model.PlanSchema, ID: "p_7a1c9e", CreatedAt: matchtest.Now, FindingIDs: []string{"f_php", "f_lodash", "f_lite"},
		Summary: "Update PHP 8.3.30 → 8.3.36 (Homebrew) and lodash in shop-api",
		Steps: []model.Step{
			{ID: "s1", Manager: "brew", Summary: "Update PHP 8.3.30 → 8.3.36 (Homebrew)",
				Target:   model.StepTarget{Name: "php@8.3", From: "8.3.30", To: "8.3.36"},
				Commands: []model.Command{{Argv: []string{"/opt/homebrew/bin/brew", "upgrade", "php@8.3"}, Dir: matchtest.Home}},
				Risk:     model.RiskPatch, Reversibility: model.Irreversible,
				Cooldown: &model.CooldownStatus{PublishedAt: &pub, AgeHours: 6, Required: 72, Bypassed: true, Reason: "it fixes an actively exploited bug"},
				Undo:     model.UndoSpec{Kind: "none"}, FindingIDs: []string{"f_php"}},
			{ID: "s2", Manager: "npm", Summary: "Update lodash 4.17.20 → 4.17.21 in shop-api",
				Target:       model.StepTarget{Name: "lodash", From: "4.17.20", To: "4.17.21", Project: shop},
				ChangesFiles: []string{shop + "/package.json", shop + "/package-lock.json"},
				Commands: []model.Command{
					{Argv: []string{"/usr/local/bin/npm", "install", "lodash@4.17.21", "--package-lock-only", "--ignore-scripts"}, Dir: shop},
					{Argv: []string{"/usr/local/bin/npm", "ci", "--ignore-scripts"}, Dir: shop},
				},
				Risk: model.RiskPatch, Reversibility: model.Reversible,
				Cooldown:   &model.CooldownStatus{AgeHours: 24 * 400, Required: 72},
				Provenance: &model.ProvenanceStatus{Checked: true, Previous: true, Current: true},
				Tests:      &model.Command{Argv: []string{"/usr/local/bin/npm", "test"}, Dir: shop},
				FindingIDs: []string{"f_lodash"}},
			{ID: "s3", Manager: "npm", Summary: "Update colorz 2.0.0 → 2.0.1 in shop-api",
				Target: model.StepTarget{Name: "colorz", From: "2.0.0", To: "2.0.1", Project: shop},
				Risk:   model.RiskPatch, Reversibility: model.Reversible, NeedsBuild: true,
				Provenance: &model.ProvenanceStatus{Checked: true, Previous: true, Current: false, Downgrade: true},
				Blocked:    "earlier releases had provenance and 2.0.1 doesn't", FindingIDs: []string{"f_colorz"}},
		},
		Skipped: []model.SkippedFix{{FindingID: "f_lite", Reason: "compromised packages need incident response, not an update",
			Manual: []string{"Don't run python or pip in " + matchtest.Home + "/code/ml-agent/.venv.", "Rotate your credentials."}}},
	}
	p.Seal()
	return p
}

func TestGoldenPlanText(t *testing.T) {
	out := render(t, func(b *bytes.Buffer) error {
		return report.PlanText(b, samplePlan(), report.Options{Home: matchtest.Home})
	})
	golden(t, "plan.golden", out)
	s := strings.Join(strings.Fields(string(out)), " ") // ignore wrapping
	for _, want := range []string{"patch: same release line, low risk", "cannot be undone automatically", "can be undone with `amipatched undo`",
		"Proposed anyway:", "[BLOCKED]", "Do this yourself", "$ /usr/local/bin/npm ci --ignore-scripts", "~/code/shop-api"} {
		if !strings.Contains(s, want) {
			t.Errorf("plan text missing %q", want)
		}
	}
	if strings.Contains(s, matchtest.Home) {
		t.Error("plan text shows the home directory")
	}
}

func TestGoldenChangeText(t *testing.T) {
	c := &model.Change{
		ID: "c_51d0a2", PlanID: "p_7a1c9e", Status: model.ChangePartial, StartedAt: matchtest.Now, FinishedAt: matchtest.Now.Add(time.Minute),
		JournalDir: matchtest.Home + "/.local/state/amipatched/journal/c_51d0a2", Summary: "Updated PHP; lodash tests failed and were reverted.",
		Steps: []model.StepResult{
			{StepID: "s1", OK: true, Verified: true, VerifyNote: "php 8.3.36 found in /opt/homebrew/Cellar/php@8.3/8.3.36"},
			{StepID: "s2", OK: false, TestsRun: true, TestsOK: false, RolledBack: true, Error: "tests failed",
				Commands: []model.CommandResult{{Argv: []string{"/usr/local/bin/npm", "test"}, Dir: matchtest.Home + "/code/shop-api", ExitCode: 1,
					StderrTail: "line1\nline2\n\x1b[31mFAIL\x1b[0m src/cart.test.js\n  expected 3 got 4\nline5\nline6"}}},
		},
	}
	out := render(t, func(b *bytes.Buffer) error { return report.ChangeText(b, c, report.Options{Home: matchtest.Home}) })
	golden(t, "change.golden", out)
	s := string(out)
	if !strings.Contains(s, "✓ s1: applied and verified") || !strings.Contains(s, "✗ s2: tests failed → reverted") || !strings.Contains(s, "Undo with: amipatched undo c_51d0a2") {
		t.Errorf("change text:\n%s", s)
	}
	if strings.ContainsRune(s, '\x1b') {
		t.Error("escape codes from command output reached the terminal")
	}
}
