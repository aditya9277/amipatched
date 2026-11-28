package consent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aditya9277/amipatched/internal/model"
)

// The human must see that approving also runs the project's tests (project
// code), and no warning may be hidden when many steps are approved together.
func TestPromptShowsTestsAndAllWarnings(t *testing.T) {
	var steps []model.Step
	for i := 0; i < 7; i++ {
		steps = append(steps, model.Step{
			ID: fmt.Sprintf("s%d", i), Manager: "npm", Summary: "Update pkg", Risk: model.RiskPatch, Reversibility: model.Reversible,
			Target:   model.StepTarget{Name: fmt.Sprintf("pkg%d", i), From: "1.0.0", To: "1.0.1", Project: "/p"},
			Commands: []model.Command{{Argv: []string{"/usr/local/bin/npm", "install", fmt.Sprintf("pkg%d@1.0.1", i)}, Dir: "/p"}},
			Cooldown: &model.CooldownStatus{Bypassed: true, AgeHours: 6, Reason: "fixes an actively exploited bug"},
		})
	}
	steps[0].Tests = &model.Command{Argv: []string{"/usr/local/bin/npm", "test"}, Dir: "/p"}
	p := &model.Plan{ID: "pl_x", Steps: steps}
	p.Seal()
	pr := buildPlanPrompt(p, steps, "apply", "/home/u", false)

	if !strings.Contains(strings.Join(pr.Commands, "\n"), "npm test") {
		t.Error("the commands view must list the test command")
	}
	main := pr.mainText(maxMainText)
	if !strings.Contains(main, "runs this project's own tests") && !strings.Contains(pr.commandsText(4000), "runs this project's own tests") {
		t.Error("the dialog must say that project tests will run")
	}
	all := pr.commandsText(100000)
	for i := 0; i < 7; i++ {
		if !strings.Contains(all, fmt.Sprintf("pkg%d: This version was published", i)) {
			t.Errorf("warning for pkg%d is hidden or not attributed:\n%s", i, all)
		}
	}
}
