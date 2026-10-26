package model

import "testing"

// A sibling directory sharing a prefix (app vs app2) is not inside the project.
func TestDeployHintRespectsPathBoundaries(t *testing.T) {
	inside := ProjectRef{Path: "/code/app", Deploy: []Evidence{{Path: "/code/app/.do/app.yaml"}}}
	if got := inside.DeployHint(); got != ".do/app.yaml" {
		t.Errorf("inside: %q", got)
	}
	sibling := ProjectRef{Path: "/code/app", Deploy: []Evidence{{Path: "/code/app2/fly.toml"}}}
	if got := sibling.DeployHint(); got != "fly.toml" {
		t.Errorf("sibling: %q (must not be '2/fly.toml')", got)
	}
	if got := (ProjectRef{}).DeployHint(); got != "deploy config" {
		t.Errorf("empty: %q", got)
	}
}
