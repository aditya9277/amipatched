package managers

import "github.com/amipatched/amipatched/internal/model"

// pyenv: https://github.com/pyenv/pyenv/blob/master/COMMANDS.md#pyenv-install
// Compiles Python from source. -s (--skip-existing) is required: without it,
// pyenv asks "continue with installation? (y/N)" when the version exists.
func pyenvInstall(r Request) Spec {
	if RuntimeTool("pyenv", r.Name) == "" {
		return unsupportedRuntime("pyenv", r)
	}
	return Spec{
		Commands:      []Cmd{cmd(nil, "pyenv", "install", "-s", r.Version)},
		Risk:          model.RiskRuntime,
		Reversibility: model.Reversible,
		NeedsBuild:    true,
		Warnings:      []string{"pyenv compiles Python from source. It can take 5 to 15 minutes and needs build tools installed."},
		UndoNote:      "Python " + r.From + " stays installed; switch with: pyenv global " + r.Version + " (or pyenv local in a project).",
	}
}
