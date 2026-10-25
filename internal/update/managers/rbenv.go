package managers

import "github.com/amipatched/amipatched/internal/model"

// rbenv + ruby-build: https://github.com/rbenv/ruby-build#readme
// Compiles Ruby from source. -s (--skip-existing): without a terminal,
// ruby-build refuses to continue if the version already exists.
func rbenvInstall(r Request) Spec {
	if RuntimeTool("rbenv", r.Name) == "" {
		return unsupportedRuntime("rbenv", r)
	}
	return Spec{
		Commands:      []Cmd{cmd(nil, "rbenv", "install", "-s", r.Version)},
		Risk:          model.RiskRuntime,
		Reversibility: model.Reversible,
		NeedsBuild:    true,
		Warnings:      []string{"rbenv compiles Ruby from source. It can take several minutes and needs build tools installed."},
		UndoNote:      "Ruby " + r.From + " stays installed; switch with: rbenv global " + r.Version,
	}
}
