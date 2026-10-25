package managers

import "github.com/amipatched/amipatched/internal/model"

// asdf (0.16+): https://asdf-vm.com/manage/versions.html
// "asdf install <plugin> <version>" installs side by side. It doesn't change
// which version any project uses ("asdf set" would; we don't run it).
func asdfInstall(r Request) Spec {
	plugin := RuntimeTool("asdf", r.Name)
	if plugin == "" {
		return unsupportedRuntime("asdf", r)
	}
	return Spec{
		Commands:      []Cmd{cmd(nil, "asdf", "install", plugin, r.Version)},
		Risk:          model.RiskRuntime,
		Reversibility: model.Reversible,
		UndoNote:      r.Name + " " + r.From + " stays installed; switch a project with: asdf set " + plugin + " " + r.Version,
	}
}
