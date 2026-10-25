package managers

import "github.com/amipatched/amipatched/internal/model"

// volta: https://docs.volta.sh/reference/install
// "volta install node@<version>" downloads the version AND makes it your
// default, so it's a runtime switch. Volta keeps fetched versions in its
// cache, so undo switches back with the same command.
func voltaInstall(r Request) Spec {
	if RuntimeTool("volta", r.Name) == "" {
		return unsupportedRuntime("volta", r)
	}
	return Spec{
		Commands:      []Cmd{cmd(nil, "volta", "install", "node@"+r.Version)},
		Undo:          []Cmd{cmd(nil, "volta", "install", "node@"+r.From)},
		Risk:          model.RiskSwitch,
		Reversibility: model.Reversible,
		Note:          "Volta also makes it your default Node.js.",
		UndoNote:      "Undo makes Node " + r.From + " your default again (Volta keeps it cached).",
	}
}
