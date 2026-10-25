package managers

import "github.com/amipatched/amipatched/internal/model"

// fnm: https://github.com/Schniz/fnm/blob/master/docs/commands.md
// "fnm install <version>" adds the version; it does not switch to it (unless
// --use), but the very first install becomes the default alias. Old versions
// are kept. --progress never keeps the log readable.
func fnmInstall(r Request) Spec {
	if RuntimeTool("fnm", r.Name) == "" {
		return unsupportedRuntime("fnm", r)
	}
	return Spec{
		Commands:      []Cmd{cmd(nil, "fnm", "install", r.Version, "--progress", "never")},
		Risk:          model.RiskRuntime,
		Reversibility: model.Reversible,
		UndoNote:      "Node " + r.From + " stays installed and stays your default; switch to the new one with: fnm default " + r.Version,
	}
}
