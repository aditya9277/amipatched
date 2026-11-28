package managers

import "github.com/aditya9277/amipatched/internal/model"

// mise: https://mise.jdx.dev/cli/install.html, https://mise.jdx.dev/cli/use.html
// "mise install <tool>@<version>" installs side by side.
// MISE_YES / CI are deliberately NOT set: they would auto-trust project config
// files, which can define environment variables and tasks. If mise asks for
// trust, the step fails and you decide.
func miseInstall(r Request) Spec {
	tool := RuntimeTool("mise", r.Name)
	if tool == "" {
		return unsupportedRuntime("mise", r)
	}
	return Spec{
		Commands:      []Cmd{cmd(nil, "mise", "install", tool+"@"+r.Version)},
		Risk:          model.RiskRuntime,
		Reversibility: model.Reversible,
		UndoNote:      r.Name + " " + r.From + " stays installed; nothing else changed.",
	}
}

// MiseUse switches one project's pin to the new version: "mise use --path
// <file> <tool>@<version>", run in the project. --path names the pin file
// explicitly, because which file mise picks on its own isn't documented
// precisely. The pin file is journaled, so undo restores it.
func MiseUse(r Request) Spec {
	tool := RuntimeTool("mise", r.Name)
	if tool == "" || r.Dir == "" || r.PinFile == "" {
		return unsupportedRuntime("mise", r)
	}
	return Spec{
		Commands:      []Cmd{cmd(nil, "mise", "use", "--path", r.PinFile, tool+"@"+r.Version)},
		ChangesFiles:  []string{r.PinFile},
		Risk:          model.RiskSwitch,
		Reversibility: model.Reversible,
		UndoNote:      "Undo restores " + r.PinFile + ".",
	}
}
