package managers

import "github.com/amipatched/amipatched/internal/model"

// pipx: https://pipx.pypa.io/stable/reference/cli.html
//   - "pipx install --force <name>==<ver>" reinstalls at an exact version
//     ("pipx upgrade" can't target a version).
//   - --pip-args must use the "=" form: "--pip-args=--only-binary=:all:".
//   - --only-binary=:all: means pip never builds from source, so no setup.py runs
//     (https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-only-binary).

var pipxEnv = []string{"PIP_NO_INPUT=1", "PIP_DISABLE_PIP_VERSION_CHECK=1", noColor}

func pipxGlobal(r Request) Spec {
	return Spec{
		Commands:      []Cmd{cmd(pipxEnv, "pipx", "install", "--force", r.Name+"=="+r.Version, "--pip-args=--only-binary=:all:")},
		Undo:          []Cmd{cmd(pipxEnv, "pipx", "install", "--force", r.Name+"=="+r.From, "--pip-args=--only-binary=:all:")},
		Reversibility: model.ReversibleOnline,
		UndoNote:      "Undo reinstalls the previous version (may need the network).",
	}
}
