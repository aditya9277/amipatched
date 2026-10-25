package managers

import "github.com/amipatched/amipatched/internal/model"

// uv: pin the one package in uv.lock, then sync .venv from the lockfile if
// the project has one. --no-build refuses to build source distributions, so
// no package's setup.py or build backend runs during the update.
//
// Docs (verified 2026-10-26):
//
//	uv lock --upgrade-package <name>==<ver>  https://docs.astral.sh/uv/concepts/projects/sync/#upgrading-locked-package-versions
//	uv sync --frozen, --no-build              https://docs.astral.sh/uv/reference/cli/#uv-sync
//	uv tool install --force                   https://docs.astral.sh/uv/reference/cli/#uv-tool-install
//	uv's exclude-newer setting (release-age gate) still applies.
var uvEnv = []string{noColor}

func uvProject(r Request) Spec {
	s := Spec{
		Commands:      []Cmd{cmd(uvEnv, "uv", "lock", "--upgrade-package", r.Name+"=="+r.Version, "--no-build")},
		ChangesFiles:  []string{"pyproject.toml", "uv.lock"},
		Reversibility: model.Reversible,
		UndoNote:      "Undo restores uv.lock.",
	}
	if r.Exists(".venv") {
		sync := cmd(uvEnv, "uv", "sync", "--frozen", "--no-build")
		s.Commands = append(s.Commands, sync)
		s.Undo = []Cmd{sync}
		s.Reversibility = model.ReversibleOnline
		s.UndoNote = "Undo restores uv.lock, then re-syncs .venv (uses uv's cache, may need the network)."
	}
	return s
}

// uv tool: reinstall the tool at the exact version. The old environment is
// replaced, so undo reinstalls the previous version.
func uvToolGlobal(r Request) Spec {
	return Spec{
		Commands:      []Cmd{cmd(uvEnv, "uv", "tool", "install", r.Name+"=="+r.Version, "--force", "--no-build")},
		Undo:          []Cmd{cmd(uvEnv, "uv", "tool", "install", r.Name+"=="+r.From, "--force", "--no-build")},
		Reversibility: model.ReversibleOnline,
		UndoNote:      "Undo reinstalls the previous version (may need the network).",
	}
}
