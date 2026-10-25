package managers

import "github.com/amipatched/amipatched/internal/model"

// bun: update the lockfile only, then install from it if node_modules exists.
//
// Docs (verified 2026-10-26): https://bun.sh/docs/cli/update, https://bun.sh/docs/cli/install
//   - "bun update <name>@<version>" moves the package.json entry; the bare
//     name also updates transitive copies.
//   - --lockfile-only: "Generate a lockfile without installing dependencies".
//   - --ignore-scripts: bun runs dependency scripts only for trustedDependencies
//     anyway; the flag also stops the project's own lifecycle scripts.
//   - bun.lock (text) is the default since bun 1.2; bun.lockb is the legacy binary one.
var bunEnv = []string{noColor}

func bunProject(r Request) Spec {
	lock := "bun.lock"
	if !r.Exists("bun.lock") && r.Exists("bun.lockb") {
		lock = "bun.lockb"
	}
	s := Spec{
		ChangesFiles:  []string{"package.json", lock},
		Reversibility: model.Reversible,
	}
	if r.Direct {
		s.Commands = append(s.Commands, cmd(bunEnv, "bun", "update", r.Name+"@"+r.Version, "--lockfile-only", "--ignore-scripts"))
	} else {
		s.Commands = append(s.Commands, cmd(bunEnv, "bun", "update", r.Name, "--lockfile-only", "--ignore-scripts"))
		s.Note = "It's an indirect dependency, so bun can only update it as far as the packages that use it allow; if that isn't far enough, amipatched undoes the step."
	}
	if r.Exists("node_modules") {
		install := cmd(bunEnv, "bun", "install", "--frozen-lockfile", "--ignore-scripts")
		s.Commands = append(s.Commands, install)
		s.Undo = []Cmd{install}
		s.Reversibility = model.ReversibleOnline
		s.UndoNote = "Undo restores package.json and " + lock + ", then reinstalls node_modules (may need the network)."
	} else {
		s.UndoNote = "Undo restores package.json and " + lock + "."
	}
	return s
}
