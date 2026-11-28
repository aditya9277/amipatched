package managers

import "github.com/aditya9277/amipatched/internal/model"

// pnpm: update the lockfile only, then install from it if node_modules exists.
//
// Docs (verified 2026-10-26): https://pnpm.io/cli/update, https://pnpm.io/cli/install
//   - "pnpm update <name>@<version>" works for direct dependencies only; since
//     pnpm 11.23 a version on an indirect dependency is an error
//     (ERR_PNPM_UPDATE_VERSION_ON_INDIRECT_DEP), so transitive updates use the
//     bare name, which already searches the whole tree (--depth defaults to Infinity).
//   - --lockfile-only and --ignore-scripts are accepted by "pnpm update"
//     (tested with pnpm 11.5.1; pnpm rejects unknown flags).
//   - pnpm's own minimumReleaseAge (default 1 day since v11) still applies.
//   - --ignore-pnpmfile stops pnpm loading the project's .pnpmfile.cjs, whose
//     hooks are JavaScript from the repo (--ignore-scripts doesn't cover them).
var pnpmEnv = []string{noColor}

func pnpmProject(r Request) Spec {
	s := Spec{
		ChangesFiles:  []string{"package.json", "pnpm-lock.yaml"},
		Reversibility: model.Reversible,
	}
	if r.Direct {
		s.Commands = append(s.Commands, cmd(pnpmEnv, "pnpm", "update", r.Name+"@"+r.Version, "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile"))
	} else {
		s.Commands = append(s.Commands, cmd(pnpmEnv, "pnpm", "update", r.Name, "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile"))
		s.Note = "It's an indirect dependency, so pnpm can only update it as far as the packages that use it allow; if that isn't far enough, amipatched undoes the step."
	}
	if r.Exists("node_modules") {
		install := cmd(pnpmEnv, "pnpm", "install", "--frozen-lockfile", "--ignore-scripts", "--ignore-pnpmfile")
		s.Commands = append(s.Commands, install)
		s.Undo = []Cmd{install}
		s.Reversibility = model.ReversibleOnline
		s.UndoNote = "Undo restores package.json and pnpm-lock.yaml, then reinstalls node_modules (may need the network)."
	} else {
		s.UndoNote = "Undo restores package.json and pnpm-lock.yaml."
	}
	return s
}
