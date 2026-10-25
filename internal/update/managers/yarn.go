package managers

import "github.com/amipatched/amipatched/internal/model"

// yarn comes in two very different versions. A Yarn 2+ ("berry") yarn.lock
// starts with a __metadata block; a classic (1.x) one starts with
// "# yarn lockfile v1".
//
// Yarn berry docs (verified 2026-10-26): https://yarnpkg.com/cli/up, https://yarnpkg.com/cli/install
//   - "yarn up <name>@<version> --mode=update-lockfile" changes package.json and
//     yarn.lock without linking (it still downloads into the cache).
//   - "yarn up -R <name>" re-resolves a transitive dependency; it takes no version.
//   - --mode=skip-build turns off build scripts for an install.
//   - CI=1 must NOT be set: berry then defaults to --immutable and refuses to
//     change the lockfile.
//   - npmMinimalAgeGate (on by default since 4.15) still applies.
//
// Yarn classic docs: https://classic.yarnpkg.com/en/docs/cli/upgrade
//   - "yarn upgrade <name>@<version>" also updates package.json and always
//     installs into node_modules (there is no lockfile-only mode).
//   - --ignore-scripts is a global flag (yarn --help lists it).
var yarnEnv = []string{noColor}

func yarnProject(r Request) Spec {
	if r.YarnBerry {
		return yarnBerry(r)
	}
	return yarnClassic(r)
}

func yarnBerry(r Request) Spec {
	if r.YarnProjectCode {
		// "yarnPath" or "plugins" in .yarnrc.yml make yarn run JavaScript stored
		// in the repo. amipatched never runs a project's own code to update it.
		return Spec{
			Skip:   "this project's .yarnrc.yml runs a Yarn release or plugins stored in the project, and amipatched never runs a project's own code",
			Manual: []string{"If you trust this project, run in " + r.Dir + ": yarn up " + r.Name + "@" + r.Version},
		}
	}
	s := Spec{
		ChangesFiles:  []string{"package.json", "yarn.lock"},
		Reversibility: model.Reversible,
	}
	if r.Direct {
		s.Commands = append(s.Commands, cmd(yarnEnv, "yarn", "up", r.Name+"@"+r.Version, "--mode=update-lockfile"))
		s.Note = "Yarn writes the exact version into package.json."
	} else {
		s.Commands = append(s.Commands, cmd(yarnEnv, "yarn", "up", "-R", r.Name, "--mode=update-lockfile"))
		s.Note = "It's an indirect dependency, so yarn can only update it as far as the packages that use it allow; if that isn't far enough, amipatched undoes the step."
	}
	// Installed state is node_modules or Plug'n'Play's .pnp.cjs.
	if r.Exists("node_modules") || r.Exists(".pnp.cjs") {
		install := cmd(yarnEnv, "yarn", "install", "--immutable", "--mode=skip-build")
		s.Commands = append(s.Commands, install)
		s.Undo = []Cmd{install}
		s.Reversibility = model.ReversibleOnline
		for _, f := range []string{".pnp.cjs", ".pnp.loader.mjs"} {
			if r.Exists(f) {
				s.ChangesFiles = append(s.ChangesFiles, f)
			}
		}
		s.UndoNote = "Undo restores package.json and yarn.lock, then reinstalls (may need the network)."
	} else {
		s.UndoNote = "Undo restores package.json and yarn.lock."
	}
	return s
}

func yarnClassic(r Request) Spec {
	if !r.Direct {
		// Classic yarn has no safe way to move a transitive dependency to an
		// exact version without editing package.json "resolutions".
		return Spec{
			Skip: "Yarn 1 can't update an indirect dependency to an exact version by itself.",
			Manual: []string{
				`Add "resolutions": {"` + r.Name + `": "` + r.Version + `"} to package.json`,
				"Then run: yarn install --ignore-scripts",
			},
		}
	}
	install := cmd(yarnEnv, "yarn", "install", "--frozen-lockfile", "--ignore-scripts")
	return Spec{
		Commands:      []Cmd{cmd(yarnEnv, "yarn", "upgrade", r.Name+"@"+r.Version, "--ignore-scripts")},
		ChangesFiles:  []string{"package.json", "yarn.lock"},
		Undo:          []Cmd{install},
		Reversibility: model.ReversibleOnline, // yarn 1 always rewrites node_modules
		UndoNote:      "Undo restores package.json and yarn.lock, then reinstalls node_modules (may need the network).",
	}
}
