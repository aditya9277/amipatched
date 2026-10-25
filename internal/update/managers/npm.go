package managers

import "github.com/amipatched/amipatched/internal/model"

// npm: lockfile first, then (only if node_modules exists) a clean install
// from the new lockfile. Install scripts are off twice over: the
// --ignore-scripts flag and npm_config_ignore_scripts in the environment.
//
// Docs (verified 2026-10-26):
//
//	npm install --package-lock-only  https://docs.npmjs.com/cli/v11/commands/npm-install
//	  (rewrites package.json and package-lock.json, creates no node_modules)
//	npm update --package-lock-only    https://docs.npmjs.com/cli/v11/commands/npm-update
//	  and https://docs.npmjs.com/cli/v11/using-npm/config#package-lock-only
//	  (moves a dependency, including transitive copies, within existing ranges)
//	npm ci                            https://docs.npmjs.com/cli/v11/commands/npm-ci
//	  (deletes node_modules itself and installs exactly the lockfile; needs the
//	  network unless the cache already has every tarball)
//	npm_config_* environment          https://docs.npmjs.com/cli/v11/using-npm/config#environment-variables
var npmEnv = []string{
	"npm_config_ignore_scripts=true",
	"npm_config_audit=false",
	"npm_config_fund=false",
	"npm_config_update_notifier=false",
	noColor,
}

func npmProject(r Request) Spec {
	s := Spec{
		ChangesFiles:  []string{"package.json", "package-lock.json"},
		Reversibility: model.Reversible, // restoring the two files is offline
	}
	if r.Exists("npm-shrinkwrap.json") {
		s.ChangesFiles = append(s.ChangesFiles, "npm-shrinkwrap.json")
	}
	if r.Direct {
		// Direct dependency: ask for the exact fixed version.
		s.Commands = append(s.Commands, cmd(npmEnv, "npm", "install", r.Name+"@"+r.Version,
			"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"))
	} else {
		// Transitive dependency: npm can only move it within the ranges its
		// parents allow. If that doesn't reach the fixed version, verification
		// fails and the step is rolled back.
		s.Commands = append(s.Commands, cmd(npmEnv, "npm", "update", r.Name,
			"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"))
		s.Note = "It's an indirect dependency, so npm can only update it as far as the packages that use it allow; if that isn't far enough, amipatched undoes the step."
	}
	if r.Exists("node_modules") {
		ci := cmd(npmEnv, "npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund")
		s.Commands = append(s.Commands, ci)
		s.Undo = []Cmd{ci} // reinstall node_modules from the restored lockfile
		s.Reversibility = model.ReversibleOnline
		s.UndoNote = "Undo restores package.json and package-lock.json, then reinstalls node_modules with npm ci (needs the network unless npm's cache has everything)."
	} else {
		s.UndoNote = "Undo restores package.json and package-lock.json."
	}
	return s
}

// npm -g: the old version isn't kept, so undo reinstalls it from the registry.
// https://docs.npmjs.com/cli/v11/commands/npm-install (the -g flag)
func npmGlobal(r Request) Spec {
	return Spec{
		Commands:      []Cmd{cmd(npmEnv, "npm", "install", "-g", r.Name+"@"+r.Version, "--ignore-scripts", "--no-audit", "--no-fund")},
		Undo:          []Cmd{cmd(npmEnv, "npm", "install", "-g", r.Name+"@"+r.From, "--ignore-scripts", "--no-audit", "--no-fund")},
		Reversibility: model.ReversibleOnline,
		UndoNote:      "Undo reinstalls the previous version from the npm registry.",
	}
}
