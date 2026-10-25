package managers

import "github.com/amipatched/amipatched/internal/model"

// composer: update one package (pinned to the exact version) and its
// dependencies, with scripts and plugins off.
//
// Docs (verified 2026-10-26): https://getcomposer.org/doc/03-cli.md#update-u-upgrade
//   - "composer update vendor/pkg:1.2.3" temporarily constrains the package to
//     that version without editing composer.json (it must fit the existing
//     constraint, or composer fails and we roll back).
//   - --with-dependencies also updates its dependencies (not root requirements).
//   - --no-scripts, --no-plugins, --no-interaction are global options.
//     Plugins are code that runs inside composer, so they stay off too.
var composerEnv = []string{"COMPOSER_NO_INTERACTION=1", noColor}

func composerProject(r Request) Spec {
	s := Spec{
		Commands: []Cmd{cmd(composerEnv, "composer", "update", r.Name+":"+r.Version,
			"--with-dependencies", "--no-scripts", "--no-plugins", "--no-interaction")},
		ChangesFiles:  []string{"composer.json", "composer.lock"},
		Reversibility: model.Reversible,
		UndoNote:      "Undo restores composer.json and composer.lock.",
	}
	if r.Exists("vendor") {
		// composer update also rewrote vendor/; put it back to the old lockfile.
		s.Undo = []Cmd{cmd(composerEnv, "composer", "install", "--no-scripts", "--no-plugins", "--no-interaction")}
		s.Reversibility = model.ReversibleOnline
		s.UndoNote = "Undo restores composer.json and composer.lock, then reinstalls vendor/ (may need the network)."
	}
	return s
}
