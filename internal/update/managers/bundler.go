package managers

import (
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/version"
)

// bundler: update one gem in Gemfile.lock without installing anything.
//
// Docs (verified 2026-10-26, from the official man source
// github.com/ruby/rubygems lib/bundler/man/bundle-lock.1.ronn; https://bundler.io/man/bundle-lock.1.html):
//   - "bundle lock --update <gem>" re-resolves that gem and its dependencies
//     and writes only Gemfile.lock.
//   - There's no flag for an exact version. --patch/--minor with --strict
//     keeps bundler from going further than the kind of update we planned. If
//     it still lands on a version other than the planned one, verification
//     fails and the step is rolled back.
var rubyEnv = []string{noColor}

func bundlerProject(r Request) Spec {
	argv := []string{"bundle", "lock", "--update", r.Name}
	switch version.Bump(r.From, r.Version) {
	case "patch":
		argv = append(argv, "--patch", "--strict")
	case "minor":
		argv = append(argv, "--minor", "--strict")
	}
	return Spec{
		Commands:      []Cmd{cmd(rubyEnv, argv...)},
		ChangesFiles:  []string{"Gemfile", "Gemfile.lock"},
		Reversibility: model.Reversible,
		UndoNote:      "Undo restores Gemfile.lock.",
		Note:          "Bundler picks the newest version allowed; if that isn't " + r.Version + ", amipatched undoes the step.",
		// A Gemfile is Ruby code that bundler evaluates; say so before approval.
		Warnings: []string{"Bundler reads this project's Gemfile, which is Ruby code from the project: only approve if you trust it."},
	}
}
