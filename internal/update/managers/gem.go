package managers

import "github.com/amipatched/amipatched/internal/model"

// gem: https://guides.rubygems.org/command-reference/#gem-install
//   - "gem install <name> -v <ver>" installs that exact version ("gem update"
//     takes no version). Native extensions are compiled; there's no switch to
//     skip that. The old version stays installed, and RubyGems prefers the
//     newest, so going back means uninstalling the new one: amipatched never
//     deletes, so this is marked irreversible.
func gemGlobal(r Request) Spec {
	return Spec{
		Commands:      []Cmd{cmd(rubyEnv, "gem", "install", r.Name, "-v", r.Version, "--no-document")},
		Reversibility: model.Irreversible,
		Warnings:      []string{"If " + r.Name + " has native extensions, gem install compiles them (there's no way to turn that off)."},
		UndoNote:      "The old version stays installed, but RubyGems uses the newest. To go back, uninstall the new one yourself: gem uninstall " + r.Name + " -v " + r.Version,
	}
}
