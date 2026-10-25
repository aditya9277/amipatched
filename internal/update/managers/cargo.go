package managers

import "github.com/amipatched/amipatched/internal/model"

// cargo: pin one crate in Cargo.lock. Nothing is built.
//
// Docs (verified 2026-10-26):
//
//	cargo update <spec> --precise <ver>  https://doc.rust-lang.org/cargo/commands/cargo-update.html
//	  (the package spec is positional in the current synopsis)
//	cargo install --version --locked     https://doc.rust-lang.org/cargo/commands/cargo-install.html
//	  (compiles the crate, so its build.rs and proc-macros run)
var cargoEnv = []string{}

func cargoProject(r Request) Spec {
	return Spec{
		Commands:      []Cmd{cmd(cargoEnv, "cargo", "update", r.Name, "--precise", r.Version)},
		ChangesFiles:  []string{"Cargo.lock"},
		Reversibility: model.Reversible,
		UndoNote:      "Undo restores Cargo.lock.",
	}
}

func cargoInstallGlobal(r Request) Spec {
	return Spec{
		Commands:      []Cmd{cmd(cargoEnv, "cargo", "install", r.Name, "--version", r.Version, "--locked")},
		Undo:          []Cmd{cmd(cargoEnv, "cargo", "install", r.Name, "--version", r.From, "--locked")},
		Reversibility: model.ReversibleOnline,
		NeedsBuild:    true,
		Warnings:      []string{"cargo install compiles " + r.Name + " from source, which runs its build scripts. That can take a while."},
		UndoNote:      "Undo compiles and installs the previous version again (needs the network).",
	}
}
