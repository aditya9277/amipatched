package managers

import "github.com/amipatched/amipatched/internal/model"

// Homebrew: refresh the formula list once, then upgrade the formula.
//
// Docs (verified 2026-10-26): https://docs.brew.sh/Manpage
//   - "brew upgrade --formula <name>": --formula avoids any cask with the same name.
//   - -y / --no-ask: ask mode is the default for upgrade in Homebrew 7; we
//     already have the human's approval, and there's no terminal to answer.
//   - HOMEBREW_NO_AUTO_UPDATE=1: no implicit "brew update" (we run it as its
//     own, visible step instead).
//   - HOMEBREW_NO_INSTALL_CLEANUP=1: the old version stays in the Cellar.
//   - Versioned formulae (php@8.3) only get releases from their own line
//     (https://docs.brew.sh/Versions).
//   - Homebrew refuses to run as root, so there's never a sudo here.
//
// Homebrew has no documented way to switch back to an old keg (brew switch is
// gone), so a brew upgrade is reversible-online at best: the old files are
// still there, but going back is a manual step.
var brewEnv = []string{"HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_INSTALL_CLEANUP=1", "HOMEBREW_NO_ENV_HINTS=1"}

// BrewUpdate is the prerequisite step: it refreshes Homebrew's list of
// available versions (and Homebrew itself). Installed software is unchanged.
func BrewUpdate() Spec {
	return Spec{
		Commands:      []Cmd{cmd(brewEnv, "brew", "update")},
		Risk:          model.RiskPatch,
		Reversibility: model.Reversible,
		UndoNote:      "Nothing to undo: this only refreshes Homebrew's list of available versions.",
	}
}

func brewUpgrade(r Request) Spec {
	return Spec{
		Commands:      []Cmd{cmd(brewEnv, "brew", "upgrade", "--formula", "-y", r.Name)},
		Reversibility: model.ReversibleOnline,
		VerifyAtLeast: true,
		UndoNote:      "The old version stays in Homebrew's Cellar, but Homebrew has no command to switch back to it. Ask for help (or reinstall the old version) if the new one causes trouble.",
	}
}
