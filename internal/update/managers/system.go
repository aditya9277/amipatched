package managers

import "github.com/aditya9277/amipatched/internal/model"

// System packages (Linux): the only templates that use sudo. They are always
// Risk "system", so the consent dialog shows each one on its own, with the
// full command. None of them can be undone: distributions don't keep the old
// package around.
//
// sudo resets the environment (sudoers env_reset), so settings for the
// package manager go on sudo's command line as VAR=value. We don't pass -n:
// if sudo needs a password it asks on your terminal; without a terminal it
// fails and that is reported.
//
// Docs (verified 2026-10-26):
//   apt-get --only-upgrade -y  https://manpages.debian.org/trixie/apt/apt-get.8.en.html
//   DEBIAN_FRONTEND            https://manpages.debian.org/trixie/debconf-doc/debconf.7.en.html
//   --force-confold            keep your edited config files instead of prompting (dpkg(1))
//   dnf upgrade -y             https://dnf.readthedocs.io/en/latest/command_ref.html, https://dnf5.readthedocs.io/en/latest/commands/upgrade.8.html
//   apk upgrade <pkg>          https://man.archlinux.org/man/extra/apk-tools/apk-upgrade.8.en ("only those packages are upgraded")
//   sudo VAR=value             https://www.sudo.ws/docs/man/sudo.man/

func systemSpec(commands []Cmd, manual string) Spec {
	return Spec{
		Commands:      commands,
		Risk:          model.RiskSystem,
		Reversibility: model.Irreversible,
		VerifyAtLeast: true,
		UndoNote:      manual,
	}
}
