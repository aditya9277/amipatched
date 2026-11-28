package consent

import (
	"os"
	"time"

	"github.com/aditya9277/amipatched/internal/safeexec"
)

// Choosing the approval channel.
//
// A dialog is used when there is a desktop session to show it in. Over SSH
// a dialog would pop up on whatever screen is attached to the remote machine
// (or nowhere), so a remote session always uses the terminal code instead,
// and so does --tty. If neither a dialog nor a terminal is available (for
// example inside an agent's sandboxed shell with no display and no
// controlling terminal), the answer is ErrNoChannel: amipatched never falls
// back to reading stdin, because whoever started the process controls stdin.

// Test seams. Production code never changes these.
var (
	getenv     = os.Getenv
	systemPath = safeexec.SystemPath
	now        = time.Now
)

func available(forceTTY bool) string {
	if !forceTTY && len(findDialogs()) > 0 {
		return "dialog"
	}
	if terminalAvailable() {
		return "tty"
	}
	return ""
}

// remoteSession reports an SSH login, where a dialog can't reach the person.
func remoteSession() bool {
	return getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" || getenv("SSH_CLIENT") != ""
}

// hasDisplay reports a Linux/BSD graphical session.
func hasDisplay() bool {
	return getenv("DISPLAY") != "" || getenv("WAYLAND_DISPLAY") != ""
}

// terminalAvailable reports whether the controlling terminal can be opened.
func terminalAvailable() bool {
	t, err := openTerminal()
	if err != nil {
		return false
	}
	t.Close()
	return true
}
