//go:build darwin

package consent

// osascriptPath is the only osascript amipatched will run. safeexec's
// system directories on macOS also include Homebrew's bin folders, which
// the user (or anything running as the user) can write to; a fake
// "osascript" there must never get to answer an approval.
const osascriptPath = "/usr/bin/osascript"

func platformDialogs() []backend {
	if remoteSession() {
		return nil
	}
	if p, err := systemPath("osascript"); err != nil || p != osascriptPath {
		return nil
	}
	return []backend{osascriptBackend(osascriptPath)}
}
