//go:build linux

package consent

import "strings"

// platformDialogs returns the dialog tools to try, in order: kdialog first on
// KDE (it matches the desktop), zenity first everywhere else.
func platformDialogs() []backend {
	if remoteSession() || !hasDisplay() {
		return nil
	}
	var zen, kde []backend
	if p, err := systemPath("zenity"); err == nil {
		zen = append(zen, zenityBackend(p))
	}
	if p, err := systemPath("kdialog"); err == nil {
		kde = append(kde, kdialogBackend(p))
	}
	if strings.Contains(strings.ToUpper(getenv("XDG_CURRENT_DESKTOP")), "KDE") {
		return append(kde, zen...)
	}
	return append(zen, kde...)
}
