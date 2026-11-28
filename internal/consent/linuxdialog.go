package consent

import (
	"strconv"
	"strings"

	"github.com/aditya9277/amipatched/internal/safeexec"
)

// Linux: zenity (GNOME and most desktops) or kdialog (KDE), from fixed
// system paths. The text is one argv element each time. Both tools
// interpret markup in the text, so it is escaped here: an "<a href=...>" in
// a package name shows up as those literal characters, not as a link.

// --- zenity ---

func zenityBackend(path string) backend {
	return backend{
		name:           "zenity",
		commandsButton: true,
		selfTimeout:    true,
		argv:           func(box dialogBox) ([]string, error) { return zenityArgv(path, box), nil },
		parse:          parseZenity,
	}
}

// zenityArgv builds a --question dialog. Every option is written as
// "--name=value" in a single argv element, so a value starting with "-" can
// never be read as another option.
func zenityArgv(path string, box dialogBox) []string {
	argv := []string{
		path, "--question",
		"--title=" + box.Title,
		"--text=" + zenityEscape(box.Text),
		"--ok-label=" + box.Confirm,
		"--cancel-label=" + buttonCancel,
		"--default-cancel",
		"--timeout=" + strconv.Itoa(timeoutSeconds(box.Timeout)),
		"--width=560",
	}
	if box.ShowCommands {
		argv = append(argv, "--extra-button="+buttonShowCommands)
	}
	return argv
}

// zenityEscape makes text safe for zenity's --text. zenity first expands C
// escapes (so "\n" typed in a package name would become a line break) and
// then renders Pango markup, so both backslashes and markup characters are
// escaped. --no-markup would also work on new versions, but escaping works
// on every version.
func zenityEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// parseZenity: exit 0 = OK button, 1 = Cancel or the extra button (whose
// label is printed), 5 = timeout, anything else = zenity failed.
func parseZenity(box dialogBox, res *safeexec.Result) (choice, error) {
	if displayError(res.Stderr) {
		return choiceCancel, errDialogFailed
	}
	switch res.ExitCode {
	case 0:
		return choiceConfirm, nil
	case 1:
		if box.ShowCommands && strings.TrimSpace(string(res.Stdout)) == buttonShowCommands {
			return choiceShowCommands, nil
		}
		return choiceCancel, nil
	case 5:
		return choiceTimeout, nil
	}
	return choiceCancel, errDialogFailed
}

// --- kdialog ---

// kdialog has no timeout and no third custom button, so amipatched enforces
// the timeout itself and lists the commands in the main text.
func kdialogBackend(path string) backend {
	return backend{
		name:  "kdialog",
		argv:  func(box dialogBox) ([]string, error) { return kdialogArgv(path, box), nil },
		parse: parseKdialog,
	}
}

// kdialogArgv uses --warningyesno, whose default button is "No" (KDE marks
// it as a dangerous action), relabelled as Update / Cancel.
func kdialogArgv(path string, box dialogBox) []string {
	return []string{
		path,
		"--title", box.Title,
		"--warningyesno", kdialogText(box.Text),
		"--yes-label", box.Confirm,
		"--no-label", buttonCancel,
	}
}

// kdialogText forces Qt rich text (by wrapping in <qt>) and escapes the
// content. Without the wrapper Qt guesses whether text is HTML, and a
// package name could flip that guess. The text also never starts with "-".
func kdialogText(s string) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\n", "<br>").Replace(s)
	return "<qt>" + esc + "</qt>"
}

// parseKdialog: exit 0 = yes, 1 = no, 2 = cancel, anything else = failed.
func parseKdialog(_ dialogBox, res *safeexec.Result) (choice, error) {
	if displayError(res.Stderr) {
		return choiceCancel, errDialogFailed
	}
	switch res.ExitCode {
	case 0:
		return choiceConfirm, nil
	case 1, 2:
		return choiceCancel, nil
	}
	return choiceCancel, errDialogFailed
}

// displayError recognizes "couldn't reach the display" messages from GTK and
// Qt. Some of those exit with code 1, which would otherwise look like Cancel.
func displayError(stderr []byte) bool {
	s := strings.ToLower(string(stderr))
	for _, m := range []string{"cannot open display", "could not connect to display", "cannot connect to x server", "failed to open display", "unknown option"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}
