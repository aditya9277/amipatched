package consent

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/safeexec"
)

// macOS: /usr/bin/osascript running a fixed AppleScript.
//
// The script below is a constant. Everything that varies (title, text,
// button labels) is passed as arguments after the script and read inside
// `on run argv`. AppleScript never parses that text as code, so there is no
// quoting to get wrong. A fixed first argument after "--" makes sure no
// later argument (say, text starting with "-e") is mistaken for an option.
//
// The script prints exactly one of: "button:<label>", "gave up" or
// "cancelled". Cancel is both the default button (Enter) and the cancel
// button (Escape), so only a deliberate click on the approve button approves.

const osascriptMarker = "amipatched-consent-v1"

var osascriptLines = []string{
	`on run argv`,
	`set dialogTitle to item 2 of argv`,
	`set dialogText to item 3 of argv`,
	`set iconKind to item 4 of argv`,
	`set waitSeconds to (item 5 of argv) as integer`,
	`set buttonList to items 6 thru -1 of argv`,
	`activate`,
	`try`,
	`if iconKind is "caution" then`,
	`set answer to display dialog dialogText with title dialogTitle buttons buttonList default button "Cancel" cancel button "Cancel" with icon caution giving up after waitSeconds`,
	`else`,
	`set answer to display dialog dialogText with title dialogTitle buttons buttonList default button "Cancel" cancel button "Cancel" with icon note giving up after waitSeconds`,
	`end if`,
	`on error number -128`,
	`return "cancelled"`,
	`end try`,
	`if gave up of answer then return "gave up"`,
	`return "button:" & (button returned of answer)`,
	`end run`,
}

func osascriptBackend(path string) backend {
	return backend{
		name:           "osascript",
		commandsButton: true,
		selfTimeout:    true,
		argv:           func(box dialogBox) ([]string, error) { return osascriptArgv(path, box), nil },
		parse:          parseOsascript,
	}
}

// osascriptArgv builds: osascript -e <line>... -- marker title text icon seconds buttons...
func osascriptArgv(path string, box dialogBox) []string {
	argv := []string{path}
	for _, l := range osascriptLines {
		argv = append(argv, "-e", l)
	}
	icon := "note"
	if box.Caution {
		icon = "caution"
	}
	argv = append(argv, "--", osascriptMarker, box.Title, box.Text, icon, strconv.Itoa(timeoutSeconds(box.Timeout)))
	if box.ShowCommands {
		argv = append(argv, buttonShowCommands)
	}
	return append(argv, buttonCancel, box.Confirm)
}

func parseOsascript(box dialogBox, res *safeexec.Result) (choice, error) {
	out := strings.TrimSpace(string(res.Stdout))
	if res.ExitCode != 0 {
		if strings.Contains(string(res.Stderr), "(-128)") { // "User canceled."
			return choiceCancel, nil
		}
		return choiceCancel, errDialogFailed
	}
	switch out {
	case "button:" + box.Confirm:
		return choiceConfirm, nil
	case "button:" + buttonShowCommands:
		if box.ShowCommands {
			return choiceShowCommands, nil
		}
	case "gave up":
		return choiceTimeout, nil
	}
	return choiceCancel, nil // "cancelled", "button:Cancel" or anything unexpected
}

// timeoutSeconds rounds a timeout up to whole seconds (at least 1).
func timeoutSeconds(d time.Duration) int {
	return max(1, int(math.Ceil(d.Seconds())))
}
