package consent

import (
	"context"
	"errors"
	"time"

	"github.com/aditya9277/amipatched/internal/safeexec"
)

// Why a dialog counts as a human decision:
//
// amipatched itself starts the dialog program (osascript, zenity, kdialog or
// PowerShell, always from a fixed system path, never from PATH) and reads the
// answer straight from that child process: its exit code and its output.
// The agent that ran `amipatched apply` never sees or touches that pipe, so
// nothing the agent prints, types or claims can produce an "Update" here.
// Only a click in the window can.
//
// The text goes to the dialog program as separate argv elements (or, on
// Windows, base64 inside the script), never pasted into script source, so a
// package name full of quotes can't turn into code.

// dialogBox is one dialog window.
type dialogBox struct {
	Title        string
	Text         string // plain text; each backend escapes it for its tool
	Confirm      string // label of the approve button
	ShowCommands bool   // offer a third "Show commands" button
	Caution      bool   // caution/warning icon
	Timeout      time.Duration
}

// choice is what the human did with a dialog box.
type choice int

const (
	choiceCancel       choice = iota // clicked Cancel, closed the window, pressed Escape/Enter
	choiceConfirm                    // clicked Update / Undo / Approve
	choiceShowCommands               // asked to see the exact commands
	choiceTimeout                    // nobody answered in time
)

// errDialogFailed means the dialog could not be shown at all (no GUI
// session, tool missing a feature, ...). The caller then tries the next tool
// and finally the terminal. It never means "the human said no".
var errDialogFailed = errors.New("the approval dialog could not be shown")

// backend knows how to show a dialogBox with one particular tool.
type backend struct {
	name string
	// commandsButton: the tool can show a third "Show commands" button.
	// Tools that can't (kdialog, Windows MessageBox) list the commands in
	// the main text instead.
	commandsButton bool
	// selfTimeout: the tool closes the dialog itself after box.Timeout and
	// reports that. Otherwise amipatched kills it when the time is up.
	selfTimeout bool
	argv        func(box dialogBox) ([]string, error)
	parse       func(box dialogBox, res *safeexec.Result) (choice, error)
}

// Test seams. Production code never changes these.
var (
	runCommand  = safeexec.Run
	findDialogs = platformDialogs
)

// askWithDialog shows the plan summary (and, if asked, the exact commands)
// and returns the human's decision: nil for approved, ErrDeclined,
// ErrTimeout, errDialogFailed or the context's error.
func askWithDialog(ctx context.Context, b backend, pr prompt, timeout time.Duration) error {
	deadline := now().Add(timeout)
	box := dialogBox{
		Title:   "amipatched",
		Confirm: pr.Confirm,
		Caution: pr.Caution,
		Timeout: timeout,
	}
	switch {
	case len(pr.Commands) == 0:
		box.Text = pr.mainText(maxMainText)
	case b.commandsButton:
		box.Text = pr.mainText(maxMainText)
		box.ShowCommands = true
	default:
		box.Text = pr.mainTextWithCommands(maxMainText + maxCommandsText)
	}
	c, err := runBox(ctx, b, box)
	if err == nil && c == choiceShowCommands {
		box.Text = pr.commandsText(maxCommandsText)
		box.ShowCommands = false
		box.Timeout = deadline.Sub(now())
		if box.Timeout < time.Second {
			return ErrTimeout
		}
		c, err = runBox(ctx, b, box)
	}
	if err != nil {
		return err
	}
	switch c {
	case choiceConfirm:
		return nil
	case choiceTimeout:
		return ErrTimeout
	default:
		return ErrDeclined
	}
}

// runBox starts the dialog process and waits for it.
func runBox(ctx context.Context, b backend, box dialogBox) (choice, error) {
	argv, err := b.argv(box)
	if err != nil {
		return choiceCancel, err
	}
	// The overall deadline is ours, not the tool's: if a tool hangs or has no
	// timeout of its own, amipatched closes it and reports "timed out".
	limit := box.Timeout
	if b.selfTimeout {
		limit += 15 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	res, err := runCommand(dctx, argv, safeexec.Options{Timeout: limit + 5*time.Second, MaxOut: 4096})
	switch {
	case ctx.Err() != nil:
		return choiceCancel, ctx.Err()
	case dctx.Err() != nil:
		return choiceTimeout, nil
	case err != nil || res == nil:
		return choiceCancel, errDialogFailed
	}
	return b.parse(box, res)
}
