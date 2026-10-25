package notify

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/amipatched/amipatched/internal/safeexec"
	"github.com/amipatched/amipatched/internal/textsafe"
)

// How notifications stay harmless:
//
//   - They only inform. No buttons, no actions, no "click to fix": the one
//     way to change anything is `amipatched apply`, which asks for approval
//     in its own dialog. A notification that could approve something would
//     be a second, weaker consent channel.
//   - Titles and bodies may contain names that came from outside (a package
//     name, a runtime version), so they are sanitized with textsafe.Clean
//     and capped (title 60, body 200 characters).
//   - The text reaches the notification tool as separate argv elements (or
//     base64 inside a PowerShell script), never pasted into script source.
//   - On a headless machine (SSH session, no display) nothing is shown.

const (
	maxTitle = 60
	maxBody  = 200
	timeout  = 15 * time.Second
)

// Test seams. Production code never changes these.
var (
	getenv     = os.Getenv
	systemPath = safeexec.SystemPath
	runCommand = safeexec.Run
)

// errNotifyFailed is returned when the notification tool ran but failed.
var errNotifyFailed = errors.New("the desktop notification could not be shown")

func desktop(ctx context.Context, title, body string) error {
	title, body = clip(title, maxTitle), clip(body, maxBody)
	if title == "" {
		title = "amipatched"
	}
	argv := platformArgv(title, body)
	if argv == nil {
		return nil // headless, or no notification tool: nothing to do
	}
	res, err := runCommand(ctx, argv, safeexec.Options{Timeout: timeout, MaxOut: 4096})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%w (exit code %d)", errNotifyFailed, res.ExitCode)
	}
	return nil
}

// headless reports a session without a screen to notify on.
func headless() bool {
	return getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" || getenv("SSH_CLIENT") != ""
}

// clip sanitizes s and shortens it to at most n runes, ending with "…" if cut.
func clip(s string, n int) string {
	s = textsafe.Clean(s, 0)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:n-1])) + "…"
}

// --- macOS ---

// osascriptPath is the only osascript amipatched runs (Homebrew's bin
// folders, also on safeexec's macOS list, are writable by the user).
const osascriptPath = "/usr/bin/osascript"

// osascriptNotifyLines is a constant script; title and body arrive as
// arguments after "--" and a fixed marker.
var osascriptNotifyLines = []string{
	`on run argv`,
	`display notification (item 3 of argv) with title (item 2 of argv)`,
	`end run`,
}

func osascriptArgv(path, title, body string) []string {
	argv := []string{path}
	for _, l := range osascriptNotifyLines {
		argv = append(argv, "-e", l)
	}
	return append(argv, "--", "amipatched-notify-v1", title, body)
}

// --- Linux ---

// notifySendArgv passes title and body after "--" so neither can be read as
// an option. Notification servers may render simple markup in the body, so
// markup characters are escaped.
func notifySendArgv(path, title, body string) []string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(body)
	return []string{path, "--app-name=amipatched", "--urgency=normal", "--", title, esc}
}

// --- Windows ---

// toastScript shows a Windows toast via the WinRT API. Title and body are
// base64 literals decoded at run time and inserted as XML text nodes
// (CreateTextNode), so neither PowerShell nor the toast XML parser ever
// interprets them. The toast is attributed to PowerShell's well-known app
// ID because amipatched has no registered app identity.
const toastScript = `$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.Encoding]::UTF8
$title = $utf8.GetString([System.Convert]::FromBase64String('@TITLE@'))
$body = $utf8.GetString([System.Convert]::FromBase64String('@BODY@'))
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$texts = $xml.GetElementsByTagName('text')
$texts.Item(0).AppendChild($xml.CreateTextNode($title)) | Out-Null
$texts.Item(1).AppendChild($xml.CreateTextNode($body)) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
`

func powershellArgv(path, title, body string) []string {
	script := strings.NewReplacer(
		"@TITLE@", base64.StdEncoding.EncodeToString([]byte(title)),
		"@BODY@", base64.StdEncoding.EncodeToString([]byte(body)),
	).Replace(toastScript)
	return []string{path, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encodePowerShell(script)}
}

// encodePowerShell returns base64(UTF-16LE(script)), the format
// -EncodedCommand expects.
func encodePowerShell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}
