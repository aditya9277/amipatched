package consent

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"unicode/utf16"

	"github.com/aditya9277/amipatched/internal/safeexec"
)

// Windows: Windows PowerShell (from %SystemRoot%\System32\WindowsPowerShell)
// showing a System.Windows.Forms.MessageBox.
//
// The script is passed with -EncodedCommand (base64 of UTF-16LE), the
// documented way to hand PowerShell a script without any command-line
// quoting. The dialog text is not written into the script as a PowerShell
// string: it is embedded as base64 and decoded at run time, so PowerShell
// never parses a single character of it. The base64 alphabet (A-Z a-z 0-9
// + / =) can't close a quoted string or start an expression.
//
// -EncodedCommand isn't subject to the script execution policy, so no
// "-ExecutionPolicy Bypass" is needed. MessageBox can't rename its buttons,
// so the text tells the user that "Yes" approves; "No" (button 2) is the
// default.

const powershellScript = `$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$utf8 = [System.Text.Encoding]::UTF8
$title = $utf8.GetString([System.Convert]::FromBase64String('@TITLE@'))
$text = $utf8.GetString([System.Convert]::FromBase64String('@TEXT@'))
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$answer = [System.Windows.Forms.MessageBox]::Show($owner, $text, $title,
  [System.Windows.Forms.MessageBoxButtons]::YesNo,
  [System.Windows.Forms.MessageBoxIcon]::@ICON@,
  [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
if ($answer -eq [System.Windows.Forms.DialogResult]::Yes) { 'button:yes' } else { 'button:no' }
`

func powershellBackend(path string) backend {
	return backend{
		name:  "powershell",
		argv:  func(box dialogBox) ([]string, error) { return powershellArgv(path, box), nil },
		parse: parsePowershell,
	}
}

func powershellArgv(path string, box dialogBox) []string {
	text := box.Text + "\n\nChoose Yes to " + strings.ToLower(box.Confirm) + ", or No to cancel."
	return []string{path, "-NoProfile", "-NonInteractive", "-Sta", "-WindowStyle", "Hidden",
		"-EncodedCommand", encodePowerShell(powershellDialogScript(box.Title, text, box.Caution))}
}

// powershellDialogScript fills the template. Only base64 strings and one of
// two fixed icon names are substituted.
func powershellDialogScript(title, text string, caution bool) string {
	icon := "Question"
	if caution {
		icon = "Warning"
	}
	return strings.NewReplacer(
		"@TITLE@", base64.StdEncoding.EncodeToString([]byte(title)),
		"@TEXT@", base64.StdEncoding.EncodeToString([]byte(text)),
		"@ICON@", icon,
	).Replace(powershellScript)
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

func parsePowershell(_ dialogBox, res *safeexec.Result) (choice, error) {
	if res.ExitCode != 0 {
		return choiceCancel, errDialogFailed
	}
	switch strings.TrimSpace(string(res.Stdout)) {
	case "button:yes":
		return choiceConfirm, nil
	case "button:no":
		return choiceCancel, nil
	}
	return choiceCancel, errDialogFailed
}
