package consent

import (
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/aditya9277/amipatched/internal/safeexec"
)

// hostile is text an attacker might get into a dialog through a package or
// folder name. It must reach every dialog tool as data, never as code.
const hostile = `x" & (do shell script "touch /tmp/pwned") & "` + "\n" + `-e <b>bold</b> &amp; \n $(id) ' end run`

func testBox() dialogBox {
	return dialogBox{Title: "amipatched", Text: hostile, Confirm: buttonUpdate, ShowCommands: true, Caution: true, Timeout: 90 * time.Second}
}

func TestOsascriptArgv(t *testing.T) {
	argv := osascriptArgv("/usr/bin/osascript", testBox())
	if argv[0] != "/usr/bin/osascript" {
		t.Fatalf("argv[0] = %q", argv[0])
	}
	// Every -e element is a fixed script line; the hostile text is not in any of them.
	i := 1
	for ; i < len(argv) && argv[i] == "-e"; i += 2 {
		if !slices.Contains(osascriptLines, argv[i+1]) {
			t.Errorf("script line %q is not one of the constant lines", argv[i+1])
		}
	}
	want := []string{"--", osascriptMarker, "amipatched", hostile, "caution", "90", buttonShowCommands, buttonCancel, buttonUpdate}
	if !slices.Equal(argv[i:], want) {
		t.Errorf("arguments after the script:\n got %q\nwant %q", argv[i:], want)
	}
	script := strings.Join(osascriptLines, "\n")
	for _, must := range []string{`default button "Cancel"`, `cancel button "Cancel"`, "giving up after waitSeconds", "with icon caution", "activate", "on run argv"} {
		if !strings.Contains(script, must) {
			t.Errorf("script missing %q", must)
		}
	}

	box := testBox()
	box.Caution, box.ShowCommands = false, false
	argv = osascriptArgv("/usr/bin/osascript", box)
	if got := argv[len(argv)-4:]; !slices.Equal(got, []string{"note", "90", buttonCancel, buttonUpdate}) {
		t.Errorf("two-button tail = %q", got)
	}
}

func TestParseOsascript(t *testing.T) {
	box := testBox()
	cases := []struct {
		res  safeexec.Result
		want choice
		fail bool
	}{
		{safeexec.Result{Stdout: []byte("button:Update\n")}, choiceConfirm, false},
		{safeexec.Result{Stdout: []byte("button:Show commands\n")}, choiceShowCommands, false},
		{safeexec.Result{Stdout: []byte("button:Cancel\n")}, choiceCancel, false},
		{safeexec.Result{Stdout: []byte("cancelled\n")}, choiceCancel, false},
		{safeexec.Result{Stdout: []byte("gave up\n")}, choiceTimeout, false},
		{safeexec.Result{Stdout: []byte("button:Update extra\n")}, choiceCancel, false}, // unknown output never approves
		{safeexec.Result{Stdout: []byte("button:update\n")}, choiceCancel, false},
		{safeexec.Result{ExitCode: 1, Stderr: []byte("execution error: User canceled. (-128)")}, choiceCancel, false},
		{safeexec.Result{ExitCode: 1, Stdout: []byte("button:Update"), Stderr: []byte("execution error: No user interaction allowed. (-1713)")}, choiceCancel, true},
	}
	for _, c := range cases {
		got, err := parseOsascript(box, &c.res)
		if got != c.want || (err != nil) != c.fail {
			t.Errorf("%q / exit %d: got %v, %v", c.res.Stdout, c.res.ExitCode, got, err)
		}
	}
	box.ShowCommands = false
	if got, _ := parseOsascript(box, &safeexec.Result{Stdout: []byte("button:Show commands")}); got != choiceCancel {
		t.Error("a Show commands answer from the commands dialog must not loop")
	}
}

func TestZenityArgv(t *testing.T) {
	argv := zenityArgv("/usr/bin/zenity", testBox())
	want := []string{
		"/usr/bin/zenity", "--question",
		"--title=amipatched",
		"--text=" + `x" &amp; (do shell script "touch /tmp/pwned") &amp; "` + "\n" + `-e &lt;b&gt;bold&lt;/b&gt; &amp;amp; \\n $(id) ' end run`,
		"--ok-label=Update", "--cancel-label=Cancel", "--default-cancel", "--timeout=90", "--width=560",
		"--extra-button=Show commands",
	}
	if !slices.Equal(argv, want) {
		t.Errorf("zenity argv:\n got %q\nwant %q", argv, want)
	}
	for _, a := range argv[2:] {
		if !strings.HasPrefix(a, "--") {
			t.Errorf("every zenity option must be a single --name=value element, got %q", a)
		}
	}
}

func TestParseZenity(t *testing.T) {
	box := testBox()
	cases := []struct {
		res  safeexec.Result
		want choice
		fail bool
	}{
		{safeexec.Result{ExitCode: 0}, choiceConfirm, false},
		{safeexec.Result{ExitCode: 1}, choiceCancel, false},
		{safeexec.Result{ExitCode: 1, Stdout: []byte("Show commands\n")}, choiceShowCommands, false},
		{safeexec.Result{ExitCode: 5}, choiceTimeout, false},
		{safeexec.Result{ExitCode: 255}, choiceCancel, true},
		{safeexec.Result{ExitCode: 1, Stderr: []byte("Gtk-WARNING **: cannot open display: :0")}, choiceCancel, true},
	}
	for _, c := range cases {
		got, err := parseZenity(box, &c.res)
		if got != c.want || (err != nil) != c.fail {
			t.Errorf("exit %d %q: got %v, %v", c.res.ExitCode, c.res.Stdout, got, err)
		}
	}
}

func TestKdialogArgv(t *testing.T) {
	argv := kdialogArgv("/usr/bin/kdialog", testBox())
	want := []string{
		"/usr/bin/kdialog", "--title", "amipatched",
		"--warningyesno", `<qt>x" &amp; (do shell script "touch /tmp/pwned") &amp; "<br>-e &lt;b&gt;bold&lt;/b&gt; &amp;amp; \n $(id) ' end run</qt>`,
		"--yes-label", "Update", "--no-label", "Cancel",
	}
	if !slices.Equal(argv, want) {
		t.Errorf("kdialog argv:\n got %q\nwant %q", argv, want)
	}
	for res, want := range map[int]choice{0: choiceConfirm, 1: choiceCancel, 2: choiceCancel} {
		if got, err := parseKdialog(testBox(), &safeexec.Result{ExitCode: res}); got != want || err != nil {
			t.Errorf("kdialog exit %d: %v %v", res, got, err)
		}
	}
	if _, err := parseKdialog(testBox(), &safeexec.Result{ExitCode: 134}); err == nil {
		t.Error("kdialog crash should be a failure, not an answer")
	}
}

func TestPowershellArgv(t *testing.T) {
	argv := powershellArgv(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, testBox())
	wantPrefix := []string{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Sta", "-WindowStyle", "Hidden", "-EncodedCommand"}
	if !slices.Equal(argv[:len(wantPrefix)], wantPrefix) || len(argv) != len(wantPrefix)+1 {
		t.Fatalf("powershell argv = %q", argv)
	}
	if slices.Contains(argv, "Bypass") {
		t.Error("execution policy bypass is not needed for -EncodedCommand")
	}
	script := decodePowerShell(t, argv[len(argv)-1])
	if strings.Contains(script, "pwned") || strings.Contains(script, "bold") {
		t.Fatal("the dialog text must not appear in the PowerShell source")
	}
	for _, must := range []string{"MessageBoxButtons]::YesNo", "MessageBoxDefaultButton]::Button2", "MessageBoxIcon]::Warning", "FromBase64String", "'button:yes'"} {
		if !strings.Contains(script, must) {
			t.Errorf("script missing %q", must)
		}
	}
	// The embedded base64 decodes back to the exact text plus the Yes/No hint.
	start := strings.Index(script, "$text = $utf8.GetString([System.Convert]::FromBase64String('")
	if start < 0 {
		t.Fatal("text literal not found")
	}
	rest := script[start+len("$text = $utf8.GetString([System.Convert]::FromBase64String('"):]
	b64 := rest[:strings.IndexByte(rest, '\'')]
	text, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != hostile+"\n\nChoose Yes to update, or No to cancel." {
		t.Errorf("decoded text = %q", text)
	}
	if strings.ContainsAny(b64, `'"$();`+"`") {
		t.Error("base64 literal contains PowerShell syntax characters")
	}

	for out, want := range map[string]choice{"button:yes\r\n": choiceConfirm, "button:no\r\n": choiceCancel} {
		if got, err := parsePowershell(testBox(), &safeexec.Result{Stdout: []byte(out)}); got != want || err != nil {
			t.Errorf("%q: %v %v", out, got, err)
		}
	}
	if _, err := parsePowershell(testBox(), &safeexec.Result{ExitCode: 1}); err == nil {
		t.Error("PowerShell failure must be a dialog failure")
	}
}

func decodePowerShell(t *testing.T, enc string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(b)%2 != 0 {
		t.Fatalf("bad -EncodedCommand: %v", err)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func TestTimeoutSeconds(t *testing.T) {
	for d, want := range map[time.Duration]int{0: 1, 500 * time.Millisecond: 1, 5 * time.Minute: 300, 1500 * time.Millisecond: 2} {
		if got := timeoutSeconds(d); got != want {
			t.Errorf("timeoutSeconds(%v) = %d, want %d", d, got, want)
		}
	}
}
