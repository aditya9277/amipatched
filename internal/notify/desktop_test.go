package notify

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/amipatched/amipatched/internal/safeexec"
)

// TestMain makes sure no test ever shows a real notification.
func TestMain(m *testing.M) {
	runCommand = func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
		panic(fmt.Sprintf("test tried to run a real command: %q", argv))
	}
	systemPath = func(string) (string, error) { return "", errors.New("no system tools in tests") }
	getenv = func(string) string { return "" }
	os.Exit(m.Run())
}

const hostileTitle = "Act now\x1b]8;;http://evil\x07 \u202e" + `" & (do shell script "id") & "`
const hostileBody = "<b>bold</b> & \x1b[31mred\nline2 -- --icon=/etc/passwd"

func TestClip(t *testing.T) {
	long := strings.Repeat("é", 300)
	if got := clip(long, maxTitle); utf8.RuneCountInString(got) != maxTitle || !strings.HasSuffix(got, "…") {
		t.Errorf("title clip: %d runes", utf8.RuneCountInString(got))
	}
	if got := clip(long, maxBody); utf8.RuneCountInString(got) != maxBody {
		t.Errorf("body clip: %d runes", utf8.RuneCountInString(got))
	}
	got := clip(hostileTitle, maxTitle)
	for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(got, bad) {
			t.Errorf("clip kept %q", bad)
		}
	}
	if got := clip("a\nb", 10); got != "a b" {
		t.Errorf("newlines collapse: %q", got)
	}
}

func TestOsascriptArgv(t *testing.T) {
	argv := osascriptArgv("/usr/bin/osascript", hostileTitle, hostileBody)
	i := 1
	for ; argv[i] == "-e"; i += 2 {
		if !slices.Contains(osascriptNotifyLines, argv[i+1]) {
			t.Errorf("script line %q is not constant", argv[i+1])
		}
	}
	if want := []string{"--", "amipatched-notify-v1", hostileTitle, hostileBody}; !slices.Equal(argv[i:], want) {
		t.Errorf("args = %q, want %q", argv[i:], want)
	}
	if strings.Contains(strings.Join(osascriptNotifyLines, "\n"), "button") {
		t.Error("notifications must never have buttons")
	}
}

func TestNotifySendArgv(t *testing.T) {
	got := notifySendArgv("/usr/bin/notify-send", "T", hostileBody)
	want := []string{"/usr/bin/notify-send", "--app-name=amipatched", "--urgency=normal", "--", "T", "&lt;b&gt;bold&lt;/b&gt; &amp; \x1b[31mred\nline2 -- --icon=/etc/passwd"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	for _, a := range got {
		if strings.HasPrefix(a, "--action") || strings.HasPrefix(a, "-A") {
			t.Error("notifications must never have actions")
		}
	}
}

func TestPowershellArgv(t *testing.T) {
	argv := powershellArgv(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, hostileTitle, hostileBody)
	if !slices.Equal(argv[1:6], []string{"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand"}) || len(argv) != 7 {
		t.Fatalf("argv = %q", argv)
	}
	b, err := base64.StdEncoding.DecodeString(argv[6])
	if err != nil {
		t.Fatal(err)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	script := string(utf16.Decode(u))
	if strings.Contains(script, "do shell script") || strings.Contains(script, "bold") {
		t.Error("text must not appear in the script source")
	}
	for _, must := range []string{"CreateTextNode($title)", "CreateTextNode($body)", base64.StdEncoding.EncodeToString([]byte(hostileTitle))} {
		if !strings.Contains(script, must) {
			t.Errorf("script missing %q", must)
		}
	}
	if strings.Contains(script, "<action") {
		t.Error("toasts must never have actions")
	}
}

func TestDesktopRunsPlatformToolWithCleanText(t *testing.T) {
	var ran []string
	runCommand = func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
		ran = argv
		return &safeexec.Result{}, nil
	}
	t.Cleanup(func() {
		runCommand = func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
			panic("real command")
		}
	})
	systemPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	getenv = func(k string) string {
		if k == "DISPLAY" {
			return ":0"
		}
		return ""
	}
	t.Cleanup(func() {
		systemPath = func(string) (string, error) { return "", errors.New("none") }
		getenv = func(string) string { return "" }
	})

	if err := desktop(context.Background(), hostileTitle, strings.Repeat("x", 500)); err != nil {
		t.Fatal(err)
	}
	if platformArgv("t", "b") == nil {
		t.Skip("no notification tool for this OS")
	}
	if ran == nil {
		t.Fatal("nothing ran")
	}
	joined := strings.Join(ran, "\x00")
	if strings.Contains(joined, "\x1b") || strings.Contains(joined, strings.Repeat("x", 201)) {
		t.Errorf("text not sanitized/capped: %q", ran)
	}

	// Over SSH: nothing runs.
	ran = nil
	getenv = func(k string) string {
		if k == "SSH_CONNECTION" || k == "DISPLAY" {
			return "x"
		}
		return ""
	}
	if err := desktop(context.Background(), "t", "b"); !errors.Is(err, ErrNotShown) || ran != nil {
		t.Errorf("headless: err=%v ran=%q (want ErrNotShown and nothing run)", err, ran)
	}
}

func TestDesktopReportsToolFailure(t *testing.T) {
	runCommand = func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
		return &safeexec.Result{ExitCode: 1}, nil
	}
	systemPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	getenv = func(k string) string {
		if k == "DISPLAY" {
			return ":0"
		}
		return ""
	}
	t.Cleanup(func() {
		runCommand = func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
			panic("real command")
		}
		systemPath = func(string) (string, error) { return "", errors.New("none") }
		getenv = func(string) string { return "" }
	})
	if platformArgv("t", "b") == nil {
		t.Skip("no notification tool for this OS")
	}
	if err := desktop(context.Background(), "t", "b"); !errors.Is(err, errNotifyFailed) {
		t.Errorf("got %v", err)
	}
}

// With no tool, nothing runs and the caller is told it wasn't shown, so it
// doesn't record the alert as delivered.
func TestNoToolReportsNotShown(t *testing.T) {
	// TestMain's defaults: no tools found.
	if err := desktop(context.Background(), "t", "b"); !errors.Is(err, ErrNotShown) {
		t.Errorf("missing tool should report ErrNotShown, got %v", err)
	}
}
