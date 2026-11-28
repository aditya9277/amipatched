package schedule

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/safeexec"
)

var update = flag.Bool("update", false, "rewrite golden files")

// TestMain makes sure no test ever runs launchctl, systemctl, crontab or
// schtasks for real. Tests that need them install a fake.
func TestMain(m *testing.M) {
	runCommand = func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
		panic(fmt.Sprintf("test tried to run a real command: %q", argv))
	}
	systemPath = func(string) (string, error) { return "", errors.New("no system tools in tests") }
	os.Exit(m.Run())
}

// fakeTools records commands and answers them from a handler.
type fakeTools struct {
	calls  [][]string
	stdin  []string
	answer func(argv []string) *safeexec.Result
}

func (f *fakeTools) install(t *testing.T) {
	t.Helper()
	oldRun, oldPath := runCommand, systemPath
	systemPath = func(name string) (string, error) { return "/sys/" + name, nil }
	runCommand = func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
		f.calls = append(f.calls, argv)
		f.stdin = append(f.stdin, string(opt.Stdin))
		if f.answer != nil {
			if r := f.answer(argv); r != nil {
				return r, nil
			}
		}
		return &safeexec.Result{}, nil
	}
	t.Cleanup(func() { runCommand, systemPath = oldRun, oldPath })
}

func (f *fakeTools) ran(cmd string) bool {
	for _, c := range f.calls {
		if strings.Join(c, " ") == cmd {
			return true
		}
	}
	return false
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from golden file:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func testJob() Job {
	return Job{Exe: "/Users/sam/bin/amipatched", Every: time.Hour, Home: "/Users/sam", LogDir: "/Users/sam/Library/Application Support/amipatched"}
}

func TestCheckJob(t *testing.T) {
	home := t.TempDir() // absolute on every OS
	exe := filepath.Join(home, "amipatched")
	j, err := checkJob(Job{Exe: exe, Home: home})
	if err != nil || j.Every != time.Hour {
		t.Errorf("defaults: %+v %v", j, err)
	}
	if j, _ := checkJob(Job{Exe: exe, Home: home, Every: time.Second}); j.Every != minEvery {
		t.Errorf("minimum interval: %v", j.Every)
	}
	for _, bad := range []Job{
		{Exe: "amipatched", Home: "/h"},
		{Exe: "/bin/a\nrm -rf ~", Home: "/h"},
		{Exe: "/bin/a\x00", Home: "/h"},
		{Exe: "/bin/a", Home: ""},
	} {
		if _, err := checkJob(bad); err == nil {
			t.Errorf("%q should be refused", bad.Exe)
		}
	}
}

// --- launchd ---

func TestLaunchdPlistGolden(t *testing.T) {
	golden(t, "launchd.plist.golden", string(launchdPlist(testJob())))
}

func TestLaunchdPlistEscapesPaths(t *testing.T) {
	j := testJob()
	j.Exe = "/Users/sam/a&b/</string><string>evil/amipatched"
	plist := string(launchdPlist(j))
	if strings.Contains(plist, "<string>evil") {
		t.Fatalf("path broke out of its element:\n%s", plist)
	}
	if !strings.Contains(plist, "<string>/Users/sam/a&amp;b/&lt;/string&gt;&lt;string&gt;evil/amipatched</string>") {
		t.Errorf("path not escaped:\n%s", plist)
	}
	if !strings.Contains(launchdPlistDefaultLog(t), "/Users/sam/Library/Logs/amipatched/watch.log") {
		t.Error("default log dir")
	}
}

func launchdPlistDefaultLog(t *testing.T) string {
	j := testJob()
	j.LogDir = ""
	return string(launchdPlist(j))
}

func TestLaunchdInstallUninstallQuery(t *testing.T) {
	home := t.TempDir()
	j := testJob()
	j.Home, j.LogDir = home, filepath.Join(home, "state")
	f := &fakeTools{}
	f.install(t)

	st, err := launchdInstall(j, 501)
	if err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(home, "Library", "LaunchAgents", "dev.amipatched.watch.plist")
	if !st.Installed || st.Mechanism != "launchd" || st.Detail != plist {
		t.Errorf("status = %+v", st)
	}
	if b, err := os.ReadFile(plist); err != nil || !strings.Contains(string(b), "<string>--tick</string>") {
		t.Errorf("plist not written: %v", err)
	}
	if info, _ := os.Stat(plist); runtime.GOOS != "windows" && info.Mode().Perm() != 0o644 {
		t.Errorf("plist mode %v", info.Mode().Perm())
	}
	if !f.ran("/sys/launchctl bootstrap gui/501 "+plist) || !f.ran("/sys/launchctl bootout gui/501/dev.amipatched.watch") {
		t.Errorf("calls = %q", f.calls)
	}

	if st, _ := launchdQuery(j, 501); !st.Installed {
		t.Errorf("query after install: %+v", st)
	}
	if !f.ran("/sys/launchctl print gui/501/dev.amipatched.watch") {
		t.Error("query must ask launchctl")
	}

	if err := launchdUninstall(j, 501); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(plist); !os.IsNotExist(err) {
		t.Error("plist should be removed")
	}
	if st, _ := launchdQuery(j, 501); st.Installed {
		t.Error("query after uninstall")
	}
}

func TestLaunchdFallsBackToLoad(t *testing.T) {
	home := t.TempDir()
	j := testJob()
	j.Home, j.LogDir = home, filepath.Join(home, "state")
	f := &fakeTools{answer: func(argv []string) *safeexec.Result {
		if argv[1] == "bootstrap" {
			return &safeexec.Result{ExitCode: 5, Stderr: []byte("Bootstrap failed: 5: Input/output error")}
		}
		return nil
	}}
	f.install(t)
	if _, err := launchdInstall(j, 501); err != nil {
		t.Fatal(err)
	}
	if !f.ran("/sys/launchctl load -w " + launchdPlistPath(home)) {
		t.Errorf("calls = %q", f.calls)
	}
}

func TestLaunchdQueryNotLoaded(t *testing.T) {
	home := t.TempDir()
	j := testJob()
	j.Home = home
	f := &fakeTools{answer: func([]string) *safeexec.Result { return &safeexec.Result{ExitCode: 113} }}
	f.install(t)
	os.MkdirAll(filepath.Dir(launchdPlistPath(home)), 0o755)
	os.WriteFile(launchdPlistPath(home), []byte("x"), 0o644)
	st, err := launchdQuery(j, 501)
	if err != nil || st.Installed || !strings.Contains(st.Detail, "isn't loaded") {
		t.Errorf("st=%+v err=%v", st, err)
	}
}

// --- systemd ---

func TestSystemdUnitsGolden(t *testing.T) {
	golden(t, "amipatched-watch.service.golden", systemdService(testJob()))
	golden(t, "amipatched-watch.timer.golden", systemdTimer(testJob()))
}

func TestSystemdQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/amipatched":       `"/usr/bin/amipatched"`,
		`/home/sam/My Apps/a"b\c`:   `"/home/sam/My Apps/a\"b\\c"`,
		"/home/sam/100%/$HOME/%h/x": `"/home/sam/100%%/$$HOME/%%h/x"`,
	} {
		if got := systemdQuote(in); got != want {
			t.Errorf("systemdQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestSystemdInstall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", "")
	j := testJob()
	j.Home = home
	f := &fakeTools{answer: func(argv []string) *safeexec.Result {
		if argv[0] == "/sys/crontab" {
			return &safeexec.Result{ExitCode: 1, Stderr: []byte("no crontab for sam")}
		}
		return nil
	}}
	f.install(t)
	st, err := linuxInstall(j)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || st.Mechanism != "systemd" {
		t.Errorf("status = %+v", st)
	}
	dir := filepath.Join(home, ".config", "systemd", "user")
	for _, name := range []string{"amipatched-watch.service", "amipatched-watch.timer"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s not written", name)
		}
	}
	for _, cmd := range []string{"/sys/systemctl --user show-environment", "/sys/systemctl --user daemon-reload", "/sys/systemctl --user enable --now amipatched-watch.timer"} {
		if !f.ran(cmd) {
			t.Errorf("missing %q in %q", cmd, f.calls)
		}
	}
	if st, _ := linuxQuery(j); !st.Installed || st.Mechanism != "systemd" {
		t.Errorf("query: %+v", st)
	}
	if err := linuxUninstall(j); err != nil {
		t.Fatal(err)
	}
	if !f.ran("/sys/systemctl --user disable --now amipatched-watch.timer") {
		t.Error("uninstall must disable the timer")
	}
	if _, err := os.Stat(filepath.Join(dir, "amipatched-watch.timer")); !os.IsNotExist(err) {
		t.Error("timer file should be removed")
	}
}

// --- cron ---

func TestCronLineGolden(t *testing.T) {
	j := testJob()
	j.Exe = "/home/sam/it's 100%/amipatched"
	j.LogDir = "/home/sam/.local/state/amipatched"
	golden(t, "crontab-line.golden", cronLine(j)+"\n")
}

func TestCronSchedule(t *testing.T) {
	for every, want := range map[time.Duration]string{
		time.Hour:        "17 * * * *",
		15 * time.Minute: "*/15 * * * *",
		7 * time.Minute:  "17 * * * *",
		6 * time.Hour:    "17 */6 * * *",
		24 * time.Hour:   "17 3 * * *",
		90 * time.Minute: "17 * * * *",
	} {
		if got := cronSchedule(every); got != want {
			t.Errorf("cronSchedule(%v) = %q, want %q", every, got, want)
		}
	}
}

func TestCronMerge(t *testing.T) {
	user := "# my jobs\nMAILTO=\"\"\n0 9 * * 1 /usr/bin/backup\n"
	line := cronLine(testJob())
	added := cronWithLine(user, line)
	if added != user+line+"\n" {
		t.Errorf("added:\n%s", added)
	}
	// Re-installing replaces our line instead of adding a second one.
	again := cronWithLine(added, strings.Replace(line, "17 *", "17 */2", 1))
	if strings.Count(again, cronTag) != 1 || !strings.HasPrefix(again, user) {
		t.Errorf("reinstall:\n%s", again)
	}
	if got := cronWithoutLine(again); got != user {
		t.Errorf("removed:\n%q\nwant\n%q", got, user)
	}
	if got := cronWithLine("", line); got != line+"\n" {
		t.Errorf("empty crontab: %q", got)
	}
	if got := cronWithLine("0 1 * * * x", line); got != "0 1 * * * x\n"+line+"\n" {
		t.Errorf("no trailing newline: %q", got)
	}
	if !hasCronLine(added) || hasCronLine(user) {
		t.Error("hasCronLine")
	}
}

func TestCronFallback(t *testing.T) {
	home := t.TempDir()
	j := testJob()
	j.Home, j.LogDir = home, filepath.Join(home, "state")
	existing := "0 9 * * 1 /usr/bin/backup\n"
	f := &fakeTools{answer: func(argv []string) *safeexec.Result {
		switch strings.Join(argv[1:], " ") {
		case "--user show-environment":
			return &safeexec.Result{ExitCode: 1, Stderr: []byte("Failed to connect to bus")}
		case "-l":
			return &safeexec.Result{Stdout: []byte(existing)}
		}
		return nil
	}}
	f.install(t)
	st, err := linuxInstall(j)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mechanism != "cron" || !st.Installed {
		t.Errorf("status = %+v", st)
	}
	last := f.calls[len(f.calls)-1]
	if !slices.Equal(last, []string{"/sys/crontab", "-"}) {
		t.Fatalf("last call = %q", last)
	}
	written := f.stdin[len(f.stdin)-1]
	if !strings.HasPrefix(written, existing) || !strings.Contains(written, "watch --tick") || !strings.HasSuffix(written, cronTag+"\n") {
		t.Errorf("crontab written via stdin:\n%s", written)
	}
}

func TestCronReadFailureNeverOverwrites(t *testing.T) {
	f := &fakeTools{answer: func(argv []string) *safeexec.Result {
		if strings.Join(argv[1:], " ") == "-l" {
			return &safeexec.Result{ExitCode: 1, Stderr: []byte("crontab: permission denied")}
		}
		return &safeexec.Result{ExitCode: 1}
	}}
	f.install(t)
	j := testJob()
	j.Home = t.TempDir()
	if _, err := cronInstall(j); err == nil {
		t.Fatal("an unreadable crontab must abort the install")
	}
	if f.ran("/sys/crontab -") {
		t.Error("must not write a crontab it couldn't read")
	}
}

// --- schtasks ---

func TestSchtasksArgvGolden(t *testing.T) {
	j := Job{Exe: `C:\Users\Sam Lee\AppData\Local\amipatched\amipatched.exe`, Every: time.Hour, Home: `C:\Users\Sam Lee`}
	args, err := schtasksCreateArgs(j)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "schtasks-create.golden", strings.Join(args, "\n")+"\n")
	if args[slices.Index(args, "/TR")+1] != `"C:\Users\Sam Lee\AppData\Local\amipatched\amipatched.exe" watch --tick` {
		t.Error("/TR must be a single argv element with the path quoted")
	}
	if got := strings.Join(schtasksDeleteArgs(), " "); got != "/Delete /TN amipatched-watch /F" {
		t.Errorf("delete: %s", got)
	}
	if got := strings.Join(schtasksQueryArgs(), " "); got != "/Query /TN amipatched-watch" {
		t.Errorf("query: %s", got)
	}
}

func TestSchtasksIntervalsAndRefusals(t *testing.T) {
	j := Job{Exe: `C:\a.exe`, Every: 30 * time.Minute, Home: `C:\h`}
	args, _ := schtasksCreateArgs(j)
	if !strings.Contains(strings.Join(args, " "), "/SC MINUTE /MO 30") {
		t.Errorf("30 minutes: %q", args)
	}
	j.Every = 3 * time.Hour
	args, _ = schtasksCreateArgs(j)
	if !strings.Contains(strings.Join(args, " "), "/SC HOURLY /MO 3") {
		t.Errorf("3 hours: %q", args)
	}
	j.Exe = `C:\a" /RU SYSTEM "b.exe`
	if _, err := schtasksCreateArgs(j); err == nil {
		t.Error("a quote in the path must be refused")
	}
	j.Exe = `C:\` + strings.Repeat("a", 300) + `.exe`
	if _, err := schtasksCreateArgs(j); err == nil {
		t.Error("an over-long /TR must be refused")
	}
}

func TestSchtasksOperations(t *testing.T) {
	f := &fakeTools{}
	f.install(t)
	j := Job{Exe: `C:\a.exe`, Every: time.Hour, Home: `C:\h`}
	if st, err := schtasksInstall(j); err != nil || !st.Installed || st.Mechanism != "schtasks" {
		t.Errorf("install: %+v %v", st, err)
	}
	if !f.ran(`/sys/schtasks.exe /Create /TN amipatched-watch /SC HOURLY /MO 1 /TR "C:\a.exe" watch --tick /RL LIMITED /F`) {
		t.Errorf("calls = %q", f.calls)
	}
	if err := schtasksUninstall(); err != nil || !f.ran("/sys/schtasks.exe /Delete /TN amipatched-watch /F") {
		t.Errorf("uninstall: %v %q", err, f.calls)
	}
}
