package schedule

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Linux: a systemd user timer (preferred), or a crontab line when the
// user's systemd instance isn't reachable (containers, some VPS images,
// non-systemd distros).

// systemdUserDir is where systemd --user looks for the user's own units.
func systemdUserDir(home string) string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "systemd", "user")
	}
	return filepath.Join(home, ".config", "systemd", "user")
}

func systemdServiceName() string { return unitName + ".service" }
func systemdTimerName() string   { return unitName + ".timer" }

// systemdService runs one tick. Output goes to the user journal:
// `journalctl --user -u amipatched-watch`.
func systemdService(j Job) string {
	argv := append([]string{j.Exe}, tickArgs...)
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = systemdQuote(a)
	}
	return `[Unit]
Description=amipatched background check (amipatched watch --tick)
Documentation=https://github.com/aditya9277/amipatched

[Service]
Type=oneshot
ExecStart=` + strings.Join(quoted, " ") + `
Nice=10
IOSchedulingClass=idle
`
}

// systemdTimer starts the service 10 minutes after boot and then every
// j.Every after the last run.
func systemdTimer(j Job) string {
	return `[Unit]
Description=Run amipatched background checks every ` + humanEvery(j.Every) + `

[Timer]
OnBootSec=10min
OnUnitActiveSec=` + fmt.Sprintf("%ds", int(j.Every.Seconds())) + `
# Persistent= only affects OnCalendar= timers; kept so a future calendar
# schedule catches up after the machine was off.
Persistent=true
Unit=` + systemdServiceName() + `

[Install]
WantedBy=timers.target
`
}

// systemdQuote quotes one ExecStart argument following systemd's rules:
// double quotes around the word, backslash and double quote escaped with a
// backslash, "%" doubled (specifiers like %h would otherwise expand) and "$"
// doubled (variables like $HOME would otherwise expand). checkJob already
// rejected line breaks, which no quoting could make safe in a unit file.
func systemdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$")
	return `"` + r.Replace(s) + `"`
}

func humanEvery(d time.Duration) string {
	switch {
	case d == time.Hour:
		return "hour"
	case d%time.Hour == 0:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	default:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
}

// systemctl argv (after the systemctl path).
var (
	systemctlProbeArgs   = []string{"--user", "show-environment"}
	systemctlReloadArgs  = []string{"--user", "daemon-reload"}
	systemctlEnableArgs  = []string{"--user", "enable", "--now", unitName + ".timer"}
	systemctlDisableArgs = []string{"--user", "disable", "--now", unitName + ".timer"}
	systemctlEnabledArgs = []string{"--user", "is-enabled", "--quiet", unitName + ".timer"}
)

// --- cron fallback ---

// cronSchedule turns an interval into the five cron time fields. Ticks run
// at minute 17 rather than on the hour, when everyone else's jobs run.
func cronSchedule(every time.Duration) string {
	m := int(every.Minutes())
	switch {
	case m < 60 && 60%m == 0:
		return fmt.Sprintf("*/%d * * * *", m)
	case m%60 == 0 && m/60 > 1 && m/60 < 24 && 24%(m/60) == 0:
		return fmt.Sprintf("17 */%d * * *", m/60)
	case m >= 24*60:
		return "17 3 * * *"
	}
	return "17 * * * *" // hourly, also for intervals cron can't express
}

// cronLine is our crontab entry. cron runs it with /bin/sh, so the paths
// are single-quoted for the shell, and "%" (which cron turns into a line
// break) is escaped as "\%". The trailing "# amipatched-watch" is a shell
// comment that marks the line as ours.
func cronLine(j Job) string {
	out := "> /dev/null 2>&1"
	if j.LogDir != "" {
		out = ">> " + cronQuote(path.Join(j.LogDir, "watch.log")) + " 2>&1" // crontabs are Unix-only
	}
	return cronSchedule(j.Every) + " " + cronQuote(j.Exe) + " " + strings.Join(tickArgs, " ") + " " + out + " " + cronTag
}

func cronQuote(s string) string {
	q := "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	return strings.ReplaceAll(q, "%", `\%`)
}

// cronWithLine returns crontab text with our line added (replacing any
// previous one) and every other line kept exactly as it was.
func cronWithLine(current, line string) string {
	kept := cronWithoutLine(current)
	if kept != "" && !strings.HasSuffix(kept, "\n") {
		kept += "\n"
	}
	return kept + line + "\n"
}

// cronWithoutLine removes our tagged line(s) and keeps everything else.
func cronWithoutLine(current string) string {
	if current == "" {
		return ""
	}
	lines := strings.Split(strings.TrimRight(current, "\n"), "\n")
	var kept []string
	for _, l := range lines {
		if !isOurCronLine(l) {
			kept = append(kept, l)
		}
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "\n") + "\n"
}

func isOurCronLine(l string) bool {
	return strings.HasSuffix(strings.TrimSpace(l), cronTag)
}

// hasCronLine reports whether the crontab contains our line.
func hasCronLine(current string) bool {
	for _, l := range strings.Split(current, "\n") {
		if isOurCronLine(l) {
			return true
		}
	}
	return false
}

// --- operations ---

// linuxInstall prefers systemd and falls back to cron.
func linuxInstall(j Job) (*Status, error) {
	if systemdUsable() {
		return systemdInstall(j)
	}
	return cronInstall(j)
}

// systemdUsable reports whether the user's systemd instance answers.
func systemdUsable() bool {
	res, err := run("systemctl", systemctlProbeArgs, nil)
	return err == nil && res.ExitCode == 0
}

func systemdInstall(j Job) (*Status, error) {
	dir := systemdUserDir(j.Home)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(dir, systemdServiceName()), []byte(systemdService(j)), 0o644); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(dir, systemdTimerName()), []byte(systemdTimer(j)), 0o644); err != nil {
		return nil, err
	}
	if _, err := mustRun("systemctl", systemctlReloadArgs, nil); err != nil {
		return nil, err
	}
	if _, err := mustRun("systemctl", systemctlEnableArgs, nil); err != nil {
		return nil, err
	}
	// A cron line from an earlier fallback install would make ticks run twice.
	_ = cronRemove()
	return &Status{Installed: true, Mechanism: "systemd", Detail: "logs: journalctl --user -u " + unitName}, nil
}

func cronInstall(j Job) (*Status, error) {
	current, err := readCrontab()
	if err != nil {
		return nil, err
	}
	if j.LogDir != "" {
		if err := os.MkdirAll(j.LogDir, 0o700); err != nil {
			return nil, err
		}
	}
	if _, err := mustRun("crontab", []string{"-"}, []byte(cronWithLine(current, cronLine(j)))); err != nil {
		return nil, err
	}
	return &Status{Installed: true, Mechanism: "cron", Detail: "systemd --user isn't available here, so a crontab line was added"}, nil
}

func linuxUninstall(j Job) error {
	dir := systemdUserDir(j.Home)
	timer := filepath.Join(dir, systemdTimerName())
	service := filepath.Join(dir, systemdServiceName())
	if fileExists(timer) || fileExists(service) {
		_, _ = run("systemctl", systemctlDisableArgs, nil)
		if err := removeIfExists(timer); err != nil {
			return err
		}
		if err := removeIfExists(service); err != nil {
			return err
		}
		_, _ = run("systemctl", systemctlReloadArgs, nil)
	}
	return cronRemove()
}

func linuxQuery(j Job) (*Status, error) {
	timer := filepath.Join(systemdUserDir(j.Home), systemdTimerName())
	if fileExists(timer) {
		if res, err := run("systemctl", systemctlEnabledArgs, nil); err == nil && res.ExitCode == 0 {
			return &Status{Installed: true, Mechanism: "systemd"}, nil
		}
	}
	if current, err := readCrontab(); err == nil && hasCronLine(current) {
		return &Status{Installed: true, Mechanism: "cron"}, nil
	}
	if fileExists(timer) {
		return &Status{Mechanism: "systemd", Detail: "the timer file exists but isn't enabled; run `amipatched watch --install` again"}, nil
	}
	return &Status{}, nil
}

// readCrontab returns the user's crontab ("" if they have none). Any other
// failure is an error: writing back a crontab we couldn't read would wipe
// the user's own entries.
func readCrontab() (string, error) {
	res, err := run("crontab", []string{"-l"}, nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		if strings.Contains(strings.ToLower(string(res.Stderr)), "no crontab") {
			return "", nil
		}
		return "", fmt.Errorf("reading your crontab failed (exit code %d): %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return string(res.Stdout), nil
}

// cronRemove deletes our line, if any, leaving every other line untouched.
func cronRemove() error {
	if _, err := systemPath("crontab"); err != nil {
		return nil // no cron on this machine, so nothing to remove
	}
	current, err := readCrontab()
	if err != nil {
		return err
	}
	if !hasCronLine(current) {
		return nil
	}
	_, err = mustRun("crontab", []string{"-"}, []byte(cronWithoutLine(current)))
	return err
}
