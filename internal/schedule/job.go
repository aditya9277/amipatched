package schedule

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/safeexec"
)

// Why the watcher is a scheduled job and not a daemon (spec §3.9):
//
// A tick (`amipatched watch --tick`) runs for a few seconds every hour and
// exits; the app itself decides whether a sync or rescan is due. Nothing
// stays running, nothing listens on a port, and the operating system's own
// scheduler (launchd, systemd, cron, Task Scheduler) does the waiting.
//
// The job is always a *user* job running as you. It never runs as root:
// the watcher reads your home folder and shows notifications, neither of
// which needs administrator rights, and a root job that reads files you
// control would be an easy privilege-escalation target. Install refuses to
// run as root.
//
// A tick never changes anything on its own, except through auto-apply
// policies that a human approved in amipatched's dialog.

// Names used by every mechanism.
const (
	launchdLabel = "dev.amipatched.watch" // launchd label and plist name
	unitName     = "amipatched-watch"     // systemd units and Task Scheduler task
	cronTag      = "# amipatched-watch"   // marks our crontab line
)

const (
	defaultEvery = time.Hour
	minEvery     = 5 * time.Minute
	cmdTimeout   = 30 * time.Second
)

// Test seams. Production code never changes these.
var (
	runCommand = safeexec.Run
	systemPath = safeexec.SystemPath
)

// tickArgs are the arguments the scheduler passes to amipatched.
var tickArgs = []string{"watch", "--tick"}

// checkJob validates the job and fills in defaults.
func checkJob(j Job) (Job, error) {
	if j.Exe == "" || !filepath.IsAbs(j.Exe) {
		return j, errors.New("the amipatched executable path must be absolute")
	}
	if strings.ContainsAny(j.Exe, "\x00\n\r") {
		return j, errors.New("the amipatched executable path contains a line break or NUL")
	}
	if j.Home == "" || !filepath.IsAbs(j.Home) {
		return j, errors.New("the home directory must be an absolute path")
	}
	if j.Every <= 0 {
		j.Every = defaultEvery
	}
	if j.Every < minEvery {
		j.Every = minEvery
	}
	return j, nil
}

// errRoot is returned when Install runs as root.
var errRoot = errors.New("amipatched never installs its background job as root: run `amipatched watch --install` as your normal user, without sudo")

// run executes a system tool by name, from fixed system directories only.
func run(name string, args []string, stdin []byte) (*safeexec.Result, error) {
	p, err := systemPath(name)
	if err != nil {
		return nil, err
	}
	return runCommand(context.Background(), append([]string{p}, args...), safeexec.Options{Timeout: cmdTimeout, MaxOut: 1 << 20, Stdin: stdin})
}

// mustRun is run, turning a non-zero exit code into an error.
func mustRun(name string, args []string, stdin []byte) (*safeexec.Result, error) {
	res, err := run(name, args, stdin)
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		return res, fmt.Errorf("%s %s failed (exit code %d): %s", name, strings.Join(args, " "), res.ExitCode, msg)
	}
	return res, nil
}

// checkHome validates the home directory used by Query and Uninstall.
func checkHome(j Job) error {
	if j.Home == "" || !filepath.IsAbs(j.Home) {
		return errors.New("the home directory must be an absolute path")
	}
	return nil
}

// writeFileAtomic writes via a temporary file and a rename, so the
// scheduler never reads a half-written job definition.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
