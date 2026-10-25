package schedule

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// Windows: a Task Scheduler task for the current user, created with
// schtasks.exe from %SystemRoot%\System32.

// maxTaskRun is schtasks' documented limit for the /TR value.
const maxTaskRun = 261

// schtasksTaskRun is the /TR value: the program path in double quotes (it
// may contain spaces, e.g. "C:\Program Files\..."), then the arguments.
// It is passed as ONE argv element. Go's Windows command-line encoding then
// wraps it in quotes and escapes the inner quotes as \", which is exactly
// the form schtasks documents: /TR "\"C:\path\app.exe\" watch --tick".
// A path containing a double quote can't be expressed safely and is refused.
func schtasksTaskRun(exe string) (string, error) {
	if strings.Contains(exe, `"`) {
		return "", errors.New(`the amipatched path contains a double quote, which Task Scheduler can't handle safely`)
	}
	tr := `"` + exe + `" ` + strings.Join(tickArgs, " ")
	if len(tr) > maxTaskRun {
		return "", errors.New("the amipatched path is too long for Task Scheduler (max 261 characters including arguments)")
	}
	return tr, nil
}

// schtasksCreateArgs (after the schtasks path). /RL LIMITED: never with
// highest privileges, even if the user is an administrator. No /RU: the task
// runs as the current user, only while they are logged on (which is also
// what desktop notifications need). /F replaces an existing task.
func schtasksCreateArgs(j Job) ([]string, error) {
	tr, err := schtasksTaskRun(j.Exe)
	if err != nil {
		return nil, err
	}
	sc, mo := "HOURLY", int(j.Every.Hours())
	if j.Every < time.Hour || j.Every%time.Hour != 0 {
		sc, mo = "MINUTE", int(j.Every.Minutes())
	}
	if sc == "HOURLY" && mo > 23 {
		mo = 23
	}
	if sc == "MINUTE" && mo > 1439 {
		mo = 1439
	}
	return []string{"/Create", "/TN", unitName, "/SC", sc, "/MO", strconv.Itoa(mo), "/TR", tr, "/RL", "LIMITED", "/F"}, nil
}

func schtasksDeleteArgs() []string { return []string{"/Delete", "/TN", unitName, "/F"} }
func schtasksQueryArgs() []string  { return []string{"/Query", "/TN", unitName} }

// --- operations ---

func schtasksInstall(j Job) (*Status, error) {
	args, err := schtasksCreateArgs(j)
	if err != nil {
		return nil, err
	}
	if _, err := mustRun("schtasks.exe", args, nil); err != nil {
		return nil, err
	}
	return &Status{Installed: true, Mechanism: "schtasks", Detail: "Task Scheduler task " + unitName}, nil
}

func schtasksUninstall() error {
	if st, err := schtasksQuery(); err != nil || !st.Installed {
		return err
	}
	_, err := mustRun("schtasks.exe", schtasksDeleteArgs(), nil)
	return err
}

func schtasksQuery() (*Status, error) {
	res, err := run("schtasks.exe", schtasksQueryArgs(), nil)
	if err != nil {
		return nil, err
	}
	return &Status{Installed: res.ExitCode == 0, Mechanism: "schtasks"}, nil
}
