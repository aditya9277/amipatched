package schedule

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
)

// macOS: a launchd user agent in ~/Library/LaunchAgents.
//
// The plist is generated here with every path XML-escaped, so a folder name
// containing "<" or "&" can't break out of its <string> element and add
// keys (say, a second program to run).

// launchdPlistPath is where the agent definition lives.
func launchdPlistPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", launchdLabel+".plist")
}

// launchdLogDir is where the tick's output goes if the job names no LogDir.
func launchdLogDir(j Job) string {
	if j.LogDir != "" {
		return j.LogDir
	}
	// path, not filepath: the plist is for macOS whatever builds it.
	return path.Join(j.Home, "Library", "Logs", "amipatched")
}

// launchdPlist renders the agent: run `<exe> watch --tick` every j.Every,
// not at login (RunAtLoad false: the first tick waits a full interval), at
// background priority so it never slows down the user's work.
func launchdPlist(j Job) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + launchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range append([]string{j.Exe}, tickArgs...) {
		fmt.Fprintf(&b, "\t\t<string>%s</string>\n", xmlEscape(a))
	}
	logFile := xmlEscape(path.Join(launchdLogDir(j), "watch.log"))
	b.WriteString(`	</array>
	<key>StartInterval</key>
	<integer>` + strconv.Itoa(int(j.Every.Seconds())) + `</integer>
	<key>RunAtLoad</key>
	<false/>
	<key>ProcessType</key>
	<string>Background</string>
	<key>LowPriorityIO</key>
	<true/>
	<key>StandardOutPath</key>
	<string>` + logFile + `</string>
	<key>StandardErrorPath</key>
	<string>` + logFile + `</string>
</dict>
</plist>
`)
	return b.Bytes()
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// launchctl argv (after the launchctl path) for each operation.
// uid selects the logged-in user's GUI domain, "gui/<uid>".
func launchdDomain(uid int) string  { return "gui/" + strconv.Itoa(uid) }
func launchdService(uid int) string { return launchdDomain(uid) + "/" + launchdLabel }

func launchctlBootstrapArgs(uid int, plist string) []string {
	return []string{"bootstrap", launchdDomain(uid), plist}
}
func launchctlLoadArgs(plist string) []string   { return []string{"load", "-w", plist} }
func launchctlBootoutArgs(uid int) []string     { return []string{"bootout", launchdService(uid)} }
func launchctlUnloadArgs(plist string) []string { return []string{"unload", "-w", plist} }
func launchctlPrintArgs(uid int) []string       { return []string{"print", launchdService(uid)} }

// --- operations ---

func launchdInstall(j Job, uid int) (*Status, error) {
	plist := launchdPlistPath(j.Home)
	if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(launchdLogDir(j), 0o700); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(plist, launchdPlist(j), 0o644); err != nil {
		return nil, err
	}
	// Unload an older version first; "not loaded" errors are expected.
	_, _ = run("launchctl", launchctlBootoutArgs(uid), nil)
	if _, err := mustRun("launchctl", launchctlBootstrapArgs(uid, plist), nil); err != nil {
		// Older macOS versions, or a bootout still finishing: the legacy
		// command does the same job.
		if _, err2 := mustRun("launchctl", launchctlLoadArgs(plist), nil); err2 != nil {
			return nil, fmt.Errorf("loading the launchd agent: %w", err)
		}
	}
	return &Status{Installed: true, Mechanism: "launchd", Detail: plist}, nil
}

func launchdUninstall(j Job, uid int) error {
	plist := launchdPlistPath(j.Home)
	if res, err := run("launchctl", launchctlBootoutArgs(uid), nil); err != nil || res.ExitCode != 0 {
		if fileExists(plist) {
			_, _ = run("launchctl", launchctlUnloadArgs(plist), nil)
		}
	}
	return removeIfExists(plist)
}

func launchdQuery(j Job, uid int) (*Status, error) {
	plist := launchdPlistPath(j.Home)
	st := &Status{Mechanism: "launchd"}
	if !fileExists(plist) {
		return st, nil
	}
	if res, err := run("launchctl", launchctlPrintArgs(uid), nil); err == nil && res.ExitCode == 0 {
		st.Installed, st.Detail = true, plist
		return st, nil
	}
	st.Detail = "the agent file exists but isn't loaded; run `amipatched watch --install` again"
	return st, nil
}
