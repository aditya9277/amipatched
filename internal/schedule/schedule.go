// Package schedule installs the watcher as a user-level scheduled job:
// launchd agent (macOS), systemd --user timer with cron fallback (Linux),
// Task Scheduler (Windows). Never as root.
package schedule

import "time"

// Job describes the scheduled watcher.
type Job struct {
	Exe    string        // absolute path to the amipatched binary
	Every  time.Duration // tick interval
	Home   string
	LogDir string
}

// Status of the installed job.
type Status struct {
	Installed bool   `json:"installed"`
	Mechanism string `json:"mechanism"` // launchd, systemd, cron, schtasks
	Detail    string `json:"detail,omitempty"`
}

// Install installs or replaces the job.
func Install(j Job) (*Status, error) { return install(j) }

// Uninstall removes the job.
func Uninstall(j Job) error { return uninstall(j) }

// Query reports whether the job is installed.
func Query(j Job) (*Status, error) { return query(j) }
