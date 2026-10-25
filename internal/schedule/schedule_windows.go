//go:build windows

package schedule

// Windows has no euid; tasks created without /RU and with /RL LIMITED run
// as the current user without elevated rights, even from an admin prompt.
func install(j Job) (*Status, error) {
	j, err := checkJob(j)
	if err != nil {
		return nil, err
	}
	return schtasksInstall(j)
}

func uninstall(j Job) error { return schtasksUninstall() }

func query(j Job) (*Status, error) { return schtasksQuery() }
