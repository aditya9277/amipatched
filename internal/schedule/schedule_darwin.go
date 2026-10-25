//go:build darwin

package schedule

import "os"

func install(j Job) (*Status, error) {
	if os.Geteuid() == 0 {
		return nil, errRoot
	}
	j, err := checkJob(j)
	if err != nil {
		return nil, err
	}
	return launchdInstall(j, os.Getuid())
}

func uninstall(j Job) error {
	if err := checkHome(j); err != nil {
		return err
	}
	return launchdUninstall(j, os.Getuid())
}

func query(j Job) (*Status, error) {
	if err := checkHome(j); err != nil {
		return nil, err
	}
	return launchdQuery(j, os.Getuid())
}
