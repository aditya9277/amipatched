//go:build linux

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
	return linuxInstall(j)
}

func uninstall(j Job) error {
	if err := checkHome(j); err != nil {
		return err
	}
	return linuxUninstall(j)
}

func query(j Job) (*Status, error) {
	if err := checkHome(j); err != nil {
		return nil, err
	}
	return linuxQuery(j)
}
