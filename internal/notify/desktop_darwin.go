//go:build darwin

package notify

func platformArgv(title, body string) []string {
	if headless() {
		return nil
	}
	if p, err := systemPath("osascript"); err != nil || p != osascriptPath {
		return nil
	}
	return osascriptArgv(osascriptPath, title, body)
}
