//go:build windows

package notify

func platformArgv(title, body string) []string {
	if headless() {
		return nil
	}
	p, err := systemPath("powershell.exe")
	if err != nil {
		return nil
	}
	return powershellArgv(p, title, body)
}
