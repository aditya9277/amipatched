//go:build linux

package notify

func platformArgv(title, body string) []string {
	if headless() || (getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "") {
		return nil
	}
	p, err := systemPath("notify-send")
	if err != nil {
		return nil
	}
	return notifySendArgv(p, title, body)
}
