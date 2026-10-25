//go:build windows

package consent

func platformDialogs() []backend {
	if remoteSession() {
		return nil
	}
	// safeexec.SystemPath only looks in %SystemRoot%\System32 and its
	// WindowsPowerShell\v1.0 folder, never PATH.
	p, err := systemPath("powershell.exe")
	if err != nil {
		return nil
	}
	return []backend{powershellBackend(p)}
}
