//go:build !darwin && !linux && !windows

package notify

// Other systems: no supported notification tool yet.
func platformArgv(title, body string) []string { return nil }
