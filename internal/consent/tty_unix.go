//go:build !windows

package consent

import "os"

// openControllingTerminal opens /dev/tty, the terminal this process belongs
// to. It fails when there is none (a daemon, a sandboxed agent shell), which
// is exactly when nobody could type a code.
func openControllingTerminal() (terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return f, nil
}
