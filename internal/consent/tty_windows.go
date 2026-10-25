//go:build windows

package consent

import "os"

// windowsConsole is the console window attached to this process: CONIN$
// for what the human types and CONOUT$ for what they read. Like /dev/tty,
// these names reach the console even when stdin/stdout are redirected.
type windowsConsole struct {
	in, out *os.File
}

func (c *windowsConsole) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *windowsConsole) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *windowsConsole) Close() error {
	c.in.Close()
	return c.out.Close()
}

func openControllingTerminal() (terminal, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		in.Close()
		return nil, err
	}
	return &windowsConsole{in: in, out: out}, nil
}
