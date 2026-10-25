//go:build !darwin && !linux && !windows

package consent

// Other systems (the BSDs, ...) have no supported dialog yet; they use the
// terminal code.
func platformDialogs() []backend { return nil }
