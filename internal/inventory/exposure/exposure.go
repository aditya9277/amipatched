// Package exposure finds sockets listening on this machine (for the
// internet-facing heuristic).
package exposure

import (
	"context"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// Listening returns listening TCP sockets. Linux reads /proc/net; macOS runs
// lsof from its fixed system path with fixed arguments; Windows uses netstat.
func Listening(ctx context.Context, env invenv.Env) ([]model.ListeningPort, []string) {
	return listening(ctx, env)
}
