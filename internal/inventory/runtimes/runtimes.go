// Package runtimes discovers installed language runtimes and toolchains by
// reading manager directories and on-disk metadata. It never executes the
// runtimes it finds (unless env.Probe, under package inventory's rules).
package runtimes

import (
	"context"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
)

// Discover returns one model.Item (Kind runtime, Ecosystem "runtime") per
// installed runtime version, marking the PATH default with OnPath.
func Discover(ctx context.Context, env invenv.Env) invenv.Result { return discover(ctx, env) }
