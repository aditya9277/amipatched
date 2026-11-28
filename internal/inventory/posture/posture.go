// Package posture checks package-manager and system safety settings and
// returns plain-language observations (kind posture).
package posture

import (
	"context"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// Check inspects configuration relevant to the inventory (package manager
// versions and settings, lockfile presence, .env files in git, automatic OS
// security updates).
func Check(ctx context.Context, env invenv.Env, inv *model.Inventory) invenv.Result {
	return check(ctx, env, inv)
}
