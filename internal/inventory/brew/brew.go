// Package brew inventories Homebrew formulae and casks from the Cellar and
// Caskroom (no brew execution), and delegates vulnerability matching to
// `brew vulns --json` when available.
package brew

import (
	"context"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// Discover returns brew-formula and brew-cask items.
func Discover(ctx context.Context, env invenv.Env) invenv.Result { return discover(ctx, env) }

// Vulns runs `brew vulns --json` (trusted system tool, fixed argv, clean env)
// and maps results onto the given brew items.
func Vulns(ctx context.Context, env invenv.Env, items []model.Item) ([]model.DelegatedAdvisory, []string) {
	return vulns(ctx, env, items)
}
