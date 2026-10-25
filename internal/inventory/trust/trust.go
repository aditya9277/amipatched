// Package trust inspects certificate trust material: the system trust store
// against curated distrusted CAs. (Bundled CA stores such as certifi, Node's
// built-in list and Go toolchains are matched against curated floors in
// package match, from items found elsewhere.)
package trust

import (
	"context"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
)

// Check returns ca-bundle items and trust observations.
func Check(ctx context.Context, env invenv.Env) invenv.Result { return check(ctx, env) }
