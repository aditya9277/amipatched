// Package globals discovers globally installed packages: npm/pnpm/yarn global,
// pip user/system site-packages, pipx, uv tools, cargo install, gems,
// composer global and `go install` binaries.
package globals

import (
	"context"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// Discover returns Kind global-package (and binary) items. runtimes are the
// already-discovered runtime items (their install dirs hold global packages).
func Discover(ctx context.Context, env invenv.Env, runtimes []model.Item) invenv.Result {
	return discover(ctx, env, runtimes)
}
