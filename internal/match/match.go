// Package match turns an inventory plus advisory data into findings: one
// finding per problem, explained in plain language, with exploitation,
// exposure and impact set for the prioritizer.
package match

import (
	"context"
	"time"

	"github.com/amipatched/amipatched/internal/curated"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/store"
)

// Input to a match run.
type Input struct {
	Inv     *model.Inventory
	Store   *store.Store
	Curated *curated.Data
	Extra   []model.Advisory // online-mode results, matched like stored advisories
	// SkipDumps ignores stored OSV dump records (online mode: they are
	// leftovers from local mode, no longer synced, so possibly stale).
	SkipDumps   bool
	Now         time.Time
	DormantDays int
}

// Run produces findings. It sets Exploitation, Exposure, Impact, KEV, EPSS,
// Projects and Plannable, but not Bucket (see package prioritize).
func Run(ctx context.Context, in Input) ([]model.Finding, error) {
	return run(ctx, in)
}
