// Package advisory syncs vulnerability, exploitation and end-of-life data from
// primary sources into the local store, and checks packages with OSV online.
//
// Rule D-1: data can be wrong, but never act. Nothing here produces commands.
// Rule D-3: the user picks the privacy mode. Online (default) sends package
// names and versions to api.osv.dev; local mode downloads the OSV dumps and
// sends nothing about the machine. Sync itself never sends inventory data.
// Rule D-4: archives are hostile input (size/entry caps, no path traversal).
// Rule D-5: staleness is visible; every source records its freshness.
package advisory

import (
	"context"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/store"
)

// SyncOptions control a sync.
type SyncOptions struct {
	// Ecosystems are the OSV ecosystems whose dumps to sync (from EcosystemsFor).
	Ecosystems []string
	// Sources limits the sync to named sources; empty means all.
	Sources []string
	// Force ignores cache validators and freshness.
	Force bool
	Logf  func(format string, args ...any)
	Now   func() time.Time
}

// SourceResult is the outcome for one source.
type SourceResult struct {
	Name        string        `json:"name"`
	Records     int           `json:"records"`
	NotModified bool          `json:"not_modified"`
	Error       string        `json:"error,omitempty"`
	Duration    time.Duration `json:"duration_ns"`
}

// SyncReport summarizes a sync.
type SyncReport struct {
	Sources []SourceResult `json:"sources"`
}

// Sync fetches every enabled source. A failing source never fails the whole
// sync; its error is recorded and surfaced as staleness.
func Sync(ctx context.Context, st *store.Store, fc *fetch.Client, opts SyncOptions) (*SyncReport, error) {
	return syncAll(ctx, st, fc, opts)
}

// EcosystemsFor returns the OSV ecosystems present in an inventory
// (e.g. "npm", "PyPI", "Ubuntu:22.04:LTS"), so only needed dumps are synced.
func EcosystemsFor(inv *model.Inventory) []string {
	return ecosystemsFor(inv)
}

// QueryOnline asks api.osv.dev about the given package items (online mode).
// Records are cached, and the freshness entry OnlineSource is updated. If the
// query fails, the result holds the last successful one (Cached) and the
// error says why.
func QueryOnline(ctx context.Context, st *store.Store, fc *fetch.Client, items []model.Item, now time.Time) (*OnlineResult, error) {
	return queryOnline(ctx, st, fc, items, now)
}

// OnlineQueryCount is how many unique package versions QueryOnline would send
// for items (for the notice shown before sending).
func OnlineQueryCount(items []model.Item) int { return len(onlineQueries(items)) }

// LastOnline returns the last successful online result from the cache,
// without using the network.
func LastOnline(ctx context.Context, st *store.Store) ([]model.Advisory, error) {
	return lastOnline(ctx, st)
}

// SourceNames lists every source this package can sync.
func SourceNames() []string { return sourceNames() }
