// Package advisory syncs vulnerability, exploitation and end-of-life data from
// primary sources into the local store, and optionally queries OSV online.
//
// Rule D-1: data can be wrong, but never act. Nothing here produces commands.
// Rule D-3: local-first. Online queries happen only when explicitly enabled.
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

// QueryOnline asks api.osv.dev about the given package items (online mode only).
// The returned advisories are not stored.
func QueryOnline(ctx context.Context, fc *fetch.Client, items []model.Item) ([]model.Advisory, error) {
	return queryOnline(ctx, fc, items)
}

// SourceNames lists every source this package can sync.
func SourceNames() []string { return sourceNames() }
