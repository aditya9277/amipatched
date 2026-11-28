// Package inventory discovers what is installed on this machine: projects and
// their dependencies, language runtimes, global packages, Homebrew, containers,
// editor extensions, OS packages, trust material and package-manager posture.
//
// Rule I-1: never execute what you inspect. Versions come from on-disk metadata.
// Executing a binary is allowed only with Options.Probe, only for binaries under
// a known manager root or system path, through safeexec, and never for a Python
// environment containing unknown .pth files.
package inventory

import (
	"context"
	"errors"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
)

// Options control a scan.
type Options struct {
	Home       string   // user's home directory (required)
	Roots      []string // project roots; empty means DefaultRoots(Home)
	Exclude    []string // absolute directories never walked
	Categories []string // subset of model.AllCategories; empty means all
	Probe      bool     // allow running known runtime binaries for version checks
	Offline    bool     // never use the network (skips delegates that go online, e.g. `brew vulns`)
	// SysRoot prefixes absolute system paths so a whole scan can run against a
	// fake machine (end-to-end tests). Empty in production.
	SysRoot string
	Logf    func(format string, args ...any)
	Now     func() time.Time
}

// ErrNotImplemented marks contract stubs.
var ErrNotImplemented = errors.New("not implemented")

// Scan builds a full inventory.
func Scan(ctx context.Context, opts Options) (*model.Inventory, error) {
	return scan(ctx, opts)
}

// ScanTargets re-inventories only the given paths (project directories or
// runtime install directories). Used by the updater to verify a change.
func ScanTargets(ctx context.Context, opts Options, paths []string) (*model.Inventory, error) {
	return scanTargets(ctx, opts, paths)
}

// DefaultRoots returns the project roots used when none are configured:
// common development directories under home that exist, avoiding folders
// protected by macOS privacy prompts.
func DefaultRoots(home string) []string {
	return defaultRoots(home)
}
