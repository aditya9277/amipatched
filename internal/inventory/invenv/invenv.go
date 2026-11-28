// Package invenv holds the environment and result types shared by the
// inventory sub-packages.
package invenv

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
)

// Env is what every inventory reader needs.
type Env struct {
	Home  string // user's home directory
	GOOS  string // runtime.GOOS, overridable in tests
	Probe bool   // allow running known runtime binaries (see package inventory docs)
	Logf  func(format string, args ...any)
	Now   func() time.Time
	// Root prefixes absolute system paths (/opt/homebrew, /usr/local, /etc, /var/lib, ...)
	// so tests can use a fake filesystem tree. Empty in production.
	Root string
}

// Log writes a progress line if a logger is set.
func (e Env) Log(format string, args ...any) {
	if e.Logf != nil {
		e.Logf(format, args...)
	}
}

// Sys returns an absolute system path under Root (for testability). The
// path is written with forward slashes; under a Root it gets the host's
// separators, so a fake root on Windows doesn't produce mixed paths.
func (e Env) Sys(path string) string {
	if e.Root == "" {
		return path
	}
	return filepath.Join(e.Root, filepath.FromSlash(path))
}

// Time returns the current time.
func (e Env) Time() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Result is what an inventory reader returns.
type Result struct {
	Items        []model.Item
	Observations []model.Observation
	Warnings     []string
}

// Warnf appends a warning.
func (r *Result) Warnf(format string, args ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...))
}

// Merge appends another result.
func (r *Result) Merge(o Result) {
	r.Items = append(r.Items, o.Items...)
	r.Observations = append(r.Observations, o.Observations...)
	r.Warnings = append(r.Warnings, o.Warnings...)
}
