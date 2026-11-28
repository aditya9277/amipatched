// Package registry looks up package metadata in official registries (npm,
// PyPI, Packagist, crates.io, RubyGems, Go proxy, NuGet) to validate that a
// proposed version exists, when it was published (cooldown) and whether it has
// provenance attestations (attestation-downgrade check).
package registry

import (
	"context"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
)

// VersionInfo is what we know about one published version.
type VersionInfo struct {
	Exists           bool
	PublishedAt      *time.Time
	HasAttestation   bool // npm provenance / PyPI attestations (PEP 740)
	AttestationKnown bool // false when the registry doesn't expose attestation data
	Yanked           bool
	Deprecated       bool
}

// Client queries registries through the hardened fetcher.
type Client struct {
	F *fetch.Client
}

// Version returns metadata for ecosystem/name@version (OSV ecosystem names).
func (c *Client) Version(ctx context.Context, ecosystem, name, version string) (*VersionInfo, error) {
	return c.version(ctx, ecosystem, name, version)
}

// PreviousAttested reports whether the newest release before version had an
// attestation, and whether that is knowable for this ecosystem.
func (c *Client) PreviousAttested(ctx context.Context, ecosystem, name, version string) (attested, known bool, err error) {
	return c.previousAttested(ctx, ecosystem, name, version)
}

// Usable returns the lowest release at or above min that its publisher still
// stands behind: not yanked, not deprecated, not a pre-release. It returns
// min itself when min is fine or when the registry can't list releases (the
// planner's own checks then still apply), and ok=false when no listed release
// qualifies.
func (c *Client) Usable(ctx context.Context, ecosystem, name, min string) (ver string, ok bool, err error) {
	return c.usable(ctx, ecosystem, name, min)
}

// ValidName checks a package name against the ecosystem's grammar. It rejects
// anything that could be read as a flag or a path.
func ValidName(ecosystem, name string) bool { return validName(ecosystem, name) }

// ValidVersion checks a version string is a plain version (no ranges, URLs,
// paths or flags).
func ValidVersion(version string) bool { return validVersion(version) }
