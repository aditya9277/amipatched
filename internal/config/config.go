// Package config loads amipatched's YAML config. Defaults are the security
// model: most users never edit this file, so every default must be safe.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// Consent modes.
const (
	ConsentHuman = "human" // amipatched shows its own approval dialog (or TTY code)
	ConsentAgent = "agent" // trust the calling agent's own approval prompt (opt-in, warned)
)

// Config is the user configuration.
type Config struct {
	// Roots are directories walked for projects. Empty means auto-detect.
	Roots []string `yaml:"roots,omitempty"`
	// Exclude are directories never walked.
	Exclude []string `yaml:"exclude,omitempty"`
	// Online (the default) checks packages by sending their names and versions
	// to api.osv.dev, so there is no large download. false is local mode:
	// amipatched downloads the advisory data and matches on this machine, and
	// nothing about the machine is sent anywhere.
	Online bool `yaml:"online"`
	// Consent is "human" (default) or "agent". Changing it to "agent" requires a
	// one-time human approval; see Policies.
	Consent string `yaml:"consent"`
	// CooldownHours: don't propose versions published less than this long ago,
	// unless they fix an actively exploited or compromised finding.
	CooldownHours float64 `yaml:"cooldown_hours"`
	// DormantDays: projects untouched for this long count as dormant.
	DormantDays int `yaml:"dormant_days"`
	// Policies are opt-in automatic applies, honoured only by the scheduled watcher
	// and only while their hash matches the human-approved hash.
	Policies []Policy `yaml:"policies,omitempty"`
	// Notify controls desktop notifications from the watcher.
	Notify NotifyConfig `yaml:"notify"`
	// Watch controls the scheduled job cadence.
	Watch WatchConfig `yaml:"watch"`
}

// Policy is an opt-in auto-apply rule.
type Policy struct {
	Name         string   `yaml:"name"`
	Class        string   `yaml:"class"`      // only "patch" is accepted
	Ecosystems   []string `yaml:"ecosystems"` // e.g. npm, PyPI
	RequireTests bool     `yaml:"require_tests"`
}

// NotifyConfig controls notifications.
type NotifyConfig struct {
	Desktop bool `yaml:"desktop"`
	Digest  bool `yaml:"weekly_digest"`
}

// WatchConfig controls the watcher cadence.
type WatchConfig struct {
	SyncEvery   time.Duration `yaml:"sync_every"`
	RescanEvery time.Duration `yaml:"rescan_every"`
}

// Default returns the safe defaults.
func Default() *Config {
	return &Config{
		Online:        true,
		Consent:       ConsentHuman,
		CooldownHours: 72,
		DormantDays:   90,
		Notify:        NotifyConfig{Desktop: true, Digest: true},
		Watch:         WatchConfig{SyncEvery: 6 * time.Hour, RescanEvery: 24 * time.Hour},
	}
}

// Load reads the config file, applying defaults for missing fields.
// A missing file is not an error.
func Load(path string) (*Config, error) {
	cfg := Default()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, cfg.Validate()
}

// Validate rejects unsafe or malformed values.
func (c *Config) Validate() error {
	switch c.Consent {
	case ConsentHuman, ConsentAgent:
	case "":
		c.Consent = ConsentHuman
	default:
		return fmt.Errorf("consent must be %q or %q", ConsentHuman, ConsentAgent)
	}
	if c.CooldownHours < 0 || c.CooldownHours > 24*30 {
		return errors.New("cooldown_hours must be between 0 and 720")
	}
	if c.DormantDays <= 0 {
		c.DormantDays = 90
	}
	for _, p := range c.Policies {
		if p.Class != "patch" {
			return fmt.Errorf("policy %q: only class \"patch\" can be auto-applied", p.Name)
		}
		if len(p.Ecosystems) == 0 {
			return fmt.Errorf("policy %q: ecosystems must be listed explicitly", p.Name)
		}
	}
	for _, r := range append(append([]string{}, c.Roots...), c.Exclude...) {
		if !filepath.IsAbs(expandHome(r)) {
			return fmt.Errorf("path %q must be absolute (or start with ~/)", r)
		}
	}
	if c.Watch.SyncEvery < time.Hour {
		c.Watch.SyncEvery = 6 * time.Hour
	}
	if c.Watch.RescanEvery < time.Hour {
		c.Watch.RescanEvery = 24 * time.Hour
	}
	return nil
}

// Save writes the config with 0600 permissions.
func (c *Config) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SensitiveHash hashes the settings that widen what amipatched may do without a
// human click: consent mode and policies. The hash is approved by a human and
// stored; if the file changes (e.g. an agent edits it), the elevated settings are
// ignored until a human re-approves.
func (c *Config) SensitiveHash() string {
	b, _ := yaml.Marshal(struct {
		Consent  string   `yaml:"consent"`
		Policies []Policy `yaml:"policies"`
	}{c.Consent, c.Policies})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Elevated reports whether the config asks for anything beyond the defaults
// that requires human approval.
func (c *Config) Elevated() bool { return c.Consent == ConsentAgent || len(c.Policies) > 0 }

// ExpandedRoots returns Roots with ~ expanded.
func (c *Config) ExpandedRoots() []string { return expandAll(c.Roots) }

// ExpandedExclude returns Exclude with ~ expanded.
func (c *Config) ExpandedExclude() []string { return expandAll(c.Exclude) }

func expandAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		out = append(out, expandHome(p))
	}
	return out
}

func expandHome(p string) string {
	// ~\ is how Windows users write it.
	if len(p) >= 2 && p[0] == '~' && (p[1] == '/' || p[1] == filepath.Separator) {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}

// ExpandHome expands a leading ~/ in a path.
func ExpandHome(p string) string { return expandHome(p) }
