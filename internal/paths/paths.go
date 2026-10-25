// Package paths resolves where amipatched keeps config, state and cache on each OS.
package paths

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// Paths are the directories amipatched owns. Nothing outside them is written
// during scan, sync or report (guarantee G1).
type Paths struct {
	Home    string // user's home directory
	Config  string // config.yaml lives here
	State   string // sqlite store, journal, plans
	Cache   string // downloaded advisory archives
	Journal string // per-change backups
}

// Resolve returns the platform default paths. AMIPATCHED_HOME overrides all of
// them (used by tests and sandboxes).
func Resolve() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, err
	}
	if base := os.Getenv("AMIPATCHED_HOME"); base != "" {
		if !filepath.IsAbs(base) {
			return Paths{}, errors.New("AMIPATCHED_HOME must be an absolute path")
		}
		return build(home, filepath.Join(base, "config"), filepath.Join(base, "state"), filepath.Join(base, "cache")), nil
	}
	switch runtime.GOOS {
	case "darwin":
		app := filepath.Join(home, "Library", "Application Support", "amipatched")
		return build(home, app, filepath.Join(app, "state"), filepath.Join(home, "Library", "Caches", "amipatched")), nil
	case "windows":
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			local = filepath.Join(home, "AppData", "Local")
		}
		app := filepath.Join(local, "amipatched")
		return build(home, app, filepath.Join(app, "state"), filepath.Join(app, "cache")), nil
	default:
		return build(home,
			filepath.Join(xdg("XDG_CONFIG_HOME", filepath.Join(home, ".config")), "amipatched"),
			filepath.Join(xdg("XDG_STATE_HOME", filepath.Join(home, ".local", "state")), "amipatched"),
			filepath.Join(xdg("XDG_CACHE_HOME", filepath.Join(home, ".cache")), "amipatched")), nil
	}
}

func build(home, config, state, cache string) Paths {
	return Paths{Home: home, Config: config, State: state, Cache: cache, Journal: filepath.Join(state, "journal")}
}

func xdg(env, def string) string {
	if v := os.Getenv(env); v != "" && filepath.IsAbs(v) {
		return v
	}
	return def
}

// Ensure creates all directories with 0700 permissions.
func (p Paths) Ensure() error {
	for _, d := range []string{p.Config, p.State, p.Cache, p.Journal} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		// Tighten permissions if the directory already existed.
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// ConfigFile is the YAML config path.
func (p Paths) ConfigFile() string { return filepath.Join(p.Config, "config.yaml") }

// DBFile is the SQLite store path.
func (p Paths) DBFile() string { return filepath.Join(p.State, "amipatched.db") }
