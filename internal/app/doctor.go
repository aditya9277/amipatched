package app

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/aditya9277/amipatched/internal/consent"
	"github.com/aditya9277/amipatched/internal/inventory"
	"github.com/aditya9277/amipatched/internal/schedule"
	"github.com/aditya9277/amipatched/internal/version"
)

// Check is one doctor result.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail, info
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Doctor checks amipatched's own health and safety settings.
func (a *App) Doctor(ctx context.Context) []Check {
	var cs []Check
	add := func(name, status, detail, fix string) { cs = append(cs, Check{name, status, detail, fix}) }

	// Build info and the toolchain's own trust fixes.
	ver, goVer := BuildVersion(), runtime.Version()
	add("version", "info", fmt.Sprintf("amipatched %s, built with %s for %s/%s", ver, goVer, runtime.GOOS, runtime.GOARCH), "")
	line := version.Line("go", goVer)
	floors := map[string]string{"1.26": "1.26.10", "1.27": "1.27.3"}
	if f, ok := floors[line]; ok {
		if c, err := version.Compare("runtime", "semver", goVer, f); err == nil && c < 0 {
			add("toolchain", "fail", "this binary was built with "+goVer+", which still trusts the compromised eMudhra intermediates", "install a release built with Go "+f+" or newer")
		} else {
			add("toolchain", "ok", "built with a Go toolchain that includes the eMudhra distrust", "")
		}
	}

	// Directories and permissions.
	for _, d := range []string{a.Paths.Config, a.Paths.State, a.Paths.Cache} {
		st, err := os.Stat(d)
		switch {
		case err != nil:
			add("paths", "fail", d+": "+err.Error(), "")
		case runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0:
			add("paths", "warn", fmt.Sprintf("%s is readable by other users (%v)", d, st.Mode().Perm()), "chmod 700 "+d)
		default:
			add("paths", "ok", d, "")
		}
	}

	// Advisory data freshness.
	fresh, err := a.Store.Sources(ctx, a.Now())
	fresh = a.freshnessFor(a.MatchMode(false), fresh)
	switch {
	case err != nil:
		add("advisory data", "fail", err.Error(), "")
	case len(fresh) == 0:
		add("advisory data", "warn", "never synced", "run `amipatched sync` (or just `amipatched`)")
	default:
		var stale []string
		for _, s := range fresh {
			if s.Stale {
				stale = append(stale, s.Name)
			}
		}
		if len(stale) > 0 {
			add("advisory data", "warn", "stale sources: "+strings.Join(stale, ", "), "run `amipatched sync`")
		} else {
			add("advisory data", "ok", fmt.Sprintf("%d sources fresh", len(fresh)), "")
		}
	}

	// Consent.
	mode, warn := a.ConsentMode(ctx)
	ch := consent.Available(false)
	switch {
	case mode == "agent":
		add("consent", "warn", warn, "set `consent: human` in "+a.Paths.ConfigFile()+" to get amipatched's own approval popup back")
	case ch == "":
		add("consent", "warn", "no approval channel here (no display and no terminal): fixes can be planned but not applied", "run `amipatched apply <plan-id>` from your own terminal")
	default:
		add("consent", "ok", "changes need a human click ("+ch+")", "")
	}
	if warn != "" && mode != "agent" {
		add("consent config", "warn", warn, "run `amipatched config approve`")
	}
	if len(a.Cfg.Policies) > 0 {
		if a.PoliciesActive(ctx) {
			add("policies", "warn", fmt.Sprintf("%d auto-apply policies active", len(a.Cfg.Policies)), "")
		} else {
			add("policies", "warn", "auto-apply policies are in the config but not approved, so they are ignored", "run `amipatched config approve`")
		}
	}
	if a.Cfg.Online {
		add("privacy", "info", "online mode (default): package names and versions are checked with OSV.dev (api.osv.dev); nothing else about this machine is sent", "for local mode, where nothing is sent, run `amipatched config set online false` (or scan with --local once)")
	} else {
		add("privacy", "ok", "local mode: advisory data is downloaded and matched here; nothing about this machine is sent", "")
	}

	// Roots and the watcher.
	roots := a.Cfg.ExpandedRoots()
	if len(roots) == 0 {
		roots = inventory.DefaultRoots(a.Paths.Home)
	}
	add("roots", "info", "project roots: "+strings.Join(roots, ", "), "add more with `amipatched config set roots ~/code,~/work`")
	exe, _ := os.Executable()
	if st, err := schedule.Query(schedule.Job{Exe: exe, Home: a.Paths.Home}); err == nil && st.Installed {
		add("watcher", "ok", "scheduled via "+st.Mechanism, "")
	} else {
		add("watcher", "info", "not scheduled", "run `amipatched watch --install` for background checks")
	}
	return cs
}

// BuildVersion returns the module version embedded at build time.
func BuildVersion() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

// Version is set by the release build (-ldflags "-X .../app.Version=v1.0.0").
var Version string
