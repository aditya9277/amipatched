package inventory

import (
	"context"
	"errors"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/projects"
	"github.com/aditya9277/amipatched/internal/model"
)

func scanTargets(ctx context.Context, opts Options, paths []string) (*model.Inventory, error) {
	if opts.Home == "" {
		return nil, errors.New("inventory: Options.Home is required")
	}
	return run(ctx, opts, envFor(opts), defaultReaders, targetPlan(opts.Home, paths))
}

// targetPlan decides what a verification re-scan covers. Project
// directories get their packages, pins and image references re-read. Any
// other path (a runtime install directory) or no path at all re-reads
// runtimes, global packages, Homebrew and OS packages: those readers are quick and a
// runtime update usually installs into a new directory, so filtering by the
// old path would miss the result being verified.
func targetPlan(home string, paths []string) plan {
	p := plan{cats: map[string]bool{}}
	machineWide := len(paths) == 0
	for _, path := range cleanRoots(paths) {
		if hasManifest(home, path) {
			p.roots = append(p.roots, path)
		} else {
			machineWide = true
		}
	}
	if len(p.roots) > 0 {
		p.cats[model.CatProjects] = true
		p.cats[model.CatContainers] = true
	}
	if machineWide {
		p.cats[model.CatRuntimes] = true
		p.cats[model.CatGlobal] = true
		p.cats[model.CatBrew] = true
		p.cats[model.CatOS] = true // verifies apt/dnf/apk steps
	}
	return p
}

// hasManifest reports whether dir directly contains a manifest or lockfile.
func hasManifest(home, dir string) bool {
	names, err := fsafe.ReadDirNames(home, dir)
	if err != nil {
		return false
	}
	for _, n := range names {
		if projects.IsManifestName(n) {
			return true
		}
	}
	return false
}
