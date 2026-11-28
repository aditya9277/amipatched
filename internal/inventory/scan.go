package inventory

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/inventory/projects"
	"github.com/aditya9277/amipatched/internal/model"
)

// plan says what one scan run covers.
type plan struct {
	cats  map[string]bool
	roots []string
	// full is true for a normal scan. Targeted re-scans (ScanTargets) skip
	// machine-wide extras: listening sockets, the global IoC sweep, locally
	// stored container images and delegated `brew vulns` matching.
	full bool
}

func scan(ctx context.Context, opts Options) (*model.Inventory, error) {
	if opts.Home == "" {
		return nil, errors.New("inventory: Options.Home is required")
	}
	cats, warns := selectCategories(opts.Categories)
	p := plan{cats: cats, full: true}
	if cats[model.CatProjects] || cats[model.CatContainers] {
		p.roots = opts.Roots
		if len(p.roots) == 0 {
			p.roots = defaultRoots(opts.Home)
		}
		p.roots = cleanRoots(p.roots)
	}
	inv, err := run(ctx, opts, envFor(opts), defaultReaders, p)
	if inv != nil {
		inv.Warnings = sortedUnique(append(inv.Warnings, warns...))
	}
	return inv, err
}

// selectCategories turns Options.Categories into a set; empty means all.
func selectCategories(requested []string) (map[string]bool, []string) {
	cats := map[string]bool{}
	var warns []string
	if len(requested) == 0 {
		requested = model.AllCategories
	}
	for _, c := range requested {
		if slices.Contains(model.AllCategories, c) {
			cats[c] = true
		} else {
			warns = append(warns, fmt.Sprintf("unknown inventory category %q ignored", c))
		}
	}
	return cats, warns
}

func cleanRoots(roots []string) []string {
	var out []string
	for _, r := range roots {
		if abs, err := filepath.Abs(r); err == nil && !slices.Contains(out, abs) {
			out = append(out, abs)
		}
	}
	return out
}

// cleanPaths returns the paths cleaned, sorted and without duplicates.
func cleanPaths(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range in {
		if p = filepath.Clean(p); p != "." && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// run executes the readers selected by p concurrently and assembles the
// inventory. Readers report problems as warnings; only cancellation fails
// the scan.
func run(ctx context.Context, opts Options, env invenv.Env, r readers, p plan) (*model.Inventory, error) {
	start := time.Now()
	inv := &model.Inventory{
		Schema:    model.InventorySchema,
		ScannedAt: env.Time().UTC(),
		Roots:     p.roots,
		Excluded:  cleanPaths(opts.Exclude),
	}
	inv.ID = model.StableID("inv_", inv.ScannedAt.Format(time.RFC3339Nano))
	for _, c := range model.AllCategories {
		if p.cats[c] {
			inv.Categories = append(inv.Categories, c)
		}
	}
	inv.Host = r.host(env)
	col := &collector{inv: inv}

	var wg sync.WaitGroup
	goRun := func(name string, fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ctx.Err() == nil {
				env.Log("inventory: %s", name)
				fn()
			}
		}()
	}
	if p.cats[model.CatRuntimes] || p.cats[model.CatGlobal] {
		// Global packages live inside runtime installs, so globals waits for runtimes.
		goRun("runtimes", func() {
			rt := r.runtimes(ctx, env)
			if p.cats[model.CatRuntimes] {
				col.add(rt)
			}
			if p.cats[model.CatGlobal] {
				col.add(r.globals(ctx, env, rt.Items))
			}
		})
	}
	if p.full && (p.cats[model.CatGlobal] || p.cats[model.CatProjects]) {
		goRun("python IoC sweep", func() { col.add(r.iocSweep(env)) })
	}
	if p.cats[model.CatBrew] {
		goRun("homebrew", func() {
			b := r.brew(ctx, env)
			col.add(b)
			// `brew vulns` queries OSV itself, so it is skipped in offline mode.
			if p.full && !opts.Offline && opts.SysRoot == "" && len(b.Items) > 0 {
				col.addDelegated(r.brewVulns(ctx, env, b.Items))
			}
		})
	}
	if p.cats[model.CatProjects] || p.cats[model.CatContainers] {
		goRun("projects", func() {
			col.addProjects(r.projects(ctx, env, projects.Options{
				Roots: p.roots, Exclude: opts.Exclude,
				Packages: p.cats[model.CatProjects], ContainerRefs: p.cats[model.CatContainers],
			}))
		})
	}
	// Readers that ask other programs about the live machine (docker, lsof,
	// brew vulns) are skipped when scanning a fake system root, so tests never
	// observe the real computer.
	live := opts.SysRoot == ""
	if p.full && live && p.cats[model.CatContainers] {
		goRun("local container images", func() { col.add(r.localImages(ctx, env)) })
	}
	if p.cats[model.CatExtensions] {
		goRun("extensions", func() { col.add(r.extensions(ctx, env)) })
	}
	if p.cats[model.CatOS] {
		goRun("operating system", func() {
			col.add(invenv.Result{Items: []model.Item{r.osItem(env, inv.Host)}})
			col.add(r.osPackages(ctx, env, inv.Host))
		})
	}
	if p.cats[model.CatTrust] {
		goRun("trust stores", func() { col.add(r.trust(ctx, env)) })
	}
	if p.full && live {
		goRun("listening ports", func() { col.setListening(r.listening(ctx, env)) })
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	finalize(inv)
	inv.Warnings = append(inv.Warnings, linkRuntimes(inv)...)
	if p.cats[model.CatPosture] {
		// Posture looks at the finished inventory (package managers, projects, lockfiles).
		col.add(r.posture(ctx, env, inv))
	}
	finalize(inv)
	inv.Duration = time.Since(start)
	return inv, nil
}

// collector merges reader results into the inventory from several goroutines.
type collector struct {
	mu  sync.Mutex
	inv *model.Inventory
}

func (c *collector) add(r invenv.Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inv.Items = append(c.inv.Items, r.Items...)
	c.inv.Observations = append(c.inv.Observations, r.Observations...)
	c.inv.Warnings = append(c.inv.Warnings, r.Warnings...)
}

func (c *collector) addProjects(r projects.Result) {
	c.add(r.Result)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inv.Projects = append(c.inv.Projects, r.Projects...)
}

func (c *collector) addDelegated(adv []model.DelegatedAdvisory, warnings []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inv.Delegated = append(c.inv.Delegated, adv...)
	c.inv.Warnings = append(c.inv.Warnings, warnings...)
}

func (c *collector) setListening(ports []model.ListeningPort, warnings []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inv.Listening = append(c.inv.Listening, ports...)
	c.inv.Warnings = append(c.inv.Warnings, warnings...)
}
