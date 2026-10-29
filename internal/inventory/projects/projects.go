// Package projects finds project directories under the scan roots and
// inventories them: manifests, lockfiles, runtime pins, deploy evidence, git
// activity, dependencies (via scalibradapter), packages installed in project
// virtualenvs, and container image references.
//
// Everything is read from disk with fsafe; nothing in a project is executed.
package projects

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// Options control project discovery.
type Options struct {
	Roots   []string // absolute directories to walk
	Exclude []string // absolute directories never walked
	// Packages extracts dependencies from lockfiles and project virtualenvs
	// (the expensive part). Without it only project metadata is collected.
	Packages bool
	// ContainerRefs extracts image references from Dockerfiles, compose files
	// and Kubernetes manifests (Kind container-image items).
	ContainerRefs bool
	// Workers bounds concurrent per-project extraction (default 4).
	Workers int
}

// Result is what Discover returns.
type Result struct {
	invenv.Result
	Projects []model.Project
}

// Size caps for files we parse ourselves.
const (
	maxManifest  = 4 << 20   // package.json, pyproject.toml, go.mod, ...
	maxSmallFile = 256 << 10 // pin files, YAML, Dockerfiles, deploy configs
	maxYAMLFiles = 200       // YAML files read per project (deploy and k8s hints)
)

// Discover walks every root and inventories the projects it finds.
func Discover(ctx context.Context, env invenv.Env, opts Options) Result {
	var res Result
	w := newWalkResult()
	ex := newExcluder(opts.Exclude)
	for _, root := range opts.Roots {
		if err := ctx.Err(); err != nil {
			break
		}
		if ex.excluded(root, nil) {
			continue
		}
		w.walk(env, root, ex)
	}
	res.Warnings = append(res.Warnings, w.warnings...)
	cands := w.candidates()
	attachWorkspaceMembers(cands)
	projects := assignOwners(cands, w)
	processProjects(ctx, env, opts, projects, &res)
	sort.Slice(res.Projects, func(i, j int) bool { return res.Projects[i].Path < res.Projects[j].Path })
	return res
}

// found is one file seen during the walk.
type found struct {
	path string
	info fs.FileInfo
}

// walkResult collects interesting files from fsafe walks.
type walkResult struct {
	roots    map[string]string // project-candidate dir -> walk root it was found under
	byDir    map[string][]found
	extras   []found  // pin files, Dockerfiles, YAML and deploy configs
	venvs    []string // directories containing pyvenv.cfg
	warnings []string
}

func newWalkResult() *walkResult {
	return &walkResult{roots: map[string]string{}, byDir: map[string][]found{}}
}

// walk visits one root with fsafe.Walk (os.Root confinement, denylist, no
// symlink following, size and depth caps).
func (w *walkResult) walk(env invenv.Env, root string, ex *excluder) {
	err := fsafe.Walk(env.Home, root, fsafe.DefaultLimits, func(e fsafe.Entry) error {
		name := e.Info.Name()
		if e.Info.IsDir() {
			return w.visitDir(e, ex)
		}
		if !e.Info.Mode().IsRegular() {
			return nil // symlinks are reported by fsafe but never followed
		}
		dir := filepath.Dir(e.Path)
		switch {
		case IsManifestName(name):
			if _, seen := w.roots[dir]; !seen {
				w.roots[dir] = root
			}
			w.byDir[dir] = append(w.byDir[dir], found{e.Path, e.Info})
		case isExtra(e.Path, name):
			w.extras = append(w.extras, found{e.Path, e.Info})
		}
		return nil
	})
	if errors.Is(err, fsafe.ErrLimit) {
		w.warnings = append(w.warnings, "stopped walking "+root+" at the entry limit; some projects may be missing")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		w.warnings = append(w.warnings, "could not walk "+root+": "+err.Error())
	}
}

func (w *walkResult) visitDir(e fsafe.Entry, ex *excluder) error {
	if ex.excluded(e.Path, e.Info) {
		return fs.SkipDir
	}
	if fsafe.Exists(filepath.Join(e.Path, "pyvenv.cfg")) {
		w.venvs = append(w.venvs, e.Path)
		return fs.SkipDir
	}
	if skipDirs[e.Info.Name()] {
		return fs.SkipDir
	}
	return nil
}

// isExtra reports files read for pins, deploy evidence or container refs.
func isExtra(path, name string) bool {
	if pinFileNames[name] || isDockerfile(name) || isYAML(name) || name == "Procfile" {
		return true
	}
	if _, ok := deployConfigs[name]; ok {
		return true
	}
	return strings.HasSuffix(name, ".conf") && filepath.Base(filepath.Dir(path)) == "nginx"
}

// excluder decides which directories the user asked us to skip. An
// exclusion must hold however the path is spelled: macOS and Windows disks
// ignore case (~/work is ~/Work), and a symlink can name the same folder
// twice. So paths are compared case-insensitively there, and every visited
// directory is also compared with the excluded ones by identity (SameFile).
// Erring towards skipping is the safe side: an exclusion is a privacy choice.
type excluder struct {
	paths []string
	infos []os.FileInfo
	fold  bool
}

func newExcluder(exclude []string) *excluder {
	ex := &excluder{fold: runtime.GOOS == "darwin" || runtime.GOOS == "windows"}
	for _, p := range exclude {
		p = filepath.Clean(p)
		ex.paths = append(ex.paths, p)
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			ex.infos = append(ex.infos, st)
		}
	}
	return ex
}

// excluded reports whether dir is, or is inside, an excluded directory.
// info is dir's own FileInfo when the caller has it.
func (ex *excluder) excluded(dir string, info os.FileInfo) bool {
	if len(ex.paths) == 0 {
		return false
	}
	dir = filepath.Clean(dir)
	for _, p := range ex.paths {
		d := dir
		if ex.fold {
			d, p = strings.ToLower(d), strings.ToLower(p)
		}
		if d == p || strings.HasPrefix(d, p+string(filepath.Separator)) {
			return true
		}
	}
	if info == nil {
		st, err := os.Stat(dir)
		if err != nil {
			return false
		}
		info = st
	}
	for _, ei := range ex.infos {
		if os.SameFile(info, ei) {
			return true
		}
	}
	return false
}

// candidate is a directory holding at least one manifest or lockfile.
type candidate struct {
	dir     string
	root    string
	files   []found // manifests and lockfiles in dir
	members []*candidate
	parent  *candidate // set when attached to a workspace root
	extras  []found
	venvs   []string
}

func (w *walkResult) candidates() []*candidate {
	var out []*candidate
	for dir, files := range w.byDir {
		sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
		out = append(out, &candidate{dir: dir, root: w.roots[dir], files: files})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].dir < out[j].dir })
	return out
}

// lockEcosystems and manifestEcosystems split a candidate's files by kind.
func (c *candidate) ecosystems(lock bool) map[string]bool {
	out := map[string]bool{}
	for _, f := range c.files {
		if r, _ := classify(filepath.Base(f.path)); r.lockfile == lock {
			out[r.ecosystem] = true
		}
	}
	return out
}

// attachableEcosystems have workspaces with one lockfile at the root:
// npm/pnpm/yarn/bun workspaces, uv workspaces and Cargo workspaces.
var attachableEcosystems = map[string]bool{"npm": true, "PyPI": true, "crates.io": true}

// attachWorkspaceMembers folds a manifest-only directory into the nearest
// ancestor project whose lockfiles cover all of its ecosystems: a monorepo
// package without its own lockfile is part of the workspace above it.
func attachWorkspaceMembers(cands []*candidate) {
	byDir := map[string]*candidate{}
	for _, c := range cands {
		byDir[c.dir] = c
	}
	for _, c := range cands {
		if len(c.ecosystems(true)) > 0 {
			continue
		}
		needs := c.ecosystems(false)
		if !allAttachable(needs) {
			continue
		}
		for dir := filepath.Dir(c.dir); within(dir, c.root); dir = filepath.Dir(dir) {
			anc := byDir[dir]
			if anc == nil || anc.parent != nil || !covers(anc.ecosystems(true), needs) {
				if filepath.Dir(dir) == dir {
					break // reached the filesystem root ("/" or "C:\"): stop climbing
				}
				continue
			}
			c.parent = anc
			anc.members = append(anc.members, c)
			break
		}
	}
}

func allAttachable(ecos map[string]bool) bool {
	for e := range ecos {
		if !attachableEcosystems[e] {
			return false
		}
	}
	return len(ecos) > 0
}

func covers(have, need map[string]bool) bool {
	for e := range need {
		if !have[e] {
			return false
		}
	}
	return true
}

// within reports whether dir is root or below it.
func within(dir, root string) bool {
	return dir == root || strings.HasPrefix(dir, root+string(filepath.Separator))
}

// assignOwners returns the real projects (candidates not attached elsewhere)
// and hands each extra file and virtualenv to the nearest enclosing project.
// Extras outside any project are dropped; virtualenvs outside any project
// are kept in an ownerless pseudo-entry so their IoCs are still checked.
func assignOwners(cands []*candidate, w *walkResult) []*candidate {
	owners := map[string]*candidate{}
	var projects []*candidate
	for _, c := range cands {
		if c.parent == nil {
			projects = append(projects, c)
			owners[c.dir] = c
		} else {
			owners[c.dir] = c.parent
		}
	}
	ownerOf := func(path string) *candidate {
		for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
			if o := owners[dir]; o != nil {
				return o
			}
			if parent := filepath.Dir(dir); parent == dir {
				return nil
			}
		}
	}
	for _, f := range w.extras {
		if o := ownerOf(f.path); o != nil {
			o.extras = append(o.extras, f)
		}
	}
	var orphanVenvs []string
	for _, v := range w.venvs {
		if o := ownerOf(v); o != nil {
			o.venvs = append(o.venvs, v)
		} else {
			orphanVenvs = append(orphanVenvs, v)
		}
	}
	if len(orphanVenvs) > 0 {
		projects = append(projects, &candidate{venvs: orphanVenvs})
	}
	return projects
}

// processProjects builds every project in a bounded worker pool.
func processProjects(ctx context.Context, env invenv.Env, opts Options, cands []*candidate, res *Result) {
	workers := opts.Workers
	if workers <= 0 {
		workers = 4
	}
	jobs := make(chan *candidate)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				if ctx.Err() != nil {
					continue
				}
				p, part := buildProject(ctx, env, opts, c)
				mu.Lock()
				if p != nil {
					res.Projects = append(res.Projects, *p)
				}
				res.Merge(part)
				mu.Unlock()
			}
		}()
	}
	for _, c := range cands {
		jobs <- c
	}
	close(jobs)
	wg.Wait()
}

// isDir reports whether path is a real directory (not a symlink).
func isDir(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir()
}

// isRegular reports whether path is a regular file (not a symlink).
func isRegular(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular()
}
