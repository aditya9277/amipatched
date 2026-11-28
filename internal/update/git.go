package update

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/safeexec"
)

// Git safety rails (SPEC §3.8 "Safety rails per apply", 1): refuse if a
// lockfile or manifest the plan will change has uncommitted changes, and with
// --branch create amipatched/<plan-id> first. amipatched never commits or
// pushes.
//
// git is a trusted system tool, but a repository's own config can make git run
// programs (core.fsmonitor, hooks such as post-checkout). Every git call
// switches those off.
var gitSafety = []string{"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"}

func (r *run) gitCmd(dir string, args ...string) (string, int, error) {
	argv := append([]string{r.git}, gitSafety...)
	argv = append(argv, args...)
	res, err := safeexec.Run(r.ctx, argv, safeexec.Options{Dir: dir, Timeout: gitTimeout, MaxOut: 64 << 10})
	if err != nil {
		return "", -1, err
	}
	return strings.TrimSpace(string(res.Stdout)), res.ExitCode, nil
}

// isRepo reports whether dir is inside a git work tree.
func (r *run) isRepo(dir string) bool {
	if r.git == "" || dir == "" {
		return false
	}
	out, code, err := r.gitCmd(dir, "rev-parse", "--is-inside-work-tree")
	return err == nil && code == 0 && out == "true"
}

// checkGit refuses the whole apply if any file a step will change is dirty.
// Files this same plan already changed in an earlier approval batch (and
// that still match what we left) are ours, not the user's, and don't count.
func (r *run) checkGit(steps []model.Step) error {
	byDir := map[string][]string{}
	var dirs []string
	for _, s := range steps {
		if s.Target.Project == "" {
			continue
		}
		for _, f := range s.ChangesFiles {
			if _, ours := r.known[f]; ours {
				continue
			}
			rel, err := relInside(s.Target.Project, f)
			if err != nil {
				return err
			}
			if _, seen := byDir[s.Target.Project]; !seen {
				dirs = append(dirs, s.Target.Project)
			}
			byDir[s.Target.Project] = append(byDir[s.Target.Project], filepath.ToSlash(rel))
		}
	}
	for _, dir := range dirs {
		if !r.isRepo(dir) {
			continue
		}
		args := append([]string{"status", "--porcelain", "--"}, byDir[dir]...)
		out, code, err := r.gitCmd(dir, args...)
		if err != nil || code != 0 {
			return fmt.Errorf("refusing to apply: couldn't check git status in %s", dir)
		}
		if out != "" {
			return fmt.Errorf("refusing to apply: %s has uncommitted changes to files this plan would change:\n%s\nCommit or stash them first, or use --branch after committing", dir, out)
		}
	}
	return nil
}

// prepareGit creates the amipatched/<plan-id> branch (once per project) when
// Options.Branch is set.
func (r *run) prepareGit(s model.Step) error {
	dir := s.Target.Project
	if !r.opts.Branch || dir == "" || r.inRepo[dir] {
		return nil
	}
	r.inRepo[dir] = true
	if !r.isRepo(dir) {
		return nil
	}
	branch := "amipatched/" + r.p.ID
	cur, code, err := r.gitCmd(dir, "rev-parse", "--abbrev-ref", "HEAD")
	if err == nil && code == 0 && cur == branch {
		return nil // an earlier batch of this plan already switched
	}
	out, code, err := r.gitCmd(dir, "switch", "-c", branch)
	if err != nil || code != 0 {
		return fmt.Errorf("couldn't create the git branch %s in %s %s", branch, dir, out)
	}
	return nil
}
