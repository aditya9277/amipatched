package inventory

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/projects"
)

// commonRoots are conventional development directories under home.
var commonRoots = []string{
	"code", "dev", "src", "Projects", "projects", "Developer", "work", "Work",
	"go/src", "repos", "git", "workspace", "Sites",
}

// defaultRoots returns existing common dev directories plus any directory
// directly under home, or one level deeper, that is itself a project (has
// .git or a manifest). Dot-directories, ~/Library and folders protected by
// macOS privacy prompts (TCC) are never looked into. Discovery reads at most
// two directory levels, so it stays fast.
func defaultRoots(home string) []string {
	if home == "" {
		return nil
	}
	var roots []string
	var infos []os.FileInfo // common roots already chosen, compared with os.SameFile
	for _, rel := range commonRoots {
		p := filepath.Join(home, filepath.FromSlash(rel))
		st, err := os.Stat(p) // a symlinked ~/code (another disk) is fine: walks stay confined to it
		if err != nil || !st.IsDir() || sameAsAny(st, infos) {
			continue // missing, or ~/projects vs ~/Projects on a case-insensitive disk
		}
		infos = append(infos, st)
		roots = append(roots, onDiskName(home, p))
	}
	for _, dir := range childDirs(home, home) {
		if st, err := os.Stat(dir); err != nil || sameAsAny(st, infos) {
			continue
		}
		if looksLikeProject(home, dir) {
			roots = append(roots, dir)
			continue
		}
		for _, sub := range childDirs(home, dir) {
			if looksLikeProject(home, sub) {
				roots = append(roots, sub)
			}
		}
	}
	return pruneNested(roots)
}

// sameAsAny reports whether st is the same directory as one in seen.
func sameAsAny(st os.FileInfo, seen []os.FileInfo) bool {
	for _, s := range seen {
		if os.SameFile(st, s) {
			return true
		}
	}
	return false
}

// childDirs lists real (non-symlink) subdirectories worth looking into.
func childDirs(home, dir string) []string {
	names, err := fsafe.ReadDirNames(home, dir)
	if err != nil {
		return nil
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		p := filepath.Join(dir, n)
		if strings.HasPrefix(n, ".") || n == "Library" || fsafe.SkipDirName(n) ||
			fsafe.TCCProtected(home, p) || fsafe.IsDenied(home, p) {
			continue
		}
		if st, err := os.Lstat(p); err == nil && st.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

// onDiskName returns p with its last element spelled as on disk. On a disk
// that ignores case, "work" finds the folder "Work"; reports and exclusions
// must then see "Work", the name the user knows.
func onDiskName(home, p string) string {
	dir, base := filepath.Split(p)
	names, err := fsafe.ReadDirNames(home, filepath.Clean(dir))
	if err != nil {
		return p
	}
	for _, n := range names {
		if n == base {
			return p
		}
	}
	for _, n := range names {
		if strings.EqualFold(n, base) {
			return filepath.Join(dir, n)
		}
	}
	return p
}

// looksLikeProject reports whether dir has a .git entry or a manifest.
func looksLikeProject(home, dir string) bool {
	if fsafe.Exists(filepath.Join(dir, ".git")) {
		return true
	}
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

// pruneNested drops roots inside other roots and sorts the rest.
func pruneNested(roots []string) []string {
	sort.Strings(roots)
	var out []string
	for _, r := range roots {
		r = filepath.Clean(r)
		if !insideAny(r, out) {
			out = append(out, r)
		}
	}
	return out
}

// insideAny reports whether p equals or is below one of dirs.
func insideAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if p == d || strings.HasPrefix(p, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
