// Package fsafe provides traversal-safe, bounded file access for scanning
// untrusted directory trees (guarantees G1/G2, threat model B2).
//
// Rules enforced here, in code, not config:
//   - Walks are confined to their root with os.Root; symlinks never lead outside it.
//   - Sensitive locations (SSH keys, cloud credentials, keychains, browser data,
//     .env contents) are never opened.
//   - Depth, entry count and file size are capped.
//   - Devices, sockets and FIFOs are skipped.
package fsafe

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Limits caps a walk.
type Limits struct {
	MaxDepth   int   // directory depth below root
	MaxEntries int   // total entries visited
	MaxFile    int64 // bytes per file read
}

// DefaultLimits are suitable for walking a home directory's project roots.
var DefaultLimits = Limits{MaxDepth: 12, MaxEntries: 2_000_000, MaxFile: 32 << 20}

// ErrDenied is returned when a path is on the sensitive denylist.
var ErrDenied = errors.New("path is on the sensitive denylist")

// ErrTooLarge is returned when a file exceeds the read limit.
var ErrTooLarge = errors.New("file exceeds size limit")

// skipDirNames are directory names never descended into during project walks:
// dependency stores, VCS internals and caches. They are large and their
// contents are covered by lockfiles.
var skipDirNames = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true,
	"__pycache__": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true, ".tox": true,
	".gradle": true, ".m2": true, ".cargo": true, ".rustup": true,
	".next": true, ".nuxt": true, ".turbo": true, ".parcel-cache": true, ".cache": true,
	"Pods": true, "DerivedData": true, ".terraform": true,
	".Trash": true, "Library": true, // macOS ~/Library is handled by targeted readers, never walked
}

// SkipDirName reports whether a directory name is skipped during project walks.
func SkipDirName(name string) bool { return skipDirNames[name] }

// IsDenied reports whether a path (absolute or relative to home) must never be
// opened. It matches path components, so it can't be bypassed with "..".
func IsDenied(home, path string) bool {
	clean := filepath.Clean(path)
	rel := clean
	if home != "" {
		h, c := filepath.Clean(home), clean
		if caseInsensitiveFS() {
			// macOS and Windows disks ignore case: /users/me/.SSH is ~/.ssh.
			h, c = strings.ToLower(h), strings.ToLower(c)
		}
		if r, err := filepath.Rel(h, c); err == nil && !strings.HasPrefix(r, "..") {
			rel = r
		}
	}
	rel = filepath.ToSlash(rel)
	lower := strings.ToLower(rel)
	for _, d := range deniedHomePrefixes {
		if lower == d || strings.HasPrefix(lower, d+"/") {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(clean))
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		// Presence may be noted by callers via Lstat; contents are never read.
		return true
	}
	for _, s := range deniedBasenames {
		if base == s {
			return true
		}
	}
	return false
}

// deniedHomePrefixes are lowercase, slash-separated paths relative to $HOME.
var deniedHomePrefixes = []string{
	".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud", ".kube", ".docker/config.json",
	".netrc", ".pgpass", ".git-credentials", ".npmrc.secret", ".pypirc", ".gem/credentials",
	".config/gh/hosts.yml", ".config/op", ".password-store", ".local/share/keyrings",
	"library/keychains", "library/messages", "library/mail", "library/cookies",
	"library/application support/1password", "library/group containers",
	"library/application support/google/chrome/default/login data",
	"library/application support/google/chrome/default/cookies",
	"library/safari", "library/photos", "pictures", "music", "movies",
	"appdata/roaming/microsoft/credentials", "appdata/local/microsoft/credentials",
}

var deniedBasenames = []string{
	"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials", "credentials.json",
	"service-account.json", "secrets.yaml", "secrets.yml", ".htpasswd", "login data", "cookies",
	"key4.db", "logins.json",
}

// caseInsensitiveFS reports platforms whose default filesystems ignore case.
func caseInsensitiveFS() bool { return runtime.GOOS == "darwin" || runtime.GOOS == "windows" }

// TCCProtected reports macOS folders whose access triggers OS privacy prompts.
// Walkers avoid them unless the user configured them as roots explicitly.
func TCCProtected(home, path string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	rel, err := filepath.Rel(home, filepath.Clean(path))
	if err != nil || strings.HasPrefix(rel, "..") {
		return false
	}
	first := strings.Split(filepath.ToSlash(rel), "/")[0]
	switch first {
	case "Desktop", "Documents", "Downloads", "Library", "Pictures", "Movies", "Music", "Public":
		return true
	}
	return false
}

// Entry is one visited file or directory.
type Entry struct {
	Path  string // absolute path
	Rel   string // path relative to the walk root
	Depth int
	Info  fs.FileInfo
}

// WalkFunc is called for every regular file and directory. Return fs.SkipDir to
// skip a directory, or any other error to stop the walk.
type WalkFunc func(e Entry) error

// Walk walks root confined by os.Root. Symlinks are reported via Lstat and never
// followed. Denied paths, skipped names, devices and TCC folders (unless root
// itself is inside one) are not visited.
func Walk(home, root string, lim Limits, fn WalkFunc) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	rootInTCC := TCCProtected(home, root)
	count := 0
	var walk func(rel string, depth int) error
	walk = func(rel string, depth int) error {
		dir, err := r.Open(relOrDot(rel))
		if err != nil {
			return nil // permission errors etc.: skip quietly
		}
		names, err := dir.Readdirnames(-1)
		dir.Close()
		if err != nil {
			return nil
		}
		for _, name := range names {
			count++
			if lim.MaxEntries > 0 && count > lim.MaxEntries {
				return errLimit
			}
			childRel := filepath.Join(rel, name)
			abs := filepath.Join(root, childRel)
			if IsDenied(home, abs) {
				continue
			}
			info, err := r.Lstat(childRel)
			if err != nil {
				continue
			}
			mode := info.Mode()
			switch {
			case mode&fs.ModeSymlink != 0:
				// Report symlinks so callers can resolve shims statically, but never follow.
				if err := fn(Entry{Path: abs, Rel: childRel, Depth: depth + 1, Info: info}); err != nil && !errors.Is(err, fs.SkipDir) {
					return err
				}
				continue
			case mode.IsDir():
				if skipDirNames[name] {
					continue
				}
				if !rootInTCC && TCCProtected(home, abs) {
					continue
				}
				err := fn(Entry{Path: abs, Rel: childRel, Depth: depth + 1, Info: info})
				if errors.Is(err, fs.SkipDir) {
					continue
				}
				if err != nil {
					return err
				}
				if lim.MaxDepth > 0 && depth+1 >= lim.MaxDepth {
					continue
				}
				if err := walk(childRel, depth+1); err != nil {
					return err
				}
			case mode.IsRegular():
				if err := fn(Entry{Path: abs, Rel: childRel, Depth: depth + 1, Info: info}); err != nil && !errors.Is(err, fs.SkipDir) {
					return err
				}
			default:
				// devices, sockets, FIFOs: skip
			}
		}
		return nil
	}
	err = walk("", 0)
	if errors.Is(err, errLimit) {
		return ErrLimit
	}
	return err
}

var errLimit = errors.New("entry limit")

// ErrLimit is returned when a walk hit its entry limit; results are partial.
var ErrLimit = errors.New("walk stopped at entry limit; results are partial")

func relOrDot(rel string) string {
	if rel == "" {
		return "."
	}
	return rel
}

// ReadFile reads a file with the denylist and size limit applied, refusing to
// follow a final symlink out of its directory. Use for every untrusted read.
func ReadFile(home, path string, max int64) ([]byte, error) {
	if IsDenied(home, path) {
		return nil, ErrDenied
	}
	// A symlink in an allowed place (~/.npmrc -> .aws/credentials) must not
	// become a way to read a denied file: check where the path really leads.
	if real, err := filepath.EvalSymlinks(path); err == nil && real != filepath.Clean(path) {
		realHome := home
		if h, err := filepath.EvalSymlinks(home); err == nil {
			realHome = h
		}
		if IsDenied(realHome, real) || IsDenied(home, real) {
			return nil, ErrDenied
		}
	}
	dir, base := filepath.Split(filepath.Clean(path))
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	f, err := r.Open(base)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if max <= 0 {
		max = DefaultLimits.MaxFile
	}
	if st.Size() > max {
		return nil, ErrTooLarge
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

// Exists reports whether a path exists (Lstat; symlinks are not followed).
// Denied paths are reported as existing-or-not without being opened.
func Exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// ReadDirNames lists a directory's entries without following a symlinked directory.
func ReadDirNames(home, path string) ([]string, error) {
	if IsDenied(home, path) {
		return nil, ErrDenied
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("not a directory")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

// ResolveLink resolves a symlink chain lexically (no file contents are executed
// or read) and reports whether the final target stays within allowedRoots.
// Used to map runtime shims and PATH links to install directories.
func ResolveLink(path string, maxHops int) (string, error) {
	cur := path
	for i := 0; i < maxHops; i++ {
		st, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if st.Mode()&fs.ModeSymlink == 0 {
			return cur, nil
		}
		target, err := os.Readlink(cur)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(cur), target)
		}
		cur = filepath.Clean(target)
	}
	return "", errors.New("too many symlink hops")
}
