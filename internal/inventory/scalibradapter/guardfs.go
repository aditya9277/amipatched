package scalibradapter

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
)

// errSymlink is returned when a path passes through a symlink in a tree we
// don't trust (a project directory). A planted link could otherwise point a
// SCALIBR extractor at another file inside the root, such as a .env file.
var errSymlink = errors.New("path passes through a symlink")

// guardedFS is the only filesystem SCALIBR extractors get. It is rooted with
// os.Root (nothing outside the root can be reached, even through symlinks),
// refuses paths on fsafe's sensitive denylist, refuses symlinks unless the
// root is a system location, and refuses files above the size cap.
//
// Several extractors open sibling files through this FS on their own (gomod
// reads go.sum, requirements follows "-r other.txt", the dpkg extractor reads
// etc/os-release), so every one of those reads is checked here too.
type guardedFS struct {
	root       *os.Root
	fsys       fs.FS // root.FS(): implements Open, ReadDir and Stat confined to root
	absRoot    string
	home       string
	maxFile    int64
	allowLinks bool
}

func newGuardedFS(home, absRoot string, maxFile int64, allowLinks bool) (*guardedFS, error) {
	r, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, err
	}
	return &guardedFS{root: r, fsys: r.FS(), absRoot: absRoot, home: home, maxFile: maxFile, allowLinks: allowLinks}, nil
}

func (g *guardedFS) close() error { return g.root.Close() }

// check applies the denylist and symlink policy to a slash-separated path
// relative to the root.
func (g *guardedFS) check(op, name string) error {
	if !fs.ValidPath(name) {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	if fsafe.IsDenied(g.home, filepath.Join(g.absRoot, filepath.FromSlash(name))) {
		return &fs.PathError{Op: op, Path: name, Err: fsafe.ErrDenied}
	}
	if g.allowLinks || name == "." {
		return nil
	}
	parts := strings.Split(name, "/")
	for i := range parts {
		st, err := g.root.Lstat(strings.Join(parts[:i+1], "/"))
		if err != nil {
			return err // keeps fs.ErrNotExist so extractors can tell "missing" from "refused"
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			return &fs.PathError{Op: op, Path: name, Err: errSymlink}
		}
	}
	return nil
}

// Open opens a file or directory after the checks above. Regular files larger
// than the cap are refused.
func (g *guardedFS) Open(name string) (fs.File, error) {
	if err := g.check("open", name); err != nil {
		return nil, err
	}
	f, err := g.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode().IsRegular() && g.maxFile > 0 && st.Size() > g.maxFile {
		f.Close()
		return nil, &fs.PathError{Op: "open", Path: name, Err: fsafe.ErrTooLarge}
	}
	if !st.Mode().IsRegular() && !st.IsDir() {
		f.Close()
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid} // devices, FIFOs, sockets
	}
	return f, nil
}

// ReadDir lists a directory after the checks above.
func (g *guardedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := g.check("readdir", name); err != nil {
		return nil, err
	}
	return fs.ReadDir(g.fsys, name)
}

// Stat describes a file after the checks above.
func (g *guardedFS) Stat(name string) (fs.FileInfo, error) {
	if err := g.check("stat", name); err != nil {
		return nil, err
	}
	return fs.Stat(g.fsys, name)
}
