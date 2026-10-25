package brew

import "os"

// isRealDir reports whether path is a directory itself, not a symlink to one.
// Lstat never follows links, so a planted link can't redirect the scan.
func isRealDir(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir()
}

// isRegularFile reports whether path is a regular file (symlinks are resolved
// by Stat, since /opt/homebrew/bin/brew is normally a symlink into the repo).
func isRegularFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}
