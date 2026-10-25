// Package extensions inventories editor and browser extensions: the VS Code
// family (via SCALIBR's vscodeextensions extractor), Chromium-based browsers
// and Firefox (extension manifests only), and JetBrains IDE plugins.
//
// Browser profiles hold cookies, passwords and history. We read only
// extension manifests (and their locale message files) and Firefox's
// extensions.json, at fixed relative paths, through fsafe (which denies
// cookie, login and key databases by name).
package extensions

import (
	"context"
	"os"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/textsafe"
)

// Discover returns Kind extension items.
func Discover(ctx context.Context, env invenv.Env) invenv.Result {
	var res invenv.Result
	res.Merge(vscodeFamily(ctx, env))
	if ctx.Err() != nil {
		return res
	}
	res.Merge(chromiumBrowsers(env))
	res.Merge(firefox(env))
	res.Merge(jetbrains(env))
	return res
}

// realDirs returns the entries of dir that are real directories (not
// symlinks), with their absolute paths.
func realDirs(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsDir() {
			out = append(out, dir+string(os.PathSeparator)+e.Name())
		}
	}
	return out
}

// isDir reports whether path is a real directory (not a symlink).
func isDir(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir()
}

// cleanName sanitizes an untrusted display name.
func cleanName(s string) string { return textsafe.Clean(s, 100) }
