package runtimes

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aditya9277/amipatched/internal/model"
)

// fakeTree builds files, links and booby-trapped executables under a base
// directory. Paths are slash-separated and relative to base.
type fakeTree struct {
	t    *testing.T
	base string
}

func (f fakeTree) path(rel string) string { return filepath.Join(f.base, filepath.FromSlash(rel)) }

// file writes content to rel, creating parent directories.
func (f fakeTree) file(rel, content string) string {
	f.t.Helper()
	p := f.path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// dir creates an empty directory.
func (f fakeTree) dir(rel string) string {
	f.t.Helper()
	p := f.path(rel)
	if err := os.MkdirAll(p, 0o755); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// link creates rel as a symlink to target (target is used verbatim).
func (f fakeTree) link(rel, target string) {
	f.t.Helper()
	p := f.path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		f.t.Fatal(err)
	}
}

// trap writes an executable shell script that creates marker when run and
// prints output. Discovery must never run it unless probe mode allows it.
func (f fakeTree) trap(rel, marker, output string) string {
	f.t.Helper()
	script := "#!/bin/sh\n: > '" + marker + "'\necho '" + output + "'\n"
	p := f.file(rel, script)
	if err := os.Chmod(p, 0o755); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// withEnv replaces getenv for one test.
func withEnv(t *testing.T, vars map[string]string) {
	t.Helper()
	old := getenv
	getenv = func(k string) string { return vars[k] }
	t.Cleanup(func() { getenv = old })
}

// skipOnWindows skips tests that rely on symlinks and shell scripts.
func skipOnWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks and /bin/sh")
	}
}

func nodeHeader(major, minor, patch string, lts bool) string {
	isLTS := "0"
	if lts {
		isLTS = "1"
	}
	return "#define NODE_MAJOR_VERSION " + major + "\n#define NODE_MINOR_VERSION " + minor +
		"\n#define NODE_PATCH_VERSION " + patch + "\n#define NODE_VERSION_IS_LTS " + isLTS +
		"\n#define NODE_VERSION_LTS_CODENAME \"Iron\"\n"
}

func pyHeader(v string) string { return "#define PY_VERSION              \"" + v + "\"\n" }

// findItem returns the item with the given name, version and manager.
func findItem(items []model.Item, name, version, manager string) *model.Item {
	for i := range items {
		if items[i].Name == name && items[i].Version == version && items[i].Manager == manager {
			return &items[i]
		}
	}
	return nil
}

// hasWarning reports whether any warning contains substr.
func hasWarning(warnings []string, substr string) bool {
	for _, w := range warnings {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
}
