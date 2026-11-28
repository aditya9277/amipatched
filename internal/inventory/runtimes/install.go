package runtimes

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/version"
)

// getenv reads environment variables. It is a variable so tests can supply a
// fake environment (the shared invenv.Env does not carry one), which keeps
// tests away from the real PATH and home directory.
var getenv = os.Getenv

// install is one runtime installation found on disk, before it becomes a
// model.Item. Every reader in this package produces installs.
type install struct {
	name       string // canonical runtime name (model.RuntimeNode, ...)
	version    string
	dir        string // install directory, as discovered (used for display and IDs)
	manager    string // nvm, brew, mise, system, ...
	evidence   string // the file (or directory) that proved the version
	note       string // how the version was found, in plain words
	confidence model.Confidence
	meta       map[string]string

	onPath bool   // the default for its command on PATH
	binary string // the executable PATH resolved to (used only by probe mode)
}

// setMeta records a kind-specific fact, creating the map on first use.
func (in *install) setMeta(key, value string) {
	if value == "" {
		return
	}
	if in.meta == nil {
		in.meta = map[string]string{}
	}
	in.meta[key] = value
}

// item converts an install into the shared inventory item.
func (in install) item() model.Item {
	meta := map[string]string{
		"line":        version.Line(in.name, in.version),
		"install_dir": in.dir,
	}
	for k, v := range in.meta {
		meta[k] = v
	}
	return model.Item{
		ID:         model.NewItemID(model.KindRuntime, model.RuntimeEcosystem, in.name, in.version, in.dir),
		Kind:       model.KindRuntime,
		Name:       in.name,
		Version:    in.version,
		Ecosystem:  model.RuntimeEcosystem,
		Location:   in.dir,
		Manager:    in.manager,
		Evidence:   []model.Evidence{{Path: in.evidence, Note: in.note}},
		Confidence: in.confidence,
		Meta:       meta,
	}
}

// versionRE accepts the version strings runtimes use: "20.11.0", "3.12.1",
// "3.13.0rc2", "1.27.3", "21.0.7+6", "8.0.100-preview.1". It rejects alias
// names such as "latest", "lts" or "system".
var versionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*([.+\-_]?[0-9A-Za-z][0-9A-Za-z.+\-]*)?$`)

// validVersion reports whether s looks like a real version number.
func validVersion(s string) bool {
	return len(s) <= 64 && versionRE.MatchString(s)
}

// versionFromDirName turns a manager's directory name into a version:
// "v20.11.0" (nvm, fnm) → "20.11.0", "8.3.30_1" (Homebrew revision) → "8.3.30",
// "21.0.7-tem" (SDKMAN vendor suffix) → "21.0.7", "go1.27.3" → "1.27.3".
func versionFromDirName(name string) string {
	v := strings.TrimPrefix(name, "v")
	v = strings.TrimPrefix(v, "go")
	v = strings.TrimPrefix(v, "jdk-")
	if i := strings.LastIndex(v, "_"); i > 0 && allDigits(v[i+1:]) {
		v = v[:i] // Homebrew "_N" revision suffix
	}
	if !validVersion(v) {
		return ""
	}
	return v
}

// sdkmanVersion strips SDKMAN's vendor suffix: "21.0.7-tem" → "21.0.7".
func sdkmanVersion(name string) string {
	if i := strings.LastIndex(name, "-"); i > 0 {
		name = name[:i]
	}
	return versionFromDirName(name)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// realPath resolves symlinks in p so the same install reached through
// different links compares equal. It only reads link metadata, never file
// contents. On error the cleaned path is returned.
func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// within reports whether path is dir or inside it.
func within(path, dir string) bool {
	if path == dir {
		return true
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel)
}

// isRealDir reports whether path is a directory and not a symlink.
func isRealDir(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.IsDir()
}

// isFile reports whether path is a regular file or a symlink (not a directory).
func isFile(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && !st.IsDir()
}
