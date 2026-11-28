package globals

import (
	"bufio"
	"bytes"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/model"
)

// siteDir is one site-packages directory to read.
type siteDir struct {
	path    string
	manager string            // pipx, uv, pip
	tool    string            // pipx/uv tool (venv) name; its main package is marked Direct
	meta    map[string]string // extra Meta copied onto every item
}

// pythonGlobals reads Python distributions outside projects: pipx and uv
// tool environments (every package, because compromised releases such as
// LiteLLM 1.107.0 often arrive as a dependency of a tool), the per-user site
// and each interpreter's own site-packages.
func (c *collector) pythonGlobals(runtimes []model.Item) {
	for _, root := range c.pipxRoots() {
		c.toolVenvs(root, "pipx")
	}
	for _, root := range c.uvToolRoots() {
		c.toolVenvs(root, "uv")
	}
	for _, dir := range c.userSiteDirs() {
		c.readSitePackages(siteDir{path: dir, manager: "pip", meta: map[string]string{"site": "user"}})
	}
	for _, rt := range runtimesNamed(runtimes, model.RuntimePython) {
		for _, dir := range c.interpreterSiteDirs(rt) {
			c.readSitePackages(siteDir{path: dir, manager: "pip", meta: map[string]string{"site": "interpreter", "runtime_item": rt.ID}})
		}
	}
}

// pipxRoots lists pipx venv directories. pipx >= 1.3 defaults to
// ~/.local/share/pipx on Linux and macOS; older versions used ~/.local/pipx.
func (c *collector) pipxRoots() []string {
	roots := []string{
		c.home(".local", "pipx", "venvs"),
		filepath.Join(c.xdgData(), "pipx", "venvs"),
	}
	if ph := envDir("PIPX_HOME"); ph != "" {
		roots = append(roots, filepath.Join(ph, "venvs"))
	}
	if c.goos() == "windows" {
		roots = append(roots, c.home("pipx", "venvs"))
	}
	return roots
}

// uvToolRoots lists uv tool directories (https://docs.astral.sh/uv/concepts/tools/).
func (c *collector) uvToolRoots() []string {
	roots := []string{filepath.Join(c.xdgData(), "uv", "tools")}
	if d := envDir("UV_TOOL_DIR"); d != "" {
		roots = append(roots, d)
	}
	if c.goos() == "windows" {
		roots = append(roots, filepath.Join(c.appData(), "uv", "tools"))
	}
	return roots
}

// toolVenvs reads every venv under a pipx/uv tools root.
func (c *collector) toolVenvs(root, manager string) {
	for _, tool := range c.list(root) {
		venv := filepath.Join(root, tool)
		if strings.HasPrefix(tool, ".") || !isDir(venv) {
			continue
		}
		for _, dir := range c.venvSiteDirs(venv) {
			c.readSitePackages(siteDir{path: dir, manager: manager, tool: tool})
		}
	}
}

// venvSiteDirs returns lib/python*/site-packages (Unix) and
// Lib/site-packages (Windows) inside a venv or interpreter prefix.
func (c *collector) venvSiteDirs(prefix string) []string {
	var dirs []string
	lib := filepath.Join(prefix, "lib")
	for _, name := range c.list(lib) {
		if strings.HasPrefix(name, "python") {
			dirs = append(dirs, filepath.Join(lib, name, "site-packages"))
		}
	}
	return append(dirs, filepath.Join(prefix, "Lib", "site-packages"))
}

// userSiteDirs returns the per-user site-packages (`pip install --user`).
func (c *collector) userSiteDirs() []string {
	var dirs []string
	switch c.goos() {
	case "windows":
		root := filepath.Join(c.appData(), "Python")
		for _, name := range c.list(root) {
			if strings.HasPrefix(name, "Python3") {
				dirs = append(dirs, filepath.Join(root, name, "site-packages"))
			}
		}
		return dirs
	case "darwin":
		// Framework builds (python.org, Homebrew) use ~/Library/Python/X.Y.
		root := c.home("Library", "Python")
		for _, ver := range c.list(root) {
			dirs = append(dirs, filepath.Join(root, ver, "lib", "python", "site-packages"))
		}
	}
	// Non-framework builds (Linux, pyenv/mise on macOS) use ~/.local/lib/pythonX.Y.
	lib := c.home(".local", "lib")
	for _, name := range c.list(lib) {
		if strings.HasPrefix(name, "python") {
			dirs = append(dirs, filepath.Join(lib, name, "site-packages"))
		}
	}
	return dirs
}

// interpreterSiteDirs returns the site-packages directories that belong to
// one installed Python (packages installed with that interpreter's pip).
func (c *collector) interpreterSiteDirs(rt model.Item) []string {
	loc := runtimeDir(rt)
	line := rt.Meta["line"]
	if line == "" {
		line = majorMinor(rt.Version)
	}
	dirs := []string{
		filepath.Join(loc, "lib", "python"+line, "site-packages"),
		filepath.Join(loc, "Lib", "site-packages"),
	}
	switch {
	case rt.Manager == "brew":
		// Homebrew keeps site-packages outside the Cellar so they survive upgrades.
		dirs = append(dirs,
			c.env.Sys("/opt/homebrew/lib/python"+line+"/site-packages"),
			c.env.Sys("/usr/local/lib/python"+line+"/site-packages"))
	case rt.Manager == "system" && c.goos() == "linux":
		// Debian/Ubuntu: `sudo pip install` goes to /usr/local/.../dist-packages.
		// /usr/lib/python3/dist-packages belongs to OS packages and is skipped.
		dirs = append(dirs, c.env.Sys("/usr/local/lib/python"+line+"/dist-packages"))
	}
	return dirs
}

// majorMinor returns "3.12" for "3.12.1".
func majorMinor(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

// readSitePackages reports every distribution in a site-packages directory,
// from *.dist-info/METADATA or *.egg-info/PKG-INFO.
func (c *collector) readSitePackages(s siteDir) {
	if !isDir(s.path) || !c.firstVisit(s.path) {
		return
	}
	for _, name := range c.list(s.path) {
		var metaFile string
		switch {
		case strings.HasSuffix(name, ".dist-info"):
			metaFile = filepath.Join(s.path, name, "METADATA")
		case strings.HasSuffix(name, ".egg-info"):
			metaFile = filepath.Join(s.path, name)
			if isDir(metaFile) {
				metaFile = filepath.Join(metaFile, "PKG-INFO")
			}
		default:
			continue
		}
		c.addDist(s, name, metaFile)
	}
}

// addDist reads one distribution's name and version. If the metadata file
// can't be read, the directory name (name-version.dist-info) is used instead
// with lower confidence.
func (c *collector) addDist(s siteDir, dirName, metaFile string) {
	confidence := model.Confirmed
	name, ver := c.readDistMetadata(metaFile)
	if name == "" || ver == "" {
		name, ver = distFromDirName(dirName)
		confidence = model.Likely
	}
	if name == "" || ver == "" {
		return
	}
	norm := normalizePyName(name)
	location := filepath.Join(s.path, dirName)
	it := pkgItem("PyPI", name, ver, purl("pypi", "", norm, ver), location, s.manager, metaFile, "Python package metadata")
	it.Confidence = confidence
	for k, v := range s.meta {
		it.Meta[k] = v
	}
	if s.tool != "" {
		it.Meta["tool"] = s.tool
		it.Direct = norm == normalizePyName(s.tool)
	}
	c.res.Items = append(c.res.Items, it)
}

// readDistMetadata returns the Name and Version headers of a core metadata
// file (https://packaging.python.org/en/latest/specifications/core-metadata/).
// Only the header block is parsed; the long description after it is ignored.
func (c *collector) readDistMetadata(path string) (name, ver string) {
	data, err := fsafe.ReadFile(c.env.Home, path, maxMetadataFile)
	if err != nil {
		return "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			break // end of headers
		}
		if v, ok := strings.CutPrefix(line, "Name:"); ok && name == "" {
			name = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Version:"); ok && ver == "" {
			ver = strings.TrimSpace(v)
		}
	}
	return name, ver
}

// distFromDirName parses "requests-2.31.0.dist-info" or
// "foo-1.0-py3.11.egg-info". Installers escape "-" in names to "_", so the
// first "-" separates name and version.
func distFromDirName(dir string) (name, ver string) {
	base := strings.TrimSuffix(strings.TrimSuffix(dir, ".dist-info"), ".egg-info")
	parts := strings.Split(base, "-")
	if len(parts) < 2 {
		return "", ""
	}
	return parts[0], parts[1]
}

var pyNameSeparators = regexp.MustCompile(`[-_.]+`)

// normalizePyName applies PEP 503 normalization: lowercase, and runs of
// "-", "_" and "." become a single "-".
func normalizePyName(name string) string {
	return pyNameSeparators.ReplaceAllString(strings.ToLower(name), "-")
}
