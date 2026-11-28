package runtimes

import (
	"path/filepath"
	"strings"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// Windows support is best effort (docs/DECISIONS.md D8). Paths come from the
// usual environment variables; %ProgramFiles% is mapped under env.Root so
// tests can build a fake tree on any OS.

// windowsVersionRoots lists nvm-windows installs: %NVM_HOME%\v20.11.0
// (default %APPDATA%\nvm). Source: https://github.com/coreybutler/nvm-windows
func windowsVersionRoots(env invenv.Env) []versionRoot {
	nvmHome := getenv("NVM_HOME")
	if nvmHome == "" && getenv("APPDATA") != "" {
		nvmHome = filepath.Join(getenv("APPDATA"), "nvm")
	}
	if nvmHome == "" {
		return nil
	}
	return []versionRoot{{model.RuntimeNode, "nvm-windows", nvmHome, "", versionFromDirName}}
}

// scanWindows finds runtimes installed by their official Windows installers.
func (c *collector) scanWindows() {
	c.scanWindowsNode()
	c.scanWindowsPython()
}

// scanWindowsNode reads the version of the MSI-installed Node.js. The MSI
// ships no headers, so node.exe is fingerprinted (never run).
func (c *collector) scanWindowsNode() {
	dir := filepath.Join(programFiles(c.env), "nodejs")
	bin := filepath.Join(dir, "node.exe")
	if !isFile(bin) {
		return
	}
	v, err := fingerprintBinary(c.env.Home, model.RuntimeNode, bin)
	if err != nil || !validVersion(v) {
		c.warnf("node: found %s but could not read its version without running it", bin)
		return
	}
	c.add(install{name: model.RuntimeNode, version: v, dir: dir, manager: "windows-installer", evidence: bin,
		note: "version string found inside node.exe (not executed)", confidence: model.Likely})
}

// scanWindowsPython finds python.org installs: per-user under
// %LOCALAPPDATA%\Programs\Python\Python312 and all-users under
// %ProgramFiles%\Python312. Both ship include\patchlevel.h.
func (c *collector) scanWindowsPython() {
	var parents []string
	if local := getenv("LOCALAPPDATA"); local != "" {
		parents = append(parents, filepath.Join(local, "Programs", "Python"))
	}
	parents = append(parents, programFiles(c.env))
	for _, parent := range parents {
		for _, name := range versionDirs(c.env, parent) {
			if !strings.HasPrefix(name, "Python3") {
				continue
			}
			if in, ok := c.inspect(model.RuntimePython, filepath.Join(parent, name), "windows-installer", ""); ok {
				c.add(in)
			}
		}
	}
}
