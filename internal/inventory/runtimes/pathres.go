package runtimes

import (
	"path/filepath"
	"strings"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

// pathCommands are the commands whose PATH default we report, with the
// runtime each belongs to. Order matters only for warnings.
var pathCommands = []struct{ command, runtime string }{
	{"node", model.RuntimeNode},
	{"python3", model.RuntimePython},
	{"python", model.RuntimePython},
	{"php", model.RuntimePHP},
	{"go", model.RuntimeGo},
	{"ruby", model.RuntimeRuby},
	{"java", model.RuntimeJava},
	{"deno", model.RuntimeDeno},
	{"bun", model.RuntimeBun},
	{"dotnet", model.RuntimeDotnet},
	{"rustc", model.RuntimeRust},
}

// maxLinkHops bounds symlink chains (Homebrew uses two or three).
const maxLinkHops = 40

// pathDirs returns the absolute directories on $PATH, in order. Relative
// entries (like ".") are ignored: they depend on the current directory and
// are a classic planting trick. Entries outside home are system paths and are
// mapped under env.Root, so tests can use a fake tree.
func pathDirs(env invenv.Env) []string {
	var out []string
	for _, d := range filepath.SplitList(getenv("PATH")) {
		if !filepath.IsAbs(d) {
			continue
		}
		d = filepath.Clean(d)
		if env.Root != "" && !within(d, env.Home) && !within(d, env.Root) {
			d = env.Sys(d)
		}
		out = append(out, d)
	}
	return out
}

// markPath finds the PATH default for each command and marks the install it
// runs. It reads links and config files only; nothing on PATH is executed.
func (c *collector) markPath() {
	dirs := pathDirs(c.env)
	shims := shimDirs(c.env)
	for _, pc := range pathCommands {
		c.resolveCommand(pc.command, pc.runtime, dirs, shims)
	}
}

// resolveCommand walks PATH for one command and handles the first hit.
func (c *collector) resolveCommand(command, runtime string, dirs []string, shims []shim) {
	for _, dir := range dirs {
		hit := c.findExecutable(dir, command)
		if hit == "" {
			continue
		}
		if s, ok := shimFor(dir, shims); ok {
			if c.resolveShimHit(command, runtime, s, hit) {
				return
			}
			continue // the shim defers to the system version: keep walking PATH
		}
		if c.isRustupProxy(dir, command) {
			c.resolveRustup(command, hit)
			return
		}
		c.resolveLinkHit(command, runtime, hit)
		return
	}
}

// findExecutable returns dir/command (or command.exe/.cmd on Windows) if it
// exists and is not a directory.
func (c *collector) findExecutable(dir, command string) string {
	names := []string{command}
	if c.env.GOOS == "windows" {
		names = []string{command + ".exe", command + ".cmd", command + ".bat"}
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		if isFile(p) {
			return p
		}
	}
	return ""
}

// shimFor reports whether dir is one of the known shim directories.
func shimFor(dir string, shims []shim) (shim, bool) {
	real := realPath(dir)
	for _, s := range shims {
		if real == realPath(s.dir) {
			return s, true
		}
	}
	return shim{}, false
}

// resolveShimHit handles a command found in a shim directory. It returns
// false when the shim selects "system" and PATH should be searched further.
func (c *collector) resolveShimHit(command, runtime string, s shim, hit string) bool {
	choice := resolveShim(c.env, s.manager, runtime)
	switch choice.version {
	case "system":
		return false
	case "":
		// The author's real case: a mise `go` shim with no version set. Running
		// it fails; we explain instead of guessing.
		c.warnf("%s: %s shim found but no version is set (checked %s)", command, s.manager, strings.Join(choice.checked, ", "))
		return true
	}
	if in := matchInstall(c.installs, s.manager, runtime, choice); in != nil {
		c.markOnPath(in, binaryIn(c.env, in, command))
		return true
	}
	c.warnf("%s: %s shim selects version %q (from %s) but that version is not installed", command, s.manager, choice.version, choice.source)
	return true
}

// isRustupProxy reports whether a rustc hit is rustup's proxy in ~/.cargo/bin.
func (c *collector) isRustupProxy(dir, command string) bool {
	return command == "rustc" && realPath(dir) == realPath(filepath.Join(cargoDir(c.env), "bin"))
}

// resolveRustup maps rustup's rustc proxy to the default toolchain.
func (c *collector) resolveRustup(command, hit string) {
	choice := rustupDefault(c.env)
	if choice.version == "" {
		c.warnf("%s: rustup proxy found but no default toolchain is set (checked %s)", command, strings.Join(choice.checked, ", "))
		return
	}
	in := c.find(func(x *install) bool {
		return x.manager == "rustup" && (x.meta["toolchain"] == choice.version || strings.HasPrefix(x.meta["toolchain"], choice.version+"-"))
	})
	if in == nil {
		c.warnf("%s: rustup default toolchain %q (from %s) is not installed", command, choice.version, choice.source)
		return
	}
	c.markOnPath(in, binaryIn(c.env, in, command))
}

// resolveLinkHit follows a plain executable or symlink chain to an install
// directory we already know, or reads the install it lives in.
func (c *collector) resolveLinkHit(command, runtime, hit string) {
	target, err := fsafe.ResolveLink(hit, maxLinkHops)
	if err != nil {
		c.warnf("%s: could not follow the link at %s", command, hit)
		return
	}
	real := realPath(target)
	if in := c.installContaining(runtime, real); in != nil {
		c.markOnPath(in, real)
		return
	}
	if in := c.installNamedLike(runtime, real); in != nil {
		c.markOnPath(in, real)
		return
	}
	if c.env.GOOS == "darwin" && c.isAppleStub(hit) {
		c.resolveAppleStub(command, runtime)
		return
	}
	if c.isSystemDistroBinary(hit) {
		return // a distro package: its version comes from OS package inventory
	}
	if in, ok := c.adoptInstall(runtime, real); ok {
		c.markOnPath(c.add(in), real)
		return
	}
	c.warnf("%s: found %s on PATH but could not tell its version without running it", command, hit)
}

// installContaining returns the install of runtime whose directory contains
// path (after resolving links on both sides).
func (c *collector) installContaining(runtime, path string) *install {
	var best *install
	for _, in := range c.installs {
		if in.name != runtime || in.meta["dotnet_kind"] == "sdk" {
			continue
		}
		dir := realPath(in.dir)
		if in.meta["dotnet_root"] != "" {
			dir = realPath(in.meta["dotnet_root"]) // dotnet's host lives at the root
		}
		if within(path, dir) && (best == nil || len(dir) > len(realPath(best.dir))) {
			best = in
		}
	}
	return best
}

// installNamedLike matches Linux distro binaries such as /usr/bin/python3.10
// to the install recorded for /usr/lib/python3.10 (same base name).
func (c *collector) installNamedLike(runtime, binary string) *install {
	base := filepath.Base(binary)
	if !pythonLibRE.MatchString(base) {
		return nil
	}
	return c.find(func(x *install) bool { return x.name == runtime && filepath.Base(x.dir) == base })
}

// adoptInstall reads the install a PATH binary lives in when no manager
// reader found it: <prefix>/bin/<command> → <prefix>.
func (c *collector) adoptInstall(runtime, binary string) (install, bool) {
	prefix := filepath.Dir(filepath.Dir(binary))
	if runtime == model.RuntimeDeno || runtime == model.RuntimeBun {
		v, err := fingerprintBinary(c.env.Home, runtime, binary)
		if err != nil || !validVersion(v) {
			return install{}, false
		}
		return install{name: runtime, version: v, dir: prefix, manager: "path", evidence: binary,
			note: "version string found inside the binary (not executed)", confidence: model.Likely}, true
	}
	return c.inspect(runtime, prefix, "path", "")
}

// isAppleStub reports macOS's /usr/bin stubs (python3, java, ruby...) that
// forward to Xcode's tools or a JDK chosen at run time.
func (c *collector) isAppleStub(hit string) bool {
	return filepath.Dir(hit) == c.env.Sys("/usr/bin")
}

// resolveAppleStub maps /usr/bin/python3 to the Command Line Tools (or
// Xcode) Python. Other stubs choose at run time, so we leave them unmarked.
func (c *collector) resolveAppleStub(command, runtime string) {
	if runtime != model.RuntimePython {
		return
	}
	for _, manager := range []string{"xcode-clt", "xcode"} {
		if in := c.find(func(x *install) bool { return x.manager == manager && x.name == runtime }); in != nil {
			c.markOnPath(in, binaryIn(c.env, in, command))
			return
		}
	}
}

// isSystemDistroBinary reports binaries in /usr/bin or /bin on Linux, which
// belong to distro packages.
func (c *collector) isSystemDistroBinary(hit string) bool {
	if c.env.GOOS != "linux" {
		return false
	}
	dir := filepath.Dir(hit)
	return dir == c.env.Sys("/usr/bin") || dir == c.env.Sys("/bin")
}

// markOnPath flags an install as the PATH default and remembers which
// binary PATH runs (for probe mode).
func (c *collector) markOnPath(in *install, binary string) {
	in.onPath = true
	if in.binary == "" {
		in.binary = binary
	}
}

// binaryIn returns the command's executable inside an install directory:
// <dir>/bin/<command> on Unix-like layouts, <dir>/<command>.exe on Windows.
func binaryIn(env invenv.Env, in *install, command string) string {
	exe := command + exeSuffix(env)
	for _, p := range []string{filepath.Join(in.dir, "bin", exe), filepath.Join(in.dir, exe)} {
		if isFile(p) {
			return p
		}
	}
	return ""
}
