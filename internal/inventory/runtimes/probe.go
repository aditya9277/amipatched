package runtimes

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/safeexec"
	"github.com/aditya9277/amipatched/internal/version"
)

// Probe mode (--probe) is the only time this package runs anything. Rule I-1
// exceptions, enforced here:
//   - only PATH defaults whose binary lives inside an install we found under a
//     known manager root or system path (never a shim, never an unknown file);
//   - absolute argv through safeexec (no shell, cleaned environment) with a
//     3 second timeout;
//   - never Python when its site-packages holds a .pth file that runs code,
//     because that code runs on every interpreter start (LiteLLM's payload).

// probeTimeout is the per-binary limit from the spec.
var probeTimeout = 3 * time.Second // a var only so tests on a busy machine can allow more time

// probeArgs are the version flags per runtime. Python gets -I (isolated) and
// -S (don't import site, so .pth files are not processed); PHP gets -n (no
// php.ini); Ruby skips loading gems.
var probeArgs = map[string][]string{
	model.RuntimeNode:   {"--version"},
	model.RuntimePython: {"-I", "-S", "-V"},
	model.RuntimePHP:    {"-n", "-v"},
	model.RuntimeGo:     {"version"},
	model.RuntimeRuby:   {"--disable-gems", "--version"},
	model.RuntimeJava:   {"-version"},
	model.RuntimeRust:   {"--version"},
	model.RuntimeDeno:   {"--version"},
	model.RuntimeBun:    {"--version"},
}

// runProbe executes a version command. It is a variable so tests can record
// calls; production always goes through safeexec.
var runProbe = func(ctx context.Context, argv []string) (string, error) {
	res, err := safeexec.Run(ctx, argv, safeexec.Options{Dir: os.TempDir(), Timeout: probeTimeout, MaxOut: 64 << 10})
	if err != nil {
		return "", err
	}
	return string(res.Stdout) + "\n" + string(res.Stderr), nil
}

// probedVersionRE finds the first version number in `--version` output
// ("v20.11.0", "Python 3.12.1", "go version go1.27.3 darwin/arm64",
// `openjdk version "21.0.7"`).
var probedVersionRE = regexp.MustCompile(`[0-9]+\.[0-9]+(\.[0-9]+)?([.+\-_]?[0-9A-Za-z][0-9A-Za-z.+\-]*)?`)

// probe confirms the static version of each PATH default by running it.
func (c *collector) probe(ctx context.Context) {
	for _, in := range c.installs {
		if !in.onPath || in.binary == "" {
			continue
		}
		args, ok := probeArgs[in.name]
		if !ok {
			continue
		}
		if reason := c.probeRefusal(in); reason != "" {
			c.warnf("%s %s: not probed: %s", in.name, in.version, reason)
			continue
		}
		out, err := runProbe(ctx, append([]string{in.binary}, args...))
		if err != nil {
			c.warnf("%s %s: probe failed: %v", in.name, in.version, err)
			continue
		}
		c.recordProbe(in, out)
	}
}

// probeRefusal explains why an install must not be run, or returns "".
func (c *collector) probeRefusal(in *install) string {
	if !filepath.IsAbs(in.binary) {
		return "binary path is not absolute"
	}
	if !within(realPath(in.binary), realPath(in.dir)) && !(in.meta["dotnet_root"] != "" && within(realPath(in.binary), realPath(in.meta["dotnet_root"]))) {
		return "binary is outside the install directory"
	}
	if in.manager == "path" {
		return "install is not under a known manager root or system path"
	}
	if in.name == model.RuntimePython {
		if pth := c.codePthFile(in); pth != "" {
			return "its site-packages contains " + pth + ", which runs code at every Python start"
		}
	}
	return ""
}

// codePthFile returns the first .pth file in the install's site-packages that
// contains an `import` line (code that Python runs at startup), or "".
// Plain path entries are harmless; we can't tell good code from bad, so any
// code line blocks probing.
func (c *collector) codePthFile(in *install) string {
	for _, sp := range sitePackages(in) {
		names, err := fsafe.ReadDirNames(c.env.Home, sp)
		if err != nil {
			continue
		}
		for _, n := range names {
			if !strings.HasSuffix(n, ".pth") {
				continue
			}
			b, ok := readText(c.env, filepath.Join(sp, n))
			if !ok {
				return n // unreadable or oversized: assume the worst
			}
			for _, line := range strings.Split(string(b), "\n") {
				if t := strings.TrimSpace(line); strings.HasPrefix(t, "import ") || strings.HasPrefix(t, "import\t") {
					return n
				}
			}
		}
	}
	return ""
}

// sitePackages lists the site-packages directories of a Python install.
func sitePackages(in *install) []string {
	line := version.Line(in.name, in.version)
	dirs := []string{
		filepath.Join(in.dir, "lib", "python"+line, "site-packages"),
		filepath.Join(in.dir, "Lib", "site-packages"),
	}
	if in.manager == "brew" {
		dirs = append(dirs, filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(in.dir))), "lib", "python"+line, "site-packages"))
	}
	return dirs
}

// recordProbe compares the probed version with the static one.
func (c *collector) recordProbe(in *install, out string) {
	got := probedVersionRE.FindString(out)
	if got == "" {
		c.warnf("%s %s: probe output had no version number", in.name, in.version)
		return
	}
	in.setMeta("probe_version", got)
	if got == in.version {
		in.confidence = model.Confirmed
		in.setMeta("probe", "confirmed")
		return
	}
	in.setMeta("probe", "mismatch")
	c.warnf("%s: files say %s but running %s reported %s", in.name, in.version, in.binary, got)
}
