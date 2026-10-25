package runtimes

import (
	"context"
	"runtime"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
)

// discover runs every reader, resolves the PATH defaults and, only in probe
// mode, confirms those defaults by running them.
func discover(ctx context.Context, env invenv.Env) invenv.Result {
	if env.GOOS == "" {
		env.GOOS = runtime.GOOS
	}
	c := newCollector(env)
	c.scanVersionRoots(versionRoots(env))
	c.scanBrew()
	c.scanGoInstalls()
	c.scanDotnet()
	c.scanJava()
	c.scanStandalone()
	switch env.GOOS {
	case "darwin":
		c.scanMacPython()
		c.scanUsrLocal()
	case "linux":
		c.scanLinuxSystem()
		c.scanUsrLocal()
	case "windows":
		c.scanWindows()
	}
	if ctx.Err() != nil {
		return invenv.Result{Warnings: []string{"runtime discovery cancelled: " + ctx.Err().Error()}}
	}
	c.markPath()
	if env.Probe {
		c.probe(ctx)
	}
	env.Log("runtimes: found %d installs", len(c.installs))
	return invenv.Result{Items: c.items(), Warnings: c.warnings}
}
