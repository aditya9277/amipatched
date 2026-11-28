package inventory

import (
	"context"
	"runtime"

	"github.com/aditya9277/amipatched/internal/inventory/brew"
	"github.com/aditya9277/amipatched/internal/inventory/containers"
	"github.com/aditya9277/amipatched/internal/inventory/exposure"
	"github.com/aditya9277/amipatched/internal/inventory/extensions"
	"github.com/aditya9277/amipatched/internal/inventory/globals"
	"github.com/aditya9277/amipatched/internal/inventory/hostinfo"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/inventory/ioc"
	"github.com/aditya9277/amipatched/internal/inventory/ospkgs"
	"github.com/aditya9277/amipatched/internal/inventory/posture"
	"github.com/aditya9277/amipatched/internal/inventory/projects"
	"github.com/aditya9277/amipatched/internal/inventory/runtimes"
	"github.com/aditya9277/amipatched/internal/inventory/trust"
	"github.com/aditya9277/amipatched/internal/model"
)

// readers lists every inventory reader the orchestrator calls. Production
// uses defaultReaders; tests swap in fakes for readers that would touch the
// real machine (running lsof or docker, reading system paths).
type readers struct {
	host        func(env invenv.Env) model.HostInfo
	osItem      func(env invenv.Env, h model.HostInfo) model.Item
	runtimes    func(ctx context.Context, env invenv.Env) invenv.Result
	globals     func(ctx context.Context, env invenv.Env, runtimes []model.Item) invenv.Result
	iocSweep    func(env invenv.Env) invenv.Result
	brew        func(ctx context.Context, env invenv.Env) invenv.Result
	brewVulns   func(ctx context.Context, env invenv.Env, items []model.Item) ([]model.DelegatedAdvisory, []string)
	projects    func(ctx context.Context, env invenv.Env, opts projects.Options) projects.Result
	localImages func(ctx context.Context, env invenv.Env) invenv.Result
	extensions  func(ctx context.Context, env invenv.Env) invenv.Result
	osPackages  func(ctx context.Context, env invenv.Env, h model.HostInfo) invenv.Result
	trust       func(ctx context.Context, env invenv.Env) invenv.Result
	posture     func(ctx context.Context, env invenv.Env, inv *model.Inventory) invenv.Result
	listening   func(ctx context.Context, env invenv.Env) ([]model.ListeningPort, []string)
}

var defaultReaders = readers{
	host:      hostinfo.Detect,
	osItem:    hostinfo.OSItem,
	runtimes:  runtimes.Discover,
	globals:   globals.Discover,
	iocSweep:  ioc.Sweep,
	brew:      brew.Discover,
	brewVulns: brew.Vulns,
	projects:  projects.Discover,
	localImages: func(ctx context.Context, env invenv.Env) invenv.Result {
		return containers.Local(ctx, env, containers.DefaultRunner)
	},
	extensions: extensions.Discover,
	osPackages: ospkgs.Discover,
	trust:      trust.Check,
	posture:    posture.Check,
	listening:  exposure.Listening,
}

// envFor turns Options into the environment every reader receives.
func envFor(opts Options) invenv.Env {
	return invenv.Env{Home: opts.Home, GOOS: runtime.GOOS, Probe: opts.Probe, Logf: opts.Logf, Now: opts.Now, Root: opts.SysRoot}
}
