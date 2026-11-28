package posture

import (
	"context"
	"os"
	"sort"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// getenv reads environment variables. It is a variable so tests can replace
// it with a fake environment. (The shared invenv.Env would ideally carry a
// Getenv function; until it does, this package-level hook keeps tests away
// from the real environment.)
var getenv = os.Getenv

// Observation codes. They are stable: reports, agents and history refer to them.
const (
	CodeNpmInstallScripts = "npm-install-scripts"
	CodePnpmNoReleaseAge  = "pnpm-no-release-age"
	CodeYarnNoAgeGate     = "yarn-no-age-gate"
	CodeBunNoReleaseAge   = "bun-no-release-age"
	CodeUvNoExcludeNewer  = "uv-no-exclude-newer"
	CodeProjectNoLockfile = "project-no-lockfile"
	CodeEnvNotIgnored     = "env-file-not-ignored"
	CodeAutoUpdatesOff    = "unattended-upgrades-off"
)

// check runs every posture reader. Each reader is independent: one that finds
// nothing (or can't read its files) never stops the others.
func check(ctx context.Context, env invenv.Env, inv *model.Inventory) invenv.Result {
	var res invenv.Result
	if inv == nil {
		inv = &model.Inventory{}
	}
	readers := []func(invenv.Env, *model.Inventory) []model.Observation{
		checkNpm,
		checkPnpm,
		checkYarn,
		checkBun,
		checkUv,
		checkLockfiles,
		checkEnvFiles,
		checkAutoUpdates,
	}
	for _, read := range readers {
		if ctx.Err() != nil {
			res.Warnf("posture checks stopped early: %v", ctx.Err())
			break
		}
		res.Observations = append(res.Observations, read(env, inv)...)
	}
	sort.SliceStable(res.Observations, func(i, j int) bool {
		a, b := res.Observations[i], res.Observations[j]
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		return a.Subject < b.Subject
	})
	return res
}

// newObservation fills in the fields every posture observation shares.
func newObservation(code, subject string, impact model.Impact) model.Observation {
	return model.Observation{Kind: model.ObsPosture, Code: code, Subject: subject, Impact: impact}
}
