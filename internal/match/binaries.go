package match

import (
	"github.com/amipatched/amipatched/internal/model"
)

// matchBinary handles compiled programs (mostly from `go install`). A Go
// program carries its own copy of the standard library from the toolchain
// that built it, so we evaluate Go's standard-library advisories against
// Meta["go_toolchain"]. Updating Go doesn't fix such a program; rebuilding does.
func (m *matcher) matchBinary(it model.Item) error {
	if tc := it.Meta["go_toolchain"]; tc != "" {
		hits, err := m.goToolchainHits(tc)
		if err != nil {
			return err
		}
		if len(hits) > 0 {
			d := m.draftFor(model.FindingVulnerable, it, "")
			d.goBinary = true
			for _, h := range hits {
				d.addHit(h)
			}
		}
	}
	// Binaries that also carry a package identity (a Go module path, a crate)
	// are matched like packages, in their own finding: a bug in the program's
	// code is fixed by a newer version of it, not by rebuilding with newer Go.
	if it.Ecosystem != "" && it.Ecosystem != model.RuntimeEcosystem {
		if err := m.matchPackageKeyed(it, "module"); err != nil {
			return err
		}
	}
	m.matchCompromisedArtifact(it)
	return nil
}

// goToolchainHits returns standard-library advisories affecting a toolchain
// version, from both runtime/go records and OSV "Go"/stdlib records (aliases
// merge them later). Toolchain-only bugs (the go command) don't affect built
// programs, so the "toolchain" module is not checked here.
func (m *matcher) goToolchainHits(toolchain string) ([]hit, error) {
	advs, err := m.in.Store.AdvisoriesFor(m.ctx, model.RuntimeEcosystem, model.RuntimeGo)
	if err != nil {
		return nil, err
	}
	t := target{ecosystem: model.RuntimeEcosystem, pkg: model.RuntimeGo, version: toolchain, scheme: "semver"}
	hits := m.evaluate(withoutShadowedBitnami(advs), t)
	stdlib, err := m.goModuleHits(toolchain, "stdlib")
	if err != nil {
		return nil, err
	}
	return append(hits, stdlib...), nil
}
