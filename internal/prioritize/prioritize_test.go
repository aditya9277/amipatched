package prioritize

import (
	"strings"
	"testing"

	"github.com/amipatched/amipatched/internal/model"
)

var (
	deployed = []model.ProjectRef{{Name: "shop-api", Path: "/p/shop-api", Deployed: true, Active: true,
		Deploy: []model.Evidence{{Path: "/p/shop-api/fly.toml"}}}}
	active  = []model.ProjectRef{{Name: "blog", Path: "/p/blog", Active: true}}
	dormant = []model.ProjectRef{{Name: "old-blog", Path: "/p/old-blog"}}
	kevRef  = []model.AdvisoryRef{{ID: "GHSA-x", Aliases: []string{"CVE-2026-109618"}, KEV: true}}
	pkgItem = &model.Item{Name: "lodash", Kind: model.KindPackage}
)

func TestDecisionTree(t *testing.T) {
	cases := []struct {
		name   string
		f      model.Finding
		bucket model.Bucket
		reason string // substring of BucketReason
	}{
		{"compromised always acts now", model.Finding{Kind: model.FindingCompromised, Exposure: model.ExposureDormant, Code: "AMP-2026-0001", Item: pkgItem},
			model.BucketActNow, "known malicious release (AMP-2026-0001)"},
		{"active and deployed", model.Finding{Kind: model.FindingVulnerable, Exploitation: model.ExploitActive, Exposure: model.ExposureInternet, Projects: deployed, Advisories: kevRef},
			model.BucketActNow, "CISA lists CVE-2026-109618 as actively exploited and shop-api looks deployed (fly.toml)"},
		{"active and in use", model.Finding{Kind: model.FindingVulnerable, Exploitation: model.ExploitActive, Exposure: model.ExposureInUse, Projects: active, Advisories: kevRef},
			model.BucketActNow, "used by blog"},
		{"poc, internet, high", model.Finding{Kind: model.FindingVulnerable, Exploitation: model.ExploitPoC, Exposure: model.ExposureInternet, Impact: model.ImpactHigh, Projects: deployed},
			model.BucketActNow, "public exploit code"},
		{"active but dormant", model.Finding{Kind: model.FindingVulnerable, Exploitation: model.ExploitActive, Exposure: model.ExposureDormant, Projects: dormant, Advisories: kevRef},
			model.BucketThisWeek, "only used by old-blog"},
		{"poc and in use", model.Finding{Kind: model.FindingVulnerable, Exploitation: model.ExploitPoC, Exposure: model.ExposureInUse, Projects: active},
			model.BucketThisWeek, "public exploit code exists"},
		{"high impact and deployed", model.Finding{Kind: model.FindingVulnerable, Impact: model.ImpactHigh, Exposure: model.ExposureInternet, Projects: deployed},
			model.BucketThisWeek, "high-impact bug and shop-api looks deployed (fly.toml)"},
		{"EOL facing the internet", model.Finding{Kind: model.FindingEOL, Impact: model.ImpactMedium, Exposure: model.ExposureInternet,
			Evidence: []model.Evidence{{Note: "listening on a public port: 0.0.0.0:3000 (node)"}}},
			model.BucketThisWeek, "listening on a public port"},
		{"trust with high impact", model.Finding{Kind: model.FindingTrust, Impact: model.ImpactHigh, Exposure: model.ExposureInUse, Item: &model.Item{Name: "go", Kind: model.KindRuntime, OnPath: true}},
			model.BucketThisWeek, "default go on your PATH"},
		{"EOL in use", model.Finding{Kind: model.FindingEOL, Impact: model.ImpactMedium, Exposure: model.ExposureInUse, Projects: active},
			model.BucketWhenConv, "no longer gets security fixes"},
		{"in use, not exploited", model.Finding{Kind: model.FindingVulnerable, Impact: model.ImpactMedium, Exposure: model.ExposureInUse, Item: &model.Item{Name: "x", Kind: model.KindGlobalPackage}},
			model.BucketWhenConv, "installed globally"},
		{"posture medium", model.Finding{Kind: model.FindingPosture, Impact: model.ImpactMedium, Exposure: model.ExposureInUse},
			model.BucketWhenConv, "safety setting"},
		{"heads-up", model.Finding{Kind: model.FindingHeadsUp, Impact: model.ImpactLow, Exposure: model.ExposureDormant},
			model.BucketWhenConv, "security release was announced"},
		{"dormant, not exploited", model.Finding{Kind: model.FindingVulnerable, Impact: model.ImpactHigh, Exposure: model.ExposureDormant, Projects: dormant},
			model.BucketFYI, "only used by old-blog, untouched for months, and it's not known to be exploited"},
		{"not-called Go finding", model.Finding{Kind: model.FindingVulnerable, Exploitation: model.ExploitActive, Exposure: model.ExposureInternet, Reachability: "not-called"},
			model.BucketFYI, "never calls"},
		{"posture low", model.Finding{Kind: model.FindingPosture, Impact: model.ImpactLow, Exposure: model.ExposureInUse},
			model.BucketFYI, "low-impact"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := []model.Finding{c.f}
			Assign(fs)
			if fs[0].Bucket != c.bucket {
				t.Errorf("bucket = %s, want %s (%s)", fs[0].Bucket, c.bucket, fs[0].BucketReason)
			}
			if !strings.Contains(fs[0].BucketReason, c.reason) {
				t.Errorf("reason %q does not contain %q", fs[0].BucketReason, c.reason)
			}
			if !strings.HasSuffix(fs[0].BucketReason, ".") {
				t.Errorf("reason should be one sentence: %q", fs[0].BucketReason)
			}
		})
	}
}

func TestSortOrder(t *testing.T) {
	fs := []model.Finding{
		{ID: "a", Title: "fyi", Kind: model.FindingVulnerable, Exposure: model.ExposureDormant},
		{ID: "b", Title: "conv low", Kind: model.FindingVulnerable, Exposure: model.ExposureInUse, Impact: model.ImpactLow},
		{ID: "c", Title: "conv high epss", Kind: model.FindingVulnerable, Exposure: model.ExposureInUse, Impact: model.ImpactHigh, EPSS: 0.5},
		{ID: "d", Title: "conv high", Kind: model.FindingVulnerable, Exposure: model.ExposureInUse, Impact: model.ImpactHigh, EPSS: 0.1},
		{ID: "e", Title: "act now", Kind: model.FindingCompromised},
	}
	Assign(fs)
	var got []string
	for _, f := range fs {
		got = append(got, f.ID)
	}
	if strings.Join(got, "") != "ecdba" {
		t.Errorf("order = %v, want e c d b a", got)
	}
}
