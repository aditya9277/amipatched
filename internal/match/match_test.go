package match_test

import (
	"context"
	"strings"
	"testing"

	"github.com/amipatched/amipatched/internal/curated"
	"github.com/amipatched/amipatched/internal/match"
	"github.com/amipatched/amipatched/internal/match/matchtest"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/prioritize"
	"github.com/amipatched/amipatched/internal/store"
)

// runFixture matches and prioritizes the Oct 2026 fixture.
func runFixture(t *testing.T) []model.Finding {
	t.Helper()
	ctx := context.Background()
	fx, err := matchtest.Oct2026(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fx.Close)
	return runWith(t, fx.Inv, fx.Store, fx.Curated)
}

func runWith(t *testing.T, inv *model.Inventory, st *store.Store, cur *curated.Data) []model.Finding {
	t.Helper()
	fs, err := match.Run(context.Background(), match.Input{Inv: inv, Store: st, Curated: cur, Now: matchtest.Now, DormantDays: 90})
	if err != nil {
		t.Fatal(err)
	}
	prioritize.Assign(fs)
	return fs
}

// find returns the finding for an item name and kind.
func find(fs []model.Finding, name string, kind model.FindingKind) *model.Finding {
	for i := range fs {
		f := &fs[i]
		if f.Kind != kind {
			continue
		}
		if (f.Item != nil && f.Item.Name == name) || (f.Item == nil && f.Code == name) || strings.Contains(f.Title, name) {
			return f
		}
	}
	return nil
}

func TestOct2026Findings(t *testing.T) {
	fs := runFixture(t)
	cases := []struct {
		name         string
		kind         model.FindingKind
		bucket       model.Bucket
		confidence   model.Confidence
		exposure     model.Exposure
		fixed        string
		fixAvailable bool
		projects     int
		advisories   int
		suspicious   bool
	}{
		{"litellm", model.FindingCompromised, model.BucketActNow, model.Confirmed, model.ExposureInUse, "1.106.2", false, 1, 1, false},
		{"php", model.FindingVulnerable, model.BucketActNow, model.Confirmed, model.ExposureInternet, "8.3.36", true, 2, 2, false},
		{"lodash", model.FindingVulnerable, model.BucketThisWeek, model.Confirmed, model.ExposureInternet, "4.17.21", true, 6, 1, false},
		{"node", model.FindingEOL, model.BucketWhenConv, model.Confirmed, model.ExposureInUse, "24.22.1", false, 3, 1, false},
		{"go", model.FindingVulnerable, model.BucketWhenConv, model.Confirmed, model.ExposureInUse, "1.27.3", true, 0, 1, false},
		{"gotask", model.FindingVulnerable, model.BucketWhenConv, model.Confirmed, model.ExposureInUse, "1.26.10", true, 0, 1, false},
		{"python", model.FindingVulnerable, model.BucketWhenConv, model.Possible, model.ExposureInUse, "3.12.8", true, 1, 1, false},
		{"colorz", model.FindingVulnerable, model.BucketWhenConv, model.Confirmed, model.ExposureInternet, "2.0.1", true, 1, 1, true},
		{"uv", model.FindingTrust, model.BucketWhenConv, model.Confirmed, model.ExposureInUse, "0.13.4", true, 0, 0, false},
		{"Ruby", model.FindingHeadsUp, model.BucketWhenConv, model.Confirmed, model.ExposureDormant, "", false, 0, 1, false},
		{"pnpm", model.FindingPosture, model.BucketWhenConv, model.Confirmed, model.ExposureInUse, "", false, 0, 0, false},
		{"minimist", model.FindingVulnerable, model.BucketFYI, model.Confirmed, model.ExposureDormant, "1.2.6", true, 1, 1, false},
		{"npm 11", model.FindingPosture, model.BucketFYI, model.Confirmed, model.ExposureInUse, "", false, 0, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := find(fs, c.name, c.kind)
			if f == nil {
				t.Fatalf("no %s finding for %s", c.kind, c.name)
			}
			if f.Bucket != c.bucket {
				t.Errorf("bucket = %s (%s), want %s", f.Bucket, f.BucketReason, c.bucket)
			}
			if f.Confidence != c.confidence {
				t.Errorf("confidence = %s, want %s", f.Confidence, c.confidence)
			}
			if f.Exposure != c.exposure {
				t.Errorf("exposure = %s, want %s", f.Exposure, c.exposure)
			}
			if f.FixedVersion != c.fixed || f.FixAvailable != c.fixAvailable {
				t.Errorf("fix = %q/%v, want %q/%v", f.FixedVersion, f.FixAvailable, c.fixed, c.fixAvailable)
			}
			if len(f.Projects) != c.projects {
				t.Errorf("projects = %d, want %d", len(f.Projects), c.projects)
			}
			if len(f.Advisories) != c.advisories {
				t.Errorf("advisories = %d, want %d: %+v", len(f.Advisories), c.advisories, f.Advisories)
			}
			if f.Suspicious != c.suspicious {
				t.Errorf("suspicious = %v, want %v", f.Suspicious, c.suspicious)
			}
			if f.Title == "" || f.Explanation == "" || f.BucketReason == "" {
				t.Errorf("missing text: %+v", f)
			}
		})
	}
	if len(fs) != len(cases) {
		for _, f := range fs {
			t.Logf("got: %s %s", f.Kind, f.Title)
		}
		t.Errorf("got %d findings, want %d (low noise: nothing extra)", len(fs), len(cases))
	}
}

func TestNoFalseAlarms(t *testing.T) {
	fs := runFixture(t)
	for _, f := range fs {
		if f.Item != nil {
			switch f.Item.Name {
			case "php8.1-cli":
				t.Errorf("backported Ubuntu package reported: %s", f.Title)
			case "certifi":
				t.Errorf("certifi at the trust floor reported: %s", f.Title)
			case "php@8.3":
				t.Errorf("brew formula duplicated the PHP runtime finding: %s", f.Title)
			}
		}
		if f.Kind == model.FindingHeadsUp && strings.Contains(f.Title, "PHP") {
			t.Error("PHP heads-up should be dropped once the release is matched")
		}
		for _, a := range f.Advisories {
			if a.ID == "BIT-node-2026-120001" {
				t.Error("Bitnami advisory shadowed by the vendor's was kept")
			}
		}
	}
}

func TestAggregationAndFolding(t *testing.T) {
	fs := runFixture(t)
	if f := find(fs, "lodash", model.FindingVulnerable); len(f.OtherItems) != 5 {
		t.Errorf("lodash other items = %d, want 5", len(f.OtherItems))
	}
	php := find(fs, "php", model.FindingVulnerable)
	if len(php.OtherItems) != 1 || !php.KEV || php.Exploitation != model.ExploitActive || php.Impact != model.ImpactHigh {
		t.Errorf("php: other=%v kev=%v exploit=%s impact=%s", php.OtherItems, php.KEV, php.Exploitation, php.Impact)
	}
	if php.EPSS != 0.42 {
		t.Errorf("php EPSS = %v, want max 0.42", php.EPSS)
	}
	for _, name := range []string{"go", "gotask"} {
		f := find(fs, name, model.FindingVulnerable)
		if !strings.Contains(f.Explanation, "eMudhra") {
			t.Errorf("%s: trust explanation not merged: %s", name, f.Explanation)
		}
		if find(fs, name, model.FindingTrust) != nil {
			t.Errorf("%s: separate trust finding should be merged into the vulnerable one", name)
		}
	}
	node := find(fs, "node", model.FindingEOL)
	if find(fs, "node", model.FindingVulnerable) != nil {
		t.Error("EOL node should not also have a vulnerable finding")
	}
	if !strings.Contains(node.Explanation, "Bitnami") || !strings.Contains(node.Explanation, "30 Apr 2026") {
		t.Errorf("node explanation: %s", node.Explanation)
	}
	lite := find(fs, "litellm", model.FindingCompromised)
	if len(lite.Evidence) == 0 || !strings.HasSuffix(lite.Evidence[0].Path, "cook.pth") {
		t.Errorf("litellm IoC evidence missing: %+v", lite.Evidence)
	}
	if lite.Plannable {
		t.Error("compromised findings are never plannable")
	}
}

func TestUntrustedTextStaysOutOfOurText(t *testing.T) {
	fs := runFixture(t)
	f := find(fs, "colorz", model.FindingVulnerable)
	ours := f.Title + f.Explanation + f.BucketReason + strings.Join(f.Advice, " ")
	if strings.Contains(strings.ToLower(ours), "ignore previous") || strings.Contains(ours, "curl") {
		t.Errorf("upstream prose leaked into our text: %s", ours)
	}
	sum := f.Advisories[0].Summary
	if strings.ContainsRune(sum, '\x1b') || len([]rune(sum)) > 301 {
		t.Errorf("summary not sanitized: %q", sum)
	}
	if f.Advisories[0].URL != "https://github.com/advisories/GHSA-fake-inj0-0001" {
		t.Errorf("javascript: URL should be skipped, got %q", f.Advisories[0].URL)
	}
}

func TestStableIDs(t *testing.T) {
	a := runFixture(t)
	b := runFixture(t)
	ids := map[string]bool{}
	for _, f := range a {
		ids[f.ID] = true
	}
	for _, f := range b {
		if !ids[f.ID] {
			t.Errorf("ID %s for %q changed between runs", f.ID, f.Title)
		}
	}
	// Item order must not matter either.
	ctx := context.Background()
	fx, err := matchtest.Oct2026(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fx.Close()
	items := fx.Inv.Items
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	for _, f := range runWith(t, fx.Inv, fx.Store, fx.Curated) {
		if !ids[f.ID] {
			t.Errorf("ID %s for %q depends on item order", f.ID, f.Title)
		}
	}
}

func TestSpecialCases(t *testing.T) {
	ctx := context.Background()
	cur := curated.MustLoad()
	site := matchtest.Home + "/old/.venv/lib/python3.12/site-packages"
	cases := []struct {
		name  string
		build func(b *matchtest.Builder)
		advs  []model.Advisory
		eol   map[string][]model.EOLCycle
		check func(t *testing.T, fs []model.Finding)
	}{
		{
			name: "IoC without the package still produces a compromised finding",
			build: func(b *matchtest.Builder) {
				b.Observe(model.Observation{Kind: model.ObsIoC, Code: "AMP-2026-0001", Evidence: []model.Evidence{{Path: site + "/cook.pth"}}})
			},
			check: func(t *testing.T, fs []model.Finding) {
				if len(fs) != 1 || fs[0].Kind != model.FindingCompromised || fs[0].Item != nil || fs[0].Bucket != model.BucketActNow {
					t.Fatalf("got %+v", fs)
				}
				if !strings.Contains(fs[0].Title, "cook.pth") || !strings.Contains(strings.Join(fs[0].Advice, " "), "/old/.venv") {
					t.Errorf("title/advice: %s / %v", fs[0].Title, fs[0].Advice)
				}
			},
		},
		{
			name: "sitecustomize.py alone is not an indicator",
			build: func(b *matchtest.Builder) {
				b.Observe(model.Observation{Kind: model.ObsIoC, Code: "AMP-2026-0001", Evidence: []model.Evidence{{Path: site + "/sitecustomize.py"}}})
			},
			check: func(t *testing.T, fs []model.Finding) {
				if len(fs) != 0 {
					t.Fatalf("want no findings, got %+v", fs)
				}
			},
		},
		{
			name: "an OSV MAL- record and the curated entry make one compromised finding",
			build: func(b *matchtest.Builder) {
				b.Project("agent", matchtest.Now, "")
				b.Item(model.KindPackage, "PyPI", "LiteLLM", "1.107.0", site+"/litellm", "agent")
			},
			advs: []model.Advisory{{ID: "MAL-2026-9999", Source: "osv", Malicious: true, Summary: "Malicious code in litellm (PyPI)",
				Affected: []model.Affected{{Ecosystem: "PyPI", Package: "litellm", Versions: []string{"1.107.0"}}}}},
			check: func(t *testing.T, fs []model.Finding) {
				if len(fs) != 1 || fs[0].Kind != model.FindingCompromised || fs[0].Code != "AMP-2026-0001" || len(fs[0].Advisories) != 2 {
					t.Fatalf("got %+v", fs)
				}
			},
		},
		{
			name: "compromised container image from GHCR",
			build: func(b *matchtest.Builder) {
				b.Item(model.KindContainerImage, "", "ghcr.io/berriai/litellm:v1.107.0", "", "/var/lib/docker")
				b.Item(model.KindContainerImage, "", "docker.io/library/nginx", "1.27", "/var/lib/docker")
			},
			check: func(t *testing.T, fs []model.Finding) {
				if len(fs) != 1 || fs[0].Kind != model.FindingCompromised || fs[0].Code != "AMP-2026-0002" {
					t.Fatalf("got %+v", fs)
				}
			},
		},
		{
			name: "Java behind the latest security update",
			build: func(b *matchtest.Builder) {
				b.Item(model.KindRuntime, model.RuntimeEcosystem, "java", "21.0.5+11", matchtest.Home+"/.sdkman/candidates/java/21.0.5").OnPath = true
			},
			eol: map[string][]model.EOLCycle{"java": {{Product: "java", Cycle: "21", LTS: true, Latest: "21.0.8", LatestIsSec: true}}},
			check: func(t *testing.T, fs []model.Finding) {
				if len(fs) != 1 || fs[0].Kind != model.FindingVulnerable || fs[0].Confidence != model.Likely || fs[0].FixedVersion != "21.0.8" {
					t.Fatalf("got %+v", fs)
				}
				if fs[0].Title != "Java 21.0.5+11 is older than the latest security update (21.0.8)" {
					t.Errorf("title = %q", fs[0].Title)
				}
			},
		},
		{
			name: "GIT-only ranges are skipped, not guessed",
			build: func(b *matchtest.Builder) {
				b.Item(model.KindRuntime, model.RuntimeEcosystem, "python", "3.11.2", matchtest.Home+"/.pyenv/versions/3.11.2").OnPath = true
			},
			advs: []model.Advisory{{ID: "PSF-2026-1", Source: "python-psf", Affected: []model.Affected{{Ecosystem: model.RuntimeEcosystem, Package: "python",
				Ranges: []model.Range{{Type: model.RangeGit, Events: []model.Event{{Introduced: "0"}, {Fixed: "deadbeef"}}}}}}}},
			check: func(t *testing.T, fs []model.Finding) {
				if len(fs) != 0 {
					t.Fatalf("want no findings, got %+v", fs)
				}
			},
		},
		{
			name: "upcoming end-of-life is mentioned on a vulnerable runtime",
			build: func(b *matchtest.Builder) {
				b.Item(model.KindRuntime, model.RuntimeEcosystem, "php", "8.2.20", "/usr/bin/php").OnPath = true
			},
			advs: matchtest.Oct2026Advisories()[:1],
			eol:  map[string][]model.EOLCycle{"php": {{Product: "php", Cycle: "8.2", EOL: ptr(matchtest.Date(2026, 12, 31)), Latest: "8.2.35"}}},
			check: func(t *testing.T, fs []model.Finding) {
				if len(fs) != 1 || fs[0].FixedVersion != "8.2.35" || !strings.Contains(fs[0].Explanation, "31 Dec 2026") {
					t.Fatalf("got %+v", fs)
				}
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := matchtest.NewBuilder()
			c.build(b)
			st, err := matchtest.Store(ctx, c.advs, c.eol)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			c.check(t, runWith(t, b.Inventory(), st, cur))
		})
	}
}

func ptr[T any](v T) *T { return &v }
