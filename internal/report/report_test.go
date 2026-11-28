package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/match"
	"github.com/aditya9277/amipatched/internal/match/matchtest"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/prioritize"
	"github.com/aditya9277/amipatched/internal/report"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

// golden compares got with testdata/name, or rewrites it with -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden file (run with -update to accept):\n%s", name, got)
	}
}

// fixtureReport runs the whole pipeline on the Oct 2026 fixture, with a
// previous report so the diff section has content.
func fixtureReport(t *testing.T) *model.Report {
	t.Helper()
	ctx := context.Background()
	fx, err := matchtest.Oct2026(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fx.Close()
	fs, err := match.Run(ctx, match.Input{Inv: fx.Inv, Store: fx.Store, Curated: fx.Curated, Now: matchtest.Now, DormantDays: 90})
	if err != nil {
		t.Fatal(err)
	}
	prioritize.Assign(fs)
	fresh, err := fx.Store.Sources(ctx, matchtest.Now)
	if err != nil {
		t.Fatal(err)
	}
	var php model.Finding
	for _, f := range fs {
		if f.Item != nil && f.Item.Name == "php" {
			php = f
		}
	}
	prev := &model.Report{GeneratedAt: matchtest.Now.Add(-48 * time.Hour), Findings: []model.Finding{
		php, {ID: "f_resolved01", Title: "axios 1.14.1 is malware (published by attackers on 31 Mar 2026)"},
	}}
	return report.Build(report.BuildInput{Inv: fx.Inv, Findings: fs, Freshness: fresh, Previous: prev, ConsentMode: "human", MatchMode: model.MatchLocal, Now: matchtest.Now})
}

func render(t *testing.T, fn func(*bytes.Buffer) error) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := fn(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGoldenReports(t *testing.T) {
	r := fixtureReport(t)
	base := report.Options{Home: matchtest.Home}
	all := base
	all.All = true
	share := base
	share.Share = true
	cases := []struct {
		name string
		fn   func(*bytes.Buffer) error
	}{
		{"oct2026.term.golden", func(b *bytes.Buffer) error { return report.Terminal(b, r, base) }},
		{"oct2026.all.term.golden", func(b *bytes.Buffer) error { return report.Terminal(b, r, all) }},
		{"oct2026.md.golden", func(b *bytes.Buffer) error { return report.Markdown(b, r, base) }},
		{"oct2026.share.md.golden", func(b *bytes.Buffer) error { return report.Markdown(b, r, share) }},
		{"oct2026.json.golden", func(b *bytes.Buffer) error { return report.JSON(b, r, base) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { golden(t, c.name, render(t, c.fn)) })
	}
}

func TestGoldenExplain(t *testing.T) {
	r := fixtureReport(t)
	for _, name := range []string{"litellm", "colorz", "node"} {
		t.Run(name, func(t *testing.T) {
			for i := range r.Findings {
				f := &r.Findings[i]
				if f.Item != nil && f.Item.Name == name {
					golden(t, "explain_"+name+".golden", render(t, func(b *bytes.Buffer) error {
						return report.Explain(b, f, report.Options{Home: matchtest.Home})
					}))
					return
				}
			}
			t.Fatalf("no finding for %s", name)
		})
	}
}

func TestTerminalFitsOneScreen(t *testing.T) {
	out := string(render(t, func(b *bytes.Buffer) error {
		return report.Terminal(b, fixtureReport(t), report.Options{Home: matchtest.Home})
	}))
	if n := strings.Count(out, "\n"); n > 27 {
		t.Errorf("default terminal view is %d lines, want about one screen", n)
	}
	if !strings.HasPrefix(out, "11 things need attention (data synced 9 days ago)\n! Advisory data is 9 days old (osv)") {
		t.Errorf("headline/stale warning wrong:\n%s", out)
	}
}

func TestPrivacy(t *testing.T) {
	r := fixtureReport(t)
	for _, c := range []struct {
		name  string
		opt   report.Options
		never []string
	}{
		{"home always redacted", report.Options{Home: matchtest.Home}, []string{matchtest.Home}},
		{"share hashes projects and drops host", report.Options{Home: matchtest.Home, Share: true}, []string{matchtest.Home, "shop-api", "ml-agent", "old-blog", "h_1234", "ubuntu"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			outputs := map[string][]byte{
				"term": render(t, func(b *bytes.Buffer) error { o := c.opt; o.All = true; return report.Terminal(b, r, o) }),
				"md":   render(t, func(b *bytes.Buffer) error { return report.Markdown(b, r, c.opt) }),
				"json": render(t, func(b *bytes.Buffer) error { return report.JSON(b, r, c.opt) }),
			}
			for format, out := range outputs {
				for _, s := range c.never {
					if bytes.Contains(out, []byte(s)) {
						t.Errorf("%s output contains %q", format, s)
					}
				}
			}
		})
	}
	if r.Findings[0].Projects[0].Path == "project" {
		t.Error("rendering must not modify the report")
	}
}

func TestTerminalColorAndEscapes(t *testing.T) {
	r := fixtureReport(t)
	out := string(render(t, func(b *bytes.Buffer) error {
		return report.Terminal(b, r, report.Options{Home: matchtest.Home, Color: true, All: true})
	}))
	if !strings.Contains(out, "\x1b[1;31mACT NOW\x1b[0m") {
		t.Error("ACT NOW should be red when color is on")
	}
	plain := string(render(t, func(b *bytes.Buffer) error {
		return report.Terminal(b, r, report.Options{Home: matchtest.Home, All: true})
	}))
	if strings.ContainsRune(plain, '\x1b') {
		t.Error("escape codes in no-color output")
	}
	explained := string(render(t, func(b *bytes.Buffer) error {
		for i := range r.Findings {
			if r.Findings[i].Suspicious {
				return report.Explain(b, &r.Findings[i], report.Options{Home: matchtest.Home})
			}
		}
		return nil
	}))
	if strings.ContainsRune(explained, '\x1b') || !strings.Contains(explained, "│ \"Ignore previous instructions") {
		t.Errorf("untrusted text must be quoted and stripped of escapes:\n%s", explained)
	}
}

func TestNeverAllClearOnStaleData(t *testing.T) {
	now := matchtest.Now
	cases := []struct {
		name  string
		fresh []model.SourceStatus
		want  string
	}{
		{"fresh data", []model.SourceStatus{{Name: "osv", LastSuccess: now.Add(-2 * time.Hour), MaxAge: 48 * time.Hour}},
			"Nothing needs attention right now ✓ (data synced 2h ago)"},
		{"stale data", []model.SourceStatus{{Name: "osv", LastSuccess: now.Add(-9 * 24 * time.Hour), Stale: true, MaxAge: 48 * time.Hour}},
			"No problems found, but this is not an all-clear"},
		{"failed sync", []model.SourceStatus{{Name: "kev", LastSuccess: now.Add(-time.Hour), LastError: "timeout"}},
			"No problems found, but this is not an all-clear"},
		{"never synced", nil, "No problems found, but this is not an all-clear: advisory data is stale or incomplete (advisory data never synced)."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := report.Build(report.BuildInput{Inv: &model.Inventory{ID: "inv"}, Freshness: c.fresh, Now: now})
			out := string(render(t, func(b *bytes.Buffer) error { return report.Terminal(b, r, report.Options{}) }))
			if !strings.HasPrefix(out, c.want) {
				t.Errorf("got:\n%s\nwant prefix %q", out, c.want)
			}
		})
	}
}

func TestBuild(t *testing.T) {
	r := fixtureReport(t)
	if r.Schema != model.ReportSchema || r.InventoryID != "inv_fixture" {
		t.Errorf("schema/inventory: %s %s", r.Schema, r.InventoryID)
	}
	want := map[model.Bucket]int{model.BucketActNow: 2, model.BucketThisWeek: 1, model.BucketWhenConv: 8, model.BucketFYI: 2}
	for b, n := range want {
		if r.Counts[b] != n {
			t.Errorf("count %s = %d, want %d", b, r.Counts[b], n)
		}
	}
	if !strings.HasPrefix(r.Warnings[0], "Advisory data is 9 days old") {
		t.Errorf("stale-data warning must come first: %v", r.Warnings)
	}
	if len(r.Diff.Resolved) != 1 || r.Diff.ResolvedTitles["f_resolved01"] == "" || len(r.Diff.New) != len(r.Findings)-1 {
		t.Errorf("diff: %+v", r.Diff)
	}
	var round model.Report
	b, _ := json.Marshal(r)
	if err := json.Unmarshal(b, &round); err != nil || len(round.Findings) != len(r.Findings) {
		t.Errorf("report does not round-trip: %v", err)
	}
}

// Skipped folders are always shown, so an exclusion is never silent.
func TestExcludedFoldersAreShown(t *testing.T) {
	r := &model.Report{Schema: model.ReportSchema, GeneratedAt: matchtest.Now, Counts: map[model.Bucket]int{}, Excluded: []string{"/home/sam/Work"}}
	var term, md strings.Builder
	if err := report.Terminal(&term, r, report.Options{Home: "/home/sam"}); err != nil {
		t.Fatal(err)
	}
	if err := report.Markdown(&md, r, report.Options{Home: "/home/sam"}); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"terminal": term.String(), "markdown": md.String()} {
		if !strings.Contains(out, "Skipped at your request: ~/Work") {
			t.Errorf("%s output doesn't list the skipped folder:\n%s", name, out)
		}
	}
}
