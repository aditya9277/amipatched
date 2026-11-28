package store

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
)

func mem(t *testing.T) *Store {
	t.Helper()
	s, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenCreatesPrivateFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	p := filepath.Join(t.TempDir(), "db.sqlite")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("db perms = %v", st.Mode().Perm())
	}
	// Re-open applies no migration twice.
	s, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func TestAdvisoryRoundTripAndLookup(t *testing.T) {
	s := mem(t)
	ctx := context.Background()
	w, err := s.BeginAdvisories(ctx)
	if err != nil {
		t.Fatal(err)
	}
	adv := &model.Advisory{
		ID: "GHSA-xxxx", Aliases: []string{"CVE-2026-1"}, Source: "osv", Summary: "s",
		Affected: []model.Affected{{Ecosystem: "PyPI", Package: "Requests_Toolbelt"}},
		Modified: time.Unix(1000, 0),
	}
	if err := w.Put(adv); err != nil {
		t.Fatal(err)
	}
	// Re-put replaces index rows instead of duplicating them.
	if err := w.Put(adv); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	// PEP 503 normalization: different spelling finds the same package.
	got, err := s.AdvisoriesFor(ctx, "PyPI", "requests-toolbelt")
	if err != nil || len(got) != 1 || got[0].ID != "GHSA-xxxx" {
		t.Fatalf("lookup: %v %+v", err, got)
	}
	byAlias, _ := s.AdvisoryByAlias(ctx, "CVE-2026-1")
	if len(byAlias) != 1 {
		t.Fatalf("alias lookup: %+v", byAlias)
	}
}

func TestSourcesStaleness(t *testing.T) {
	s := mem(t)
	ctx := context.Background()
	now := time.Now()
	s.PutSource(ctx, SourceState{SourceStatus: model.SourceStatus{Name: "kev", LastSuccess: now.Add(-72 * time.Hour), MaxAge: 48 * time.Hour}, ETag: `"e"`})
	s.PutSource(ctx, SourceState{SourceStatus: model.SourceStatus{Name: "osv:npm", LastSuccess: now.Add(-1 * time.Hour), MaxAge: 48 * time.Hour}})
	got, err := s.Sources(ctx, now)
	if err != nil || len(got) != 2 {
		t.Fatal(err, got)
	}
	stale := map[string]bool{}
	for _, g := range got {
		stale[g.Name] = g.Stale
	}
	if !stale["kev"] || stale["osv:npm"] {
		t.Fatalf("staleness wrong: %v", stale)
	}
	st, _ := s.GetSource(ctx, "kev")
	if st.ETag != `"e"` {
		t.Fatal("etag not persisted")
	}
}

func TestPlanIntegrity(t *testing.T) {
	s := mem(t)
	ctx := context.Background()
	p := &model.Plan{Schema: model.PlanSchema, ID: "pl_1", CreatedAt: time.Unix(1, 0).UTC(), Steps: []model.Step{{ID: "s1", Risk: model.RiskPatch, Reversibility: model.Reversible}}}
	if err := s.PutPlan(ctx, p); err == nil {
		t.Fatal("unsealed plan must be rejected")
	}
	p.Seal()
	if err := s.PutPlan(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, status, err := s.GetPlan(ctx, "pl_1")
	if err != nil || status != PlanPending || got.Hash != p.Hash {
		t.Fatalf("get: %v %s", err, status)
	}
	// Tamper with the stored body: integrity check must fail.
	if _, err := s.db.Exec(`UPDATE plans SET body = replace(body, '"s1"', '"evil"') WHERE id = 'pl_1'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetPlan(ctx, "pl_1"); err == nil {
		t.Fatal("tampered plan accepted")
	}
}

func TestConsentEventsAndFindings(t *testing.T) {
	s := mem(t)
	ctx := context.Background()
	now := time.Now()
	s.RecordConsent(ctx, now.Add(-time.Minute), "p", "declined", "dialog")
	s.RecordConsent(ctx, now.Add(-time.Hour), "p", "declined", "dialog")
	n, _ := s.ConsentOutcomesSince(ctx, now.Add(-10*time.Minute), "declined")
	if n != 1 {
		t.Fatalf("declines in window = %d", n)
	}
	first, notified, _ := s.SeenFinding(ctx, "f1", model.BucketActNow, now)
	if notified != "" || first.Unix() != now.Unix() {
		t.Fatal("first sighting")
	}
	s.MarkNotified(ctx, "f1", model.BucketActNow)
	first2, notified2, _ := s.SeenFinding(ctx, "f1", model.BucketActNow, now.Add(time.Hour))
	if notified2 != model.BucketActNow || first2.Unix() != now.Unix() {
		t.Fatalf("second sighting: %v %v", first2, notified2)
	}
}

func TestDeleteRemovesAliasesAndIndex(t *testing.T) {
	s := mem(t)
	ctx := context.Background()
	w, _ := s.BeginAdvisories(ctx)
	w.Put(&model.Advisory{ID: "A", Aliases: []string{"CVE-1"}, Source: "x", Affected: []model.Affected{{Ecosystem: "npm", Package: "p"}}})
	w.Put(&model.Advisory{ID: "B", Aliases: []string{"CVE-2"}, Source: "x", Affected: []model.Affected{{Ecosystem: "npm", Package: "q"}}})
	w.Commit()
	w, _ = s.BeginAdvisories(ctx)
	w.Delete("x", "A")
	w.DeleteSource("x")
	w.Commit()
	var n int
	s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM aliases) + (SELECT COUNT(*) FROM affected_index)`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d orphaned rows", n)
	}
}

func TestCorruptAdvisoryIsSkippedNotFatal(t *testing.T) {
	s := mem(t)
	ctx := context.Background()
	w, _ := s.BeginAdvisories(ctx)
	w.Put(&model.Advisory{ID: "GOOD", Source: "x", Affected: []model.Affected{{Ecosystem: "npm", Package: "p"}}})
	w.Put(&model.Advisory{ID: "BAD", Source: "x", Affected: []model.Affected{{Ecosystem: "npm", Package: "p"}}})
	w.Commit()
	if _, err := s.db.Exec(`UPDATE advisories SET body = x'00ff00' WHERE id = 'BAD'`); err != nil {
		t.Fatal(err)
	}
	got, err := s.AdvisoriesFor(ctx, "npm", "p")
	if err != nil || len(got) != 1 || got[0].ID != "GOOD" || s.BadRecords() != 1 {
		t.Fatalf("got %v err=%v bad=%d", got, err, s.BadRecords())
	}
}
