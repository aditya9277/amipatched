package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/config"
	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/plan"
	"github.com/aditya9277/amipatched/internal/registry"
)

type redirect struct{ target *url.URL }

func (rd redirect) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = rd.target.Scheme, rd.target.Host
	return http.DefaultTransport.RoundTrip(r)
}

// TestPlanApplyUndo runs the real planner and the real executor together:
// what the planner produces must pass the executor's own checks, run with the
// exact argv shown, and be undoable.
func TestPlanApplyUndo(t *testing.T) {
	e := newEnv(t)
	npm := e.fake("npm")
	t.Setenv("PATH", e.bin) // the planner resolves npm here: the fake
	dir := e.project("shop", "4.17.20")
	orig := read(t, filepath.Join(dir, "package-lock.json"))

	now := time.Now().UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"name":     "lodash",
			"versions": map[string]any{"4.17.20": map[string]any{"dist": map[string]any{}}, "4.17.21": map[string]any{"dist": map[string]any{}}},
			"time":     map[string]string{"4.17.20": now.AddDate(-2, 0, 0).Format(time.RFC3339), "4.17.21": now.AddDate(0, -1, 0).Format(time.RFC3339)},
		})
	}))
	defer srv.Close()
	target, _ := url.Parse(srv.URL)
	f := fetch.New()
	f.HTTP.Transport = redirect{target: target}

	item := &model.Item{ID: "it_lodash", Kind: model.KindPackage, Name: "lodash", Version: "4.17.20", Ecosystem: "npm", Manager: "npm",
		Location: filepath.Join(dir, "package-lock.json"), Direct: true}
	finding := model.Finding{ID: "f_lodash", Kind: model.FindingVulnerable, Item: item, FixedVersion: "4.17.21", FixAvailable: true,
		Projects: []model.ProjectRef{{Path: dir, Name: "shop"}}}
	p, err := plan.Build(context.Background(), plan.Input{Findings: []model.Finding{finding}, Registry: &registry.Client{F: f}, Cfg: config.Default(), Home: e.home, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Steps) != 1 || p.Steps[0].Blocked != "" {
		t.Fatalf("plan: %+v %+v", p.Steps, p.Skipped)
	}
	if err := plan.CheckPreconditions(p, nil); err != nil {
		t.Fatal(err)
	}
	e.storePlan(p)

	e.script(map[string]action{"npm install": {Write: map[string]string{"package-lock.json": lock("4.17.21")}}})
	ch, err := Apply(context.Background(), e.st, p, approve(p), e.opts())
	if err != nil {
		t.Fatal(err)
	}
	if ch.Status != model.ChangeApplied {
		t.Fatalf("%s: %s %+v", ch.Status, ch.Summary, ch.Steps)
	}
	rec := e.records()[0]
	resolvedNpm, _ := filepath.EvalSymlinks(npm)
	if strings.Join(rec.Argv, " ") != resolvedNpm+" install lodash@4.17.21 --package-lock-only --ignore-scripts --no-audit --no-fund" {
		t.Errorf("argv %q", rec.Argv)
	}

	up, err := UndoPlan(context.Background(), e.st, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.storePlan(up)
	uc, err := Apply(context.Background(), e.st, up, approve(up), e.opts())
	if err != nil || uc.Status != model.ChangeUndone {
		t.Fatalf("%v %+v", err, uc)
	}
	if read(t, filepath.Join(dir, "package-lock.json")) != orig {
		t.Error("undo didn't restore the lockfile")
	}
}
