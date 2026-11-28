package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/notify"
	"github.com/aditya9277/amipatched/internal/store"
)

const (
	metaLastSync      = "watch.last_sync"
	metaLastRescan    = "watch.last_rescan"
	metaNotifiedHeads = "watch.notified_headsups"
)

// TickResult summarizes a watcher tick.
type TickResult struct {
	Synced      bool     `json:"synced"`
	Rescanned   bool     `json:"rescanned"`
	Notified    []string `json:"notified,omitempty"`
	AutoApplied []string `json:"auto_applied,omitempty"`
	Errors      []string `json:"errors,omitempty"`
}

// WatchTick is one scheduled run: sync when due, rescan when due (otherwise
// rematch the last inventory), notify on new "act now" findings and
// pre-announcements, and run human-approved auto-apply policies.
func (a *App) WatchTick(ctx context.Context) (*TickResult, error) {
	now := a.Now()
	tr := &TickResult{}
	lastSync := a.metaTime(ctx, metaLastSync)
	lastRescan := a.metaTime(ctx, metaLastRescan)
	var res *Result
	var err error
	if now.Sub(lastRescan) >= a.Cfg.Watch.RescanEvery {
		res, err = a.Run(ctx, ScanOptions{SkipSync: now.Sub(lastSync) < a.Cfg.Watch.SyncEvery})
		if err == nil {
			tr.Rescanned = true
			_ = a.Store.SetMeta(ctx, metaLastRescan, strconv.FormatInt(now.Unix(), 10))
			if res.Sync != nil {
				tr.Synced = true
				_ = a.Store.SetMeta(ctx, metaLastSync, strconv.FormatInt(now.Unix(), 10))
			}
		}
	} else {
		if now.Sub(lastSync) >= a.Cfg.Watch.SyncEvery {
			if _, err := a.Sync(ctx, false, nil); err != nil {
				tr.Errors = append(tr.Errors, err.Error())
			} else {
				tr.Synced = true
				_ = a.Store.SetMeta(ctx, metaLastSync, strconv.FormatInt(now.Unix(), 10))
			}
		}
		res, err = a.Rematch(ctx)
		if errors.Is(err, store.ErrNotFound) {
			res, err = a.Run(ctx, ScanOptions{})
		}
	}
	if err != nil {
		return tr, err
	}
	a.notifyActNow(ctx, res, tr)
	a.notifyHeadsUp(ctx, res, tr)
	if a.PoliciesActive(ctx) {
		a.runPolicies(ctx, res, tr)
	}
	return tr, nil
}

func (a *App) metaTime(ctx context.Context, k string) time.Time {
	v, _ := a.Store.GetMeta(ctx, k)
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

func (a *App) notifyActNow(ctx context.Context, res *Result, tr *TickResult) {
	if !a.Cfg.Notify.Desktop {
		return
	}
	var fresh []model.Finding
	for _, f := range res.Findings {
		if f.Bucket != model.BucketActNow {
			continue
		}
		// matchAndReport already recorded the sighting this tick; only read here.
		notified, err := a.Store.NotifiedBucket(ctx, f.ID)
		if err != nil || notified == model.BucketActNow {
			continue
		}
		fresh = append(fresh, f)
	}
	if len(fresh) == 0 {
		return
	}
	title := "amipatched: 1 thing needs attention now"
	body := fresh[0].Title
	if len(fresh) > 1 {
		title = fmt.Sprintf("amipatched: %d things need attention now", len(fresh))
		body = fresh[0].Title + fmt.Sprintf(" (+%d more)", len(fresh)-1)
	}
	body += ". Run: amipatched"
	if err := notify.Desktop(ctx, title, body); err != nil {
		// Not shown (headless) or failed: don't mark as notified, so a later
		// tick with a display can still tell the user.
		if !errors.Is(err, notify.ErrNotShown) {
			tr.Errors = append(tr.Errors, "notify: "+err.Error())
		}
		return
	}
	for _, f := range fresh {
		_ = a.Store.MarkNotified(ctx, f.ID, model.BucketActNow)
		tr.Notified = append(tr.Notified, f.ID)
	}
}

func (a *App) notifyHeadsUp(ctx context.Context, res *Result, tr *TickResult) {
	if !a.Cfg.Notify.Desktop {
		return
	}
	// Select by ID, not by upstream publish time: an announcement is often
	// synced hours after it was posted, and must still be shown once.
	hs, err := a.Store.HeadsUpSince(ctx, a.Now().Add(-14*24*time.Hour))
	if err != nil || len(hs) == 0 {
		return
	}
	done := a.notifiedHeadsUps(ctx)
	installed := map[string]bool{}
	for _, it := range res.Inventory.Items {
		if it.Kind == model.KindRuntime {
			installed[it.Name] = true
		}
	}
	changed := false
	for _, h := range hs {
		if done[h.ID] || !installed[h.Product] {
			continue
		}
		err := notify.Desktop(ctx, "amipatched: security release coming for "+h.Product,
			"You have "+h.Product+" installed. A security release was announced; amipatched will tell you when it ships.")
		if err != nil {
			if !errors.Is(err, notify.ErrNotShown) {
				tr.Errors = append(tr.Errors, "notify: "+err.Error())
			}
			continue
		}
		done[h.ID] = true
		changed = true
		tr.Notified = append(tr.Notified, h.ID)
	}
	if changed {
		a.saveNotifiedHeadsUps(ctx, done)
	}
}

// notifiedHeadsUps returns the IDs of pre-announcements already shown.
func (a *App) notifiedHeadsUps(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	v, _ := a.Store.GetMeta(ctx, metaNotifiedHeads)
	for _, id := range strings.Split(v, "\n") {
		if id != "" {
			out[id] = true
		}
	}
	return out
}

func (a *App) saveNotifiedHeadsUps(ctx context.Context, ids map[string]bool) {
	list := make([]string, 0, len(ids))
	for id := range ids {
		list = append(list, id)
	}
	sort.Strings(list)
	if len(list) > 200 { // announcements older than 14 days are never selected again
		list = list[len(list)-200:]
	}
	_ = a.Store.SetMeta(ctx, metaNotifiedHeads, strings.Join(list, "\n"))
}

// runPolicies applies patch-level fixes allowed by human-approved policies.
func (a *App) runPolicies(ctx context.Context, res *Result, tr *TickResult) {
	allowed := map[string]bool{}
	for _, p := range a.Cfg.Policies {
		for _, e := range p.Ecosystems {
			allowed[strings.ToLower(e)] = true
		}
	}
	var targets []string
	for _, f := range res.Findings {
		if f.Kind != model.FindingVulnerable || !f.Plannable || f.Item == nil {
			continue
		}
		if f.Item.Kind != model.KindPackage || !allowed[strings.ToLower(f.Item.Ecosystem)] {
			continue
		}
		targets = append(targets, f.ID)
	}
	if len(targets) == 0 {
		return
	}
	p, err := a.Plan(ctx, targets)
	if err != nil || len(p.Steps) == 0 {
		return
	}
	var ids []string
	for _, s := range p.Steps {
		if s.Risk == model.RiskPatch && s.Blocked == "" && (s.Cooldown == nil || !s.Cooldown.Bypassed) {
			ids = append(ids, s.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	outs, err := a.applyWithPolicy(ctx, p, ids)
	if err != nil {
		tr.Errors = append(tr.Errors, "policy apply: "+err.Error())
		return
	}
	for _, o := range outs {
		if o.Change != nil {
			tr.AutoApplied = append(tr.AutoApplied, o.Change.ID)
		}
	}
}
