package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/textsafe"
)

// build assembles the report. Findings arrive already prioritized and sorted.
func build(in BuildInput) *model.Report {
	r := &model.Report{
		Schema:      model.ReportSchema,
		GeneratedAt: in.Now.UTC(),
		Counts:      map[model.Bucket]int{model.BucketActNow: 0, model.BucketThisWeek: 0, model.BucketWhenConv: 0, model.BucketFYI: 0},
		Findings:    append([]model.Finding{}, in.Findings...),
		Freshness:   append([]model.SourceStatus{}, in.Freshness...),
		Consent:     in.ConsentMode,
		MatchMode:   in.MatchMode,
	}
	if r.Consent == "" {
		r.Consent = "human"
	}
	for _, f := range r.Findings {
		r.Counts[f.Bucket]++
	}
	// Data problems go first: a report on stale data must say so before
	// anything else (G7, "never an all-clear on stale data").
	r.Warnings = freshnessWarnings(in.Freshness, r.GeneratedAt)
	if in.Inv != nil {
		r.InventoryID = in.Inv.ID
		r.Host = in.Inv.Host
		for _, e := range in.Inv.Excluded {
			r.Excluded = append(r.Excluded, textsafe.Clean(e, 300))
		}
		r.Stats = stats(in.Inv)
		for _, w := range in.Inv.Warnings {
			r.Warnings = append(r.Warnings, textsafe.Clean(w, 300))
		}
	}
	if in.Previous != nil {
		r.Diff = diff(in.Previous, r.Findings)
	}
	return r
}

// dataWarningPrefix starts every freshness warning; renderers use it to show
// those warnings at the top.
const dataWarningPrefix = "Advisory data"

// freshnessWarnings reports stale, never-synced and failing sources.
func freshnessWarnings(sources []model.SourceStatus, now time.Time) []string {
	var stale, never, failed []string
	oldest := time.Duration(0)
	for _, s := range sources {
		name := textsafe.Clean(s.Name, 40)
		switch {
		case s.LastSuccess.IsZero():
			never = append(never, name)
		case s.Stale:
			stale = append(stale, name)
			if age := now.Sub(s.LastSuccess); age > oldest {
				oldest = age
			}
		}
		if s.LastError != "" {
			failed = append(failed, name)
		}
	}
	var out []string
	if len(stale) > 0 {
		out = append(out, fmt.Sprintf("%s is %s old (%s): results may miss new issues. Run `amipatched sync`.",
			dataWarningPrefix, ageWords(oldest), strings.Join(stale, ", ")))
	}
	if len(never) > 0 {
		out = append(out, fmt.Sprintf("%s from %s has never been downloaded: issues it covers are missing.", dataWarningPrefix, strings.Join(never, ", ")))
	}
	if len(failed) > 0 {
		out = append(out, fmt.Sprintf("%s: the last sync of %s failed (see `amipatched doctor`).", dataWarningPrefix, strings.Join(failed, ", ")))
	}
	return out
}

// ageWords writes a duration the way people say it: "9 days", "5 hours".
func ageWords(d time.Duration) string {
	switch days := int(d.Hours() / 24); {
	case days == 1:
		return "1 day"
	case days > 1:
		return fmt.Sprintf("%d days", days)
	}
	if h := int(d.Hours()); h > 1 {
		return fmt.Sprintf("%d hours", h)
	}
	return "1 hour"
}

// stats counts what was scanned.
func stats(inv *model.Inventory) model.ReportStats {
	s := model.ReportStats{Items: len(inv.Items), Projects: len(inv.Projects)}
	for _, it := range inv.Items {
		switch it.Kind {
		case model.KindRuntime:
			s.Runtimes++
		case model.KindPackage, model.KindGlobalPackage:
			s.Packages++
		}
	}
	return s
}

// diff compares finding IDs with the previous report.
func diff(prev *model.Report, findings []model.Finding) *model.ReportDiff {
	d := &model.ReportDiff{PreviousAt: prev.GeneratedAt, New: []string{}, Resolved: []string{}}
	now := map[string]bool{}
	for _, f := range findings {
		now[f.ID] = true
	}
	before := map[string]bool{}
	for _, f := range prev.Findings {
		before[f.ID] = true
		if !now[f.ID] {
			d.Resolved = append(d.Resolved, f.ID)
			if d.ResolvedTitles == nil {
				d.ResolvedTitles = map[string]string{}
			}
			d.ResolvedTitles[f.ID] = textsafe.Clean(f.Title, 200)
		}
	}
	for _, f := range findings {
		if !before[f.ID] {
			d.New = append(d.New, f.ID)
		}
	}
	sort.Strings(d.New)
	sort.Strings(d.Resolved)
	return d
}
