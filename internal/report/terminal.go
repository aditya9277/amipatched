package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
)

// Terminal layout limits: the default view should fit on one screen.
const (
	screenLines = 25
	maxShown    = 6
	labelColumn = 17 // len("WHEN CONVENIENT") + 2
)

// terminal writes the short summary (SPEC §3.6): a headline, the most urgent
// findings with one fix line each, and a footer with what was left out.
func terminal(w io.Writer, r *model.Report, opt Options) error {
	d := newRedactor(opt, r.Findings).report(r)
	var out []string
	out = append(out, style(opt, ansiBold, headline(d)))
	for _, warn := range d.Warnings {
		if isDataWarning(warn) {
			out = append(out, style(opt, ansiYellow, "! "+clean(warn)))
		}
	}
	if opt.All {
		out = append(out, allFindings(d, opt)...)
		out = append(out, footer(d, opt, 0)...)
	} else {
		budget := screenLines - len(out) - len(footer(d, opt, 1))
		body, hidden := topFindings(d, opt, budget)
		out = append(out, body...)
		out = append(out, footer(d, opt, hidden)...)
	}
	_, err := io.WriteString(w, strings.Join(out, "\n")+"\n")
	return err
}

// headline is the first line. It never claims "all clear" when advisory
// data is stale, missing or failed to sync (G7).
func headline(r *model.Report) string {
	n := len(attention(r))
	synced := "advisory data never synced"
	if t := oldestSync(r.Freshness); !t.IsZero() {
		synced = "data synced " + ago(r.GeneratedAt, t)
	}
	switch {
	case n == 1:
		return fmt.Sprintf("1 thing needs attention (%s)", synced)
	case n > 1:
		return fmt.Sprintf("%d things need attention (%s)", n, synced)
	case dataTrustworthy(r):
		return fmt.Sprintf("Nothing needs attention right now ✓ (%s)", synced)
	}
	return fmt.Sprintf("No problems found, but this is not an all-clear: advisory data is stale or incomplete (%s).", synced)
}

// topFindings renders up to maxShown findings outside FYI within a line
// budget, and returns how many it left out. "Act now" findings are always shown.
func topFindings(r *model.Report, opt Options, budget int) ([]string, int) {
	var out []string
	shown := 0
	todo := attention(r)
	for _, f := range todo {
		block := findingBlock(&f, opt)
		over := len(out)+len(block)+1 > budget
		if shown >= maxShown || (over && shown > 0 && f.Bucket != model.BucketActNow) {
			break
		}
		out = append(out, "")
		out = append(out, block...)
		shown++
	}
	return out, len(todo) - shown
}

// allFindings renders every finding, grouped by bucket.
func allFindings(r *model.Report, opt Options) []string {
	var out []string
	for _, b := range allBuckets {
		var group []model.Finding
		for _, f := range r.Findings {
			if f.Bucket == b {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		out = append(out, "", style(opt, ansiBold, fmt.Sprintf("── %s (%d) ──", bucketTitle(b), len(group))))
		for _, f := range group {
			out = append(out, "")
			out = append(out, findingBlock(&f, opt)...)
		}
	}
	return out
}

// findingBlock renders one finding: label + title, who uses it, the fix,
// and the next command.
func findingBlock(f *model.Finding, opt Options) []string {
	wd := width(opt) - labelColumn
	indent := strings.Repeat(" ", labelColumn)
	label := bucketLabel(f.Bucket)
	var out []string
	for i, line := range wrap(clean(f.Title), wd) {
		if i == 0 {
			pad := strings.Repeat(" ", labelColumn-len(label))
			out = append(out, style(opt, bucketStyle(f.Bucket), label)+pad+line)
			continue
		}
		out = append(out, indent+line)
	}
	add := func(prefix, text string) {
		if text == "" {
			return
		}
		for _, line := range wrap(prefix+text, wd) {
			out = append(out, indent+line)
		}
	}
	add("Used by: ", usedByLine(f))
	add("Fix: ", fixLine(f))
	out = append(out, indent+"→ "+nextCommand(f))
	return out
}

// usedByLine adds runtime context to the project list.
func usedByLine(f *model.Finding) string {
	s := usedBy(f)
	if f.Item != nil && f.Item.Kind == model.KindRuntime && f.Item.OnPath {
		onPath := fmt.Sprintf("Default %s on your PATH.", clean(f.Item.Name))
		if s == "" {
			return onPath
		}
		return s + ". " + onPath
	}
	return s
}

// footer lists what was left out, other warnings, and changes since last
// time, in as few lines as possible.
func footer(r *model.Report, opt Options, hidden int) []string {
	var more []string
	if hidden > 0 {
		more = append(more, fmt.Sprintf("+ %d more that need attention", hidden))
	}
	if n := r.Counts[model.BucketFYI]; n > 0 && !opt.All {
		more = append(more, fmt.Sprintf("+ %d lower-priority", n))
	}
	out := []string{""}
	if len(more) > 0 {
		out = append(out, style(opt, ansiDim, strings.Join(more, ", ")+" (amipatched report --all)"))
	}
	for _, w := range r.Warnings {
		if !isDataWarning(w) {
			out = append(out, style(opt, ansiYellow, "! "+clean(w)))
		}
	}
	if line := excludedLine(r, opt.Home); line != "" {
		out = append(out, style(opt, ansiDim, line))
	}
	if line := diffLine(r.Diff); line != "" {
		out = append(out, line)
	}
	if len(out) == 1 {
		return nil
	}
	return out
}

// diffLine summarizes changes since the previous scan.
func diffLine(d *model.ReportDiff) string {
	if d == nil || (len(d.New) == 0 && len(d.Resolved) == 0) {
		return ""
	}
	return fmt.Sprintf("%d new since last scan, %d resolved", len(d.New), len(d.Resolved))
}
