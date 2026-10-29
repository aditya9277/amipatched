// Package report renders findings for humans (terminal, Markdown) and for
// machines and agents (JSON, schema amipatched.report/v1).
//
// All upstream text is sanitized (textsafe) before rendering; $HOME is always
// shown as ~; Share mode additionally hashes project names and strips user and
// host names so reports can be pasted publicly.
package report

import (
	"io"
	"time"

	"github.com/amipatched/amipatched/internal/model"
)

// Options control rendering.
type Options struct {
	All   bool   // include the FYI bucket and every finding
	Share bool   // redact project names, usernames, hostnames
	Home  string // for ~ redaction
	Color bool   // ANSI colors in terminal output
	Width int    // terminal width (0 = 100)
}

// BuildInput is everything needed to assemble a report.
type BuildInput struct {
	Inv         *model.Inventory
	Findings    []model.Finding
	Freshness   []model.SourceStatus
	Previous    *model.Report // for the diff; may be nil
	ConsentMode string
	MatchMode   string // model.MatchOnline, MatchLocal or MatchOffline
	Now         time.Time
}

// Build assembles a report from prioritized findings.
func Build(in BuildInput) *model.Report { return build(in) }

// Terminal writes the short, one-screen summary.
func Terminal(w io.Writer, r *model.Report, opt Options) error { return terminal(w, r, opt) }

// Markdown writes the full report.
func Markdown(w io.Writer, r *model.Report, opt Options) error { return markdown(w, r, opt) }

// JSON writes the machine-readable report.
func JSON(w io.Writer, r *model.Report, opt Options) error { return writeJSON(w, r, opt) }

// Explain writes the long explanation of one finding.
func Explain(w io.Writer, f *model.Finding, opt Options) error { return explain(w, f, opt) }

// PlanText writes a plan in plain language with exact commands (used by the
// CLI, the TTY approval flow, and as the source of dialog text).
func PlanText(w io.Writer, p *model.Plan, opt Options) error { return planText(w, p, opt) }

// ChangeText writes the result of an apply or undo.
func ChangeText(w io.Writer, c *model.Change, opt Options) error { return changeText(w, c, opt) }
