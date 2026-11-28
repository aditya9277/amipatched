package brew

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/safeexec"
	"github.com/aditya9277/amipatched/internal/textsafe"
)

// brewBinaries are the only places we look for brew: fixed install paths,
// never $PATH, so a planted "brew" earlier on PATH is never run.
var brewBinaries = []string{
	"/opt/homebrew/bin/brew",
	"/usr/local/bin/brew",
	"/home/linuxbrew/.linuxbrew/bin/brew",
}

// Limits on the delegate's output. brew is trusted to run, but its output
// carries upstream advisory text, so we treat it as untrusted data.
const (
	brewTimeout    = 90 * time.Second
	brewMaxOutput  = 16 << 20
	maxFindings    = 5000
	maxVulnsPerPkg = 500
	maxIDLen       = 100
	maxSummaryLen  = 300
)

// runBrew executes brew. Tests replace it so nothing is ever executed there.
var runBrew = func(ctx context.Context, argv []string) (stdout, stderr []byte, exitCode int, err error) {
	res, err := safeexec.Run(ctx, argv, safeexec.Options{
		Dir:     os.TempDir(),
		Env:     []string{"HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ENV_HINTS=1"},
		Timeout: brewTimeout,
		MaxOut:  brewMaxOutput,
	})
	if res == nil {
		return nil, nil, -1, err
	}
	return res.Stdout, res.Stderr, res.ExitCode, err
}

// vulnsOutput is the JSON written by `brew vulns --json`, defined in
// Library/Homebrew/vulns/output.rb (Output.json and vuln_json) in
// https://github.com/Homebrew/brew. The types of the coverage fields aren't
// documented, so they are decoded as raw JSON and only counted. Fields we
// don't use (checked, outdated_without_sbom, tag, repo_url) are left out.
type vulnsOutput struct {
	Findings          []vulnsFinding  `json:"findings"`
	SkippedFormulae   json.RawMessage `json:"skipped_formulae"`
	Complete          *bool           `json:"complete"`
	UnscannedFormulae json.RawMessage `json:"unscanned_formulae"`
}

// vulnsFinding is one formula's result. brew also lists "patched"
// vulnerabilities that a formula patch already fixes; those are not
// decoded, so they can never become findings.
type vulnsFinding struct {
	Formula         string      `json:"formula"`
	Version         string      `json:"version"`
	Vulnerabilities []vulnEntry `json:"vulnerabilities"`
}

type vulnEntry struct {
	ID            string   `json:"id"`
	Severity      string   `json:"severity"`
	Summary       string   `json:"summary"`
	Aliases       []string `json:"aliases"`
	FixedVersions []string `json:"fixed_versions"`
}

func vulns(ctx context.Context, env invenv.Env, items []model.Item) ([]model.DelegatedAdvisory, []string) {
	brew := findBrew(env)
	if brew == "" {
		return nil, nil
	}
	stdout, stderr, exitCode, err := runBrew(ctx, []string{brew, "vulns", "--json"})
	if isUnknownCommand(stderr) {
		return nil, []string{"brew vulns is not available in this Homebrew version; update Homebrew to get Homebrew's own vulnerability check"}
	}
	if err != nil {
		return nil, []string{fmt.Sprintf("brew vulns did not finish (%s); Homebrew formulae were not checked for vulnerabilities", textsafe.Clean(err.Error(), 200))}
	}
	// brew exits non-zero when it finds open vulnerabilities, so a non-zero
	// exit with JSON on stdout is a normal result, not a failure.
	if len(bytes.TrimSpace(stdout)) == 0 {
		return nil, []string{fmt.Sprintf("brew vulns produced no output (exit %d); Homebrew formulae were not checked for vulnerabilities", exitCode)}
	}
	var out vulnsOutput
	if err := json.Unmarshal(stdout, &out); err != nil {
		return nil, []string{"brew vulns output could not be read; vulnerability status of Homebrew formulae is unknown"}
	}
	return mapFindings(out, items)
}

// findBrew returns the first brew at a fixed install path, or "".
func findBrew(env invenv.Env) string {
	for _, p := range brewBinaries {
		if path := env.Sys(p); isRegularFile(path) {
			return path
		}
	}
	return ""
}

// isUnknownCommand detects an older Homebrew without the vulns subcommand
// ("Error: Unknown command: brew vulns").
func isUnknownCommand(stderr []byte) bool {
	return bytes.Contains(bytes.ToLower(stderr), []byte("unknown command"))
}

// mapFindings turns brew's findings into advisories attached to our items.
func mapFindings(out vulnsOutput, items []model.Item) ([]model.DelegatedAdvisory, []string) {
	var advisories []model.DelegatedAdvisory
	var warnings []string
	byName := formulaeByName(items)
	findings := out.Findings
	if len(findings) > maxFindings {
		warnings = append(warnings, fmt.Sprintf("brew vulns reported more than %d formulae; only the first %d were read", maxFindings, maxFindings))
		findings = findings[:maxFindings]
	}
	for _, f := range findings {
		if len(f.Vulnerabilities) == 0 {
			continue
		}
		name := textsafe.Clean(f.Formula, 100)
		item := matchItem(byName, name, f.Version)
		if item == nil {
			warnings = append(warnings, fmt.Sprintf("brew vulns reported %q but it was not found in the Cellar scan", name))
			continue
		}
		vulnList := f.Vulnerabilities
		if len(vulnList) > maxVulnsPerPkg {
			vulnList = vulnList[:maxVulnsPerPkg]
		}
		for _, v := range vulnList {
			if adv, ok := toAdvisory(v, item); ok {
				advisories = append(advisories, model.DelegatedAdvisory{ItemID: item.ID, Tool: "brew vulns", Advisory: adv})
			}
		}
	}
	if out.Complete != nil && !*out.Complete {
		warnings = append(warnings, fmt.Sprintf("brew vulns could not check every formula: %d skipped", countJSON(out.SkippedFormulae)+countJSON(out.UnscannedFormulae)))
	}
	return advisories, warnings
}

// formulaeByName indexes brew-formula items by formula name.
func formulaeByName(items []model.Item) map[string][]*model.Item {
	idx := map[string][]*model.Item{}
	for i := range items {
		if items[i].Kind == model.KindBrewFormula {
			idx[items[i].Name] = append(idx[items[i].Name], &items[i])
		}
	}
	return idx
}

// matchItem finds the installed formula a finding is about. brew may report
// a full name ("homebrew/core/foo"), so the last path segment is tried too.
func matchItem(byName map[string][]*model.Item, formula, version string) *model.Item {
	candidates := byName[formula]
	if len(candidates) == 0 {
		if i := strings.LastIndex(formula, "/"); i >= 0 {
			candidates = byName[formula[i+1:]]
		}
	}
	for _, it := range candidates {
		if it.Version == version || it.Meta["pkg_version"] == version {
			return it
		}
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	return nil
}

var (
	advisoryIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$`)
	versionPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~:-]{0,63}$`)
)

// toAdvisory converts one brew vulnerability. Every string is cleaned and
// capped: it is upstream advisory text passed through brew.
func toAdvisory(v vulnEntry, item *model.Item) (model.Advisory, bool) {
	id := textsafe.Clean(v.ID, maxIDLen)
	if id == "" {
		return model.Advisory{}, false
	}
	adv := model.Advisory{
		ID:         id,
		Source:     "brew-vulns",
		Summary:    textsafe.Clean(v.Summary, maxSummaryLen),
		Confidence: model.Confirmed,
		Affected: []model.Affected{{
			Ecosystem: Ecosystem,
			Package:   item.Name,
			Versions:  []string{item.Version},
			Ranges:    fixedRanges(v.FixedVersions),
		}},
	}
	for _, a := range v.Aliases {
		if c := textsafe.Clean(a, maxIDLen); c != "" {
			adv.Aliases = append(adv.Aliases, c)
		}
	}
	if label := strings.ToLower(textsafe.Clean(v.Severity, 20)); label != "" {
		adv.Severity = []model.Severity{{Type: "brew", Label: label, Source: "brew vulns"}}
	}
	if advisoryIDPattern.MatchString(id) {
		adv.Refs = []model.Reference{{Type: "ADVISORY", URL: "https://osv.dev/vulnerability/" + id}}
	}
	return adv, true
}

// fixedRanges makes one range per fixed value. brew passes OSV's GIT ranges
// through, so a "fixed version" can be the upstream commit that fixed the bug
// (79ddfb46...): that becomes a GIT range, never a version to update to.
// Values that look like neither are dropped rather than passed to the matcher.
func fixedRanges(fixed []string) []model.Range {
	var out []model.Range
	for _, fv := range fixed {
		fv = strings.TrimSpace(fv)
		typ := model.RangeEcosystem
		switch {
		case isCommitHash(fv):
			typ = model.RangeGit
		case !versionPattern.MatchString(fv):
			continue
		}
		out = append(out, model.Range{
			Type:   typ,
			Events: []model.Event{{Introduced: "0"}, {Fixed: fv}},
		})
	}
	return out
}

var commitPattern = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// isCommitHash reports a git commit ID: hex with at least one letter, so
// all-digit versions such as 20260101 stay versions.
func isCommitHash(s string) bool {
	return commitPattern.MatchString(s) && strings.ContainsAny(s, "abcdef")
}

// countJSON counts entries in a JSON array or object, or returns a JSON
// number's value; anything else counts as zero.
func countJSON(raw json.RawMessage) int {
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		return len(list)
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) == nil {
		return len(obj)
	}
	var n int
	if json.Unmarshal(raw, &n) == nil && n > 0 {
		return n
	}
	return 0
}
