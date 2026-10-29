package model

import (
	pathpkg "path"
	"path/filepath"
	"strings"
	"time"
)

// FindingKind is the shape of a problem, which decides the shape of its fix.
type FindingKind string

const (
	FindingVulnerable  FindingKind = "vulnerable"       // fix available: update within line
	FindingNoFix       FindingKind = "vulnerable-nofix" // no patched version yet
	FindingEOL         FindingKind = "eol"              // release line no longer gets security fixes
	FindingCompromised FindingKind = "compromised"      // malicious/compromised artifact: incident response
	FindingTrust       FindingKind = "trust"            // certificate trust problem
	FindingPosture     FindingKind = "posture"          // risky configuration
	FindingHeadsUp     FindingKind = "heads-up"         // pre-announced security release
)

// Exploitation, Exposure and Impact are the decision-tree inputs.
type Exploitation string
type Exposure string
type Impact string

const (
	ExploitActive Exploitation = "active"
	ExploitPoC    Exploitation = "poc"
	ExploitNone   Exploitation = "none"

	ExposureInternet Exposure = "internet-facing"
	ExposureInUse    Exposure = "in-use"
	ExposureDormant  Exposure = "dormant"

	ImpactHigh   Impact = "high"
	ImpactMedium Impact = "medium"
	ImpactLow    Impact = "low"
)

// Bucket is the user-facing priority.
type Bucket string

const (
	BucketActNow   Bucket = "act-now"
	BucketThisWeek Bucket = "this-week"
	BucketWhenConv Bucket = "when-convenient"
	BucketFYI      Bucket = "fyi"
)

// BucketRank orders buckets, lower is more urgent.
func BucketRank(b Bucket) int {
	switch b {
	case BucketActNow:
		return 0
	case BucketThisWeek:
		return 1
	case BucketWhenConv:
		return 2
	default:
		return 3
	}
}

// ExploitationRank orders exploitation levels, higher is worse.
func ExploitationRank(e Exploitation) int {
	switch e {
	case ExploitActive:
		return 2
	case ExploitPoC:
		return 1
	}
	return 0
}

// ImpactRank orders impact levels, higher is worse.
func ImpactRank(i Impact) int {
	switch i {
	case ImpactHigh:
		return 2
	case ImpactMedium:
		return 1
	}
	return 0
}

// SeverityLabel turns a CVSS base score into the usual label (CVSS v3/v4
// qualitative ratings). It returns "" for a missing score.
func SeverityLabel(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return ""
}

// AdvisoryRef is a compact reference from a finding to an advisory.
type AdvisoryRef struct {
	ID        string    `json:"id"`
	Aliases   []string  `json:"aliases,omitempty"`
	Source    string    `json:"source"`
	URL       string    `json:"url,omitempty"`
	Summary   string    `json:"untrusted_summary,omitempty"` // UNTRUSTED upstream text, sanitized
	Severity  string    `json:"severity,omitempty"`          // critical/high/medium/low
	Score     float64   `json:"score,omitempty"`
	Published time.Time `json:"published,omitempty"`
	Fixed     []string  `json:"fixed,omitempty"`
	KEV       bool      `json:"kev,omitempty"`
	EPSS      float64   `json:"epss,omitempty"`
}

// ProjectRef names a project affected by a finding.
type ProjectRef struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Path     string     `json:"path"`
	Deployed bool       `json:"deployed"`
	Deploy   []Evidence `json:"deploy_evidence,omitempty"`
	Active   bool       `json:"active"` // touched in the last 90 days
}

// DeployHint names the file that made a project look deployed, relative to the
// project ("fly.toml", ".do/app.yaml"); a file outside the project is shown by
// its base name only. This is the one shared implementation for all reports.
func (p ProjectRef) DeployHint() string {
	if len(p.Deploy) == 0 {
		return "deploy config"
	}
	e := p.Deploy[0]
	if e.Path == "" {
		return e.Note
	}
	path := filepath.ToSlash(e.Path)
	if root := strings.TrimRight(filepath.ToSlash(p.Path), "/"); root != "" && strings.HasPrefix(path, root+"/") {
		return strings.TrimPrefix(path, root+"/")
	}
	return pathpkg.Base(path)
}

// SourceRef credits a data source used for a claim.
type SourceRef struct {
	Name      string    `json:"name"`
	URL       string    `json:"url,omitempty"`
	FetchedAt time.Time `json:"fetched_at,omitempty"`
}

// Finding is one problem, already explained in plain language.
type Finding struct {
	ID           string        `json:"id"`
	Kind         FindingKind   `json:"kind"`
	Title        string        `json:"title"`       // one plain-language line, written by us
	Explanation  string        `json:"explanation"` // a short paragraph, written by us
	Advice       []string      `json:"advice,omitempty"`
	Item         *Item         `json:"item,omitempty"` // primary affected item
	OtherItems   []string      `json:"other_items,omitempty"`
	Advisories   []AdvisoryRef `json:"advisories,omitempty"`
	FixedVersion string        `json:"fixed_version,omitempty"`
	FixAvailable bool          `json:"fix_available"`
	Confidence   Confidence    `json:"confidence"`
	Exploitation Exploitation  `json:"exploitation"`
	Exposure     Exposure      `json:"exposure"`
	Impact       Impact        `json:"impact"`
	KEV          bool          `json:"kev"`
	EPSS         float64       `json:"epss,omitempty"`
	Reachability string        `json:"reachability,omitempty"` // "reachable", "not-called", ""
	Bucket       Bucket        `json:"bucket"`
	BucketReason string        `json:"bucket_reason"`
	Projects     []ProjectRef  `json:"projects,omitempty"`
	Evidence     []Evidence    `json:"evidence,omitempty"`
	Sources      []SourceRef   `json:"sources,omitempty"`
	Plannable    bool          `json:"plannable"`      // amipatched can propose an automated fix
	Code         string        `json:"code,omitempty"` // for posture/trust/compromised: observation or playbook code
	FirstSeen    time.Time     `json:"first_seen,omitempty"`
	Suspicious   bool          `json:"suspicious_instructions,omitempty"` // upstream text looks like a prompt injection
}

// NewFindingID builds the stable ID for a finding.
func NewFindingID(kind FindingKind, itemID, key string) string {
	return StableID("f_", string(kind), itemID, key)
}

// Report is the full output of scan + match + prioritize.
type Report struct {
	Schema      string         `json:"schema"`
	GeneratedAt time.Time      `json:"generated_at"`
	InventoryID string         `json:"inventory_id"`
	Host        HostInfo       `json:"host"`
	Counts      map[Bucket]int `json:"counts"`
	Findings    []Finding      `json:"findings"`
	Freshness   []SourceStatus `json:"freshness"`
	Warnings    []string       `json:"warnings,omitempty"`
	Excluded    []string       `json:"excluded,omitempty"` // directories skipped at the user's request
	Diff        *ReportDiff    `json:"diff,omitempty"`
	Consent     string         `json:"consent_mode"` // "human" or "agent"
	MatchMode   string         `json:"match_mode"`   // MatchOnline, MatchLocal or MatchOffline
	Stats       ReportStats    `json:"stats"`
}

// ReportStats summarizes what was scanned.
type ReportStats struct {
	Items    int `json:"items"`
	Projects int `json:"projects"`
	Runtimes int `json:"runtimes"`
	Packages int `json:"packages"`
}

// ReportDiff is the change since the previous report.
type ReportDiff struct {
	PreviousAt     time.Time         `json:"previous_at"`
	New            []string          `json:"new"`      // finding IDs
	Resolved       []string          `json:"resolved"` // finding IDs (titles kept in ResolvedTitles)
	ResolvedTitles map[string]string `json:"resolved_titles,omitempty"`
}
