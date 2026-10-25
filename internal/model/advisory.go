package model

import "time"

// Range types, following OSV.
const (
	RangeSemver    = "SEMVER"
	RangeEcosystem = "ECOSYSTEM"
	RangeGit       = "GIT"
)

// Event is one point in an affected range (exactly one field is set).
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Range is an ordered list of events.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Affected describes which versions of one package an advisory covers.
type Affected struct {
	Ecosystem string   `json:"ecosystem"` // OSV ecosystem or RuntimeEcosystem
	Package   string   `json:"package"`   // package name or canonical runtime name
	Ranges    []Range  `json:"ranges,omitempty"`
	Versions  []string `json:"versions,omitempty"` // explicit affected versions
	// Scheme overrides version ordering for RuntimeEcosystem entries:
	// "semver" (node, php, go, ruby, dotnet, deno, bun, rust), "pep440" (python), "java".
	Scheme string `json:"scheme,omitempty"`
	// Imports lists affected symbols (Go vulndb), used for reachability notes.
	Imports []string `json:"imports,omitempty"`
}

// Severity is one severity score.
type Severity struct {
	Type   string  `json:"type"`             // CVSS_V3, CVSS_V4, CNA, GHSA
	Vector string  `json:"vector,omitempty"` // CVSS vector if known
	Score  float64 `json:"score,omitempty"`  // base score if known
	Label  string  `json:"label,omitempty"`  // "critical", "high", ...
	Source string  `json:"source,omitempty"` // who assigned it: CNA, CISA-ADP, GHSA, NVD
}

// Reference is a link to a primary source.
type Reference struct {
	Type string `json:"type,omitempty"` // ADVISORY, FIX, WEB, REPORT, PACKAGE
	URL  string `json:"url"`
}

// Advisory is a normalized vulnerability, malicious-package, or runtime advisory.
// Summary and Details are UNTRUSTED text from upstream and must be sanitized before display.
type Advisory struct {
	ID        string      `json:"id"`
	Aliases   []string    `json:"aliases,omitempty"`
	Source    string      `json:"source"` // osv, govulndb, nodejs, php, python-psf, dotnet, rubysec, java, rustsec, bitnami, ...
	Summary   string      `json:"summary,omitempty"`
	Details   string      `json:"details,omitempty"`
	Published time.Time   `json:"published,omitempty"`
	Modified  time.Time   `json:"modified,omitempty"`
	Withdrawn *time.Time  `json:"withdrawn,omitempty"`
	Severity  []Severity  `json:"severity,omitempty"`
	Affected  []Affected  `json:"affected"`
	Refs      []Reference `json:"references,omitempty"`
	CWEs      []string    `json:"cwes,omitempty"`
	Malicious bool        `json:"malicious,omitempty"` // OSV MAL- records and curated compromise entries
	// Confidence of the source for this kind of match (Bitnami runtime data is Possible).
	Confidence Confidence `json:"confidence,omitempty"`
}

// CVEs returns the CVE identifiers among the ID and aliases.
func (a *Advisory) CVEs() []string {
	var out []string
	if len(a.ID) > 4 && a.ID[:4] == "CVE-" {
		out = append(out, a.ID)
	}
	for _, al := range a.Aliases {
		if len(al) > 4 && al[:4] == "CVE-" {
			out = append(out, al)
		}
	}
	return out
}

// KEVEntry is one CISA Known Exploited Vulnerabilities record.
type KEVEntry struct {
	CVE        string    `json:"cve"`
	DateAdded  time.Time `json:"date_added"`
	Ransomware bool      `json:"ransomware"`
	Name       string    `json:"name,omitempty"`
}

// EPSSScore is a FIRST EPSS score.
type EPSSScore struct {
	CVE        string  `json:"cve"`
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

// SSVC is CISA Vulnrichment decision-point data.
type SSVC struct {
	CVE             string `json:"cve"`
	Exploitation    string `json:"exploitation"`     // none, poc, active
	Automatable     string `json:"automatable"`      // yes, no
	TechnicalImpact string `json:"technical_impact"` // partial, total
}

// EOLCycle is one release line of a product.
type EOLCycle struct {
	Product     string     `json:"product"` // canonical runtime name or endoflife.date product
	Cycle       string     `json:"cycle"`   // "20", "8.3", "3.12"
	ReleaseDate *time.Time `json:"release_date,omitempty"`
	EOL         *time.Time `json:"eol,omitempty"`         // end of security support
	ActiveEnd   *time.Time `json:"active_end,omitempty"`  // end of active/bugfix support
	IsEOL       bool       `json:"is_eol"`                // as of fetch time
	LTS         bool       `json:"lts,omitempty"`         // long-term support line
	Latest      string     `json:"latest,omitempty"`      // latest version in this line
	LatestDate  *time.Time `json:"latest_date,omitempty"` // release date of Latest
	LatestIsSec bool       `json:"latest_is_security,omitempty"`
	Source      string     `json:"source"`
	Link        string     `json:"link,omitempty"`
}

// HeadsUp is a pre-announcement of an upcoming security release.
type HeadsUp struct {
	ID        string    `json:"id"`
	Product   string    `json:"product"` // canonical runtime name
	Title     string    `json:"title"`   // UNTRUSTED upstream title
	URL       string    `json:"url"`
	Published time.Time `json:"published"`
	Source    string    `json:"source"`
}

// SourceStatus records the freshness of one advisory source.
type SourceStatus struct {
	Name        string        `json:"name"`
	LastSuccess time.Time     `json:"last_success,omitempty"`
	LastAttempt time.Time     `json:"last_attempt,omitempty"`
	LastError   string        `json:"last_error,omitempty"`
	MaxAge      time.Duration `json:"max_age_ns"`
	Stale       bool          `json:"stale"`
	Records     int           `json:"records"`
}
