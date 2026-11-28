package advisory

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
)

// This file converts OSV records (https://ossf.github.io/osv-schema/) into
// model.Advisory. It is shared by the osv, govulndb, bitnami, python,
// runtime-osv and online code paths.
//
// Every field is untrusted: Summary and Details are stored raw and
// sanitized by the display layers; IDs are validated; unknown or drifted
// fields are ignored rather than failing the record.

// osvRecord is the subset of the OSV schema we use.
type osvRecord struct {
	ID               string          `json:"id"`
	Aliases          []string        `json:"aliases"`
	Upstream         []string        `json:"upstream"` // distro records: UBUNTU-CVE-x -> CVE-x
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Published        string          `json:"published"`
	Modified         string          `json:"modified"`
	Withdrawn        string          `json:"withdrawn"`
	Severity         []osvSeverity   `json:"severity"`
	Affected         []osvAffected   `json:"affected"`
	References       []osvReference  `json:"references"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`  // CVSS_V2, CVSS_V3, CVSS_V4, Ubuntu, ...
	Score string `json:"score"` // a CVSS vector, or a label for non-CVSS types
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string        `json:"type"`
		Events []model.Event `json:"events"` // introduced / fixed / last_affected / limit
	} `json:"ranges"`
	Versions          []string        `json:"versions"`
	EcosystemSpecific json.RawMessage `json:"ecosystem_specific"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// osvDatabaseSpecific holds the record-level extras GHSA puts in OSV.
type osvDatabaseSpecific struct {
	Severity string   `json:"severity"` // GHSA: LOW, MODERATE, HIGH, CRITICAL
	CWEIDs   []string `json:"cwe_ids"`
}

// goEcosystemSpecific is the Go vulndb extension listing affected symbols.
type goEcosystemSpecific struct {
	Imports []struct {
		Path    string   `json:"path"`
		Symbols []string `json:"symbols"`
	} `json:"imports"`
}

// errMalformed marks a record we skip and count (never fatal).
var errMalformed = errors.New("malformed record")

// parseOSV decodes one OSV JSON record into an advisory with the given Source.
func parseOSV(data []byte, source string) (*model.Advisory, error) {
	var rec osvRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("%w: %v", errMalformed, err)
	}
	return convertOSV(&rec, source)
}

// convertOSV maps a decoded OSV record to model.Advisory.
func convertOSV(rec *osvRecord, source string) (*model.Advisory, error) {
	if !validID.MatchString(rec.ID) {
		return nil, fmt.Errorf("%w: bad id %q", errMalformed, truncate(rec.ID, 40))
	}
	var dbs osvDatabaseSpecific
	lenientUnmarshal(rec.DatabaseSpecific, &dbs)

	a := &model.Advisory{
		ID:        rec.ID,
		Source:    source,
		Summary:   rec.Summary,
		Details:   rec.Details,
		Published: parseTime(rec.Published),
		Modified:  parseTime(rec.Modified),
		Withdrawn: timePtr(parseTime(rec.Withdrawn)),
		Malicious: strings.HasPrefix(rec.ID, "MAL-"),
		CWEs:      dedupe(dbs.CWEIDs),
	}
	// Aliases plus distro "upstream" IDs, so KEV/EPSS lookups by CVE work
	// for UBUNTU-CVE-*/DEBIAN-CVE-* records too.
	for _, al := range append(append([]string(nil), rec.Aliases...), rec.Upstream...) {
		if validID.MatchString(al) && al != rec.ID {
			a.Aliases = append(a.Aliases, al)
		}
	}
	a.Aliases = dedupe(a.Aliases)
	a.Severity = osvSeverities(rec, dbs.Severity)
	for _, r := range rec.References {
		if r.URL != "" {
			a.Refs = append(a.Refs, model.Reference{Type: r.Type, URL: r.URL})
		}
	}
	for _, af := range rec.Affected {
		if af.Package.Name == "" {
			continue // e.g. GIT-only affected entries without a package
		}
		a.Affected = append(a.Affected, convertAffected(af))
	}
	return a, nil
}

// convertAffected maps one OSV affected entry.
func convertAffected(af osvAffected) model.Affected {
	out := model.Affected{
		Ecosystem: af.Package.Ecosystem,
		Package:   af.Package.Name,
		Versions:  af.Versions,
	}
	for _, r := range af.Ranges {
		out.Ranges = append(out.Ranges, model.Range{Type: r.Type, Events: r.Events})
	}
	var goes goEcosystemSpecific
	lenientUnmarshal(af.EcosystemSpecific, &goes)
	for _, imp := range goes.Imports {
		if len(imp.Symbols) == 0 {
			out.Imports = append(out.Imports, imp.Path)
		}
		for _, sym := range imp.Symbols {
			out.Imports = append(out.Imports, imp.Path+"."+sym) // pkg.go.dev style: crypto/x509.Certificate.Verify
		}
	}
	return out
}

// osvSeverities converts OSV severity entries plus the GHSA label.
func osvSeverities(rec *osvRecord, dbLabel string) []model.Severity {
	var out []model.Severity
	source := ""
	if strings.HasPrefix(rec.ID, "GHSA-") {
		source = "GHSA"
	}
	for _, s := range rec.Severity {
		switch {
		case strings.HasPrefix(s.Type, "CVSS_"):
			sev := model.Severity{Type: s.Type, Vector: s.Score, Source: source}
			if score, ok := cvss3BaseScore(s.Score); ok {
				sev.Score, sev.Label = score, model.SeverityLabel(score)
			}
			out = append(out, sev)
		case s.Score != "":
			// Non-CVSS types (e.g. "Ubuntu") carry a label in "score".
			if l := normalizeLabel(s.Score); l != "" {
				out = append(out, model.Severity{Type: s.Type, Label: l})
			}
		}
	}
	if l := normalizeLabel(dbLabel); l != "" {
		typ := "DATABASE"
		if source == "GHSA" {
			typ = "GHSA"
		}
		out = append(out, model.Severity{Type: typ, Label: l, Source: source})
	}
	return out
}

// lenientUnmarshal decodes optional JSON extras. Schema drift in an
// optional block must not cost us the whole record, so errors are ignored.
func lenientUnmarshal(raw json.RawMessage, v any) {
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, v)
	}
}

// truncate shortens s for error messages.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// toRuntime rewrites an advisory's affected entries for one package
// ecosystem/name into runtime entries (e.g. crates.io "deno" -> runtime
// "deno"). Entries for other packages are dropped. It returns false when
// nothing is left.
func toRuntime(a *model.Advisory, match func(eco, pkg string) (runtime string, ok bool), scheme func(runtime string) string) bool {
	var kept []model.Affected
	for _, af := range a.Affected {
		rt, ok := match(af.Ecosystem, af.Package)
		if !ok {
			continue
		}
		af.Ecosystem, af.Package, af.Scheme = model.RuntimeEcosystem, rt, scheme(rt)
		kept = append(kept, af)
	}
	a.Affected = kept
	return len(kept) > 0
}

// schemeFor returns the version scheme the version package uses for a runtime.
func schemeFor(runtime string) string {
	switch runtime {
	case model.RuntimePython:
		return "pep440"
	case model.RuntimeJava:
		return "java"
	}
	return "semver"
}
