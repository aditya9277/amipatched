// Package curated holds hand-reviewed incident data compiled into the binary:
// compromised releases, indicators of compromise, and trust-store fix floors.
//
// Rule D-1: this data can only produce findings. It never contains commands,
// download URLs or anything the executor could act on. Changes need two
// maintainer reviews (CODEOWNERS) and a primary-source link per entry.
package curated

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/aditya9277/amipatched/internal/model"
)

//go:embed data/compromised.json
var compromisedJSON []byte

//go:embed data/trust.json
var trustJSON []byte

// Compromise is one known-compromised release set.
type Compromise struct {
	ID          string            `json:"id"`        // e.g. "AMP-2026-0001"
	Title       string            `json:"title"`     // plain-language incident name
	Date        string            `json:"date"`      // YYYY-MM-DD the malicious artifacts were live
	ItemKind    model.ItemKind    `json:"item_kind"` // package, container-image, brew-formula, binary
	Ecosystem   string            `json:"ecosystem,omitempty"`
	Package     string            `json:"package"`
	Versions    []string          `json:"versions,omitempty"`
	Ranges      []model.Range     `json:"ranges,omitempty"`
	SafeVersion string            `json:"safe_version"`
	Payload     string            `json:"payload"` // what the malware did, plain language
	IoCs        []IoC             `json:"iocs,omitempty"`
	Exposed     []string          `json:"exposed,omitempty"` // credential categories likely exposed
	Refs        []model.Reference `json:"refs"`
	Aliases     []string          `json:"aliases,omitempty"` // CVE/GHSA/MAL ids
}

// IoC is an on-disk indicator of compromise. Paths are matched, never executed.
type IoC struct {
	Kind string `json:"kind"` // "site-packages-file", "abs-path", "launch-agent", "systemd-unit"
	Path string `json:"path"` // file name or absolute path (with ~ for home)
	Note string `json:"note"`
	// RequiresPackage: only meaningful when this package is present in the same environment
	// (e.g. sitecustomize.py is often legitimate on its own).
	RequiresPackage string `json:"requires_package,omitempty"`
}

// TrustFloor is the minimum version of a component that ships a trust fix.
type TrustFloor struct {
	Code      string            `json:"code"`      // stable finding code
	Component string            `json:"component"` // "go-toolchain", "certifi", "node", "uv", ...
	Ecosystem string            `json:"ecosystem"` // for matching: "PyPI", "runtime", "Go-binary"
	Package   string            `json:"package"`
	Floors    map[string]string `json:"floors"` // release line -> first fixed version ("*" for any line)
	Incident  string            `json:"incident"`
	Title     string            `json:"title"`
	Detail    string            `json:"detail"`
	Refs      []model.Reference `json:"refs"`
}

// DistrustedCA is a CA certificate removed from or blocked by root programs.
type DistrustedCA struct {
	SHA256  string `json:"sha256"` // uppercase hex fingerprint of the DER certificate
	Subject string `json:"subject"`
	Reason  string `json:"reason"`
	Ref     string `json:"ref"`
}

// Trust is the trust dataset.
type Trust struct {
	Floors     []TrustFloor   `json:"floors"`
	Distrusted []DistrustedCA `json:"distrusted"`
	Updated    string         `json:"updated"`
}

// Data is the full curated dataset.
type Data struct {
	Compromised []Compromise
	Trust       Trust
}

var (
	once    sync.Once
	loaded  *Data
	loadErr error
)

// Load parses the embedded data (once).
func Load() (*Data, error) {
	once.Do(func() {
		d := &Data{}
		if err := json.Unmarshal(compromisedJSON, &d.Compromised); err != nil {
			loadErr = fmt.Errorf("curated compromised.json: %w", err)
			return
		}
		if err := json.Unmarshal(trustJSON, &d.Trust); err != nil {
			loadErr = fmt.Errorf("curated trust.json: %w", err)
			return
		}
		loaded = d
	})
	return loaded, loadErr
}

// MustLoad panics on malformed embedded data (caught by tests at build time).
func MustLoad() *Data {
	d, err := Load()
	if err != nil {
		panic(err)
	}
	return d
}

// AsAdvisories converts compromised package entries to Malicious advisories so
// the regular matcher handles them alongside OSV MAL- records.
func (d *Data) AsAdvisories() []model.Advisory {
	var out []model.Advisory
	for _, c := range d.Compromised {
		if c.ItemKind != model.KindPackage || c.Ecosystem == "" {
			continue
		}
		pub, _ := time.Parse("2006-01-02", c.Date)
		out = append(out, model.Advisory{
			ID: c.ID, Aliases: c.Aliases, Source: "amipatched-curated",
			Summary: c.Title, Details: c.Payload, Published: pub, Modified: pub,
			Affected: []model.Affected{{Ecosystem: c.Ecosystem, Package: c.Package, Versions: c.Versions, Ranges: c.Ranges}},
			Refs:     c.Refs, Malicious: true, Confidence: model.Confirmed,
		})
	}
	return out
}

// CompromiseByID returns a compromise entry.
func (d *Data) CompromiseByID(id string) *Compromise {
	for i := range d.Compromised {
		if d.Compromised[i].ID == id {
			return &d.Compromised[i]
		}
	}
	return nil
}
