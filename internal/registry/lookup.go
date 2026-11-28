package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/mod/module"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/version"
)

// Registry base URLs. They are variables only so tests can point them at an
// httptest server; production code never changes them, and the fetcher's
// host allowlist would refuse anything else anyway.
var (
	npmBase       = "https://registry.npmjs.org"
	pypiBase      = "https://pypi.org"
	packagistBase = "https://repo.packagist.org"
	cratesBase    = "https://crates.io"
	rubygemsBase  = "https://rubygems.org"
	goProxyBase   = "https://proxy.golang.org"
	nugetBase     = "https://api.nuget.org"
)

// ErrUnsupported is returned for ecosystems without a registry lookup.
var ErrUnsupported = errors.New("no registry lookup for this ecosystem")

// release is one published version as seen in a registry listing.
type release struct {
	Version     string
	PublishedAt *time.Time
	Attested    bool
	Yanked      bool
	Deprecated  bool
}

func (c *Client) version(ctx context.Context, ecosystem, name, ver string) (*VersionInfo, error) {
	if c == nil || c.F == nil {
		return nil, errors.New("registry client has no fetcher")
	}
	if !validName(ecosystem, name) || !validVersion(ver) {
		return nil, fmt.Errorf("refusing to look up invalid name or version %q@%q", name, ver)
	}
	switch ecosystem {
	case "npm":
		return c.npmVersion(ctx, name, ver)
	case "PyPI":
		return c.pypiVersion(ctx, name, ver)
	case "Go":
		return c.goVersion(ctx, name, ver)
	case "crates.io":
		return c.cratesVersion(ctx, name, ver)
	case "RubyGems":
		return c.rubygemsVersion(ctx, name, ver)
	}
	// Registries where one listing has everything we need.
	rels, known, err := c.listing(ctx, ecosystem, name)
	if err != nil {
		return nil, err
	}
	info := &VersionInfo{AttestationKnown: known}
	want := ver
	if ecosystem == "Packagist" {
		want = strings.TrimPrefix(ver, "v") // the listing strips composer's "v1.2.3" tag prefix too
	}
	for _, r := range rels {
		if strings.EqualFold(r.Version, want) { // NuGet versions are case-insensitive
			info.Exists, info.PublishedAt, info.HasAttestation = true, r.PublishedAt, r.Attested
			info.Yanked, info.Deprecated = r.Yanked, r.Deprecated
		}
	}
	return info, nil
}

func (c *Client) usable(ctx context.Context, ecosystem, name, min string) (string, bool, error) {
	if c == nil || c.F == nil {
		return min, true, errors.New("registry client has no fetcher")
	}
	if !validName(ecosystem, name) || !validVersion(min) {
		return min, true, fmt.Errorf("refusing to look up invalid name or version %q@%q", name, min)
	}
	rels, _, err := c.listing(ctx, ecosystem, name)
	if errors.Is(err, ErrUnsupported) {
		return min, true, nil
	}
	if err != nil || len(rels) == 0 {
		return min, true, err
	}
	return pickUsable(ecosystem, rels, min)
}

// pickUsable is usable's choice over a listing.
func pickUsable(eco string, rels []release, min string) (string, bool, error) {
	want := min
	if eco == "Packagist" {
		want = strings.TrimPrefix(min, "v")
	}
	pre := isPrerelease(eco, want)
	var best *release
	for i := range rels {
		r := &rels[i]
		if r.Yanked || r.Deprecated || (!pre && isPrerelease(eco, r.Version)) {
			continue
		}
		c, err := version.Compare(eco, "", r.Version, want)
		if err != nil || c < 0 {
			continue
		}
		if best == nil {
			best = r
			continue
		}
		if c2, err := version.Compare(eco, "", r.Version, best.Version); err == nil && c2 < 0 {
			best = r
		}
	}
	if best == nil {
		return min, false, nil
	}
	if strings.EqualFold(best.Version, want) {
		return min, true, nil // keep the caller's spelling (composer's "v" prefix)
	}
	return best.Version, true, nil
}

func (c *Client) previousAttested(ctx context.Context, ecosystem, name, ver string) (bool, bool, error) {
	if c == nil || c.F == nil {
		return false, false, errors.New("registry client has no fetcher")
	}
	if !validName(ecosystem, name) || !validVersion(ver) {
		return false, false, fmt.Errorf("refusing to look up invalid name or version %q@%q", name, ver)
	}
	rels, known, err := c.listing(ctx, ecosystem, name)
	if err != nil || !known {
		return false, known, err
	}
	prev := previousRelease(ecosystem, rels, ver)
	if prev == nil {
		return false, true, nil // first release: nothing to downgrade from
	}
	if ecosystem == "RubyGems" {
		// The versions listing has no attestation data; ask for this one release.
		ok, err := c.rubygemsAttested(ctx, name, prev.Version)
		return ok, err == nil, err
	}
	return prev.Attested, true, nil
}

// previousRelease returns the newest non-yanked release ordered before ver.
// Pre-releases are skipped unless ver is itself a pre-release, so a nightly
// with provenance doesn't make a normal release look like a downgrade.
func previousRelease(eco string, rels []release, ver string) *release {
	if eco == "Packagist" {
		ver = strings.TrimPrefix(ver, "v")
	}
	pre := isPrerelease(eco, ver)
	var cands []release
	for _, r := range rels {
		if r.Yanked || r.Version == ver || (!pre && isPrerelease(eco, r.Version)) {
			continue
		}
		if c, err := version.Compare(eco, "", r.Version, ver); err == nil && c < 0 {
			cands = append(cands, r)
		}
	}
	if len(cands) == 0 {
		return nil
	}
	sort.SliceStable(cands, func(i, j int) bool {
		c, err := version.Compare(eco, "", cands[i].Version, cands[j].Version)
		return err == nil && c < 0
	})
	return &cands[len(cands)-1]
}

// pypiPre matches PEP 440 pre- and dev-releases: 1.0a1, 2.0b2, 1.0rc1, 1.0.dev0.
var pypiPre = regexp.MustCompile(`(?i)\d(a|b|c|rc|alpha|beta|pre|preview|dev)\d*`)

// isPrerelease follows each ecosystem's own rule for pre-releases.
func isPrerelease(eco, v string) bool {
	switch eco {
	case "PyPI":
		return pypiPre.MatchString(v) || strings.Contains(strings.ToLower(v), ".dev")
	case "RubyGems":
		// RubyGems treats any version containing a letter as a pre-release (1.0.0.pre, 2.0.0.rc1).
		return strings.IndexFunc(v, unicode.IsLetter) >= 0
	case "Packagist":
		l := strings.ToLower(v)
		return strings.Contains(l, "-") || strings.Contains(l, "alpha") || strings.Contains(l, "beta") || strings.Contains(l, "rc") || strings.Contains(l, "dev")
	default: // semver-style (npm, crates.io, Go, NuGet)
		return strings.Contains(v, "-")
	}
}

// listing returns every release of a package, and whether attestation data is
// knowable for this ecosystem.
func (c *Client) listing(ctx context.Context, ecosystem, name string) ([]release, bool, error) {
	switch ecosystem {
	case "npm":
		return c.npmListing(ctx, name)
	case "PyPI":
		return c.pypiListing(ctx, name)
	case "Packagist":
		r, err := c.packagistListing(ctx, name)
		return r, false, err
	case "RubyGems":
		r, err := c.rubygemsListing(ctx, name)
		return r, true, err
	case "NuGet":
		r, err := c.nugetListing(ctx, name)
		return r, false, err
	case "crates.io", "Go":
		// Neither registry publishes attestations, so there is no listing to scan.
		return nil, false, nil
	}
	return nil, false, ErrUnsupported
}

func (c *Client) getJSON(ctx context.Context, rawURL string, accept string, v any) error {
	if accept == "" {
		accept = "application/json"
	}
	resp, err := c.F.Do(ctx, fetch.Request{URL: rawURL, Accept: accept})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(resp.Body, v); err != nil {
		return fmt.Errorf("parsing %s: %w", rawURL, err)
	}
	return nil
}

func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// --- npm -------------------------------------------------------------------
// The full packument (not the abbreviated "install" document) has per-version
// publish times. dist.attestations is present when the version was published
// with provenance. https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md

type npmPackument struct {
	Versions map[string]struct {
		Deprecated json.RawMessage `json:"deprecated"`
		Dist       struct {
			Attestations json.RawMessage `json:"attestations"`
		} `json:"dist"`
	} `json:"versions"`
	Time map[string]string `json:"time"`
}

func (c *Client) npmPackument(ctx context.Context, name string) (*npmPackument, error) {
	// Scoped names keep "@" and escape the slash: @scope%2fname.
	u := npmBase + "/" + strings.Replace(name, "/", "%2f", 1)
	var p npmPackument
	if err := c.getJSON(ctx, u, "application/json", &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (c *Client) npmListing(ctx context.Context, name string) ([]release, bool, error) {
	p, err := c.npmPackument(ctx, name)
	if fetch.IsNotFound(err) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	var out []release
	for v, meta := range p.Versions {
		out = append(out, release{
			Version:     v,
			PublishedAt: parseTime(p.Time[v]),
			Attested:    hasJSON(meta.Dist.Attestations),
			Deprecated:  isDeprecated(meta.Deprecated),
		})
	}
	return out, true, nil
}

func (c *Client) npmVersion(ctx context.Context, name, ver string) (*VersionInfo, error) {
	rels, _, err := c.npmListing(ctx, name)
	if err != nil {
		return nil, err
	}
	info := &VersionInfo{AttestationKnown: true}
	for _, r := range rels {
		if r.Version == ver {
			info.Exists, info.PublishedAt, info.HasAttestation, info.Deprecated = true, r.PublishedAt, r.Attested, r.Deprecated
		}
	}
	return info, nil
}

func hasJSON(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}" && s != "false"
}

// npm's "deprecated" is a message string; an empty string un-deprecates.
func isDeprecated(raw json.RawMessage) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s != ""
	}
	return hasJSON(raw)
}

// --- PyPI ------------------------------------------------------------------
// Per-version JSON API: https://docs.pypi.org/api/json/
// Attestations (PEP 740): the Integrity API https://docs.pypi.org/api/integrity/
// returns 200 with attestation_bundles, or 404 when a file has none.
// The PEP 691 JSON simple index lists every file with a "provenance" URL (or
// null), which lets us check earlier releases in one request.

type pypiVersionDoc struct {
	Info struct {
		Yanked bool `json:"yanked"`
	} `json:"info"`
	URLs []struct {
		Filename   string `json:"filename"`
		UploadTime string `json:"upload_time_iso_8601"`
		Yanked     bool   `json:"yanked"`
	} `json:"urls"`
}

// pypiNormalize applies PEP 503 normalization (lowercase, runs of -_. to -).
func pypiNormalize(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if r == '-' || r == '_' || r == '.' {
			if !dash {
				b.WriteRune('-')
			}
			dash = true
			continue
		}
		dash = false
		b.WriteRune(r)
	}
	return b.String()
}

func (c *Client) pypiVersion(ctx context.Context, name, ver string) (*VersionInfo, error) {
	proj := pypiNormalize(name)
	var doc pypiVersionDoc
	err := c.getJSON(ctx, pypiBase+"/pypi/"+url.PathEscape(proj)+"/"+url.PathEscape(ver)+"/json", "", &doc)
	if fetch.IsNotFound(err) {
		return &VersionInfo{Exists: false}, nil
	}
	if err != nil {
		return nil, err
	}
	info := &VersionInfo{Exists: len(doc.URLs) > 0, Yanked: doc.Info.Yanked}
	// The release's publish time is its earliest file upload.
	for _, u := range doc.URLs {
		if t := parseTime(u.UploadTime); t != nil && (info.PublishedAt == nil || t.Before(*info.PublishedAt)) {
			info.PublishedAt = t
		}
	}
	// Attestations: ask the Integrity API about every file. A release counts
	// as attested only if every file has provenance (a mix suggests a file was
	// added outside the trusted publisher).
	info.AttestationKnown = true
	info.HasAttestation = len(doc.URLs) > 0
	for _, u := range doc.URLs {
		ok, known, err := c.pypiProvenance(ctx, proj, ver, u.Filename)
		if err != nil || !known {
			info.AttestationKnown, info.HasAttestation = false, false
			break
		}
		if !ok {
			info.HasAttestation = false
		}
	}
	return info, nil
}

func (c *Client) pypiProvenance(ctx context.Context, proj, ver, filename string) (attested, known bool, err error) {
	if strings.ContainsAny(filename, "/\\") || strings.Contains(filename, "..") {
		return false, false, nil
	}
	u := pypiBase + "/integrity/" + url.PathEscape(proj) + "/" + url.PathEscape(ver) + "/" + url.PathEscape(filename) + "/provenance"
	var doc struct {
		Bundles []struct {
			Attestations []json.RawMessage `json:"attestations"`
		} `json:"attestation_bundles"`
	}
	err = c.getJSON(ctx, u, "application/vnd.pypi.integrity.v1+json", &doc)
	if fetch.IsNotFound(err) {
		return false, true, nil
	}
	if err != nil {
		return false, false, err
	}
	for _, b := range doc.Bundles {
		if len(b.Attestations) > 0 {
			return true, true, nil
		}
	}
	return false, true, nil
}

func (c *Client) pypiListing(ctx context.Context, name string) ([]release, bool, error) {
	proj := pypiNormalize(name)
	var doc struct {
		Files []struct {
			Filename   string          `json:"filename"`
			Provenance json.RawMessage `json:"provenance"`
			UploadTime string          `json:"upload-time"`
			Yanked     json.RawMessage `json:"yanked"` // false, or a reason string
		} `json:"files"`
		Versions []string `json:"versions"`
	}
	err := c.getJSON(ctx, pypiBase+"/simple/"+url.PathEscape(proj)+"/", "application/vnd.pypi.simple.v1+json", &doc)
	if fetch.IsNotFound(err) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	// Map files to versions by filename prefix "<normalized name>-<version>"
	// (wheels and sdists both start that way after normalization).
	type agg struct {
		files, attested int
		yanked          bool
		first           *time.Time
	}
	by := map[string]*agg{}
	for _, v := range doc.Versions {
		by[v] = &agg{}
	}
	for _, f := range doc.Files {
		v := pypiFileVersion(proj, f.Filename, doc.Versions)
		a := by[v]
		if a == nil {
			continue
		}
		a.files++
		if hasJSON(f.Provenance) {
			a.attested++
		}
		if hasJSON(f.Yanked) {
			a.yanked = true
		}
		if t := parseTime(f.UploadTime); t != nil && (a.first == nil || t.Before(*a.first)) {
			a.first = t
		}
	}
	var out []release
	for v, a := range by {
		if a.files == 0 {
			continue
		}
		out = append(out, release{Version: v, PublishedAt: a.first, Attested: a.attested == a.files, Yanked: a.yanked})
	}
	return out, true, nil
}

// pypiFileVersion finds which listed version a distribution file belongs to.
func pypiFileVersion(proj, filename string, versions []string) string {
	norm := pypiNormalize(filename)
	best := ""
	for _, v := range versions {
		p := proj + "-" + pypiNormalize(v)
		if strings.HasPrefix(norm, p) {
			rest := norm[len(p):]
			// The version must end at a separator: "-" (wheel tags) or ".tar.gz"/".zip".
			if rest == "" || rest[0] == '-' || strings.HasPrefix(rest, ".tar") || strings.HasPrefix(rest, ".zip") {
				if len(v) > len(best) {
					best = v
				}
			}
		}
	}
	return best
}

// --- Packagist -------------------------------------------------------------
// Composer v2 metadata: https://packagist.org/apidoc#get-package-metadata-v2
// The file is "minified": each version entry only lists keys that changed
// from the previous entry, and "__unset" removes a key.

func (c *Client) packagistListing(ctx context.Context, name string) ([]release, error) {
	var doc struct {
		Minified string                                  `json:"minified"`
		Packages map[string][]map[string]json.RawMessage `json:"packages"`
	}
	err := c.getJSON(ctx, packagistBase+"/p2/"+name+".json", "", &doc)
	if fetch.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []release
	cur := map[string]json.RawMessage{}
	for _, entry := range doc.Packages[name] {
		if doc.Minified == "" {
			cur = map[string]json.RawMessage{}
		}
		for k, v := range entry {
			if string(v) == `"__unset"` {
				delete(cur, k)
				continue
			}
			cur[k] = v
		}
		var ver, tm string
		_ = json.Unmarshal(cur["version"], &ver)
		_ = json.Unmarshal(cur["time"], &tm)
		ver = strings.TrimPrefix(ver, "v") // composer tags are often "v1.2.3"
		if ver != "" {
			out = append(out, release{Version: ver, PublishedAt: parseTime(tm), Deprecated: hasJSON(cur["abandoned"])})
		}
	}
	return out, nil
}

// --- crates.io -------------------------------------------------------------
// https://crates.io/data-access (a descriptive User-Agent is required; the
// fetcher always sends one).

func (c *Client) cratesVersion(ctx context.Context, name, ver string) (*VersionInfo, error) {
	var doc struct {
		Version struct {
			Num       string `json:"num"`
			CreatedAt string `json:"created_at"`
			Yanked    bool   `json:"yanked"`
		} `json:"version"`
	}
	err := c.getJSON(ctx, cratesBase+"/api/v1/crates/"+url.PathEscape(name)+"/"+url.PathEscape(ver), "", &doc)
	if fetch.IsNotFound(err) {
		return &VersionInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &VersionInfo{Exists: doc.Version.Num == ver, PublishedAt: parseTime(doc.Version.CreatedAt), Yanked: doc.Version.Yanked}, nil
}

// --- RubyGems --------------------------------------------------------------
// https://guides.rubygems.org/rubygems-org-api/#gem-version-methods
// Platform-specific builds share a number; we take the earliest created_at.

func (c *Client) rubygemsListing(ctx context.Context, name string) ([]release, error) {
	var doc []struct {
		Number    string `json:"number"`
		CreatedAt string `json:"created_at"`
	}
	err := c.getJSON(ctx, rubygemsBase+"/api/v1/versions/"+url.PathEscape(name)+".json", "", &doc)
	if fetch.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	first := map[string]*time.Time{}
	for _, d := range doc {
		t := parseTime(d.CreatedAt)
		if old, ok := first[d.Number]; !ok || (t != nil && old != nil && t.Before(*old)) {
			first[d.Number] = t
		}
	}
	var out []release
	for v, t := range first {
		out = append(out, release{Version: v, PublishedAt: t})
	}
	return out, nil
}

func (c *Client) rubygemsVersion(ctx context.Context, name, ver string) (*VersionInfo, error) {
	rels, err := c.rubygemsListing(ctx, name)
	if err != nil {
		return nil, err
	}
	info := &VersionInfo{}
	for _, r := range rels {
		if r.Version == ver {
			info.Exists, info.PublishedAt = true, r.PublishedAt
		}
	}
	if !info.Exists {
		return info, nil
	}
	ok, err := c.rubygemsAttested(ctx, name, ver)
	if err == nil {
		info.HasAttestation, info.AttestationKnown = ok, true
	}
	return info, nil
}

// rubygemsAttested asks the attestations endpoint (sigstore bundles from
// trusted publishing): GET /api/v1/attestations/<name>-<version>.json returns
// a JSON array, empty when the release has none. Platform-specific builds are
// not checked; the plain "ruby" platform build is what bundler resolves first.
func (c *Client) rubygemsAttested(ctx context.Context, name, ver string) (bool, error) {
	var bundles []json.RawMessage
	err := c.getJSON(ctx, rubygemsBase+"/api/v1/attestations/"+url.PathEscape(name+"-"+ver)+".json", "", &bundles)
	if fetch.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(bundles) > 0, nil
}

// --- Go module proxy -------------------------------------------------------
// https://go.dev/ref/mod#goproxy-protocol : $base/$module/@v/$version.info
// returns {"Version": ..., "Time": ...}. Module paths and versions are
// case-escaped (uppercase letters become "!" + lowercase).

func (c *Client) goVersion(ctx context.Context, name, ver string) (*VersionInfo, error) {
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	escPath, err := module.EscapePath(name)
	if err != nil {
		return nil, err
	}
	escVer, err := module.EscapeVersion(ver)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Version string `json:"Version"`
		Time    string `json:"Time"`
	}
	err = c.getJSON(ctx, goProxyBase+"/"+escPath+"/@v/"+escVer+".info", "", &doc)
	var se *fetch.StatusError
	if errors.As(err, &se) && (se.Code == 404 || se.Code == 410) {
		return &VersionInfo{}, nil // the proxy answers 404 or 410 for unknown versions
	}
	if err != nil {
		return nil, err
	}
	return &VersionInfo{Exists: doc.Version == ver, PublishedAt: parseTime(doc.Time)}, nil
}

// --- NuGet -----------------------------------------------------------------
// Registration resource: https://learn.microsoft.com/en-us/nuget/api/registration-base-url-resource
// Pages may be inlined or need a second request to their @id.

type nugetPage struct {
	ID    string `json:"@id"`
	Items []struct {
		CatalogEntry struct {
			Version     string          `json:"version"`
			Published   string          `json:"published"`
			Listed      *bool           `json:"listed"`
			Deprecation json.RawMessage `json:"deprecation"`
		} `json:"catalogEntry"`
	} `json:"items"`
}

func (c *Client) nugetListing(ctx context.Context, name string) ([]release, error) {
	var idx struct {
		Items []nugetPage `json:"items"`
	}
	base := nugetBase + "/v3/registration5-gz-semver2/" + strings.ToLower(name) + "/"
	err := c.getJSON(ctx, base+"index.json", "", &idx)
	if fetch.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []release
	for _, page := range idx.Items {
		if len(page.Items) == 0 && page.ID != "" {
			// Only follow page links that stay under this package's registration.
			if !strings.HasPrefix(page.ID, base) {
				return nil, fmt.Errorf("unexpected NuGet page URL %q", page.ID)
			}
			if err := c.getJSON(ctx, page.ID, "", &page); err != nil {
				return nil, err
			}
		}
		for _, it := range page.Items {
			e := it.CatalogEntry
			pub := parseTime(e.Published)
			// NuGet marks unlisted packages with the year 1900 publish date.
			if pub != nil && pub.Year() <= 1900 {
				pub = nil
			}
			out = append(out, release{
				Version:     strings.ToLower(e.Version),
				PublishedAt: pub,
				Yanked:      e.Listed != nil && !*e.Listed,
				Deprecated:  hasJSON(e.Deprecation),
			})
		}
	}
	return out, nil
}
