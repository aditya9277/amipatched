package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
)

// dotnetSource syncs .NET security fixes and support dates from Microsoft's
// release metadata (documented, signed). Verified 2026-10-26:
//
//   - https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json
//     one entry per channel: channel-version, support-phase, eol-date,
//     latest-runtime, release-type (lts/sts), and the channel's releases.json URL.
//   - <channel>/releases.json: every release with "security": true and a
//     "cve-list" of {"cve-id"}; "runtime": {"version"}.
//
// We emit one advisory per CVE with one range per channel:
// introduced <channel>.0 (e.g. 8.0.0), fixed in the runtime version of the
// release that lists the CVE. When a CVE is listed by two releases of the
// same channel (an incomplete first fix), the later release wins.
type dotnetSource struct {
	indexURL string
}

func newDotnetSource() *dotnetSource {
	return &dotnetSource{indexURL: "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json"}
}

func (s *dotnetSource) Name() string          { return "dotnet" }
func (s *dotnetSource) MaxAge() time.Duration { return 7 * 24 * time.Hour }

type dotnetIndex struct {
	Releases []dotnetChannel `json:"releases-index"`
}

type dotnetChannel struct {
	Channel       string `json:"channel-version"`
	LatestRelease string `json:"latest-release"`
	LatestDate    string `json:"latest-release-date"`
	LatestRuntime string `json:"latest-runtime"`
	Security      bool   `json:"security"`
	SupportPhase  string `json:"support-phase"` // preview, go-live, active, maintenance, eol
	ReleaseType   string `json:"release-type"`  // lts, sts
	EOLDate       string `json:"eol-date"`
	ReleasesJSON  string `json:"releases.json"`
}

type dotnetReleases struct {
	Releases []struct {
		ReleaseDate    string `json:"release-date"`
		ReleaseVersion string `json:"release-version"`
		Security       bool   `json:"security"`
		CVEList        []struct {
			ID  string `json:"cve-id"`
			URL string `json:"cve-url"`
		} `json:"cve-list"`
		Runtime *struct {
			Version string `json:"version"`
		} `json:"runtime"`
		ReleaseNotes string `json:"release-notes"`
	} `json:"releases"`
}

func (s *dotnetSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	resp, nm, err := d.get(ctx, fetch.Request{URL: s.indexURL, MaxBody: 4 << 20}, validator{ETag: d.prev.ETag, LastModified: d.prev.LastModified})
	if err != nil {
		return syncResult{}, err
	}
	// Every channel release updates the index, so an unchanged index means
	// nothing to do.
	if nm {
		return syncResult{NotModified: true}, nil
	}
	var index dotnetIndex
	if err := json.Unmarshal(resp.Body, &index); err != nil {
		return syncResult{}, fmt.Errorf("decoding releases-index.json: %w", err)
	}
	if len(index.Releases) == 0 {
		return syncResult{}, fmt.Errorf("releases-index.json lists no channels (format change?)")
	}
	byCVE := map[string]*dotnetCVE{}
	for _, ch := range index.Releases {
		if !strings.HasPrefix(ch.ReleasesJSON, s.baseURL()) {
			// The index names URLs; we only follow ones under the same base
			// (the data must never send us to arbitrary hosts).
			return syncResult{}, fmt.Errorf("unexpected releases.json URL for channel %s", ch.Channel)
		}
		body, err := d.fetch.Do(ctx, fetch.Request{URL: ch.ReleasesJSON, MaxBody: 32 << 20})
		if err != nil {
			return syncResult{}, fmt.Errorf("channel %s: %w", ch.Channel, err)
		}
		var rel dotnetReleases
		if err := json.Unmarshal(body.Body, &rel); err != nil {
			return syncResult{}, fmt.Errorf("decoding %s releases.json: %w", ch.Channel, err)
		}
		collectDotnetCVEs(ch.Channel, rel, byCVE)
	}
	advs := dotnetAdvisories(byCVE)
	if err := writeAll(ctx, d.store, advs); err != nil {
		return syncResult{}, err
	}
	if err := d.store.ReplaceEOL(ctx, "dotnet", dotnetCycles(index.Releases, d.now)); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(advs), ETag: resp.ETag, LastModified: resp.LastModified}, nil
}

// baseURL is the directory of the index; channel files live below it.
func (s *dotnetSource) baseURL() string {
	return s.indexURL[:strings.LastIndex(s.indexURL, "/")+1]
}

// dotnetCVE accumulates one CVE across channels.
type dotnetCVE struct {
	id       string
	url      string
	fixes    map[string]string // channel -> fixed runtime version
	notes    []string
	earliest time.Time
}

func collectDotnetCVEs(channel string, rel dotnetReleases, byCVE map[string]*dotnetCVE) {
	for _, r := range rel.Releases {
		if !r.Security || r.Runtime == nil || r.Runtime.Version == "" {
			continue // SDK-only releases don't change the runtime version
		}
		if strings.Contains(r.Runtime.Version, "-") {
			// Preview/RC fixes ("11.0.0-rc.3...") sort before "11.0.0"
			// and would make GA look vulnerable; GA ships with them.
			continue
		}
		for _, c := range r.CVEList {
			if !validID.MatchString(c.ID) {
				continue
			}
			e := byCVE[c.ID]
			if e == nil {
				e = &dotnetCVE{id: c.ID, url: c.URL, fixes: map[string]string{}}
				byCVE[c.ID] = e
			}
			e.fixes[channel] = maxVersion("semver", e.fixes[channel], r.Runtime.Version)
			if r.ReleaseNotes != "" {
				e.notes = append(e.notes, r.ReleaseNotes)
			}
			if t := parseTime(r.ReleaseDate); !t.IsZero() && (e.earliest.IsZero() || t.Before(e.earliest)) {
				e.earliest = t
			}
		}
	}
}

func dotnetAdvisories(byCVE map[string]*dotnetCVE) []model.Advisory {
	ids := make([]string, 0, len(byCVE))
	for id := range byCVE {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]model.Advisory, 0, len(ids))
	for _, id := range ids {
		e := byCVE[id]
		var lines []lineFix
		var fixed []string
		for ch, v := range e.fixes {
			lines = append(lines, lineFix{Introduced: ch + ".0", Fixed: v})
			fixed = append(fixed, v)
		}
		sort.Slice(fixed, func(i, j int) bool { return lessVersion("semver", fixed[i], fixed[j]) })
		a := model.Advisory{
			ID:        id,
			Source:    "dotnet",
			Summary:   ".NET security fix for " + id + " (fixed in " + strings.Join(fixed, ", ") + ")",
			Published: e.earliest,
			Affected:  runtimeAffected(model.RuntimeDotnet, "semver", lines),
		}
		if e.url != "" {
			a.Refs = append(a.Refs, model.Reference{Type: "ADVISORY", URL: e.url})
		}
		for _, n := range dedupe(e.notes) {
			a.Refs = append(a.Refs, model.Reference{Type: "WEB", URL: n})
		}
		out = append(out, a)
	}
	return out
}

func dotnetCycles(channels []dotnetChannel, now time.Time) []model.EOLCycle {
	var out []model.EOLCycle
	for _, ch := range channels {
		c := model.EOLCycle{
			Product:     model.RuntimeDotnet,
			Cycle:       ch.Channel,
			EOL:         timePtr(parseTime(ch.EOLDate)),
			LTS:         ch.ReleaseType == "lts",
			Latest:      ch.LatestRuntime,
			LatestDate:  timePtr(parseTime(ch.LatestDate)),
			LatestIsSec: ch.Security,
			Source:      "dotnet",
			Link:        "https://dotnet.microsoft.com/platform/support/policy/dotnet-core",
		}
		c.IsEOL = ch.SupportPhase == "eol" || (c.EOL != nil && !c.EOL.After(now))
		out = append(out, c)
	}
	return out
}
