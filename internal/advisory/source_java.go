package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
)

// javaSource records the latest update per Java release line.
//
// No structured vulnerability ranges exist for Java (OpenJDK advisories are
// HTML; Oracle lists only "this and earlier"). So the matcher's rule is
// "behind the latest update of your line after the most recent Critical
// Patch Update". This source supplies the latest update and whether it
// came out on or after the last CPU date.
//
// Adoptium API (https://api.adoptium.net/q/swagger-ui/), verified 2026-10-26:
//
//   - /v3/info/available_releases  {"available_lts_releases": [8,11,17,21,25],
//     "most_recent_feature_release": 27, ...}
//   - /v3/assets/latest/21/hotspot?os=linux&architecture=x64&image_type=jdk
//     [{"version": {"major":21,"minor":0,"security":13,...}, "binary": {"updated_at": ...}}]
//     Version numbers are the same on every platform; linux x64 always exists.
type javaSource struct {
	base string
}

func newJavaSource() *javaSource { return &javaSource{base: "https://api.adoptium.net"} }

func (s *javaSource) Name() string          { return "java" }
func (s *javaSource) MaxAge() time.Duration { return 7 * 24 * time.Hour }

type adoptiumAvailable struct {
	LTS        []int `json:"available_lts_releases"`
	Releases   []int `json:"available_releases"`
	MostRecent int   `json:"most_recent_feature_release"`
}

type adoptiumAsset struct {
	Version struct {
		Major    int    `json:"major"`
		Minor    int    `json:"minor"`
		Security int    `json:"security"`
		Patch    int    `json:"patch"`
		Semver   string `json:"semver"`
	} `json:"version"`
	Binary struct {
		UpdatedAt string `json:"updated_at"`
	} `json:"binary"`
	ReleaseName string `json:"release_name"`
}

func (s *javaSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	resp, err := d.fetch.Do(ctx, fetch.Request{URL: s.base + "/v3/info/available_releases", MaxBody: 1 << 20})
	if err != nil {
		return syncResult{}, err
	}
	var avail adoptiumAvailable
	if err := json.Unmarshal(resp.Body, &avail); err != nil {
		return syncResult{}, fmt.Errorf("decoding available_releases: %w", err)
	}
	if len(avail.LTS) == 0 || avail.MostRecent == 0 {
		return syncResult{}, fmt.Errorf("available_releases has no LTS lines (format change?)")
	}
	// Supported lines: every LTS still built, plus the newest feature release.
	supported := map[int]bool{avail.MostRecent: true}
	for _, m := range avail.LTS {
		supported[m] = true
	}
	lts := map[int]bool{}
	for _, m := range avail.LTS {
		lts[m] = true
	}
	cpu := lastCPUDate(d.now)
	var cycles []model.EOLCycle
	for _, major := range sortedKeys(supported) {
		c, err := s.latestFor(ctx, d, major, cpu)
		if err != nil {
			return syncResult{}, err
		}
		c.LTS = lts[major]
		cycles = append(cycles, c)
	}
	// Lines Adoptium still lists but no longer updates are end-of-life.
	for _, major := range avail.Releases {
		if !supported[major] {
			cycles = append(cycles, model.EOLCycle{Product: model.RuntimeJava, Cycle: strconv.Itoa(major), IsEOL: true, Source: "java"})
		}
	}
	if err := d.store.ReplaceEOL(ctx, "java", cycles); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(cycles)}, nil
}

// latestFor fetches the newest Temurin build of one line.
func (s *javaSource) latestFor(ctx context.Context, d *deps, major int, cpu time.Time) (model.EOLCycle, error) {
	url := fmt.Sprintf("%s/v3/assets/latest/%d/hotspot?os=linux&architecture=x64&image_type=jdk", s.base, major)
	resp, err := d.fetch.Do(ctx, fetch.Request{URL: url, MaxBody: 4 << 20})
	if err != nil {
		return model.EOLCycle{}, fmt.Errorf("java %d: %w", major, err)
	}
	var assets []adoptiumAsset
	if err := json.Unmarshal(resp.Body, &assets); err != nil {
		return model.EOLCycle{}, fmt.Errorf("decoding java %d assets: %w", major, err)
	}
	c := model.EOLCycle{Product: model.RuntimeJava, Cycle: strconv.Itoa(major), Source: "java", Link: "https://adoptium.net/support/"}
	for _, a := range assets {
		if a.Version.Major != major {
			continue
		}
		v := javaVersion(a)
		if c.Latest == "" || lessVersion("java", c.Latest, v) {
			c.Latest = v
			date := parseTime(a.Binary.UpdatedAt)
			c.LatestDate = timePtr(date)
			c.LatestIsSec = !date.IsZero() && !date.Before(cpu)
		}
	}
	if c.Latest == "" {
		return c, fmt.Errorf("java %d: no linux x64 build listed", major)
	}
	return c, nil
}

// javaVersion formats "21.0.13" (or "21.0.7.1" with a patch number). Java 8
// comes out as "8.0.462", matching version.Normalize("java", "8u462").
func javaVersion(a adoptiumAsset) string {
	v := fmt.Sprintf("%d.%d.%d", a.Version.Major, a.Version.Minor, a.Version.Security)
	if a.Version.Patch > 0 {
		v += "." + strconv.Itoa(a.Version.Patch)
	}
	return v
}

// lastCPUDate returns the most recent Oracle Critical Patch Update date on
// or before now. CPUs ship on the third Tuesday of January, April, July and
// October (https://www.oracle.com/security-alerts/).
func lastCPUDate(now time.Time) time.Time {
	now = now.UTC()
	for year := now.Year(); year >= now.Year()-1; year-- {
		for _, month := range []time.Month{time.October, time.July, time.April, time.January} {
			d := thirdTuesday(year, month)
			if !d.After(now) {
				return d
			}
		}
	}
	return time.Time{}
}

func thirdTuesday(year int, month time.Month) time.Time {
	d := time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
	for d.Weekday() != time.Tuesday {
		d = d.AddDate(0, 0, 1)
	}
	return d.AddDate(0, 0, 14)
}

func sortedKeys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
