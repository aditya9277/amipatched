package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// eolSource syncs end-of-life data for every product on endoflife.date
// (MIT-licensed, OpenAPI documented: https://endoflife.date/docs/api/v1/).
//
// https://endoflife.date/api/v1/products/full (~3 MB, ETag), verified
// 2026-10-26: {"result": [{"name": "nodejs", "releases": [{"name": "22",
// "releaseDate", "isLts", "eoasFrom", "isEol", "eolFrom", "latest":
// {"name", "date", "link"}}]}]}.
//
// Vendor sources (nodejs, php, python, ...) override this in the matcher;
// endoflife.date fills gaps and covers products we have no vendor feed for.
type eolSource struct {
	url string
}

func newEOLSource() *eolSource { return &eolSource{url: "https://endoflife.date/api/v1/products/full"} }

func (s *eolSource) Name() string          { return "eol" }
func (s *eolSource) MaxAge() time.Duration { return 7 * 24 * time.Hour }

// eolProductNames maps endoflife.date product names to canonical runtime
// names. Other products keep their endoflife.date name.
var eolProductNames = map[string]string{
	"nodejs":          model.RuntimeNode,
	"go":              model.RuntimeGo,
	"php":             model.RuntimePHP,
	"python":          model.RuntimePython,
	"ruby":            model.RuntimeRuby,
	"rust":            model.RuntimeRust,
	"dotnet":          model.RuntimeDotnet,
	"deno":            model.RuntimeDeno,
	"bun":             model.RuntimeBun,
	"eclipse-temurin": model.RuntimeJava,
}

// eolJavaFallback fills Java lines that Temurin doesn't list.
const eolJavaFallback = "oracle-jdk"

type eolProducts struct {
	Result []struct {
		Name     string       `json:"name"`
		Releases []eolRelease `json:"releases"`
	} `json:"result"`
}

type eolRelease struct {
	Name        string `json:"name"`
	ReleaseDate string `json:"releaseDate"`
	IsLTS       bool   `json:"isLts"`
	IsEOL       bool   `json:"isEol"`
	EOLFrom     string `json:"eolFrom"`
	EOASFrom    string `json:"eoasFrom"` // end of active support
	Latest      *struct {
		Name string `json:"name"`
		Date string `json:"date"`
		Link string `json:"link"`
	} `json:"latest"`
}

func (s *eolSource) Sync(ctx context.Context, d *deps) (syncResult, error) {
	resp, nm, err := d.get(ctx, fetch.Request{URL: s.url, MaxBody: 64 << 20}, validator{ETag: d.prev.ETag, LastModified: d.prev.LastModified})
	if err != nil {
		return syncResult{}, err
	}
	if nm {
		return syncResult{NotModified: true}, nil
	}
	cycles, err := parseEOLProducts(resp.Body, d.now)
	if err != nil {
		return syncResult{}, err
	}
	if err := d.store.ReplaceEOL(ctx, "endoflife.date", cycles); err != nil {
		return syncResult{}, err
	}
	return syncResult{Records: len(cycles), ETag: resp.ETag, LastModified: resp.LastModified}, nil
}

func parseEOLProducts(body []byte, now time.Time) ([]model.EOLCycle, error) {
	var doc eolProducts
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decoding endoflife.date products: %w", err)
	}
	if len(doc.Result) == 0 {
		return nil, fmt.Errorf("endoflife.date returned no products (format change?)")
	}
	byKey := map[[2]string]model.EOLCycle{}
	add := func(c model.EOLCycle, overwrite bool) {
		key := [2]string{c.Product, c.Cycle}
		if _, exists := byKey[key]; exists && !overwrite {
			return
		}
		byKey[key] = c
	}
	for _, p := range doc.Result {
		product, primary := eolProductNames[p.Name], true
		switch {
		case p.Name == eolJavaFallback:
			product, primary = model.RuntimeJava, false
		case product == "":
			product = p.Name
		}
		cycles := eolCycles(product, p.Releases, now)
		if p.Name == "go" {
			deriveGoEOL(cycles)
		}
		for _, c := range cycles {
			add(c, primary)
		}
	}
	out := make([]model.EOLCycle, 0, len(byKey))
	for _, c := range byKey {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Product != out[j].Product {
			return out[i].Product < out[j].Product
		}
		return out[i].Cycle < out[j].Cycle
	})
	return out, nil
}

func eolCycles(product string, releases []eolRelease, now time.Time) []model.EOLCycle {
	var out []model.EOLCycle
	for _, r := range releases {
		if r.Name == "" {
			continue
		}
		c := model.EOLCycle{
			Product:     product,
			Cycle:       r.Name,
			ReleaseDate: timePtr(parseTime(r.ReleaseDate)),
			EOL:         timePtr(parseTime(r.EOLFrom)),
			ActiveEnd:   timePtr(parseTime(r.EOASFrom)),
			LTS:         r.IsLTS,
			Source:      "endoflife.date",
		}
		c.IsEOL = r.IsEOL || (c.EOL != nil && !c.EOL.After(now))
		if r.Latest != nil {
			c.Latest, c.LatestDate, c.Link = r.Latest.Name, timePtr(parseTime(r.Latest.Date)), r.Latest.Link
		}
		out = append(out, c)
	}
	return out
}

// deriveGoEOL applies Go's policy: only the two newest minor lines are
// supported. endoflife.date leaves eolFrom null for lines still maintained,
// so the dates are derived: line N reaches end of life when N+2 is released.
func deriveGoEOL(cycles []model.EOLCycle) {
	idx := make([]int, len(cycles))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return lessVersion("semver", cycles[idx[b]].Cycle, cycles[idx[a]].Cycle) }) // newest first
	for rank, i := range idx {
		if rank < 2 {
			cycles[i].IsEOL = false
			continue
		}
		cycles[i].IsEOL = true
		if cycles[i].EOL == nil {
			cycles[i].EOL = cycles[idx[rank-2]].ReleaseDate
		}
	}
}
