package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"sync"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/model"
)

// Online mode (--online, decision D4) asks api.osv.dev directly instead of
// using the local dumps. It sends package names and versions, so it only
// runs when the user asked, and the app says so each time.
//
// API: https://google.github.io/osv.dev/post-v1-querybatch/ — querybatch
// returns only IDs, so each unique ID is then fetched from /v1/vulns/{id}.

// osvAPIBase is a variable so tests can point it at a local server.
var osvAPIBase = "https://api.osv.dev"

const (
	onlineBatchSize   = 1000 // querybatch limit
	onlineVulnWorkers = 8
	onlineMaxPages    = 20 // per query; a package with >20 pages of vulns is not real
)

type osvQuery struct {
	Package   osvQueryPackage `json:"package"`
	Version   string          `json:"version,omitempty"`
	PageToken string          `json:"page_token,omitempty"`
}

type osvQueryPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

func queryOnline(ctx context.Context, fc *fetch.Client, items []model.Item) ([]model.Advisory, error) {
	queries := onlineQueries(items)
	if len(queries) == 0 {
		return nil, nil
	}
	ids, err := queryBatchIDs(ctx, fc, queries)
	if err != nil {
		return nil, err
	}
	return fetchVulns(ctx, fc, osvAPIBase, ids, "osv-online")
}

// onlineQueries builds one query per unique (ecosystem, name, version).
// Items without a version are skipped: a version-less query would return
// every advisory ever published for the package.
func onlineQueries(items []model.Item) []osvQuery {
	seen := map[osvQuery]bool{}
	var out []osvQuery
	for _, it := range items {
		if it.Ecosystem == "" || it.Ecosystem == model.RuntimeEcosystem || it.Name == "" || it.Version == "" {
			continue
		}
		q := osvQuery{Package: osvQueryPackage{Name: it.Name, Ecosystem: it.Ecosystem}, Version: it.Version}
		if !seen[q] {
			seen[q] = true
			out = append(out, q)
		}
	}
	return out
}

// queryBatchIDs runs querybatch in chunks and follows next_page_token.
func queryBatchIDs(ctx context.Context, fc *fetch.Client, queries []osvQuery) ([]string, error) {
	idSet := map[string]bool{}
	pending := queries
	for page := 0; len(pending) > 0; page++ {
		if page > onlineMaxPages {
			return nil, errors.New("osv querybatch: too many result pages")
		}
		var next []osvQuery
		for start := 0; start < len(pending); start += onlineBatchSize {
			chunk := pending[start:min(start+onlineBatchSize, len(pending))]
			more, err := queryBatchOnce(ctx, fc, chunk, idSet)
			if err != nil {
				return nil, err
			}
			next = append(next, more...)
		}
		pending = next
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

// queryBatchOnce posts one chunk, adds IDs to idSet and returns the queries
// that have more pages.
func queryBatchOnce(ctx context.Context, fc *fetch.Client, chunk []osvQuery, idSet map[string]bool) ([]osvQuery, error) {
	body, err := json.Marshal(map[string]any{"queries": chunk})
	if err != nil {
		return nil, err
	}
	resp, err := fc.Do(ctx, fetch.Request{URL: osvAPIBase + "/v1/querybatch", Method: "POST", Body: body, ContentType: "application/json"})
	if err != nil {
		return nil, fmt.Errorf("osv querybatch: %w", err)
	}
	var out osvBatchResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("osv querybatch: decoding response: %w", err)
	}
	if len(out.Results) != len(chunk) {
		return nil, fmt.Errorf("osv querybatch: %d results for %d queries", len(out.Results), len(chunk))
	}
	var more []osvQuery
	for i, r := range out.Results {
		for _, v := range r.Vulns {
			if validID.MatchString(v.ID) {
				idSet[v.ID] = true
			}
		}
		if r.NextPageToken != "" {
			q := chunk[i]
			q.PageToken = r.NextPageToken
			more = append(more, q)
		}
	}
	return more, nil
}

// fetchVulns fetches full OSV records by ID from api.osv.dev, with a small
// worker pool. These are lookups of public IDs, not inventory data. It
// returns what it could get; failures are summarized in the error.
func fetchVulns(ctx context.Context, fc *fetch.Client, apiBase string, ids []string, source string) ([]model.Advisory, error) {
	results := make([]*model.Advisory, len(ids))
	var mu sync.Mutex
	var failures []string
	forEachLimit(len(ids), onlineVulnWorkers, func(i int) {
		a, err := fetchVuln(ctx, fc, apiBase, ids[i], source)
		if err != nil {
			mu.Lock()
			failures = append(failures, ids[i]+": "+err.Error())
			mu.Unlock()
			return
		}
		results[i] = a
	})
	var out []model.Advisory
	for _, a := range results {
		if a != nil {
			out = append(out, *a)
		}
	}
	if len(failures) > 0 {
		sort.Strings(failures)
		return out, fmt.Errorf("%d of %d OSV records could not be fetched (first: %s)", len(failures), len(ids), failures[0])
	}
	return out, nil
}

func fetchVuln(ctx context.Context, fc *fetch.Client, apiBase, id, source string) (*model.Advisory, error) {
	resp, err := fc.Do(ctx, fetch.Request{URL: apiBase + "/v1/vulns/" + url.PathEscape(id), MaxBody: 8 << 20})
	if err != nil {
		return nil, err
	}
	return parseOSV(resp.Body, source)
}
