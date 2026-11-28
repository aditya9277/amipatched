package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/store"
)

// Online mode (the default, decision D4) asks api.osv.dev about the
// packages on this machine instead of downloading whole OSV dumps. It sends
// package names, ecosystems and versions, nothing else, and the app says so
// each time. Local mode (`online: false`, `--local`) never calls this.
//
// API: https://google.github.io/osv.dev/post-v1-querybatch/ — querybatch
// returns IDs with their modified time, so each record is fetched from
// /v1/vulns/{id} only when the cached copy is missing or older.

// osvAPIBase is a variable so tests can point it at a local server.
var osvAPIBase = "https://api.osv.dev"

// OnlineSource is the freshness entry for online checks.
const OnlineSource = model.SourceOSVOnline

// metaOnlineIDs holds the advisory IDs of the last successful query, so a
// rematch or a failed query can reuse that result from the cache.
const metaOnlineIDs = "online.last_ids"

const (
	onlineMaxAge      = 48 * time.Hour // same as the dumps
	onlineBatchSize   = 1000           // querybatch limit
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
			ID       string    `json:"id"`
			Modified time.Time `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// OnlineResult is the outcome of an online check.
type OnlineResult struct {
	Advisories []model.Advisory
	Queried    int  // unique package versions sent
	Cached     bool // the query failed: Advisories are the last successful result
}

func queryOnline(ctx context.Context, st *store.Store, fc *fetch.Client, items []model.Item, now time.Time) (*OnlineResult, error) {
	queries := onlineQueries(items)
	res := &OnlineResult{Queried: len(queries)}
	if len(queries) == 0 {
		return res, recordOnline(ctx, st, now, 0, nil)
	}
	// On failure, keep showing what the last good query found rather than
	// dropping those findings; the freshness entry records the failure (G7).
	fail := func(err error) (*OnlineResult, error) {
		res.Advisories, _ = lastOnline(ctx, st)
		res.Cached = true
		return res, errors.Join(err, recordOnline(ctx, st, now, 0, err))
	}
	ids, err := queryBatchIDs(ctx, fc, queries)
	if err != nil {
		return fail(err)
	}
	list := make([]string, 0, len(ids))
	for id := range ids {
		list = append(list, id)
	}
	sort.Strings(list)
	cached, err := st.Online(ctx, list)
	if err != nil {
		return fail(err)
	}
	var need []string
	for _, id := range list {
		c, ok := cached[id]
		if !ok || ids[id].IsZero() || c.Modified.Before(ids[id]) {
			need = append(need, id)
		}
	}
	fresh, fetchErr := fetchVulns(ctx, fc, osvAPIBase, need, OnlineSource)
	if err := st.PutOnline(ctx, fresh); err != nil {
		return fail(err)
	}
	for _, a := range fresh {
		cached[a.ID] = a
	}
	// A record that failed to refresh falls back to its older cached copy.
	for _, id := range list {
		if a, ok := cached[id]; ok {
			res.Advisories = append(res.Advisories, a)
		}
	}
	if err := st.SetMeta(ctx, metaOnlineIDs, strings.Join(list, "\n")); err != nil {
		return fail(err)
	}
	return res, errors.Join(fetchErr, recordOnline(ctx, st, now, len(res.Advisories), fetchErr))
}

// lastOnline returns the last successful online result from the cache.
func lastOnline(ctx context.Context, st *store.Store) ([]model.Advisory, error) {
	v, err := st.GetMeta(ctx, metaOnlineIDs)
	if err != nil || v == "" {
		return nil, err
	}
	ids := strings.Split(v, "\n")
	cached, err := st.Online(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]model.Advisory, 0, len(cached))
	for _, id := range ids {
		if a, ok := cached[id]; ok {
			out = append(out, a)
		}
	}
	return out, nil
}

// recordOnline saves the freshness entry. A partial failure counts as a
// failure: some records are missing, so the report must not look complete.
func recordOnline(ctx context.Context, st *store.Store, now time.Time, n int, failure error) error {
	prev, err := st.GetSource(ctx, OnlineSource)
	if err != nil {
		return err
	}
	prev.MaxAge, prev.LastAttempt = onlineMaxAge, now
	if failure != nil {
		prev.LastError = failure.Error()
	} else {
		prev.LastSuccess, prev.LastError, prev.Records = now, "", n
	}
	return st.PutSource(ctx, prev)
}

// onlineQueries builds one query per unique (ecosystem, name, version).
// Items without a version are skipped: a version-less query would return
// every advisory ever published for the package.
//
// Distro advisories are keyed by source package (openssl, not libssl3), the
// same key the matcher uses, so OS packages are queried by source name and
// source version (Debian binNMUs add "+b1" to the binary version only).
func onlineQueries(items []model.Item) []osvQuery {
	seen := map[osvQuery]bool{}
	var out []osvQuery
	for _, it := range items {
		name, ver := it.Name, it.Version
		if it.Kind == model.KindOSPackage {
			if src := it.Meta["source_name"]; src != "" {
				name = src
			}
			if src := it.Meta["source_version"]; src != "" {
				ver = src
			}
		}
		if !model.IsOSVEcosystem(it.Ecosystem) || name == "" || ver == "" || it.Meta[model.MetaPrivateSource] == "true" {
			continue
		}
		q := osvQuery{Package: osvQueryPackage{Name: name, Ecosystem: it.Ecosystem}, Version: ver}
		if !seen[q] {
			seen[q] = true
			out = append(out, q)
		}
	}
	return out
}

// queryBatchIDs runs querybatch in chunks and follows next_page_token. It
// returns each advisory ID with its modified time.
func queryBatchIDs(ctx context.Context, fc *fetch.Client, queries []osvQuery) (map[string]time.Time, error) {
	idSet := map[string]time.Time{}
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
	return idSet, nil
}

// queryBatchOnce posts one chunk, adds IDs to idSet and returns the queries
// that have more pages.
func queryBatchOnce(ctx context.Context, fc *fetch.Client, chunk []osvQuery, idSet map[string]time.Time) ([]osvQuery, error) {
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
			if !validID.MatchString(v.ID) {
				continue
			}
			if prev, ok := idSet[v.ID]; !ok || v.Modified.After(prev) {
				idSet[v.ID] = v.Modified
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
