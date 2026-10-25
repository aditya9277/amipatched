package advisory

import (
	"context"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/amipatched/amipatched/internal/fetch"
	"github.com/amipatched/amipatched/internal/store"
)

// Source is one upstream feed adapter. Each source lives in its own
// source_*.go file and knows how to fetch and convert exactly one feed.
type Source interface {
	// Name is the stable source name used in `amipatched sync --source` and
	// in the freshness table ("osv:npm", "nodejs", "kev", ...).
	Name() string
	// MaxAge is how old the data may get before reports call it stale
	// (Rule D-5). Sync also skips a source synced within MaxAge/4.
	MaxAge() time.Duration
	// Sync fetches and stores the source's data.
	Sync(ctx context.Context, d *deps) (syncResult, error)
}

// deps is what a source gets to do its job.
type deps struct {
	store *store.Store
	fetch *fetch.Client
	// prev is the state saved after the previous sync: cache validators,
	// cursor and record count.
	prev  store.SourceState
	force bool // ignore cache validators and cursors: fetch everything again
	now   time.Time
	logf  func(format string, args ...any)
}

// syncResult is what a source reports back.
type syncResult struct {
	Records     int  // records the source now holds (or wrote this run)
	NotModified bool // upstream unchanged since the last sync (HTTP 304)
	// New cache validators and cursor to save. They are only saved when the
	// sync succeeded and something changed.
	ETag         string
	LastModified string
	Cursor       string
}

// Concurrency: four sources at a time keeps the big downloads from
// starving each other without hammering anyone.
const sourceWorkers = 4

// defaultSources builds every source with production URLs. osv:<eco>
// sources are added for each ecosystem in use.
func defaultSources(ecosystems []string) []Source {
	var out []Source
	for _, eco := range ecosystems {
		out = append(out, newOSVSource(eco))
	}
	return append(out,
		newGovulndbSource(),
		newNodejsSource(),
		newPHPSource(),
		newPythonSource(),
		newDotnetSource(),
		newRubySource(),
		newJavaSource(),
		newRustSource(),
		newRuntimeOSVSource(),
		newBitnamiSource(),
		newKEVSource(),
		newEPSSSource(),
		newEOLSource(),
		newHeadsUpSource(),
		newSSVCSource(),
	)
}

// sourceNames lists the static source names; per-ecosystem OSV sources are
// shown as "osv".
func sourceNames() []string {
	names := []string{"osv"}
	for _, s := range defaultSources(nil) {
		names = append(names, s.Name())
	}
	return names
}

func syncAll(ctx context.Context, st *store.Store, fc *fetch.Client, opts SyncOptions) (*SyncReport, error) {
	ecos := append([]string(nil), opts.Ecosystems...)
	// An explicit "--source osv:Maven" syncs that ecosystem even if the
	// last inventory didn't contain it.
	for _, f := range opts.Sources {
		if eco, ok := strings.CutPrefix(f, "osv:"); ok && eco != "" {
			ecos = append(ecos, eco)
		}
	}
	return runSources(ctx, st, fc, defaultSources(dedupeSorted(ecos)), opts)
}

// runSources runs the selected sources and records each one's freshness.
// A failing source never fails the whole sync: its error is saved as
// LastError and shows up as staleness (guarantee G7).
func runSources(ctx context.Context, st *store.Store, fc *fetch.Client, all []Source, opts SyncOptions) (*SyncReport, error) {
	if st == nil || fc == nil {
		return nil, fmt.Errorf("advisory sync needs a store and a fetch client")
	}
	opts.Logf = safeLogf(opts.Logf)
	if opts.Now == nil {
		opts.Now = time.Now
	}
	selected, unknown := selectSources(all, opts.Sources)
	report := &SyncReport{}
	for _, name := range unknown {
		report.Sources = append(report.Sources, SourceResult{Name: name, Error: "unknown source; see `amipatched sync --list`"})
	}

	// SSVC enrichment looks up CVEs found by the runtime sources, so it runs
	// after everything else.
	var first, last []Source
	for _, s := range selected {
		if _, ok := s.(*ssvcSource); ok {
			last = append(last, s)
		} else {
			first = append(first, s)
		}
	}
	report.Sources = append(report.Sources, runPool(ctx, st, fc, first, opts)...)
	report.Sources = append(report.Sources, runPool(ctx, st, fc, last, opts)...)
	return report, ctx.Err()
}

// runPool runs sources with a small worker pool. Results keep input order.
func runPool(ctx context.Context, st *store.Store, fc *fetch.Client, sources []Source, opts SyncOptions) []SourceResult {
	results := make([]SourceResult, len(sources))
	forEachLimit(len(sources), sourceWorkers, func(i int) {
		results[i] = runOne(ctx, st, fc, sources[i], opts)
	})
	return results
}

// runOne syncs one source and saves its state.
func runOne(ctx context.Context, st *store.Store, fc *fetch.Client, src Source, opts SyncOptions) SourceResult {
	name := src.Name()
	res := SourceResult{Name: name}
	if err := ctx.Err(); err != nil {
		res.Error = err.Error()
		return res
	}
	now := opts.Now()
	prev, err := st.GetSource(ctx, name)
	if err != nil {
		res.Error = "reading source state: " + err.Error()
		return res
	}
	if !opts.Force && isFresh(prev, src.MaxAge(), now) {
		opts.Logf("%s: fresh (synced %s ago), skipping", name, now.Sub(prev.LastSuccess).Round(time.Minute))
		res.Records, res.NotModified = prev.Records, true
		return res
	}

	start := time.Now()
	d := &deps{store: st, fetch: fc, prev: prev, force: opts.Force, now: now, logf: opts.Logf}
	out, syncErr := protectedSync(ctx, src, d)
	res.Duration = time.Since(start)

	state := prev
	state.Name = name
	state.MaxAge = src.MaxAge()
	state.LastAttempt = now
	switch {
	case syncErr != nil:
		// Keep LastSuccess and validators as they were: the old data is
		// still there, and it is now visibly getting older.
		state.LastError = syncErr.Error()
		res.Error = syncErr.Error()
		opts.Logf("%s: failed: %v", name, syncErr)
	case out.NotModified:
		state.LastSuccess, state.LastError = now, ""
		res.NotModified, res.Records = true, prev.Records
		opts.Logf("%s: not modified", name)
	default:
		state.LastSuccess, state.LastError = now, ""
		state.Records = out.Records
		state.ETag, state.LastModified, state.Cursor = out.ETag, out.LastModified, out.Cursor
		res.Records = out.Records
		opts.Logf("%s: %d records", name, out.Records)
	}
	if err := st.PutSource(ctx, state); err != nil && res.Error == "" {
		res.Error = "saving source state: " + err.Error()
	}
	return res
}

// protectedSync turns a panic in a parser into an ordinary error, so one
// broken adapter can't take down the whole sync.
func protectedSync(ctx context.Context, src Source, d *deps) (out syncResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			d.logf("%s: panic: %v\n%s", src.Name(), r, debug.Stack())
			err = fmt.Errorf("internal error in %s adapter: %v", src.Name(), r)
		}
	}()
	return src.Sync(ctx, d)
}

// isFresh reports whether a source synced recently enough to skip.
func isFresh(prev store.SourceState, maxAge time.Duration, now time.Time) bool {
	if prev.LastSuccess.IsZero() || prev.LastError != "" {
		return false
	}
	age := now.Sub(prev.LastSuccess)
	return age >= 0 && age < maxAge/4
}

// selectSources applies the --source filter. "osv" selects every osv:<eco>
// source. Names that match nothing are returned as unknown.
func selectSources(all []Source, filter []string) (selected []Source, unknown []string) {
	if len(filter) == 0 {
		return all, nil
	}
	used := map[string]bool{}
	for _, s := range all {
		for _, f := range filter {
			if f == s.Name() || (f == "osv" && strings.HasPrefix(s.Name(), "osv:")) {
				selected = append(selected, s)
				used[f] = true
				break
			}
		}
	}
	for _, f := range filter {
		if !used[f] && f != "osv" { // "osv" with no ecosystems in use is fine
			unknown = append(unknown, f)
		}
	}
	return selected, unknown
}

// safeLogf returns a logger that is never nil and safe to call from the
// worker goroutines.
func safeLogf(logf func(string, ...any)) func(string, ...any) {
	if logf == nil {
		return func(string, ...any) {}
	}
	var mu sync.Mutex
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logf(format, args...)
	}
}

// forEachLimit calls fn(0..n-1) with at most limit calls running at once.
func forEachLimit(n, limit int, fn func(i int)) {
	if limit < 1 {
		limit = 1
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

// dedupeSorted returns the unique non-empty strings, sorted.
func dedupeSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
