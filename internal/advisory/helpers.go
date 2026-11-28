package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aditya9277/amipatched/internal/fetch"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/store"
)

// --- conditional requests ---

// validator holds HTTP cache validators for one URL.
type validator struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

// httpCache maps URL -> validators, for sources that read several files.
// It is saved as JSON in the source's Cursor.
type httpCache map[string]validator

// get performs a GET (or the request as given) with cache validators.
// notModified is true when the server answered 304. With --force the
// validators are not sent.
func (d *deps) get(ctx context.Context, req fetch.Request, v validator) (resp *fetch.Response, notModified bool, err error) {
	if !d.force {
		req.ETag, req.LastModified = v.ETag, v.LastModified
	}
	resp, err = d.fetch.Do(ctx, req)
	if errors.Is(err, fetch.ErrNotModified) {
		return nil, true, nil
	}
	return resp, false, err
}

// getAll fetches several files that together make up one source. If every
// file is unchanged it reports notModified. If any changed, the unchanged
// ones are fetched again without validators, because the source rebuilds
// its data from all files together.
func (d *deps) getAll(ctx context.Context, reqs []fetch.Request, cache httpCache) (bodies map[string][]byte, next httpCache, notModified bool, err error) {
	bodies = map[string][]byte{}
	next = httpCache{}
	var unchanged []fetch.Request
	for _, r := range reqs {
		resp, nm, err := d.get(ctx, r, cache[r.URL])
		if err != nil {
			return nil, nil, false, err
		}
		if nm {
			unchanged = append(unchanged, r)
			next[r.URL] = cache[r.URL]
			continue
		}
		bodies[r.URL] = resp.Body
		next[r.URL] = validator{ETag: resp.ETag, LastModified: resp.LastModified}
	}
	if len(unchanged) == len(reqs) {
		return nil, cache, true, nil
	}
	for _, r := range unchanged {
		resp, err := d.fetch.Do(ctx, r)
		if err != nil {
			return nil, nil, false, err
		}
		bodies[r.URL] = resp.Body
		next[r.URL] = validator{ETag: resp.ETag, LastModified: resp.LastModified}
	}
	return bodies, next, false, nil
}

// --- cursors ---

// loadCursor decodes a JSON cursor. A missing or corrupt cursor leaves v
// untouched, which makes the source do a full refresh: always safe.
func loadCursor(s string, v any) {
	if s != "" {
		_ = json.Unmarshal([]byte(s), v)
	}
}

// saveCursor encodes a JSON cursor.
func saveCursor(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// --- writing advisories ---

// batchWriter writes advisories in transactions of batchSize, so a 200 MB
// dump doesn't become one giant transaction.
//
// SQLite has one connection: while a batch is open no other store call can
// run from this goroutine. Sources therefore fetch first and write after.
type batchWriter struct {
	ctx       context.Context
	st        *store.Store
	w         *store.AdvisoryWriter
	batchSize int
	inBatch   int
	written   int
}

const defaultBatchSize = 5000

func newBatchWriter(ctx context.Context, st *store.Store) *batchWriter {
	return &batchWriter{ctx: ctx, st: st, batchSize: defaultBatchSize}
}

func (b *batchWriter) begin() error {
	if b.w != nil {
		return nil
	}
	w, err := b.st.BeginAdvisories(b.ctx)
	if err != nil {
		return err
	}
	b.w, b.inBatch = w, 0
	return nil
}

func (b *batchWriter) put(a *model.Advisory) error {
	if err := b.begin(); err != nil {
		return err
	}
	if err := b.w.Put(a); err != nil {
		return fmt.Errorf("storing %s: %w", a.ID, err)
	}
	b.written++
	b.inBatch++
	if b.inBatch >= b.batchSize {
		return b.commit()
	}
	return nil
}

func (b *batchWriter) delete(source, id string) error {
	if err := b.begin(); err != nil {
		return err
	}
	return b.w.Delete(source, id)
}

func (b *batchWriter) commit() error {
	if b.w == nil {
		return nil
	}
	err := b.w.Commit()
	b.w = nil
	return err
}

// abort rolls back an open batch. Call it with defer right after
// newBatchWriter; it does nothing after a successful commit.
func (b *batchWriter) abort() {
	if b.w != nil {
		_ = b.w.Rollback()
		b.w = nil
	}
}

// writeAll stores a slice of advisories and commits.
func writeAll(ctx context.Context, st *store.Store, advs []model.Advisory) error {
	bw := newBatchWriter(ctx, st)
	defer bw.abort()
	for i := range advs {
		if err := bw.put(&advs[i]); err != nil {
			return err
		}
	}
	return bw.commit()
}

// writeAndDelete upserts advisories and deletes others of one source in a
// single transaction.
func writeAndDelete(ctx context.Context, st *store.Store, advs []model.Advisory, source string, gone []string) error {
	w, err := st.BeginAdvisories(ctx)
	if err != nil {
		return err
	}
	for i := range advs {
		if err := w.Put(&advs[i]); err != nil {
			w.Rollback()
			return err
		}
	}
	for _, id := range gone {
		if err := w.Delete(source, id); err != nil {
			w.Rollback()
			return err
		}
	}
	return w.Commit()
}

// --- parsing helpers ---

// parseTime accepts the timestamp formats upstream feeds use. It returns
// the zero time if nothing matches.
func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02", "02 Jan 2006", "2 Jan 2006", time.RFC1123Z, time.RFC1123, "2006-01"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// timePtr returns a pointer to t, or nil for the zero time.
func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// validID matches identifiers we are willing to store: OSV, CVE, GHSA, PSF,
// vendor IDs. Anything else (control characters, paths, megabyte strings)
// is a malformed record.
var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$`)

// dedupe returns the unique non-empty strings in order of first appearance.
func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// normalizeLabel lowercases a severity label and maps GHSA's "moderate".
func normalizeLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "moderate":
		return "medium"
	case "unknown", "none", "":
		return ""
	}
	return s
}

// isNotModified reports an HTTP 304 from fetch.
func isNotModified(err error) bool { return errors.Is(err, fetch.ErrNotModified) }
