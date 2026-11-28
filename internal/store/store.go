// Package store is amipatched's local SQLite database: advisory data, scan
// history, plans, the change journal index and consent state.
//
// The database file is created 0600. All values that are complex are stored as
// JSON so the schema stays small and readable for people forking the project.
package store

import (
	"bytes"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aditya9277/amipatched/internal/model"

	_ "modernc.org/sqlite" // pure-Go driver: static, CGO-free builds
)

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
	// badRecords counts stored advisories that couldn't be decoded. They are
	// skipped (one corrupt record must not break a scan) and reported.
	badRecords atomic.Int64
}

// ErrNotFound is returned when a record doesn't exist.
var ErrNotFound = errors.New("not found")

// Open opens (creating if needed) the database at path and applies migrations.
func Open(path string) (*Store, error) {
	// Create the file with restrictive permissions before SQLite touches it.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: one writer; keeps behaviour simple and deterministic
	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// OpenMemory opens an in-memory store (tests).
func OpenMemory() (*Store, error) {
	db, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	return s, s.migrate(context.Background())
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the handle for packages that need custom queries in a transaction.
func (s *Store) DB() *sql.DB { return s.db }

var migrations = []string{
	// 1: initial schema
	`
CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE sources (
  name TEXT PRIMARY KEY,
  last_success INTEGER, last_attempt INTEGER,
  last_error TEXT, max_age_s INTEGER NOT NULL DEFAULT 172800,
  records INTEGER NOT NULL DEFAULT 0,
  etag TEXT, last_modified TEXT, cursor TEXT
);

CREATE TABLE advisories (
  id TEXT NOT NULL, source TEXT NOT NULL,
  modified INTEGER, malicious INTEGER NOT NULL DEFAULT 0, withdrawn INTEGER NOT NULL DEFAULT 0,
  body BLOB NOT NULL, -- zlib-compressed JSON
  PRIMARY KEY (source, id)
);
CREATE TABLE affected_index (
  ecosystem TEXT NOT NULL, package TEXT NOT NULL,
  source TEXT NOT NULL, advisory_id TEXT NOT NULL,
  FOREIGN KEY (source, advisory_id) REFERENCES advisories(source, id) ON DELETE CASCADE
);
CREATE INDEX affected_lookup ON affected_index(ecosystem, package);
CREATE INDEX affected_adv ON affected_index(source, advisory_id);
CREATE TABLE aliases (alias TEXT NOT NULL, source TEXT NOT NULL, advisory_id TEXT NOT NULL);
CREATE INDEX aliases_lookup ON aliases(alias);

CREATE TABLE kev (cve TEXT PRIMARY KEY, date_added INTEGER, ransomware INTEGER, name TEXT);
CREATE TABLE epss (cve TEXT PRIMARY KEY, score REAL, percentile REAL);
CREATE TABLE ssvc (cve TEXT PRIMARY KEY, exploitation TEXT, automatable TEXT, technical_impact TEXT);
CREATE TABLE eol (product TEXT NOT NULL, cycle TEXT NOT NULL, source TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (product, cycle, source));
CREATE TABLE headsup (id TEXT PRIMARY KEY, product TEXT, published INTEGER, body TEXT NOT NULL);

CREATE TABLE inventories (id TEXT PRIMARY KEY, scanned_at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE reports (id INTEGER PRIMARY KEY AUTOINCREMENT, inventory_id TEXT, generated_at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE finding_seen (id TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, bucket TEXT, notified_bucket TEXT);

CREATE TABLE plans (id TEXT PRIMARY KEY, hash TEXT NOT NULL, created_at INTEGER NOT NULL, status TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE changes (id TEXT PRIMARY KEY, plan_id TEXT, undo_of TEXT, status TEXT NOT NULL, started_at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE INDEX changes_plan ON changes(plan_id);
CREATE INDEX changes_undo ON changes(undo_of);
CREATE TABLE consent_events (at INTEGER NOT NULL, plan_id TEXT, outcome TEXT NOT NULL, channel TEXT);
`,
	// 2: records fetched in online mode, kept so unchanged ones aren't fetched
	// again. Kept apart from advisories: online results are only used for the
	// IDs the latest query returned, never matched on their own.
	`
CREATE TABLE online_cache (id TEXT PRIMARY KEY, modified INTEGER, body BLOB NOT NULL);
`,
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	err := s.db.QueryRowContext(ctx, `SELECT v FROM schema_version`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO schema_version (v) VALUES (0)`); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE schema_version SET v = ?`, i+1); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func unix(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}

func fromUnix(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return time.Unix(n.Int64, 0).UTC()
}

// --- meta key/value ---

// GetMeta returns a meta value ("" if missing).
func (s *Store) GetMeta(ctx context.Context, k string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM meta WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetMeta sets a meta value.
func (s *Store) SetMeta(ctx context.Context, k, v string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

// --- sources ---

// SourceState is the sync bookkeeping for one source.
type SourceState struct {
	model.SourceStatus
	ETag         string
	LastModified string
	Cursor       string // source-specific incremental cursor (e.g. newest modified timestamp)
}

// GetSource returns the state of a source (zero value if never synced).
func (s *Store) GetSource(ctx context.Context, name string) (SourceState, error) {
	var st SourceState
	var ls, la sql.NullInt64
	var lerr, etag, lm, cur sql.NullString
	var maxAge int64
	err := s.db.QueryRowContext(ctx, `SELECT last_success, last_attempt, last_error, max_age_s, records, etag, last_modified, cursor FROM sources WHERE name = ?`, name).
		Scan(&ls, &la, &lerr, &maxAge, &st.Records, &etag, &lm, &cur)
	st.Name = name
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.LastSuccess, st.LastAttempt = fromUnix(ls), fromUnix(la)
	st.LastError, st.ETag, st.LastModified, st.Cursor = lerr.String, etag.String, lm.String, cur.String
	st.MaxAge = time.Duration(maxAge) * time.Second
	return st, nil
}

// PutSource saves the state of a source.
func (s *Store) PutSource(ctx context.Context, st SourceState) error {
	maxAge := int64(st.MaxAge / time.Second)
	if maxAge <= 0 {
		maxAge = 172800
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO sources (name, last_success, last_attempt, last_error, max_age_s, records, etag, last_modified, cursor)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(name) DO UPDATE SET last_success=excluded.last_success, last_attempt=excluded.last_attempt,
 last_error=excluded.last_error, max_age_s=excluded.max_age_s, records=excluded.records,
 etag=excluded.etag, last_modified=excluded.last_modified, cursor=excluded.cursor`,
		st.Name, unix(st.LastSuccess), unix(st.LastAttempt), st.LastError, maxAge, st.Records, st.ETag, st.LastModified, st.Cursor)
	return err
}

// Sources returns every source's status, with Stale computed against now.
func (s *Store) Sources(ctx context.Context, now time.Time) ([]model.SourceStatus, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, n)
	}
	rows.Close()
	out := make([]model.SourceStatus, 0, len(names))
	for _, n := range names {
		st, err := s.GetSource(ctx, n)
		if err != nil {
			return nil, err
		}
		ss := st.SourceStatus
		ss.Stale = ss.LastSuccess.IsZero() || now.Sub(ss.LastSuccess) > ss.MaxAge
		out = append(out, ss)
	}
	return out, nil
}

// --- advisories ---

// AdvisoryWriter batches advisory upserts in one transaction.
type AdvisoryWriter struct {
	tx  *sql.Tx
	ctx context.Context
	n   int
}

// BeginAdvisories starts a batch write.
func (s *Store) BeginAdvisories(ctx context.Context) (*AdvisoryWriter, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &AdvisoryWriter{tx: tx, ctx: ctx}, nil
}

// Put upserts one advisory and its index rows.
func (w *AdvisoryWriter) Put(a *model.Advisory) error {
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if _, err := w.tx.ExecContext(w.ctx, `DELETE FROM affected_index WHERE source = ? AND advisory_id = ?`, a.Source, a.ID); err != nil {
		return err
	}
	if _, err := w.tx.ExecContext(w.ctx, `DELETE FROM aliases WHERE source = ? AND advisory_id = ?`, a.Source, a.ID); err != nil {
		return err
	}
	withdrawn := 0
	if a.Withdrawn != nil {
		withdrawn = 1
	}
	mal := 0
	if a.Malicious {
		mal = 1
	}
	if _, err := w.tx.ExecContext(w.ctx, `INSERT INTO advisories (id, source, modified, malicious, withdrawn, body) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(source, id) DO UPDATE SET modified=excluded.modified, malicious=excluded.malicious, withdrawn=excluded.withdrawn, body=excluded.body`,
		a.ID, a.Source, unix(a.Modified), mal, withdrawn, compress(body)); err != nil {
		return err
	}
	seen := map[[2]string]bool{}
	for _, af := range a.Affected {
		key := [2]string{af.Ecosystem, normalizePkg(af.Ecosystem, af.Package)}
		if seen[key] || af.Package == "" {
			continue
		}
		seen[key] = true
		if _, err := w.tx.ExecContext(w.ctx, `INSERT INTO affected_index (ecosystem, package, source, advisory_id) VALUES (?, ?, ?, ?)`, key[0], key[1], a.Source, a.ID); err != nil {
			return err
		}
	}
	for _, al := range append([]string{a.ID}, a.Aliases...) {
		if _, err := w.tx.ExecContext(w.ctx, `INSERT INTO aliases (alias, source, advisory_id) VALUES (?, ?, ?)`, al, a.Source, a.ID); err != nil {
			return err
		}
	}
	w.n++
	return nil
}

// DeleteSource removes every advisory from a source (used before a full reload).
func (w *AdvisoryWriter) DeleteSource(source string) error {
	// aliases has no foreign key (an alias may outlive one source's record), so
	// remove its rows explicitly; affected_index rows cascade.
	if _, err := w.tx.ExecContext(w.ctx, `DELETE FROM aliases WHERE source = ?`, source); err != nil {
		return err
	}
	_, err := w.tx.ExecContext(w.ctx, `DELETE FROM advisories WHERE source = ?`, source)
	return err
}

// Delete removes one advisory.
func (w *AdvisoryWriter) Delete(source, id string) error {
	if _, err := w.tx.ExecContext(w.ctx, `DELETE FROM aliases WHERE source = ? AND advisory_id = ?`, source, id); err != nil {
		return err
	}
	_, err := w.tx.ExecContext(w.ctx, `DELETE FROM advisories WHERE source = ? AND id = ?`, source, id)
	return err
}

// Count is the number of advisories written in this batch.
func (w *AdvisoryWriter) Count() int { return w.n }

// Commit commits the batch.
func (w *AdvisoryWriter) Commit() error { return w.tx.Commit() }

// Rollback abandons the batch.
func (w *AdvisoryWriter) Rollback() error { return w.tx.Rollback() }

// normalizePkg lowercases names in case-insensitive ecosystems and applies
// PEP 503 normalization for PyPI, so lookups match regardless of spelling.
func normalizePkg(eco, name string) string {
	switch {
	case eco == "PyPI":
		n := strings.ToLower(name)
		n = strings.NewReplacer("_", "-", ".", "-").Replace(n)
		for strings.Contains(n, "--") {
			n = strings.ReplaceAll(n, "--", "-")
		}
		return n
	case eco == "npm", eco == "Go", eco == "Maven", eco == "crates.io", eco == "RubyGems", eco == model.RuntimeEcosystem:
		return name // case-sensitive or already canonical
	case eco == "Packagist", eco == "NuGet", eco == "VSCode":
		return strings.ToLower(name)
	}
	return name
}

// NormalizePackage exposes the index normalization for matchers.
func NormalizePackage(eco, name string) string { return normalizePkg(eco, name) }

// AdvisoriesFor returns advisories affecting a package in an ecosystem.
// For distro ecosystems ("Debian:12") the ecosystem must match exactly.
func (s *Store) AdvisoriesFor(ctx context.Context, ecosystem, pkg string) ([]model.Advisory, error) {
	return s.queryAdvisories(ctx, `
SELECT a.body FROM affected_index i JOIN advisories a ON a.source = i.source AND a.id = i.advisory_id
WHERE i.ecosystem = ? AND i.package = ? AND a.withdrawn = 0`, ecosystem, normalizePkg(ecosystem, pkg))
}

func (s *Store) queryAdvisories(ctx context.Context, q string, args ...any) ([]model.Advisory, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Advisory
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		raw, err := decompress(body)
		if err != nil {
			s.badRecords.Add(1)
			continue
		}
		var a model.Advisory
		if err := json.Unmarshal(raw, &a); err != nil {
			s.badRecords.Add(1)
			continue
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// BadRecords is how many stored advisories were skipped because they couldn't
// be decoded since the store was opened (a resync fixes them).
func (s *Store) BadRecords() int64 { return s.badRecords.Load() }

func compress(b []byte) []byte {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

func decompress(b []byte) ([]byte, error) {
	if len(b) > 0 && b[0] == '{' { // uncompressed JSON
		return b, nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, 16<<20))
}

// --- online-mode cache ---

// PutOnline caches advisories fetched from api.osv.dev.
func (s *Store) PutOnline(ctx context.Context, advs []model.Advisory) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i := range advs {
		body, err := json.Marshal(&advs[i])
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO online_cache (id, modified, body) VALUES (?, ?, ?)`,
			advs[i].ID, unix(advs[i].Modified), compress(body)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Online returns the cached advisories among ids. Missing or unreadable
// records are left out.
func (s *Store) Online(ctx context.Context, ids []string) (map[string]model.Advisory, error) {
	out := map[string]model.Advisory{}
	for _, id := range ids {
		var raw []byte
		err := s.db.QueryRowContext(ctx, `SELECT body FROM online_cache WHERE id = ?`, id).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		body, err := decompress(raw)
		if err != nil {
			continue
		}
		var a model.Advisory
		if json.Unmarshal(body, &a) == nil {
			out[id] = a
		}
	}
	return out, nil
}

// AdvisoryByAlias finds advisories by ID or alias (e.g. a CVE).
func (s *Store) AdvisoryByAlias(ctx context.Context, alias string) ([]model.Advisory, error) {
	return s.queryAdvisories(ctx, `
SELECT a.body FROM aliases x JOIN advisories a ON a.source = x.source AND a.id = x.advisory_id WHERE x.alias = ?`, alias)
}

// AdvisoryCount returns the number of stored advisories per source.
func (s *Store) AdvisoryCount(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, COUNT(*) FROM advisories GROUP BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var src string
		var n int
		if err := rows.Scan(&src, &n); err != nil {
			return nil, err
		}
		out[src] = n
	}
	return out, rows.Err()
}

// --- exploitation and EOL data ---

// ReplaceKEV replaces the whole KEV table.
func (s *Store) ReplaceKEV(ctx context.Context, entries []model.KEVEntry) error {
	return s.replace(ctx, `DELETE FROM kev`, `INSERT OR REPLACE INTO kev (cve, date_added, ransomware, name) VALUES (?, ?, ?, ?)`, len(entries), func(i int) []any {
		e := entries[i]
		r := 0
		if e.Ransomware {
			r = 1
		}
		return []any{e.CVE, unix(e.DateAdded), r, e.Name}
	})
}

// ReplaceEPSS replaces the whole EPSS table.
func (s *Store) ReplaceEPSS(ctx context.Context, scores []model.EPSSScore) error {
	return s.replace(ctx, `DELETE FROM epss`, `INSERT OR REPLACE INTO epss (cve, score, percentile) VALUES (?, ?, ?)`, len(scores), func(i int) []any {
		return []any{scores[i].CVE, scores[i].Score, scores[i].Percentile}
	})
}

// UpsertSSVC stores Vulnrichment SSVC entries.
func (s *Store) UpsertSSVC(ctx context.Context, entries []model.SSVC) error {
	return s.replace(ctx, ``, `INSERT OR REPLACE INTO ssvc (cve, exploitation, automatable, technical_impact) VALUES (?, ?, ?, ?)`, len(entries), func(i int) []any {
		e := entries[i]
		return []any{e.CVE, e.Exploitation, e.Automatable, e.TechnicalImpact}
	})
}

// ReplaceEOL replaces all EOL cycles from one source.
func (s *Store) ReplaceEOL(ctx context.Context, source string, cycles []model.EOLCycle) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM eol WHERE source = ?`, source); err != nil {
		tx.Rollback()
		return err
	}
	for _, c := range cycles {
		c.Source = source
		b, _ := json.Marshal(c)
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO eol (product, cycle, source, body) VALUES (?, ?, ?, ?)`, c.Product, c.Cycle, source, string(b)); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// EOLCycles returns all known cycles for a product, from every source.
// Callers decide precedence (vendor sources override endoflife.date).
func (s *Store) EOLCycles(ctx context.Context, product string) ([]model.EOLCycle, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT body FROM eol WHERE product = ?`, product)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.EOLCycle
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var c model.EOLCycle
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// KEV returns the KEV entry for a CVE, if listed.
func (s *Store) KEV(ctx context.Context, cve string) (*model.KEVEntry, error) {
	var e model.KEVEntry
	var da sql.NullInt64
	var r int
	var name sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT cve, date_added, ransomware, name FROM kev WHERE cve = ?`, cve).Scan(&e.CVE, &da, &r, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.DateAdded, e.Ransomware, e.Name = fromUnix(da), r == 1, name.String
	return &e, nil
}

// EPSS returns the EPSS score for a CVE, if known.
func (s *Store) EPSS(ctx context.Context, cve string) (*model.EPSSScore, error) {
	var e model.EPSSScore
	err := s.db.QueryRowContext(ctx, `SELECT cve, score, percentile FROM epss WHERE cve = ?`, cve).Scan(&e.CVE, &e.Score, &e.Percentile)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// SSVCFor returns SSVC data for a CVE, if known.
func (s *Store) SSVCFor(ctx context.Context, cve string) (*model.SSVC, error) {
	var e model.SSVC
	err := s.db.QueryRowContext(ctx, `SELECT cve, exploitation, automatable, technical_impact FROM ssvc WHERE cve = ?`, cve).Scan(&e.CVE, &e.Exploitation, &e.Automatable, &e.TechnicalImpact)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// PutHeadsUp stores a pre-announcement.
func (s *Store) PutHeadsUp(ctx context.Context, h model.HeadsUp) error {
	b, _ := json.Marshal(h)
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO headsup (id, product, published, body) VALUES (?, ?, ?, ?)`, h.ID, h.Product, unix(h.Published), string(b))
	return err
}

// HeadsUpSince returns pre-announcements published after t.
func (s *Store) HeadsUpSince(ctx context.Context, t time.Time) ([]model.HeadsUp, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT body FROM headsup WHERE published > ? ORDER BY published DESC`, t.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.HeadsUp
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var h model.HeadsUp
		if err := json.Unmarshal([]byte(body), &h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) replace(ctx context.Context, del, ins string, n int, row func(int) []any) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if del != "" {
		if _, err := tx.ExecContext(ctx, del); err != nil {
			tx.Rollback()
			return err
		}
	}
	stmt, err := tx.PrepareContext(ctx, ins)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer stmt.Close()
	for i := 0; i < n; i++ {
		if _, err := stmt.ExecContext(ctx, row(i)...); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// --- inventories, reports, finding history ---

// PutInventory stores an inventory.
func (s *Store) PutInventory(ctx context.Context, inv *model.Inventory) error {
	b, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT OR REPLACE INTO inventories (id, scanned_at, body) VALUES (?, ?, ?)`, inv.ID, inv.ScannedAt.Unix(), string(b))
	if err != nil {
		return err
	}
	// Keep the last 30 inventories.
	_, err = s.db.ExecContext(ctx, `DELETE FROM inventories WHERE id NOT IN (SELECT id FROM inventories ORDER BY scanned_at DESC LIMIT 30)`)
	return err
}

// LatestInventory returns the most recent inventory.
func (s *Store) LatestInventory(ctx context.Context) (*model.Inventory, error) {
	var body string
	err := s.db.QueryRowContext(ctx, `SELECT body FROM inventories ORDER BY scanned_at DESC LIMIT 1`).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var inv model.Inventory
	return &inv, json.Unmarshal([]byte(body), &inv)
}

// PutReport stores a report.
func (s *Store) PutReport(ctx context.Context, r *model.Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO reports (inventory_id, generated_at, body) VALUES (?, ?, ?)`, r.InventoryID, r.GeneratedAt.Unix(), string(b))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM reports WHERE id NOT IN (SELECT id FROM reports ORDER BY generated_at DESC, id DESC LIMIT 30)`)
	return err
}

// LatestReport returns the most recent report (offset 0) or an older one.
func (s *Store) LatestReport(ctx context.Context, offset int) (*model.Report, error) {
	var body string
	err := s.db.QueryRowContext(ctx, `SELECT body FROM reports ORDER BY generated_at DESC, id DESC LIMIT 1 OFFSET ?`, offset).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var r model.Report
	return &r, json.Unmarshal([]byte(body), &r)
}

// SeenFinding records a finding sighting and returns when it was first seen and
// the bucket it was last notified at.
func (s *Store) SeenFinding(ctx context.Context, id string, bucket model.Bucket, now time.Time) (firstSeen time.Time, notified model.Bucket, err error) {
	var fs sql.NullInt64
	var nb sql.NullString
	err = s.db.QueryRowContext(ctx, `SELECT first_seen, notified_bucket FROM finding_seen WHERE id = ?`, id).Scan(&fs, &nb)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = s.db.ExecContext(ctx, `INSERT INTO finding_seen (id, first_seen, last_seen, bucket) VALUES (?, ?, ?, ?)`, id, now.Unix(), now.Unix(), string(bucket))
		return now, "", err
	}
	if err != nil {
		return time.Time{}, "", err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE finding_seen SET last_seen = ?, bucket = ? WHERE id = ?`, now.Unix(), string(bucket), id)
	return fromUnix(fs), model.Bucket(nb.String), err
}

// NotifiedBucket returns the bucket a finding was last notified at ("" if never).
func (s *Store) NotifiedBucket(ctx context.Context, id string) (model.Bucket, error) {
	var nb sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT notified_bucket FROM finding_seen WHERE id = ?`, id).Scan(&nb)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return model.Bucket(nb.String), err
}

// MarkNotified records that a finding was notified at a bucket.
func (s *Store) MarkNotified(ctx context.Context, id string, bucket model.Bucket) error {
	_, err := s.db.ExecContext(ctx, `UPDATE finding_seen SET notified_bucket = ? WHERE id = ?`, string(bucket), id)
	return err
}

// --- plans and changes ---

// Plan statuses.
const (
	PlanPending  = "pending"
	PlanApplied  = "applied"
	PlanDeclined = "declined"
	PlanStale    = "stale"
)

// PutPlan stores a sealed plan.
func (s *Store) PutPlan(ctx context.Context, p *model.Plan) error {
	if p.Hash == "" || p.Hash != p.ComputeHash() {
		return errors.New("plan is not sealed")
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO plans (id, hash, created_at, status, body) VALUES (?, ?, ?, ?, ?)`, p.ID, p.Hash, p.CreatedAt.Unix(), PlanPending, string(b))
	return err
}

// GetPlan loads a plan and verifies its hash (tamper check on the local store).
func (s *Store) GetPlan(ctx context.Context, id string) (*model.Plan, string, error) {
	var body, hash, status string
	err := s.db.QueryRowContext(ctx, `SELECT body, hash, status FROM plans WHERE id = ?`, id).Scan(&body, &hash, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	var p model.Plan
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return nil, "", err
	}
	if p.Hash != hash || p.ComputeHash() != hash {
		return nil, "", fmt.Errorf("plan %s failed its integrity check; create a new plan", id)
	}
	return &p, status, nil
}

// SetPlanStatus updates a plan's status.
func (s *Store) SetPlanStatus(ctx context.Context, id, status string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE plans SET status = ? WHERE id = ?`, status, id)
	return err
}

// PutChange stores or updates a change record.
func (s *Store) PutChange(ctx context.Context, c *model.Change) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO changes (id, plan_id, undo_of, status, started_at, body) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET status=excluded.status, body=excluded.body`, c.ID, c.PlanID, c.UndoOf, string(c.Status), c.StartedAt.Unix(), string(b))
	return err
}

// GetChange loads a change.
func (s *Store) GetChange(ctx context.Context, id string) (*model.Change, error) {
	var body string
	err := s.db.QueryRowContext(ctx, `SELECT body FROM changes WHERE id = ?`, id).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var c model.Change
	return &c, json.Unmarshal([]byte(body), &c)
}

// ChangesForPlan lists the changes made for one plan, oldest first.
func (s *Store) ChangesForPlan(ctx context.Context, planID string) ([]model.Change, error) {
	return s.queryChanges(ctx, `SELECT body FROM changes WHERE plan_id = ? ORDER BY started_at ASC`, planID)
}

// ChangesUndoing lists changes that undo the given change.
func (s *Store) ChangesUndoing(ctx context.Context, changeID string) ([]model.Change, error) {
	return s.queryChanges(ctx, `SELECT body FROM changes WHERE undo_of = ? ORDER BY started_at ASC`, changeID)
}

func (s *Store) queryChanges(ctx context.Context, q string, args ...any) ([]model.Change, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Change
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var c model.Change
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Changes lists changes, newest first.
func (s *Store) Changes(ctx context.Context, limit int) ([]model.Change, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT body FROM changes ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Change
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var c model.Change
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- consent rate limiting ---

// RecordConsent records an approval outcome ("approved", "declined", "timed_out", "requested").
func (s *Store) RecordConsent(ctx context.Context, at time.Time, planID, outcome, channel string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO consent_events (at, plan_id, outcome, channel) VALUES (?, ?, ?, ?)`, at.Unix(), planID, outcome, channel)
	return err
}

// ConsentOutcomesSince counts outcomes since t.
func (s *Store) ConsentOutcomesSince(ctx context.Context, t time.Time, outcome string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM consent_events WHERE at >= ? AND outcome = ?`, t.Unix(), outcome).Scan(&n)
	return n, err
}
