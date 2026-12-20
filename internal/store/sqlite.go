// Package store persists usage, the observation window and source cursors.
// The schema uses only types and statements that port directly to Postgres.
package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"modernc.org/sqlite" // also registers the "sqlite" database/sql driver
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

const schema = `
CREATE TABLE IF NOT EXISTS usage (
	cluster           TEXT   NOT NULL,
	subject_kind      TEXT   NOT NULL,
	subject_namespace TEXT   NOT NULL,
	subject_name      TEXT   NOT NULL,
	verb              TEXT   NOT NULL,
	api_group         TEXT   NOT NULL,
	resource          TEXT   NOT NULL,
	subresource       TEXT   NOT NULL,
	namespace         TEXT   NOT NULL,
	name              TEXT   NOT NULL,
	non_resource_url  TEXT   NOT NULL,
	count             BIGINT NOT NULL,
	first_seen        BIGINT NOT NULL,
	last_seen         BIGINT NOT NULL,
	groups            TEXT   NOT NULL,
	common_groups     TEXT   NOT NULL DEFAULT '[]',
	PRIMARY KEY (cluster, subject_kind, subject_namespace, subject_name, verb, api_group,
	             resource, subresource, namespace, name, non_resource_url)
);
CREATE TABLE IF NOT EXISTS windows (
	cluster          TEXT   NOT NULL PRIMARY KEY,
	start_at         BIGINT NOT NULL,
	end_at           BIGINT NOT NULL,
	events_seen      BIGINT NOT NULL,
	events_counted   BIGINT NOT NULL,
	events_denied    BIGINT NOT NULL,
	events_malformed BIGINT NOT NULL,
	sources          TEXT   NOT NULL,
	named_resources  TEXT   NOT NULL,
	gaps             TEXT   NOT NULL,
	webhook_batches_received BIGINT NOT NULL DEFAULT 0,
	webhook_batches_rejected BIGINT NOT NULL DEFAULT 0,
	webhook_batches_throttled BIGINT NOT NULL DEFAULT 0,
	events_truncated BIGINT NOT NULL DEFAULT 0,
	seen             TEXT   NOT NULL DEFAULT '{}',
	settled_at       BIGINT NOT NULL DEFAULT 0,
	events_duplicate BIGINT NOT NULL DEFAULT 0,
	events_received  BIGINT NOT NULL DEFAULT 0,
	events_undecided BIGINT NOT NULL DEFAULT 0,
	events_unauthenticated BIGINT NOT NULL DEFAULT 0,
	cluster_uid      TEXT   NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS cursors (
	cluster  TEXT NOT NULL,
	source   TEXT NOT NULL,
	position BLOB,
	pending  TEXT NOT NULL,
	PRIMARY KEY (cluster, source)
);
CREATE TABLE IF NOT EXISTS exceptions (
	id                TEXT   NOT NULL PRIMARY KEY,
	cluster           TEXT   NOT NULL,
	subject_kind      TEXT   NOT NULL,
	subject_namespace TEXT   NOT NULL,
	subject_name      TEXT   NOT NULL,
	binding_kind      TEXT   NOT NULL,
	binding_namespace TEXT   NOT NULL,
	binding_name      TEXT   NOT NULL,
	role_kind         TEXT   NOT NULL,
	role_namespace    TEXT   NOT NULL,
	role_name         TEXT   NOT NULL,
	scope             TEXT   NOT NULL,
	until_at          BIGINT,
	reason            TEXT   NOT NULL,
	created_by        TEXT   NOT NULL,
	created_at        BIGINT NOT NULL
);`

// busyTimeout is how long a write waits for another connection's write lock.
var busyTimeout = 10 * time.Second

type SQLite struct {
	db *sql.DB
	// path is the database as Open was given it, for messages.
	path string
	// missing maps "table.column" to the value a column a later version
	// added reads as, for a read-only open of a database not yet migrated.
	missing map[string]string
}

// Open opens the database for writing, creating the file, its schema and any
// missing columns. A new file gets mode 0660, and SQLite gives the -wal and
// -shm files the database's mode, so a reader running as another member of
// the file's group can take its read locks in -shm. An existing database and
// its -wal and -shm are made group-writable too, so a database written by an
// earlier version becomes readable without a manual chmod.
func Open(path string) (*SQLite, error) {
	if err := create(path); err != nil {
		return nil, err
	}
	// A deferred transaction that reads before it writes gets SQLITE_BUSY at
	// once, without busy_timeout, when another connection writes meanwhile.
	db, err := sql.Open("sqlite", uri(path, fmt.Sprintf("_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_txlock=immediate", busyTimeout.Milliseconds())))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	// A second process that creates or migrates the schema at the same
	// moment gets SQLITE_BUSY at once, which busy_timeout does not cover,
	// so the step runs again until busyTimeout has passed.
	deadline := time.Now().Add(busyTimeout)
	for {
		err = createSchema(db)
		if err == nil {
			return &SQLite{db: db, path: path}, nil
		}
		if !busy(err) || time.Now().After(deadline) {
			db.Close()
			return nil, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func createSchema(db *sql.DB) error {
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}
	if err := migrate(db); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	return nil
}

func busy(err error) bool {
	se := (*sqlite.Error)(nil)
	return errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_BUSY
}

func create(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o660) //nolint:gosec // G304: the path is the operator-supplied --db flag
	if errors.Is(err, fs.ErrExist) {
		groupWritable(path)
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	// The umask cannot be relied on to leave group write.
	return f.Chmod(0o660)
}

// OpenReadOnly opens an existing database for reading only. It never creates
// the file, its schema or columns, and the connection refuses every write.
// A missing file is an error wrapping fs.ErrNotExist. A database an older
// collector wrote is read as it is, columns added since at their defaults.
func OpenReadOnly(path string) (*SQLite, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", uri(path, "mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)"))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	// Until a collector of this version migrates it, a database an older one
	// wrote lacks the columns added since; they read as their defaults.
	missing := map[string]string{}
	for _, col := range added {
		have, err := hasColumn(db, col.table, col.name)
		if err != nil {
			db.Close()
			return nil, err
		}
		if !have {
			missing[col.table+"."+col.name] = col.zero
		}
	}
	return &SQLite{db: db, missing: missing}, nil
}

// uri escapes path, so a name holding #, ? or % opens that file.
func uri(path, query string) string {
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + query
}

// added lists the columns later phases introduced, with their definition and
// the value a row stored before them has. A usage row stored before
// common_groups has none, so no Group binding stands in for another grant on
// its key.
var added = []struct{ table, name, def, zero string }{
	{"windows", "webhook_batches_received", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "webhook_batches_rejected", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "webhook_batches_throttled", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_truncated", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "seen", "TEXT NOT NULL DEFAULT '{}'", "'{}'"},
	{"windows", "settled_at", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_duplicate", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_received", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_undecided", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"windows", "events_unauthenticated", "BIGINT NOT NULL DEFAULT 0", "0"},
	{"usage", "common_groups", "TEXT NOT NULL DEFAULT '[]'", "'[]'"},
	{"windows", "cluster_uid", "TEXT NOT NULL DEFAULT ''", "''"},
}

// migrate adds the columns later phases introduced to a database created
// before them.
func migrate(db *sql.DB) error {
	for _, col := range added {
		have, err := hasColumn(db, col.table, col.name)
		if err != nil {
			return err
		}
		if !have {
			if _, err := db.Exec(`ALTER TABLE ` + col.table + ` ADD COLUMN ` + col.name + ` ` + col.def); err != nil {
				return err
			}
		}
	}
	return nil
}

// columns lists names for a SELECT from table, each column this database
// lacks replaced by its default.
func (s *SQLite) columns(table string, names ...string) string {
	out := slices.Clone(names)
	for i, n := range out {
		if zero, ok := s.missing[table+"."+n]; ok {
			out[i] = zero + " AS " + n
		}
	}
	return strings.Join(out, ", ")
}

func hasColumn(db *sql.DB, table, column string) (bool, error) {
	var n int
	err := db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	return n > 0, err
}

func (s *SQLite) Close() error { return s.db.Close() }

const usageKeyWhere = `cluster = ? AND subject_kind = ? AND subject_namespace = ? AND subject_name = ? AND verb = ? AND api_group = ?
	AND resource = ? AND subresource = ? AND namespace = ? AND name = ? AND non_resource_url = ?`

func keyArgs(k rbac.AccessKey) []any {
	return []any{k.Cluster, string(k.Subject.Kind), k.Subject.Namespace, k.Subject.Name, k.Verb, k.APIGroup,
		k.Resource, k.Subresource, k.Namespace, k.Name, k.NonResourceURL}
}

// Flush adds deltas to the stored counts, merges the window delta and saves
// the cursor, all in one transaction. w carries counters since the last flush.
// A flush that found the database locked by another connection for longer
// than busyTimeout fails with an error whose Temporary method reports true.
// The first flush that carries a cluster identity claims the window; a flush
// with another identity fails for good and writes nothing.
func (s *SQLite) Flush(ctx context.Context, deltas []rbac.Usage, w rbac.Window, c rbac.Cursor) error {
	err := s.flush(ctx, deltas, w, c)
	if busy(err) {
		return busyError{err}
	}
	return err
}

type busyError struct{ error }

func (e busyError) Unwrap() error { return e.error }
func (busyError) Temporary() bool { return true }

func (s *SQLite) flush(ctx context.Context, deltas []rbac.Usage, w rbac.Window, c rbac.Cursor) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()

	// The transaction holds the write lock, so no other flush claims the
	// window between this read and the write below.
	stored, found, err := s.readWindow(ctx, tx, w.Cluster)
	if err != nil {
		return err
	}
	if w.ClusterUID != "" && stored.ClusterUID != "" && w.ClusterUID != stored.ClusterUID {
		return fmt.Errorf("cluster %q in %s belongs to another cluster (UID %s); this one is %s: pass --cluster a name of its own",
			w.Cluster, s.path, stored.ClusterUID, w.ClusterUID)
	}

	for _, d := range deltas {
		if d.Cluster != w.Cluster {
			return fmt.Errorf("usage for cluster %q flushed with window for %q", d.Cluster, w.Cluster)
		}
		merged := d
		var count, first, last int64
		var groups, common string
		row := tx.QueryRowContext(ctx, `SELECT count, first_seen, last_seen, groups, common_groups FROM usage WHERE `+usageKeyWhere, keyArgs(d.AccessKey)...)
		switch err := row.Scan(&count, &first, &last, &groups, &common); {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			var old, oldCommon []string
			if err := json.Unmarshal([]byte(groups), &old); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(common), &oldCommon); err != nil {
				return err
			}
			merged.Count += count
			merged.FirstSeen = earliest(merged.FirstSeen, fromNanos(first))
			merged.LastSeen = latest(merged.LastSeen, fromNanos(last))
			merged.Groups = union(old, merged.Groups)
			merged.CommonGroups = slices.DeleteFunc(slices.Clone(merged.CommonGroups), func(g string) bool { return !slices.Contains(oldCommon, g) })
		}
		gj, _ := json.Marshal(nonNil(merged.Groups))
		cj, _ := json.Marshal(nonNil(merged.CommonGroups))
		args := append(keyArgs(d.AccessKey), merged.Count, toNanos(merged.FirstSeen), toNanos(merged.LastSeen), string(gj), string(cj))
		if _, err := tx.ExecContext(ctx, `INSERT INTO usage (cluster, subject_kind, subject_namespace, subject_name, verb, api_group,
			resource, subresource, namespace, name, non_resource_url, count, first_seen, last_seen, groups, common_groups)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (cluster, subject_kind, subject_namespace, subject_name, verb, api_group, resource, subresource, namespace, name, non_resource_url)
			DO UPDATE SET count = excluded.count, first_seen = excluded.first_seen, last_seen = excluded.last_seen, groups = excluded.groups,
			common_groups = excluded.common_groups`,
			args...); err != nil {
			return err
		}
	}

	merged := w
	if found {
		merged = MergeWindow(stored, w)
	}
	sources, _ := json.Marshal(nonNil(merged.Sources))
	named, _ := json.Marshal(nonNilNamed(merged.NamedResources))
	gaps, _ := json.Marshal(nonNilGaps(merged.Gaps))
	seen, _ := json.Marshal(nonNilSeen(merged.Seen))
	if _, err := tx.ExecContext(ctx, `INSERT INTO windows (cluster, start_at, end_at, events_seen, events_counted, events_denied,
		events_malformed, sources, named_resources, gaps, webhook_batches_received, webhook_batches_rejected, webhook_batches_throttled,
		events_truncated, seen, settled_at, events_duplicate, events_received, events_undecided, events_unauthenticated, cluster_uid)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (cluster) DO UPDATE SET start_at = excluded.start_at, end_at = excluded.end_at,
		events_seen = excluded.events_seen, events_counted = excluded.events_counted, events_denied = excluded.events_denied,
		events_malformed = excluded.events_malformed, sources = excluded.sources, named_resources = excluded.named_resources,
		gaps = excluded.gaps, webhook_batches_received = excluded.webhook_batches_received,
		webhook_batches_rejected = excluded.webhook_batches_rejected, webhook_batches_throttled = excluded.webhook_batches_throttled,
		events_truncated = excluded.events_truncated, seen = excluded.seen, settled_at = excluded.settled_at,
		events_duplicate = excluded.events_duplicate, events_received = excluded.events_received,
		events_undecided = excluded.events_undecided, events_unauthenticated = excluded.events_unauthenticated,
		cluster_uid = excluded.cluster_uid`,
		merged.Cluster, toNanos(merged.Start), toNanos(merged.End), merged.EventsSeen, merged.EventsCounted, merged.EventsDenied,
		merged.EventsMalformed, string(sources), string(named), string(gaps),
		merged.WebhookBatches.Received, merged.WebhookBatches.Rejected, merged.WebhookBatches.Throttled,
		merged.EventsTruncated, string(seen), toNanos(merged.Settled), merged.EventsDuplicate, merged.EventsReceived,
		merged.EventsUndecided, merged.EventsUnauthenticated, merged.ClusterUID); err != nil {
		return err
	}

	pending, _ := json.Marshal(nonNil(c.Pending))
	if _, err := tx.ExecContext(ctx, `INSERT INTO cursors (cluster, source, position, pending) VALUES (?, ?, ?, ?)
		ON CONFLICT (cluster, source) DO UPDATE SET position = excluded.position, pending = excluded.pending`,
		w.Cluster, c.Source, c.Position, string(pending)); err != nil {
		return err
	}
	return tx.Commit()
}

// MergeWindow folds a flushed window delta into the stored window. Object-name
// patterns follow the newest flush, each keeping the later of its two start
// times, so a pattern the collector stopped recording is never reported as
// recorded for the whole window. Gaps of one kind, class and message that
// touch are joined, so a source may report a long silence piece by piece, or
// report the same piece again after a restart. A window that has no cluster
// identity takes the delta's; Flush has refused a delta with another one.
func MergeWindow(stored, delta rbac.Window) rbac.Window {
	out := stored
	out.ClusterUID = cmp.Or(stored.ClusterUID, delta.ClusterUID)
	out.Start = earliest(stored.Start, delta.Start)
	out.End = latest(stored.End, delta.End)
	out.EventsSeen += delta.EventsSeen
	out.EventsCounted += delta.EventsCounted
	out.EventsDenied += delta.EventsDenied
	out.EventsMalformed += delta.EventsMalformed
	out.EventsDuplicate += delta.EventsDuplicate
	out.EventsReceived += delta.EventsReceived
	out.EventsUndecided += delta.EventsUndecided
	out.EventsUnauthenticated += delta.EventsUnauthenticated
	out.WebhookBatches.Received += delta.WebhookBatches.Received
	out.WebhookBatches.Rejected += delta.WebhookBatches.Rejected
	out.WebhookBatches.Throttled += delta.WebhookBatches.Throttled
	out.EventsTruncated += delta.EventsTruncated
	out.Settled = latest(stored.Settled, delta.Settled)
	out.Sources = union(stored.Sources, delta.Sources)
	out.Gaps = joinGaps(append(slices.Clone(stored.Gaps), delta.Gaps...))
	out.Seen = maps.Clone(stored.Seen)
	for class, s := range delta.Seen {
		if old, ok := out.Seen[class]; ok {
			s = rbac.Span{First: earliest(old.First, s.First), Last: latest(old.Last, s.Last)}
		}
		if out.Seen == nil {
			out.Seen = map[string]rbac.Span{}
		}
		out.Seen[class] = s
	}

	since := map[[2]string]time.Time{}
	for _, n := range stored.NamedResources {
		since[[2]string{n.APIGroup, n.Resource}] = n.Since
	}
	out.NamedResources = nil
	for _, n := range delta.NamedResources {
		if old, ok := since[[2]string{n.APIGroup, n.Resource}]; ok && old.After(n.Since) {
			n.Since = old
		}
		out.NamedResources = append(out.NamedResources, n)
	}
	return out
}

// joinGaps returns one list for one set of gaps, in whatever order they come.
// It drops a gap that is already there, joins gaps of one kind (quiet or
// not), class and message whose start and end are known and that overlap or
// touch, and orders the result by start, end, class, message and kind. A gap
// with an unknown start or end is kept as it is.
func joinGaps(gaps []rbac.Gap) []rbac.Gap {
	if len(gaps) < 2 {
		return gaps
	}
	// The order is total, so a stable sort is not needed for one result; it
	// is used because it is faster on the nearly sorted list a window holds.
	slices.SortStableFunc(gaps, func(a, b rbac.Gap) int {
		if c := cmp.Or(cmp.Compare(a.Class, b.Class), cmp.Compare(a.Msg, b.Msg), compareBool(a.Quiet, b.Quiet)); c != 0 {
			return c
		}
		return compareGaps(a, b)
	})
	gaps = slices.CompactFunc(gaps, func(a, b rbac.Gap) bool { return compareGaps(a, b) == 0 })
	out := gaps[:0]
	last := -1 // the last gap in out whose start and end are known
	for _, g := range gaps {
		if g.From.IsZero() || g.To.IsZero() {
			out = append(out, g)
			continue
		}
		if last >= 0 {
			if l := &out[last]; g.Class == l.Class && g.Msg == l.Msg && g.Quiet == l.Quiet && !g.From.After(l.To) {
				l.To = latest(l.To, g.To)
				continue
			}
		}
		out = append(out, g)
		last = len(out) - 1
	}
	slices.SortStableFunc(out, compareGaps)
	return out
}

// compareGaps orders gaps by start, end, class, message and kind. It returns
// at the first difference, since cmp.Or would compare every field.
func compareGaps(a, b rbac.Gap) int {
	if c := a.From.Compare(b.From); c != 0 {
		return c
	}
	if c := a.To.Compare(b.To); c != 0 {
		return c
	}
	return cmp.Or(cmp.Compare(a.Class, b.Class), cmp.Compare(a.Msg, b.Msg), compareBool(a.Quiet, b.Quiet))
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *SQLite) readWindow(ctx context.Context, q queryer, cluster string) (rbac.Window, bool, error) {
	w := rbac.Window{Cluster: cluster}
	var start, end, settled int64
	var sources, named, gaps, seen string
	cols := s.columns("windows", "start_at", "end_at", "events_seen", "events_counted", "events_denied", "events_malformed",
		"sources", "named_resources", "gaps", "webhook_batches_received", "webhook_batches_rejected", "webhook_batches_throttled",
		"events_truncated", "seen", "settled_at", "events_duplicate", "events_received", "events_undecided", "events_unauthenticated",
		"cluster_uid")
	err := q.QueryRowContext(ctx, `SELECT `+cols+` FROM windows WHERE cluster = ?`, cluster).
		Scan(&start, &end, &w.EventsSeen, &w.EventsCounted, &w.EventsDenied, &w.EventsMalformed, &sources, &named, &gaps,
			&w.WebhookBatches.Received, &w.WebhookBatches.Rejected, &w.WebhookBatches.Throttled, &w.EventsTruncated, &seen, &settled,
			&w.EventsDuplicate, &w.EventsReceived, &w.EventsUndecided, &w.EventsUnauthenticated, &w.ClusterUID)
	if errors.Is(err, sql.ErrNoRows) {
		return w, false, nil
	}
	if err != nil {
		return w, false, err
	}
	w.Start, w.End, w.Settled = fromNanos(start), fromNanos(end), fromNanos(settled)
	for _, f := range []struct {
		src string
		dst any
	}{{sources, &w.Sources}, {named, &w.NamedResources}, {gaps, &w.Gaps}, {seen, &w.Seen}} {
		if err := json.Unmarshal([]byte(f.src), f.dst); err != nil {
			return w, false, err
		}
	}
	if len(w.Sources) == 0 {
		w.Sources = nil
	}
	if len(w.NamedResources) == 0 {
		w.NamedResources = nil
	}
	if len(w.Gaps) == 0 {
		w.Gaps = nil
	}
	if len(w.Seen) == 0 {
		w.Seen = nil
	}
	return w, true, nil
}

func (s *SQLite) Cursor(ctx context.Context, cluster, source string) (rbac.Cursor, error) {
	c := rbac.Cursor{Source: source}
	var pending string
	err := s.db.QueryRowContext(ctx, `SELECT position, pending FROM cursors WHERE cluster = ? AND source = ?`, cluster, source).
		Scan(&c.Position, &pending)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	err = decodePending(&c, pending)
	return c, err
}

func decodePending(c *rbac.Cursor, pending string) error {
	if err := json.Unmarshal([]byte(pending), &c.Pending); err != nil {
		return err
	}
	if len(c.Pending) == 0 {
		c.Pending = nil
	}
	return nil
}

// Cursors returns every cursor saved for the cluster, ordered by source.
func (s *SQLite) Cursors(ctx context.Context, cluster string) ([]rbac.Cursor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, position, pending FROM cursors WHERE cluster = ? ORDER BY source`, cluster)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rbac.Cursor
	for rows.Next() {
		var c rbac.Cursor
		var pending string
		if err := rows.Scan(&c.Source, &c.Position, &pending); err != nil {
			return nil, err
		}
		if err := decodePending(&c, pending); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// MoveCursor saves the cursor of source from as that of source to, which
// loses any cursor it had, and removes it from from, in one transaction.
func (s *SQLite) MoveCursor(ctx context.Context, cluster, from, to string) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, `DELETE FROM cursors WHERE cluster = ? AND source = ?`, cluster, to); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE cursors SET source = ? WHERE cluster = ? AND source = ?`, to, cluster, from)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("no cursor saved for %s in cluster %q", from, cluster)
	}
	return tx.Commit()
}

// Usage returns every stored usage row of the cluster, ordered by key, and its
// window, read in one transaction so they never come from different flushes.
func (s *SQLite) Usage(ctx context.Context, cluster string) ([]rbac.Usage, rbac.Window, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, rbac.Window{Cluster: cluster}, err
	}
	defer tx.Rollback()
	w, _, err := s.readWindow(ctx, tx, cluster)
	if err != nil {
		return nil, w, err
	}
	cols := s.columns("usage", "subject_kind", "subject_namespace", "subject_name", "verb", "api_group", "resource",
		"subresource", "namespace", "name", "non_resource_url", "count", "first_seen", "last_seen", "groups", "common_groups")
	//nolint:gosec // G202: cols holds only constant column names and defaults
	rows, err := tx.QueryContext(ctx, `SELECT `+cols+` FROM usage WHERE cluster = ?
		ORDER BY subject_kind, subject_namespace, subject_name, verb, api_group, resource, subresource, namespace, name, non_resource_url`, cluster)
	if err != nil {
		return nil, w, err
	}
	defer rows.Close()
	var out []rbac.Usage
	for rows.Next() {
		u := rbac.Usage{AccessKey: rbac.AccessKey{Cluster: cluster}}
		var kind, groups, common string
		var first, last int64
		if err := rows.Scan(&kind, &u.Subject.Namespace, &u.Subject.Name, &u.Verb, &u.APIGroup, &u.Resource,
			&u.Subresource, &u.Namespace, &u.Name, &u.NonResourceURL, &u.Count, &first, &last, &groups, &common); err != nil {
			return nil, w, err
		}
		u.Subject.Kind = rbac.SubjectKind(kind)
		u.FirstSeen, u.LastSeen = fromNanos(first), fromNanos(last)
		if err := json.Unmarshal([]byte(groups), &u.Groups); err != nil {
			return nil, w, err
		}
		if err := json.Unmarshal([]byte(common), &u.CommonGroups); err != nil {
			return nil, w, err
		}
		if len(u.Groups) == 0 {
			u.Groups = nil
		}
		if len(u.CommonGroups) == 0 {
			u.CommonGroups = nil
		}
		out = append(out, u)
	}
	return out, w, rows.Err()
}

func toNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromNanos(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func union(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilGaps(s []rbac.Gap) []rbac.Gap {
	if s == nil {
		return []rbac.Gap{}
	}
	return s
}

func nonNilSeen(m map[string]rbac.Span) map[string]rbac.Span {
	if m == nil {
		return map[string]rbac.Span{}
	}
	return m
}

func nonNilNamed(s []rbac.NamedResource) []rbac.NamedResource {
	if s == nil {
		return []rbac.NamedResource{}
	}
	return s
}

// groupWritable adds group read and write to the database files that exist.
// It is best effort: a volume that refuses chmod leaves the modes as they are.
func groupWritable(path string) {
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if fi, err := os.Stat(f); err == nil {
			_ = os.Chmod(f, fi.Mode().Perm()|0o060)
		}
	}
}
