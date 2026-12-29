package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// RBACRead is one read of a cluster's RBAC by a collector.
type RBACRead struct {
	Snapshot
	ClusterUID string
	// Began is when the first list began, by this process's monotonic clock.
	Began time.Time
	// Gap is how long before this read the last one folded may have begun for
	// this one to be watched: rbac.GapFor the collector's refresh.
	Gap time.Duration
	// Publish stores the Snapshot too, for readers with no route to the
	// cluster.
	Publish bool
}

// ReadResult is what a read did to the cluster's history.
type ReadResult string

const (
	// ReadFolded is a read that was folded: it differs from the last one, or
	// ended a stretch that nobody read.
	ReadFolded ReadResult = "folded"
	// ReadUnchanged is a watched read equal to the last one. It moved the
	// time of the last check alone.
	ReadUnchanged ReadResult = "unchanged"
	// ReadDropped is a read that began before the last one folded, or lost to
	// other collectors maxFolds times. It counts as never made.
	ReadDropped ReadResult = "dropped"
	// ReadFailed is a read the history does not have, for Observed.History.
	ReadFailed ReadResult = "failed"
)

// Observed is what became of a read. The snapshot can be stored without the
// history, and the history kept without the snapshot.
type Observed struct {
	Result ReadResult
	// History is why Result is ReadFailed.
	History error
	// Snapshot is why the snapshot of a read with Publish is not stored.
	Snapshot error
}

// maxFolds is how many times a read is folded when another collector writes
// the history between this one's read of it and its write.
const maxFolds = 3

// historyRow is a row of history. sum is the SHA-256 of the last read folded,
// so that an equal read is known without the body.
type historyRow struct {
	cluster                 string
	from, unbroken, checked time.Time
	gap                     time.Duration
	sum, body               []byte
}

// historyState is the database's time, the cluster's window as far as a fold
// needs it, and which read was folded last. A cluster with no history was last
// checked at the zero time and has no sum.
type historyState struct {
	now     time.Time
	uid     string
	end     time.Time
	checked time.Time
	sum     []byte
}

// historyStatements are a store's SQL for observe.
type historyStatements interface {
	snapshotStatements
	historyState(ctx context.Context, cluster string) (historyState, error)
	// readHistory returns the cluster's row and the database's time. The row
	// has no sum when the cluster has no history.
	readHistory(ctx context.Context, cluster string) (r historyRow, now time.Time, err error)
	// writeHistory stores r, if the history is still the one of was. A row
	// with no body moves the time of the last check and the gap alone.
	writeHistory(ctx context.Context, tx *sql.Tx, was historyState, r historyRow) (written bool, err error)
}

// observer keeps the history of the clusters in db. name is the database, for
// messages.
type observer struct {
	db   *sql.DB
	st   historyStatements
	name string
	// limit bounds each step that holds the connection, which flushes need
	// too. 0 is no limit.
	limit time.Duration
}

// observe folds r into the cluster's history, and stores its snapshot when it
// is published. Both are written in one transaction, so the stored RBAC is the
// history's last read. When the history cannot be read or written, or has a
// later read, the snapshot goes in a transaction of its own.
func (o observer) observe(ctx context.Context, r RBACRead) Observed {
	if r.ClusterUID == "" {
		err := fmt.Errorf("the RBAC of cluster %q carries no cluster identity: it has no ClusterRole cluster-admin; pass --cluster-uid", r.Cluster)
		out := Observed{Result: ReadFailed, History: err}
		if r.Publish {
			out.Snapshot = err
		}
		return out
	}
	w := pendingRead{RBACRead: r}
	if r.Publish {
		var row snapshotRow
		if row, w.failed = encodeSnapshot(r.Snapshot); w.failed == nil {
			w.snap = &row
		}
	}
	result, err := o.keep(ctx, &w)
	if w.snap != nil {
		w.failed = o.step(ctx, func(ctx context.Context) error {
			return locked(ctx, o.db, o.st, o.name, r.Cluster, r.ClusterUID, func(tx *sql.Tx) error {
				return putSnapshot(ctx, tx, o.st, *w.snap, r.Began)
			})
		})
	}
	return Observed{Result: result, History: err, Snapshot: w.failed}
}

// pendingRead is a read and what of it is not stored yet.
type pendingRead struct {
	RBACRead
	// snap is the snapshot still to be stored, nil when there is none.
	snap *snapshotRow
	// failed is why the snapshot cannot be stored.
	failed error
}

// keep folds the read into the history and writes it, and the snapshot with
// it. The fold runs outside the cluster's lock, since every flush would wait
// for it, so the write is by compare and set: it lands only if the history is
// still the one the fold started from.
func (o observer) keep(ctx context.Context, w *pendingRead) (ReadResult, error) {
	read := rbac.ReadOf(w.RBAC, time.Time{}, rbac.Date{})
	sum, err := sumOf(read)
	if err != nil {
		return ReadFailed, err
	}
	for range maxFolds {
		var was historyState
		if err := o.step(ctx, func(ctx context.Context) (err error) {
			was, err = o.st.historyState(ctx, w.Cluster)
			return err
		}); err != nil {
			return ReadFailed, err
		}
		if err := sameCluster(o.name, rbac.Window{Cluster: w.Cluster, ClusterUID: was.uid}, w.ClusterUID); err != nil {
			return ReadFailed, err
		}
		// The database gives its time first, so the round trip makes the read
		// older, never newer.
		read.Began = was.now.Add(-time.Since(w.Began))
		// A history dated after the database's time, whose clock was set back,
		// would drop every read until the clock caught up.
		if misdated := was.checked.After(was.now); !misdated && !read.Began.After(was.checked) {
			return ReadDropped, nil
		}
		next, result := historyRow{cluster: w.Cluster, checked: read.Began, gap: w.Gap, sum: sum}, ReadUnchanged
		if watched := (rbac.History{CheckedAt: was.checked}).Watched(read.Began, w.Gap); !watched || !bytes.Equal(was.sum, sum) {
			result = ReadFolded
			// A request the log already holds may be later than the database's
			// clock. What this read finds new is no older than it.
			read.New = rbac.Date{At: latest(was.now, was.end), By: rbac.ByRead}
			if ok, err := o.fold(ctx, was, read, watched, &next); err != nil {
				return ReadFailed, err
			} else if !ok {
				continue
			}
		}
		written, err := o.write(ctx, w, was, next)
		if failed := (snapshotError{}); errors.As(err, &failed) {
			w.snap, w.failed = nil, failed.error
			written, err = o.write(ctx, w, was, next)
		}
		if err != nil {
			return ReadFailed, err
		}
		if written {
			w.snap = nil
			return result, nil
		}
	}
	return ReadDropped, nil
}

// fold folds read into the history that was is of, and puts the outcome in
// next. ok is false when the store holds another history by now.
func (o observer) fold(ctx context.Context, was historyState, read rbac.Read, watched bool, next *historyRow) (ok bool, err error) {
	var h rbac.History
	if was.sum != nil {
		var r historyRow
		if err := o.step(ctx, func(ctx context.Context) (err error) {
			r, _, err = o.st.readHistory(ctx, next.cluster)
			return err
		}); err != nil {
			return false, err
		}
		if !r.checked.Equal(was.checked) || !bytes.Equal(r.sum, was.sum) {
			return false, nil
		}
		if h, err = r.decode(); err != nil {
			return false, err
		}
	}
	h = rbac.Fold(h, read, watched)
	next.from, next.unbroken = h.From.At, h.Unbroken.At
	next.body, err = packHistory(h.Objects)
	return true, err
}

// write stores next in place of the history of was, and w's snapshot, in one
// transaction under the cluster's lock.
func (o observer) write(ctx context.Context, w *pendingRead, was historyState, next historyRow) (written bool, err error) {
	err = o.step(ctx, func(ctx context.Context) error {
		return locked(ctx, o.db, o.st, o.name, w.Cluster, w.ClusterUID, func(tx *sql.Tx) (err error) {
			if written, err = o.st.writeHistory(ctx, tx, was, next); err != nil || !written || w.snap == nil {
				return err
			}
			snap := *w.snap
			snap.checked = next.checked
			if err := putSnapshot(ctx, tx, o.st, snap, w.Began); err != nil {
				return snapshotError{err}
			}
			return nil
		})
	})
	return written, err
}

// snapshotError is the snapshot's failure in the transaction that writes the
// history too.
type snapshotError struct{ error }

func (e snapshotError) Unwrap() error { return e.error }

// step runs f within the limit. One that lost its connection runs once more
// on a new one, even if its COMMIT was sent: a history that has landed is no
// longer the one the write compares with, and the same snapshot changes
// nothing.
func (o observer) step(ctx context.Context, f func(context.Context) error) error {
	if o.limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.limit)
		defer cancel()
	}
	err := f(ctx)
	if lostConnection(err) && ctx.Err() == nil {
		err = f(ctx)
	}
	return err
}

// locked runs f in one transaction under the cluster's lock. Like a flush, it
// refuses another cluster's window and claims one that has no owner, so what f
// stores never stands beside the usage of another cluster.
func locked(ctx context.Context, db *sql.DB, st statements, name, cluster, uid string, f func(*sql.Tx) error) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()
	w, _, err := st.lockWindow(ctx, tx, cluster)
	if err != nil {
		return err
	}
	if err := sameCluster(name, w, uid); err != nil {
		return err
	}
	if w.ClusterUID == "" {
		w.ClusterUID = uid
		if err := st.writeWindow(ctx, tx, w); err != nil {
			return err
		}
	}
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// sumOf is the SHA-256 of what a fold takes from the objects of a read.
func sumOf(r rbac.Read) ([]byte, error) {
	sum := sha256.New()
	enc := json.NewEncoder(sum)
	for i := range r.Objects {
		if err := enc.Encode(&r.Objects[i]); err != nil {
			return nil, err
		}
	}
	return sum.Sum(nil), nil
}

// packHistory returns the objects as a gzipped JSON array, written one at a
// time: the array of a large cluster is 10 times its body.
func packHistory(objects []rbac.ObjectHistory) ([]byte, error) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	enc := json.NewEncoder(z)
	punct := func(s string) { _, _ = io.WriteString(z, s) } // Close returns the first write error
	punct("[")
	for i := range objects {
		if i > 0 {
			punct(",")
		}
		if err := enc.Encode(&objects[i]); err != nil {
			return nil, err
		}
	}
	punct("]")
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func unpackHistory(body []byte) (objects []rbac.ObjectHistory, err error) {
	z, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(z)
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	for dec.More() {
		var o rbac.ObjectHistory
		if err := dec.Decode(&o); err != nil {
			return nil, err
		}
		objects = append(objects, o)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return objects, atEnd(dec)
}

func (r historyRow) decode() (rbac.History, error) {
	h := rbac.History{From: rbac.Date{At: r.from, By: rbac.ByRead}, Unbroken: rbac.Date{At: r.unbroken, By: rbac.ByRead}, CheckedAt: r.checked, Gap: r.gap}
	var err error
	if h.Objects, err = unpackHistory(r.body); err != nil {
		return h, fmt.Errorf("stored history of cluster %q: %w", r.cluster, err)
	}
	return h, nil
}

// queryHistoryState and the two below are both stores' SQL. now is the
// store's clock in nanoseconds.
func queryHistoryState(ctx context.Context, q querier, now, cluster string) (historyState, error) {
	var s historyState
	var at int64
	var end, checked sql.NullInt64
	var uid sql.NullString
	err := q.QueryRowContext(ctx, `SELECT `+now+`, w.cluster_uid, w.end_at, h.checked_at, h.sha256
		FROM (SELECT 1) one LEFT JOIN windows w ON w.cluster = $1 LEFT JOIN history h ON h.cluster = $1`, cluster).
		Scan(&at, &uid, &end, &checked, &s.sum)
	s.now, s.uid, s.end, s.checked = fromNanos(at), uid.String, fromNanos(end.Int64), fromNanos(checked.Int64)
	return s, err
}

func queryHistory(ctx context.Context, q querier, now, cluster string) (historyRow, time.Time, error) {
	r := historyRow{cluster: cluster}
	var at, from, unbroken, checked, gap int64
	err := q.QueryRowContext(ctx, `SELECT `+now+`, from_at, unbroken_at, checked_at, gap, sha256, body FROM history WHERE cluster = $1`, cluster).
		Scan(&at, &from, &unbroken, &checked, &gap, &r.sum, &r.body)
	if errors.Is(err, sql.ErrNoRows) {
		return r, time.Time{}, nil
	}
	r.from, r.unbroken, r.checked, r.gap = fromNanos(from), fromNanos(unbroken), fromNanos(checked), time.Duration(gap)
	return r, fromNanos(at), err
}

func execWriteHistory(ctx context.Context, tx *sql.Tx, was historyState, r historyRow) (written bool, err error) {
	var res sql.Result
	switch {
	case r.body == nil:
		res, err = tx.ExecContext(ctx, `UPDATE history SET checked_at = $1, gap = $2 WHERE cluster = $3 AND checked_at = $4 AND sha256 = $5`,
			toNanos(r.checked), int64(r.gap), r.cluster, toNanos(was.checked), was.sum)
	case was.sum == nil:
		res, err = tx.ExecContext(ctx, `INSERT INTO history (cluster, from_at, unbroken_at, checked_at, gap, sha256, body)
			VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (cluster) DO NOTHING`,
			r.cluster, toNanos(r.from), toNanos(r.unbroken), toNanos(r.checked), int64(r.gap), r.sum, r.body)
	default:
		res, err = tx.ExecContext(ctx, `UPDATE history SET from_at = $1, unbroken_at = $2, checked_at = $3, gap = $4, sha256 = $5, body = $6
			WHERE cluster = $7 AND checked_at = $8 AND sha256 = $9`,
			toNanos(r.from), toNanos(r.unbroken), toNanos(r.checked), int64(r.gap), r.sum, r.body, r.cluster, toNanos(was.checked), was.sum)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// history returns r as a reader takes it, with its age at now.
func (r historyRow) history(now time.Time) (h rbac.History, age time.Duration, found bool, err error) {
	if r.sum == nil {
		return h, 0, false, nil
	}
	h, err = r.decode()
	return h, now.Sub(r.checked), true, err
}

func (s *sqliteStore) Observe(ctx context.Context, r RBACRead) Observed {
	return observer{db: s.db, st: s, name: s.path}.observe(ctx, r)
}

func (s *sqliteStore) historyState(ctx context.Context, cluster string) (historyState, error) {
	return queryHistoryState(ctx, s.db, sqliteNow, cluster)
}

func (s *sqliteStore) readHistory(ctx context.Context, cluster string) (historyRow, time.Time, error) {
	return queryHistory(ctx, s.db, sqliteNow, cluster)
}

func (s *sqliteStore) writeHistory(ctx context.Context, tx *sql.Tx, was historyState, r historyRow) (bool, error) {
	return execWriteHistory(ctx, tx, was, r)
}

func (s *sqliteStore) History(ctx context.Context, cluster string) (rbac.History, time.Duration, bool, error) {
	r, now, err := s.readHistory(ctx, cluster)
	if err != nil && !noTable(err) {
		return rbac.History{}, 0, false, err
	}
	return r.history(now)
}

// Observe gives each of its statements readTimeout, and holds the connection
// that flushes need for none of the fold.
func (s *pgStore) Observe(ctx context.Context, r RBACRead) Observed {
	return observer{db: s.db, st: s, name: s.name, limit: readTimeout}.observe(ctx, r)
}

func (s *pgStore) historyState(ctx context.Context, cluster string) (historyState, error) {
	st, err := queryHistoryState(ctx, s.db, postgresNow, cluster)
	return st, s.withheld(err, "history")
}

func (s *pgStore) readHistory(ctx context.Context, cluster string) (historyRow, time.Time, error) {
	r, now, err := queryHistory(ctx, s.db, postgresNow, cluster)
	return r, now, s.withheld(err, "history")
}

func (s *pgStore) writeHistory(ctx context.Context, tx *sql.Tx, was historyState, r historyRow) (bool, error) {
	written, err := execWriteHistory(ctx, tx, was, r)
	return written, s.withheld(err, "history")
}

func (s *pgStore) History(ctx context.Context, cluster string) (rbac.History, time.Duration, bool, error) {
	r, now, err := queryHistory(ctx, s.db, postgresNow, cluster)
	if err != nil && !undefinedTable(err) {
		return rbac.History{}, 0, false, s.refused(err, "SELECT ON history")
	}
	return r.history(now)
}
