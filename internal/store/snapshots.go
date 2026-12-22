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

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Snapshot is what a collector read from one cluster's API.
type Snapshot struct {
	Cluster   string
	RBAC      rbac.Snapshot
	Workloads []kube.Workload
	// WorkloadsRead is false when the workloads could not be listed.
	WorkloadsRead bool
}

// StoredSnapshot is a Snapshot as the store holds it. Its times and its age
// are the database's clock, so a collector or a reader whose own clock is
// wrong cannot make old RBAC look fresh. SQLite has no other clock than the
// machine's.
type StoredSnapshot struct {
	Snapshot
	// TakenAt is when the API was first read with this RBAC, CheckedAt when
	// it was last read and still had it.
	TakenAt, CheckedAt time.Time
	// Age is the database's time at this read less CheckedAt. It is negative
	// when the database's clock was set back since.
	Age time.Duration
}

// storedRBAC is the JSON of the rbac column. The conversion from
// rbac.Snapshot stops compiling when the fields differ, so a rename there
// cannot make a stored snapshot read as a cluster with no RBAC.
type storedRBAC struct {
	Roles               []rbacv1.Role               `json:"roles"`
	ClusterRoles        []rbacv1.ClusterRole        `json:"clusterRoles"`
	RoleBindings        []rbacv1.RoleBinding        `json:"roleBindings"`
	ClusterRoleBindings []rbacv1.ClusterRoleBinding `json:"clusterRoleBindings"`
}

// snapshotRow is a row of snapshots. sum is the SHA-256 of the RBAC before
// compression, so two collectors built with different versions of gzip agree
// on it. It leaves out the workloads, whose pods come and go while the RBAC,
// the larger body, stays.
type snapshotRow struct {
	cluster              string
	taken, checked       time.Time
	sum, rbac, workloads []byte
	workloadsRead        bool
}

func encodeSnapshot(s Snapshot) (snapshotRow, error) {
	r := snapshotRow{cluster: s.Cluster, workloadsRead: s.WorkloadsRead}
	sum := sha256.New()
	var err error
	if r.rbac, err = pack(storedRBAC(s.RBAC), sum); err != nil {
		return r, err
	}
	r.sum = sum.Sum(nil)
	r.workloads, err = pack(s.Workloads, io.Discard)
	return r, err
}

// pack returns v as gzipped JSON, and writes the JSON to plain too.
func pack(v any, plain io.Writer) ([]byte, error) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := json.NewEncoder(io.MultiWriter(z, plain)).Encode(v); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (r snapshotRow) decode(s *StoredSnapshot) error {
	unpack := func(b []byte, v any) error {
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return err
		}
		return json.NewDecoder(z).Decode(v)
	}
	var stored storedRBAC
	if err := unpack(r.rbac, &stored); err != nil {
		return fmt.Errorf("stored RBAC of cluster %q: %w", r.cluster, err)
	}
	if err := unpack(r.workloads, &s.Workloads); err != nil {
		return fmt.Errorf("stored workloads of cluster %q: %w", r.cluster, err)
	}
	s.Cluster, s.RBAC, s.WorkloadsRead = r.cluster, rbac.Snapshot(stored), r.workloadsRead
	s.TakenAt, s.CheckedAt = r.taken, r.checked
	return nil
}

// snapshotStatements are a store's SQL for putSnapshot.
type snapshotStatements interface {
	statements
	// snapshotState compares the cluster's stored snapshot with r.
	snapshotState(ctx context.Context, tx *sql.Tx, r snapshotRow) (snapshotState, error)
	// writeSnapshot stores r in place of the cluster's snapshot.
	writeSnapshot(ctx context.Context, tx *sql.Tx, r snapshotRow) error
	// writeWorkloads stores r's workloads beside the stored RBAC.
	writeWorkloads(ctx context.Context, tx *sql.Tx, r snapshotRow) error
	// moveChecked sets the last check of the cluster's snapshot to r's.
	moveChecked(ctx context.Context, tx *sql.Tx, r snapshotRow) error
}

// snapshotState is the database's time and what it holds for a cluster. A
// cluster with no snapshot was last checked at the zero time and has other
// RBAC and other workloads.
type snapshotState struct {
	now, checked            time.Time
	sameRBAC, sameWorkloads bool
}

// putSnapshot stores r, read from the API of cluster uid from readAt on, in
// one transaction under the cluster's lock. name is the database, for
// messages.
//
// Like a flush, it refuses another cluster's window and claims one that has
// no owner, so a snapshot never stands beside the usage of another cluster.
//
// The snapshot was true when its read began: on the database's clock, its
// time now less the time since. The database gives its time first, so the
// round trip makes the snapshot older, never newer. A snapshot read before
// the stored one is dropped, so a slow writer cannot put old RBAC back. A
// stored one dated after the database's time, whose clock was set back, is
// replaced.
func putSnapshot(ctx context.Context, db *sql.DB, st snapshotStatements, name string, r snapshotRow, uid string, readAt time.Time) (err error) {
	if uid == "" {
		return fmt.Errorf("the snapshot of cluster %q carries no cluster identity: its RBAC has no ClusterRole cluster-admin; pass --cluster-uid", r.cluster)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()
	w, _, err := st.lockWindow(ctx, tx, r.cluster)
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
	stored, err := st.snapshotState(ctx, tx, r)
	if err != nil {
		return err
	}
	r.checked = stored.now.Add(-time.Since(readAt))
	r.taken = r.checked
	misdated := stored.checked.After(stored.now)
	switch {
	case !misdated && !r.checked.After(stored.checked):
	case !misdated && stored.sameRBAC:
		if err = st.moveChecked(ctx, tx, r); err == nil && !stored.sameWorkloads {
			err = st.writeWorkloads(ctx, tx, r)
		}
	default:
		err = st.writeSnapshot(ctx, tx, r)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// sqliteNow is SQLite's clock in nanoseconds; it counts milliseconds.
const sqliteNow = `CAST(unixepoch('now', 'subsec') * 1000 AS INTEGER) * 1000000`

func (s *sqliteStore) PutSnapshot(ctx context.Context, snap Snapshot, clusterUID string, readAt time.Time) error {
	r, err := encodeSnapshot(snap)
	if err != nil {
		return err
	}
	return putSnapshot(ctx, s.db, s, s.path, r, clusterUID, readAt)
}

func (s *sqliteStore) snapshotState(ctx context.Context, tx *sql.Tx, r snapshotRow) (snapshotState, error) {
	return scanSnapshotState(tx.QueryRowContext(ctx, `SELECT `+sqliteNow+`, checked_at, sha256 = ?, workloads = ? AND workloads_read = ?
		FROM (SELECT 1) LEFT JOIN snapshots ON cluster = ?`, r.sum, r.workloads, r.workloadsRead, r.cluster))
}

func scanSnapshotState(row *sql.Row) (snapshotState, error) {
	var now int64
	var checked sql.NullInt64
	var sameRBAC, sameWorkloads sql.NullBool
	err := row.Scan(&now, &checked, &sameRBAC, &sameWorkloads)
	return snapshotState{fromNanos(now), fromNanos(checked.Int64), sameRBAC.Bool, sameWorkloads.Bool}, err
}

func (s *sqliteStore) writeSnapshot(ctx context.Context, tx *sql.Tx, r snapshotRow) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO snapshots (cluster, taken_at, checked_at, sha256, rbac, workloads, workloads_read)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (cluster) DO UPDATE SET taken_at = excluded.taken_at, checked_at = excluded.checked_at, sha256 = excluded.sha256,
		rbac = excluded.rbac, workloads = excluded.workloads, workloads_read = excluded.workloads_read`,
		r.cluster, toNanos(r.taken), toNanos(r.checked), r.sum, r.rbac, r.workloads, r.workloadsRead)
	return err
}

func (s *sqliteStore) writeWorkloads(ctx context.Context, tx *sql.Tx, r snapshotRow) error {
	_, err := tx.ExecContext(ctx, `UPDATE snapshots SET workloads = ?, workloads_read = ? WHERE cluster = ?`, r.workloads, r.workloadsRead, r.cluster)
	return err
}

func (s *sqliteStore) moveChecked(ctx context.Context, tx *sql.Tx, r snapshotRow) error {
	_, err := tx.ExecContext(ctx, `UPDATE snapshots SET checked_at = ? WHERE cluster = ?`, toNanos(r.checked), r.cluster)
	return err
}

func (s *sqliteStore) Snapshot(ctx context.Context, cluster string) (StoredSnapshot, bool, error) {
	out, found, err := scanSnapshot(s.db.QueryRowContext(ctx, `SELECT `+sqliteNow+`, taken_at, checked_at, rbac, workloads, workloads_read
		FROM snapshots WHERE cluster = ?`, cluster), cluster)
	if noTable(err) {
		return StoredSnapshot{}, false, nil
	}
	return out, found, err
}

func scanSnapshot(row *sql.Row, cluster string) (s StoredSnapshot, found bool, err error) {
	r := snapshotRow{cluster: cluster}
	var now, taken, checked int64
	err = row.Scan(&now, &taken, &checked, &r.rbac, &r.workloads, &r.workloadsRead)
	if errors.Is(err, sql.ErrNoRows) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	r.taken, r.checked = fromNanos(taken), fromNanos(checked)
	s.Age = time.Duration(now - checked)
	err = r.decode(&s)
	return s, true, err
}

// postgresNow is Postgres's clock in nanoseconds. now() would be the time
// the transaction began.
const postgresNow = `(extract(epoch FROM clock_timestamp()) * 1000000000)::bigint`

// PutSnapshot gives up after readTimeout: it holds the connection that
// flushes need. One that lost its connection runs once more on a new one,
// even if its COMMIT was sent, since storing a snapshot again changes
// nothing.
func (s *pgStore) PutSnapshot(ctx context.Context, snap Snapshot, clusterUID string, readAt time.Time) error {
	r, err := encodeSnapshot(snap)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	err = putSnapshot(ctx, s.db, s, s.name, r, clusterUID, readAt)
	if lostConnection(err) && ctx.Err() == nil {
		err = putSnapshot(ctx, s.db, s, s.name, r, clusterUID, readAt)
	}
	return err
}

func (s *pgStore) snapshotState(ctx context.Context, tx *sql.Tx, r snapshotRow) (snapshotState, error) {
	return scanSnapshotState(tx.QueryRowContext(ctx, `SELECT `+postgresNow+`, checked_at, sha256 = $1, workloads = $2 AND workloads_read = $3
		FROM (SELECT 1) one LEFT JOIN snapshots ON cluster = $4`, r.sum, r.workloads, r.workloadsRead, r.cluster))
}

func (s *pgStore) writeSnapshot(ctx context.Context, tx *sql.Tx, r snapshotRow) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO snapshots (cluster, taken_at, checked_at, sha256, rbac, workloads, workloads_read)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (cluster) DO UPDATE SET taken_at = excluded.taken_at, checked_at = excluded.checked_at, sha256 = excluded.sha256,
		rbac = excluded.rbac, workloads = excluded.workloads, workloads_read = excluded.workloads_read`,
		r.cluster, toNanos(r.taken), toNanos(r.checked), r.sum, r.rbac, r.workloads, r.workloadsRead)
	return err
}

func (s *pgStore) writeWorkloads(ctx context.Context, tx *sql.Tx, r snapshotRow) error {
	_, err := tx.ExecContext(ctx, `UPDATE snapshots SET workloads = $1, workloads_read = $2 WHERE cluster = $3`, r.workloads, r.workloadsRead, r.cluster)
	return err
}

func (s *pgStore) moveChecked(ctx context.Context, tx *sql.Tx, r snapshotRow) error {
	_, err := tx.ExecContext(ctx, `UPDATE snapshots SET checked_at = $1 WHERE cluster = $2`, toNanos(r.checked), r.cluster)
	return err
}

func (s *pgStore) Snapshot(ctx context.Context, cluster string) (StoredSnapshot, bool, error) {
	out, found, err := scanSnapshot(s.db.QueryRowContext(ctx, `SELECT `+postgresNow+`, taken_at, checked_at, rbac, workloads, workloads_read
		FROM snapshots WHERE cluster = $1`, cluster), cluster)
	if undefinedTable(err) {
		return StoredSnapshot{}, false, nil
	}
	return out, found, err
}
