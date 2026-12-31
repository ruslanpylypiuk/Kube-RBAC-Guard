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
	"slices"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Snapshot is what a collector read from one cluster's API.
type Snapshot struct {
	Cluster   string
	RBAC      rbac.Snapshot
	Workloads rbac.Workloads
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
	r := snapshotRow{cluster: s.Cluster, workloadsRead: s.Workloads.PodsRead()}
	sum := sha256.New()
	var err error
	if r.rbac, err = pack(storedRBAC(s.RBAC), "", sum); err != nil {
		return r, err
	}
	r.sum = sum.Sum(nil)
	r.workloads, err = pack(s.Workloads.Items, strings.Join(s.Workloads.Listed(), ","), io.Discard)
	return r, err
}

// pack returns v as gzipped JSON, and writes the JSON to plain too. comment
// goes into the gzip header, which a version that knows none skips.
func pack(v any, comment string, plain io.Writer) ([]byte, error) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Comment = comment
	if err := json.NewEncoder(io.MultiWriter(z, plain)).Encode(v); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// unpack decodes into v what pack returned, and returns its comment.
func unpack(b []byte, v any) (comment string, err error) {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	comment = z.Comment
	dec := json.NewDecoder(z)
	if err := dec.Decode(v); err != nil {
		return "", err
	}
	return comment, atEnd(dec)
}

// atEnd returns nil if nothing is left to read. A gzip reader compares the
// body with its checksum only there.
func atEnd(dec *json.Decoder) error {
	switch _, err := dec.Token(); {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return err
	}
	return errors.New("more data after the JSON value")
}

func (r snapshotRow) decode(s *StoredSnapshot) error {
	var stored storedRBAC
	if _, err := unpack(r.rbac, &stored); err != nil {
		return fmt.Errorf("stored RBAC of cluster %q: %w", r.cluster, err)
	}
	listed, err := unpack(r.workloads, &s.Workloads.Items)
	if err != nil {
		return fmt.Errorf("stored workloads of cluster %q: %w", r.cluster, err)
	}
	// An older reader takes the column to say that the pods were read.
	if s.Workloads.Read = r.workloadsRead || listed != ""; s.Workloads.Read {
		s.Workloads.Unlisted = unlisted(listed)
	}
	s.Cluster, s.RBAC = r.cluster, rbac.Snapshot(stored)
	s.TakenAt, s.CheckedAt = r.taken, r.checked
	return nil
}

// unlisted are the kinds that listed, the comment of a stored snapshot, lacks.
// An older collector listed the pods and their owners alone, and stored
// nothing of that.
func unlisted(listed string) []string {
	kinds := rbac.PodKinds
	if listed != "" {
		kinds = strings.Split(listed, ",")
	}
	var out []string
	for _, kind := range slices.Concat(rbac.WorkloadKinds, rbac.PodKinds) {
		if !slices.Contains(kinds, kind) {
			out = append(out, kind)
		}
	}
	slices.Sort(out)
	return out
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

// putSnapshot stores r, read from the API from readAt on, in tx, which holds
// the cluster's lock.
//
// The snapshot was true when its read began: on the database's clock, its
// time now less the time since. The database gives its time first, so the
// round trip makes the snapshot older, never newer. One that was folded into
// the history has that time already, in checked. A snapshot read before the
// stored one is dropped, so a slow writer cannot put old RBAC back. A stored
// one dated after the database's time, whose clock was set back, is replaced.
func putSnapshot(ctx context.Context, tx *sql.Tx, st snapshotStatements, r snapshotRow, readAt time.Time) error {
	stored, err := st.snapshotState(ctx, tx, r)
	if err != nil {
		return err
	}
	if r.checked.IsZero() {
		r.checked = stored.now.Add(-time.Since(readAt))
	}
	r.taken = r.checked
	misdated := stored.checked.After(stored.now)
	switch {
	case !misdated && !r.checked.After(stored.checked):
		return nil
	case !misdated && stored.sameRBAC:
		if err := st.moveChecked(ctx, tx, r); err != nil || stored.sameWorkloads {
			return err
		}
		return st.writeWorkloads(ctx, tx, r)
	}
	return st.writeSnapshot(ctx, tx, r)
}

// sqliteNow is SQLite's clock in nanoseconds; it counts milliseconds.
const sqliteNow = `CAST(unixepoch('now', 'subsec') * 1000 AS INTEGER) * 1000000`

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
