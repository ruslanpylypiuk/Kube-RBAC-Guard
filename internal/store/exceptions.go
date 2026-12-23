package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// ErrNoExceptionsTable means the database predates exceptions: the collector,
// which owns the schema, has not opened it since it was upgraded.
var ErrNoExceptionsTable = errors.New("the database has no exceptions table yet; it appears when the collector next starts")

func noTable(err error) bool { return err != nil && strings.Contains(err.Error(), "no such table") }

// noSchema marks an error of a read that found no table, keeping its message.
func noSchema(err error) error {
	if noTable(err) {
		return noSchemaError{err}
	}
	return err
}

type noSchemaError struct{ error }

func (e noSchemaError) Unwrap() error      { return e.error }
func (noSchemaError) Is(target error) bool { return target == ErrNoSchema }

const exceptionColumns = `id, cluster, subject_kind, subject_namespace, subject_name, binding_kind, binding_namespace, binding_name,
	role_kind, role_namespace, role_name, scope, until_at, reason, created_by, created_at`

func (s *sqliteStore) Exceptions(ctx context.Context, cluster string) ([]rbac.Exception, error) {
	return s.exceptions(ctx, s.db, cluster)
}

func (s *sqliteStore) exceptions(ctx context.Context, q querier, cluster string) ([]rbac.Exception, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+exceptionColumns+` FROM exceptions WHERE cluster = ? ORDER BY created_at, id`, cluster)
	if noTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return scanExceptions(rows)
}

// scanExceptions reads and closes the rows of a query that selects
// exceptionColumns.
func scanExceptions(rows *sql.Rows) ([]rbac.Exception, error) {
	defer rows.Close()
	var out []rbac.Exception
	for rows.Next() {
		var e rbac.Exception
		var r exceptionRow
		if err := rows.Scan(r.dest(&e)...); err != nil {
			return nil, err
		}
		if err := r.decode(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// exceptionRow holds the columns of an exceptions row that a read decodes.
type exceptionRow struct {
	subjectKind, scope string
	until              sql.NullInt64
	created            int64
}

// dest scans the columns of exceptionColumns.
func (r *exceptionRow) dest(e *rbac.Exception) []any {
	return []any{&e.ID, &e.Cluster, &r.subjectKind, &e.Subject.Namespace, &e.Subject.Name,
		&e.Binding.Kind, &e.Binding.Namespace, &e.Binding.Name, &e.Role.Kind, &e.Role.Namespace, &e.Role.Name,
		&r.scope, &r.until, &e.Reason, &e.CreatedBy, &r.created}
}

func (r exceptionRow) decode(e *rbac.Exception) error {
	e.Subject.Kind = rbac.SubjectKind(r.subjectKind)
	if err := json.Unmarshal([]byte(r.scope), &e.Scope); err != nil {
		return fmt.Errorf("exception %s: %w", e.ID, err)
	}
	if err := e.Validate(); err != nil {
		return fmt.Errorf("exception %s: %w", e.ID, err)
	}
	if r.until.Valid {
		e.Until = fromNanos(r.until.Int64)
	}
	e.CreatedAt = fromNanos(r.created)
	return nil
}

// exceptionTarget checks e and returns its cluster and target, the columns
// after id, in their order. Put replaces the exception with the same ones.
func exceptionTarget(e rbac.Exception) ([]any, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	if err := rbac.ValidReason(e.Reason); err != nil {
		return nil, err
	}
	scope, err := json.Marshal(e.Scope)
	if err != nil {
		return nil, err
	}
	return []any{e.Cluster, string(e.Subject.Kind), e.Subject.Namespace, e.Subject.Name, e.Binding.Kind, e.Binding.Namespace,
		e.Binding.Name, e.Role.Kind, e.Role.Namespace, e.Role.Name, string(scope)}, nil
}

// exceptionValues returns the values of exceptionColumns for e, after the
// target exceptionTarget returned.
func exceptionValues(e rbac.Exception, target []any) []any {
	var until sql.NullInt64
	if !e.Until.IsZero() {
		until = sql.NullInt64{Int64: e.Until.UnixNano(), Valid: true}
	}
	args := append([]any{e.ID}, target...)
	return append(args, until, e.Reason, e.CreatedBy, toNanos(e.CreatedAt))
}

// openSQLiteExceptionWriter opens an existing database with a connection
// that writes, and creates neither the file nor its schema.
func openSQLiteExceptionWriter(path string) (*sqliteStore, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", uri(path, "mode=rw&_pragma=busy_timeout(10000)"))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return &sqliteStore{db: db, path: path}, nil
}

// exceptionStatements are a store's SQL for a put. target is what
// exceptionTarget returned.
type exceptionStatements interface {
	deleteTarget(ctx context.Context, tx *sql.Tx, target []any) error
	insertException(ctx context.Context, tx *sql.Tx, e rbac.Exception, target []any) error
}

// putExceptions replaces the exception of each one's target, all in one
// transaction.
func putExceptions(ctx context.Context, db *sql.DB, st exceptionStatements, es []rbac.Exception) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()
	for _, e := range es {
		target, err := exceptionTarget(e)
		if err != nil {
			return err
		}
		if err := st.deleteTarget(ctx, tx, target); err != nil {
			return err
		}
		if err := st.insertException(ctx, tx, e, target); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *sqliteStore) Put(ctx context.Context, es ...rbac.Exception) error {
	err := putExceptions(ctx, s.db, s, es)
	if noTable(err) {
		return ErrNoExceptionsTable
	}
	return err
}

func (s *sqliteStore) deleteTarget(ctx context.Context, tx *sql.Tx, target []any) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM exceptions WHERE cluster = ? AND subject_kind = ? AND subject_namespace = ?
		AND subject_name = ? AND binding_kind = ? AND binding_namespace = ? AND binding_name = ? AND role_kind = ?
		AND role_namespace = ? AND role_name = ? AND scope = ?`, target...)
	return err
}

func (s *sqliteStore) insertException(ctx context.Context, tx *sql.Tx, e rbac.Exception, target []any) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO exceptions (`+exceptionColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		exceptionValues(e, target)...)
	return err
}

// deleteExceptions runs query, a DELETE of one exception by cluster and id,
// for every id in one transaction, and commits it only if each found one.
func deleteExceptions(ctx context.Context, db *sql.DB, query, cluster string, ids []string) (missing []string, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// In order, so that two deletes of the same rows cannot deadlock.
	for _, id := range slices.Compact(slices.Sorted(slices.Values(ids))) {
		res, err := tx.ExecContext(ctx, query, cluster, id)
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n == 0 {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return missing, nil
	}
	return nil, tx.Commit()
}

func (s *sqliteStore) Delete(ctx context.Context, cluster string, ids ...string) ([]string, error) {
	missing, err := deleteExceptions(ctx, s.db, `DELETE FROM exceptions WHERE cluster = ? AND id = ?`, cluster, ids)
	if noTable(err) {
		return ids, nil
	}
	return missing, err
}
