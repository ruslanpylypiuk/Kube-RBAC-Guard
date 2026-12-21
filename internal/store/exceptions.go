package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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

// Exceptions returns every exception stored for the cluster, lapsed ones
// included, ordered by creation. A database without the table has none.
func (s *SQLite) Exceptions(ctx context.Context, cluster string) ([]rbac.Exception, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+exceptionColumns+` FROM exceptions WHERE cluster = ? ORDER BY created_at, id`, cluster)
	if noTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rbac.Exception
	for rows.Next() {
		var e rbac.Exception
		var subjectKind, scope string
		var until sql.NullInt64
		var created int64
		if err := rows.Scan(&e.ID, &e.Cluster, &subjectKind, &e.Subject.Namespace, &e.Subject.Name,
			&e.Binding.Kind, &e.Binding.Namespace, &e.Binding.Name, &e.Role.Kind, &e.Role.Namespace, &e.Role.Name,
			&scope, &until, &e.Reason, &e.CreatedBy, &created); err != nil {
			return nil, err
		}
		e.Subject.Kind = rbac.SubjectKind(subjectKind)
		if err := json.Unmarshal([]byte(scope), &e.Scope); err != nil {
			return nil, fmt.Errorf("exception %s: %w", e.ID, err)
		}
		if err := e.Validate(); err != nil {
			return nil, fmt.Errorf("exception %s: %w", e.ID, err)
		}
		if until.Valid {
			e.Until = fromNanos(until.Int64)
		}
		e.CreatedAt = fromNanos(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ExceptionWriter writes exceptions and nothing else, so the UI, which holds
// one, cannot change usage, windows or cursors. It never creates the
// database or its schema; the collector owns both.
type ExceptionWriter struct{ db *sql.DB }

// OpenExceptionWriter opens an existing database for writing exceptions. A
// missing file is an error wrapping fs.ErrNotExist.
func OpenExceptionWriter(path string) (*ExceptionWriter, error) {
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
	return &ExceptionWriter{db: db}, nil
}

func (w *ExceptionWriter) Close() error { return w.db.Close() }

// Put stores e, replacing any exception with the same cluster and target, so
// excepting the same thing again changes its end and reason rather than
// adding a second exception to remove.
func (w *ExceptionWriter) Put(ctx context.Context, e rbac.Exception) (err error) {
	if err := e.Validate(); err != nil {
		return err
	}
	if err := rbac.ValidReason(e.Reason); err != nil {
		return err
	}
	scope, err := json.Marshal(e.Scope)
	if err != nil {
		return err
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
		if noTable(err) {
			err = ErrNoExceptionsTable
		}
	}()
	target := []any{e.Cluster, string(e.Subject.Kind), e.Subject.Namespace, e.Subject.Name, e.Binding.Kind, e.Binding.Namespace,
		e.Binding.Name, e.Role.Kind, e.Role.Namespace, e.Role.Name, string(scope)}
	if _, err = tx.ExecContext(ctx, `DELETE FROM exceptions WHERE cluster = ? AND subject_kind = ? AND subject_namespace = ?
		AND subject_name = ? AND binding_kind = ? AND binding_namespace = ? AND binding_name = ? AND role_kind = ?
		AND role_namespace = ? AND role_name = ? AND scope = ?`, target...); err != nil {
		return err
	}
	var until sql.NullInt64
	if !e.Until.IsZero() {
		until = sql.NullInt64{Int64: e.Until.UnixNano(), Valid: true}
	}
	args := append([]any{e.ID}, target...)
	args = append(args, until, e.Reason, e.CreatedBy, toNanos(e.CreatedAt))
	if _, err = tx.ExecContext(ctx, `INSERT INTO exceptions (`+exceptionColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, args...); err != nil {
		return err
	}
	return tx.Commit()
}

// Delete removes the cluster's exception id and reports whether it existed.
func (w *ExceptionWriter) Delete(ctx context.Context, cluster, id string) (bool, error) {
	res, err := w.db.ExecContext(ctx, `DELETE FROM exceptions WHERE cluster = ? AND id = ?`, cluster, id)
	if noTable(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
