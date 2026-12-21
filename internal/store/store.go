// Package store persists usage, the observation window, source cursors and
// exceptions. Each capability has a handle of its own: the collector's
// Writer, the Reader of report, generate and serve, and the UI's
// ExceptionWriter.
package store

import (
	"context"
	"errors"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Writer is the collector's handle.
type Writer interface {
	// Flush adds deltas to the stored counts, merges the window delta and
	// saves the cursor, all in one transaction. w carries counters since the
	// last flush. The first flush that carries a cluster identity claims the
	// window; a flush with another identity fails for good and writes
	// nothing. An error whose Temporary method reports true, such as the
	// database locked by another writer for too long, may be retried.
	Flush(ctx context.Context, deltas []rbac.Usage, w rbac.Window, c rbac.Cursor) error
	// Cursor returns the source's saved cursor, one with no position when
	// none is saved.
	Cursor(ctx context.Context, cluster, source string) (rbac.Cursor, error)
	// Cursors returns every cursor saved for the cluster, ordered by source.
	Cursors(ctx context.Context, cluster string) ([]rbac.Cursor, error)
	// MoveCursor saves the cursor of source from as that of source to, which
	// loses any cursor it had, and removes it from from, in one transaction.
	MoveCursor(ctx context.Context, cluster, from, to string) error
	// Window returns the cluster's stored window, one with only its cluster
	// set when it has none.
	Window(ctx context.Context, cluster string) (rbac.Window, error)
	Close() error
}

// Reader is the handle of report, generate and serve.
type Reader interface {
	// Usage returns every stored usage row of the cluster, ordered by key,
	// and its window, read so that they never come from different flushes.
	Usage(ctx context.Context, cluster string) ([]rbac.Usage, rbac.Window, error)
	// Clusters returns the clusters the database holds events for, by name.
	Clusters(ctx context.Context) ([]string, error)
	// Exceptions returns every exception stored for the cluster, lapsed ones
	// included, ordered by creation. A database without the table has none.
	Exceptions(ctx context.Context, cluster string) ([]rbac.Exception, error)
	Close() error
}

// ExceptionWriter writes exceptions and nothing else, so the UI, which holds
// one, cannot change usage, windows or cursors.
type ExceptionWriter interface {
	// Put stores e, replacing any exception with the same cluster and target,
	// so excepting the same thing again changes its end and reason rather
	// than adding a second exception to remove.
	Put(ctx context.Context, e rbac.Exception) error
	// Delete removes the cluster's exception id and reports whether it
	// existed.
	Delete(ctx context.Context, cluster, id string) (bool, error)
	Close() error
}

// ErrNoSchema is what a read of a database whose schema no collector has
// created yet matches with errors.Is. The collector creates the file a moment
// before the schema.
var ErrNoSchema = errors.New("the database has no schema yet")

// Open opens the database at target for the collector, creating it, its
// schema and any missing columns.
func Open(target string) (Writer, error) {
	s, err := openSQLite(target)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// OpenReadOnly opens an existing database for reading only. It never creates
// the database, its schema or columns, and the connection refuses every
// write. A missing database is an error wrapping fs.ErrNotExist. A database
// an older collector wrote is read as it is, columns added since at their
// defaults.
func OpenReadOnly(target string) (Reader, error) {
	s, err := openSQLiteReadOnly(target)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// OpenExceptionWriter opens an existing database for writing exceptions. It
// never creates the database or its schema; the collector owns both. A
// missing database is an error wrapping fs.ErrNotExist.
func OpenExceptionWriter(target string) (ExceptionWriter, error) {
	s, err := openSQLiteExceptionWriter(target)
	if err != nil {
		return nil, err
	}
	return s, nil
}
