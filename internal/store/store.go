// Package store persists usage, the observation window, source cursors,
// exceptions, the RBAC snapshots that collectors publish and the history of
// the RBAC they read. Each capability has a handle of its own: the collector's
// Writer, the Reader of report, generate and serve, and the UI's
// ExceptionWriter.
package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Writer is the collector's handle.
type Writer interface {
	// Flush adds deltas to the stored counts, merges the window delta and
	// saves the cursor, all in one transaction. w carries counters since the
	// last flush. The first flush that carries a cluster identity claims the
	// window; a flush with another identity fails for good and writes
	// nothing, and so does a flush with none into Postgres. An error whose Temporary method reports true, such as the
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
	// Observe folds a read of the cluster's RBAC into its history, and stores
	// the snapshot when it is published. RBAC equal to the stored one is not
	// written again, only its CheckedAt moves. A read that began before the
	// last one changes nothing. One without an identity is refused, and so is
	// one where a flush with it is refused. A failure of the history does not
	// stop the snapshot.
	Observe(ctx context.Context, r RBACRead) Observed
	Close() error
}

// Reader is the handle of report, generate and serve.
type Reader interface {
	// Window returns the cluster's stored window, one with only its cluster
	// set when it has none.
	Window(ctx context.Context, cluster string) (rbac.Window, error)
	// Usage returns every stored usage row of the cluster, ordered by key,
	// and its window, read so that they never come from different flushes.
	Usage(ctx context.Context, cluster string) ([]rbac.Usage, rbac.Window, error)
	// Clusters returns the clusters the database holds events for, by name.
	Clusters(ctx context.Context) ([]string, error)
	// ClusterInfos returns every cluster in the database, by name, also one
	// with no event or no snapshot yet, with the ages of its log and its RBAC.
	ClusterInfos(ctx context.Context) ([]ClusterInfo, error)
	// Exceptions returns every exception stored for the cluster, lapsed ones
	// included, ordered by creation. A database without the table has none.
	Exceptions(ctx context.Context, cluster string) ([]rbac.Exception, error)
	// Snapshot returns the cluster's stored snapshot with its age. found is
	// false when no collector stored one, or the database has no table for
	// them.
	Snapshot(ctx context.Context, cluster string) (s StoredSnapshot, found bool, err error)
	// History returns since when the cluster's objects grant what they grant,
	// as the reads of its collectors tell. age is the database's time less
	// CheckedAt, negative when the database's clock was set back since. found
	// is false when no collector kept a history, or the database has no table
	// for it.
	History(ctx context.Context, cluster string) (h rbac.History, age time.Duration, found bool, err error)
	Close() error
}

// UsageAfter calls readRBAC and then reads the cluster's usage and window.
// What compares the two must read them through it: RBAC read after the usage
// could hold a permission granted, or first used, between the two reads, and
// that would look unused.
//
// Nothing is compared while the window credits no request, so readRBAC is
// then not called and there is no usage.
func UsageAfter(ctx context.Context, r Reader, cluster string, readRBAC func(context.Context) error) ([]rbac.Usage, rbac.Window, error) {
	w, err := r.Window(ctx, cluster)
	if err != nil || w.EventsCounted == 0 {
		return nil, w, err
	}
	if err := readRBAC(ctx); err != nil {
		return nil, w, err
	}
	return r.Usage(ctx, cluster)
}

// ExceptionWriter writes exceptions and nothing else, so the UI, which holds
// one, cannot change usage, windows or cursors.
type ExceptionWriter interface {
	// Put stores the exceptions in one transaction, so a failed put changes
	// nothing. Each replaces any exception with the same cluster and target,
	// so excepting the same thing again changes its end and reason rather
	// than adding a second exception to remove.
	Put(ctx context.Context, es ...rbac.Exception) error
	// Delete removes the cluster's exceptions with the ids in one
	// transaction, so a failed delete removes none. Nor does one that names
	// an id the cluster does not have: it returns those ids as missing.
	Delete(ctx context.Context, cluster string, ids ...string) (missing []string, err error)
	Close() error
}

// ErrNoSchema is what a read of a database whose schema no collector has
// created yet matches with errors.Is. The collector creates the file a moment
// before the schema.
var ErrNoSchema = errors.New("the database has no schema yet")

// Option changes how a store is opened.
type Option func(*options)

type options struct{ passwordFile string }

// PasswordFile names the file that holds the Postgres password. It is read
// for every new connection, so a rotated password needs no restart. Without
// it the password comes from PGPASSWORD.
func PasswordFile(path string) Option { return func(o *options) { o.passwordFile = path } }

// IsPostgres reports whether target names a Postgres database, by a
// postgres:// or postgresql:// URL. Any other target is a SQLite file.
func IsPostgres(target string) bool {
	return strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://")
}

func optionsFor(target string, opts []Option) (options, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if o.passwordFile != "" && !IsPostgres(target) {
		return o, errors.New("a password file is for a postgres:// database; a SQLite file has no password")
	}
	return o, nil
}

// Open opens the database at target for the collector, creating it, its
// schema and any missing columns. target is a SQLite file or a postgres://
// URL; a URL that holds a password is refused.
func Open(target string, opts ...Option) (Writer, error) {
	o, err := optionsFor(target, opts)
	if err != nil {
		return nil, err
	}
	if IsPostgres(target) {
		s, err := openPostgres(target, o)
		if err != nil {
			return nil, err
		}
		return s, nil
	}
	s, err := openSQLite(target)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// OpenReadOnly opens an existing database for reading only. It never creates
// the database, its schema or columns. A missing SQLite file is an error
// wrapping fs.ErrNotExist. A database an older collector wrote is read as it
// is, columns added since at their defaults. A SQLite connection refuses
// every write; on Postgres the database role grants what a reader may do.
func OpenReadOnly(target string, opts ...Option) (Reader, error) {
	o, err := optionsFor(target, opts)
	if err != nil {
		return nil, err
	}
	if IsPostgres(target) {
		s, err := openPostgresReadOnly(target, o)
		if err != nil {
			return nil, err
		}
		return s, nil
	}
	s, err := openSQLiteReadOnly(target)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// OpenExceptionWriter opens an existing database for writing exceptions. It
// never creates the database or its schema; the collector owns both. A
// missing SQLite file is an error wrapping fs.ErrNotExist.
func OpenExceptionWriter(target string, opts ...Option) (ExceptionWriter, error) {
	o, err := optionsFor(target, opts)
	if err != nil {
		return nil, err
	}
	if IsPostgres(target) {
		s, err := openPostgresExceptionWriter(target, o)
		if err != nil {
			return nil, err
		}
		return s, nil
	}
	s, err := openSQLiteExceptionWriter(target)
	if err != nil {
		return nil, err
	}
	return s, nil
}
