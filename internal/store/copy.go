package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Export is one cluster as a store holds it, which copy moves to another
// store: its usage, its window with the cluster's identity, its source
// cursors and its exceptions.
type Export struct {
	Usage      []rbac.Usage
	Window     rbac.Window
	Cursors    []rbac.Cursor
	Exceptions []rbac.Exception
}

// ExportCluster reads cluster from the database at target, opened
// read-only, in one transaction that sees the database at one moment:
// repeatable read on Postgres, and a read transaction on SQLite. No cursor is
// ahead of the counts it read, even while a collector flushes. Every string
// of a usage key that comes from an event passes through audit.Text, since a
// SQLite database written before keys were text may hold one that Postgres
// refuses, and rows whose keys are then equal are merged with MergeUsage. A
// database that holds no window of the cluster is an error.
func ExportCluster(ctx context.Context, target, cluster string, opts ...Option) (Export, error) {
	o, err := optionsFor(target, opts)
	if err != nil {
		return Export{}, err
	}
	var s interface {
		Reader
		export(ctx context.Context, cluster string) (Export, bool, error)
	}
	if IsPostgres(target) {
		s, err = openPostgresReadOnly(target, o)
	} else {
		s, err = openSQLiteReadOnly(target)
	}
	if err != nil {
		return Export{}, err
	}
	defer s.Close()
	x, found, err := s.export(ctx, cluster)
	if err != nil {
		return Export{}, err
	}
	if !found {
		msg := fmt.Sprintf("%s holds no window of cluster %q", target, cluster)
		if all, err := s.Clusters(ctx); err == nil && len(all) > 0 {
			msg += "; it has clusters " + strings.Join(all, ", ") + " (pass --cluster)"
		}
		return Export{}, errors.New(msg)
	}
	x.Usage = textKeys(x.Usage)
	return x, nil
}

// textKeys applies audit.Text to every string of each row's key that an
// event gave it, and merges the rows whose keys are then equal.
func textKeys(rows []rbac.Usage) []rbac.Usage {
	out := make([]rbac.Usage, 0, len(rows))
	at := make(map[rbac.AccessKey]int, len(rows))
	for _, u := range rows {
		k := &u.AccessKey
		for _, f := range [...]*string{&k.Subject.Namespace, &k.Subject.Name, &k.Verb, &k.APIGroup, &k.Resource,
			&k.Subresource, &k.Namespace, &k.Name, &k.NonResourceURL} {
			*f = audit.Text(*f)
		}
		if i, ok := at[u.AccessKey]; ok {
			out[i] = MergeUsage(out[i], u)
			continue
		}
		at[u.AccessKey] = len(out)
		out = append(out, u)
	}
	return out
}

// importStatements are a store's SQL for an import: those of a flush, and
// two more.
type importStatements interface {
	statements
	// holds reports whether the cluster has a usage row, a cursor or an
	// exception.
	holds(ctx context.Context, tx *sql.Tx, cluster string) (bool, error)
	// insertException stores e, whose cluster and target exceptionTarget
	// returned.
	insertException(ctx context.Context, tx *sql.Tx, e rbac.Exception, target []any) error
}

// ImportCluster stores x in the database at target in one transaction,
// creating the database and its schema as the collector does. A database
// that holds any row of x's cluster, a window, a usage row, a cursor or an
// exception, is refused and left unchanged, so a second copy cannot add the
// counts again. A failed import writes nothing.
func ImportCluster(ctx context.Context, target string, x Export, opts ...Option) error {
	o, err := optionsFor(target, opts)
	if err != nil {
		return err
	}
	if IsPostgres(target) {
		s, err := openPostgres(target, o)
		if err != nil {
			return err
		}
		defer s.Close()
		return importCluster(ctx, s.db, s, s.name, x)
	}
	s, err := openSQLite(target)
	if err != nil {
		return err
	}
	defer s.Close()
	return importCluster(ctx, s.db, s, s.path, x)
}

// importChunk is the most usage rows one statement writes. Postgres takes
// each statement's rows as arrays, and 20,000 rows in one statement raised
// the copy's peak memory from about 70 MiB to 115.
const importChunk = 1000

// importCluster locks the cluster as a flush does, refuses a cluster the
// database holds, and writes the rows. name is the database, for messages.
func importCluster(ctx context.Context, db *sql.DB, st importStatements, name string, x Export) (err error) {
	cluster := x.Window.Cluster
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()
	_, found, err := st.lockWindow(ctx, tx, cluster)
	if err != nil {
		return err
	}
	held := found
	if !held {
		if held, err = st.holds(ctx, tx, cluster); err != nil {
			return err
		}
	}
	if held {
		return fmt.Errorf("%s already holds cluster %q: a copy writes only into a database that holds nothing of the cluster, so that no count is added twice", name, cluster)
	}

	for _, u := range x.Usage {
		if u.Cluster != cluster {
			return fmt.Errorf("usage for cluster %q imported with the window of %q", u.Cluster, cluster)
		}
	}
	for chunk := range slices.Chunk(x.Usage, importChunk) {
		if err := st.writeUsage(ctx, tx, chunk); err != nil {
			return err
		}
	}
	if err := st.writeWindow(ctx, tx, x.Window); err != nil {
		return err
	}
	for _, c := range x.Cursors {
		if err := st.writeCursor(ctx, tx, cluster, c); err != nil {
			return err
		}
	}
	for _, e := range x.Exceptions {
		if e.Cluster != cluster {
			return fmt.Errorf("exception %s of cluster %q imported with the window of %q", e.ID, e.Cluster, cluster)
		}
		target, err := exceptionTarget(e)
		if err != nil {
			return fmt.Errorf("exception %s: %w", e.ID, err)
		}
		if err := st.insertException(ctx, tx, e, target); err != nil {
			return fmt.Errorf("exception %s: %w", e.ID, err)
		}
	}
	return tx.Commit()
}

// export reads the cluster in one read transaction, which in WAL mode sees
// the database as of its first read. found is false when the cluster has no
// window.
func (s *sqliteStore) export(ctx context.Context, cluster string) (x Export, found bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return x, false, err
	}
	defer tx.Rollback()
	if x.Window, found, err = s.readWindow(ctx, tx, cluster); err != nil || !found {
		return x, found, err
	}
	if x.Usage, err = s.usage(ctx, tx, cluster); err != nil {
		return x, true, err
	}
	if x.Cursors, err = s.cursors(ctx, tx, cluster); err != nil {
		return x, true, err
	}
	x.Exceptions, err = s.exceptions(ctx, tx, cluster)
	return x, true, err
}

// export reads the cluster in one repeatable-read transaction. found is
// false when the cluster has no window.
func (s *pgStore) export(ctx context.Context, cluster string) (x Export, found bool, err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return x, false, err
	}
	defer tx.Rollback()
	if x.Window, found, err = s.readWindow(ctx, tx, cluster, ""); err != nil || !found {
		return x, found, err
	}
	if x.Usage, err = s.usage(ctx, tx, cluster); err != nil {
		return x, true, err
	}
	if x.Cursors, err = s.cursors(ctx, tx, cluster); err != nil {
		return x, true, err
	}
	x.Exceptions, err = s.exceptions(ctx, tx, cluster)
	return x, true, err
}

func (s *sqliteStore) holds(ctx context.Context, tx *sql.Tx, cluster string) (bool, error) {
	var held bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM usage WHERE cluster = ?1) OR EXISTS (SELECT 1 FROM cursors WHERE cluster = ?1)
		OR EXISTS (SELECT 1 FROM exceptions WHERE cluster = ?1)`, cluster).Scan(&held)
	return held, err
}

func (s *pgStore) holds(ctx context.Context, tx *sql.Tx, cluster string) (bool, error) {
	var held bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM usage WHERE cluster = $1) OR EXISTS (SELECT 1 FROM cursors WHERE cluster = $1)
		OR EXISTS (SELECT 1 FROM exceptions WHERE cluster = $1)`, cluster).Scan(&held)
	return held, err
}
