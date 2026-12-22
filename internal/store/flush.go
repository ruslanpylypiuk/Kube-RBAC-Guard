package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// statements are one store's SQL for the steps of a flush, run in the
// flush's transaction. They read and write rows and merge nothing.
type statements interface {
	// lockWindow keeps every other flush of the cluster waiting until the
	// transaction ends, and reads the cluster's window. found is false when
	// the cluster has none.
	lockWindow(ctx context.Context, tx *sql.Tx, cluster string) (w rbac.Window, found bool, err error)
	// readUsage returns the stored rows of the keys that have one.
	readUsage(ctx context.Context, tx *sql.Tx, keys []rbac.AccessKey) (map[rbac.AccessKey]rbac.Usage, error)
	// writeUsage stores each row in place of the stored row of its key.
	writeUsage(ctx context.Context, tx *sql.Tx, rows []rbac.Usage) error
	writeWindow(ctx context.Context, tx *sql.Tx, w rbac.Window) error
	writeCursor(ctx context.Context, tx *sql.Tx, cluster string, c rbac.Cursor) error
}

// flush adds deltas to the stored counts, merges the window delta and saves
// the cursor, in one transaction and in the same steps for every store: lock
// the cluster and read its window, refuse a flush from another cluster, read
// the stored rows of the delta's keys, merge and write them, merge and write
// the window, write the cursor, commit. name is the database, for messages.
func flush(ctx context.Context, db *sql.DB, st statements, name string, deltas []rbac.Usage, w rbac.Window, c rbac.Cursor) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()

	stored, found, err := st.lockWindow(ctx, tx, w.Cluster)
	if err != nil {
		return err
	}
	if err := sameCluster(name, stored, w.ClusterUID); err != nil {
		return err
	}

	keys := make([]rbac.AccessKey, len(deltas))
	for i, d := range deltas {
		if d.Cluster != w.Cluster {
			return fmt.Errorf("usage for cluster %q flushed with window for %q", d.Cluster, w.Cluster)
		}
		keys[i] = d.AccessKey
	}
	rows, err := st.readUsage(ctx, tx, keys)
	if err != nil {
		return err
	}
	// A key twice in deltas merges into its first merge, as two flushes do.
	merged := make([]rbac.Usage, 0, len(deltas))
	at := make(map[rbac.AccessKey]int, len(deltas))
	for _, d := range deltas {
		if i, ok := at[d.AccessKey]; ok {
			merged[i] = MergeUsage(merged[i], d)
			continue
		}
		if old, ok := rows[d.AccessKey]; ok {
			d = MergeUsage(old, d)
		}
		at[d.AccessKey] = len(merged)
		merged = append(merged, d)
	}
	if err := st.writeUsage(ctx, tx, merged); err != nil {
		return err
	}

	if found {
		w = MergeWindow(stored, w)
	}
	if err := st.writeWindow(ctx, tx, w); err != nil {
		return err
	}
	if err := st.writeCursor(ctx, tx, w.Cluster, c); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return commitError{err}
	}
	return nil
}

// sameCluster refuses a write by cluster uid when the stored window belongs
// to another cluster. name is the database, for the message.
func sameCluster(name string, stored rbac.Window, uid string) error {
	if uid == "" || stored.ClusterUID == "" || uid == stored.ClusterUID {
		return nil
	}
	return fmt.Errorf("cluster %q in %s belongs to another cluster (UID %s); this one is %s: pass --cluster a name of its own",
		stored.Cluster, name, stored.ClusterUID, uid)
}

// commitError is a COMMIT that failed or whose answer was lost. The flush may
// have landed, so it is never run again: the collector stops, and its restart
// reads the saved cursor.
type commitError struct{ error }

func (e commitError) Unwrap() error { return e.error }

// temporaryError is a flush that wrote nothing and may succeed when tried
// again, such as one that found the database locked by another writer for
// too long.
type temporaryError struct{ error }

func (e temporaryError) Unwrap() error { return e.error }
func (temporaryError) Temporary() bool { return true }
