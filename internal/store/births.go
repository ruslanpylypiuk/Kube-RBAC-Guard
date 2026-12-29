package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// birthChunk is the most births one statement writes. Each takes three
// parameters, and SQLite allows 32,766.
const birthChunk = 1000

// execWriteBirths and queryBirths are both stores' SQL. Of two births of one
// ServiceAccount the later stays, so the order of the writers does not matter.
// The caller holds the cluster's lock: two writers of the same rows in another
// order would lock each other out on Postgres.
func execWriteBirths(ctx context.Context, tx *sql.Tx, cluster string, births []rbac.Birth) error {
	for chunk := range slices.Chunk(births, birthChunk) {
		args := []any{cluster}
		for _, b := range chunk {
			args = append(args, b.Namespace, b.Name, toNanos(b.At))
		}
		if _, err := tx.ExecContext(ctx, birthsUpsert(len(chunk)), args...); err != nil {
			return err
		}
	}
	return nil
}

// birthsUpsert writes n births: $1 is the cluster, and three more parameters
// each.
func birthsUpsert(n int) string {
	rows := make([]string, n)
	for i := range rows {
		rows[i] = fmt.Sprintf("($1, 'serviceaccounts', $%d, $%d, $%d)", 3*i+2, 3*i+3, 3*i+4)
	}
	return `INSERT INTO births (cluster, resource, namespace, name, born_at) VALUES ` + strings.Join(rows, ", ") + `
		ON CONFLICT (cluster, resource, namespace, name) DO UPDATE SET born_at = excluded.born_at WHERE excluded.born_at > births.born_at`
}

func queryBirths(ctx context.Context, q querier, cluster string) ([]rbac.Birth, error) {
	rows, err := q.QueryContext(ctx, `SELECT namespace, name, born_at FROM births WHERE cluster = $1 AND resource = 'serviceaccounts'
		ORDER BY namespace, name`, cluster)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rbac.Birth
	for rows.Next() {
		var b rbac.Birth
		var at int64
		if err := rows.Scan(&b.Namespace, &b.Name, &at); err != nil {
			return nil, err
		}
		b.At = fromNanos(at)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *sqliteStore) writeBirths(ctx context.Context, tx *sql.Tx, cluster string, births []rbac.Birth) error {
	return execWriteBirths(ctx, tx, cluster, births)
}

func (s *sqliteStore) RecordBirths(ctx context.Context, cluster, uid string, births []rbac.Birth) error {
	err := locked(ctx, s.db, s, s.path, cluster, uid, func(tx *sql.Tx) error { return s.writeBirths(ctx, tx, cluster, births) })
	if busy(err) {
		return temporaryError{err}
	}
	return err
}

func (s *sqliteStore) Births(ctx context.Context, cluster string) ([]rbac.Birth, error) {
	births, err := queryBirths(ctx, s.db, cluster)
	if noTable(err) {
		return nil, nil
	}
	return births, err
}

func (s *pgStore) writeBirths(ctx context.Context, tx *sql.Tx, cluster string, births []rbac.Birth) error {
	return s.withheld(execWriteBirths(ctx, tx, cluster, births), "births")
}

// RecordBirths runs once more on a new connection after one that was lost,
// even if its COMMIT was sent: the same births change nothing.
func (s *pgStore) RecordBirths(ctx context.Context, cluster, uid string, births []rbac.Birth) error {
	if uid == "" {
		return s.noIdentity(cluster)
	}
	record := func() error {
		return locked(ctx, s.db, s, s.name, cluster, uid, func(tx *sql.Tx) error { return s.writeBirths(ctx, tx, cluster, births) })
	}
	err := record()
	if lostConnection(err) && ctx.Err() == nil {
		err = record()
	}
	if mayPass(err) {
		return temporaryError{err}
	}
	return err
}

func (s *pgStore) Births(ctx context.Context, cluster string) ([]rbac.Birth, error) {
	births, err := queryBirths(ctx, s.db, cluster)
	if undefinedTable(err) {
		return nil, nil
	}
	return births, s.refused(err, "SELECT ON births")
}
