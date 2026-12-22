package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// ClusterInfo says what the store holds of a cluster and how old it is,
// without its usage or its RBAC.
type ClusterInfo struct {
	Name, UID string
	// Start and End bound the audit log read so far, zero before its first
	// event.
	Start, End time.Time
	Sources    []string
	// RBACCheckedAt is when a collector last read the stored RBAC from the
	// API, by the database's clock. It is zero when none is stored.
	RBACCheckedAt time.Time
	// RBACAge is the database's time at this read less RBACCheckedAt. It is
	// negative when the database's clock was set back since.
	RBACAge time.Duration
	// AuditLag is how long before RBACCheckedAt the log ends. It is zero when
	// the log ends later, and when either is missing.
	AuditLag time.Duration
}

func (s *sqliteStore) Clusters(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cluster FROM windows WHERE events_seen > 0 ORDER BY cluster`)
	if err != nil {
		return nil, noSchema(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *sqliteStore) ClusterInfos(ctx context.Context) ([]ClusterInfo, error) {
	return clusterInfos(ctx, s.db, sqliteNow, s.missing, noTable)
}

func (s *pgStore) ClusterInfos(ctx context.Context) ([]ClusterInfo, error) {
	return clusterInfos(ctx, s.db, postgresNow, s.missing, undefinedTable)
}

// clusterInfos reads every cluster in one query, so the two ages of a cluster
// belong together. now is the database's clock in nanoseconds, missing its
// columns not yet migrated, and absent tells the error of a missing table. A
// database whose collectors all predate stored snapshots has no table for
// them, and so no cluster with one.
func clusterInfos(ctx context.Context, q querier, now string, missing map[string]string, absent func(error) bool) ([]ClusterInfo, error) {
	windows := `(SELECT cluster, ` + selectList(missing, "windows", "cluster_uid", "start_at", "end_at", "sources") + ` FROM windows) w`
	rows, err := q.QueryContext(ctx, `SELECT `+now+`, w.cluster, cluster_uid, start_at, end_at, sources, checked_at
		FROM `+windows+` LEFT JOIN snapshots s ON s.cluster = w.cluster ORDER BY w.cluster`)
	if absent(err) {
		rows, err = q.QueryContext(ctx, `SELECT 0, cluster, cluster_uid, start_at, end_at, sources, NULL FROM `+windows+` ORDER BY cluster`)
	}
	if absent(err) {
		return nil, noSchemaError{err}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClusterInfo
	for rows.Next() {
		var c ClusterInfo
		var now, start, end int64
		var checked sql.NullInt64
		var sources string
		if err := rows.Scan(&now, &c.Name, &c.UID, &start, &end, &sources, &checked); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(sources), &c.Sources); err != nil {
			return nil, fmt.Errorf("sources of cluster %q: %w", c.Name, err)
		}
		c.Start, c.End = fromNanos(start), fromNanos(end)
		if checked.Valid {
			c.RBACCheckedAt, c.RBACAge = fromNanos(checked.Int64), time.Duration(now-checked.Int64)
			if !c.End.IsZero() {
				c.AuditLag = max(0, c.RBACCheckedAt.Sub(c.End))
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
