package store

import "context"

// Clusters returns the clusters the database holds events for, by name.
func (s *SQLite) Clusters(ctx context.Context) ([]string, error) {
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
