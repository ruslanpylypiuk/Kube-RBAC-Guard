package store

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Role is what a command does with a database.
type Role int

const (
	// Reads is report, check, generate, mcp, and serve --read-only.
	Reads Role = iota
	// Collects is collect.
	Collects
)

// grantsOf are the privileges on each table that the logins of docs/deploy.md
// have. meta is not among them: opening the database checks it.
var grantsOf = map[Role][]struct{ privileges, tables string }{
	Reads:    {{"SELECT", "usage, windows, exceptions, snapshots, history, births"}},
	Collects: {{"SELECT, INSERT, UPDATE", "usage, windows, cursors, snapshots, history, births"}, {"SELECT, INSERT", "meta"}},
}

// MissingGrants returns what an administrator must run before the login of
// target can do what role does, in words or as SQL, with the login. A SQLite
// file has no logins, and so nothing is missing.
func MissingGrants(ctx context.Context, target string, role Role, opts ...Option) (missing []string, login string, err error) {
	if !IsPostgres(target) {
		return nil, "", nil
	}
	o, err := optionsFor(target, opts)
	if err != nil {
		return nil, "", err
	}
	s, err := openPostgresReadOnly(target, o)
	if err != nil {
		return nil, "", err
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()

	// a login of a certificate or of PGUSER is not in the URL
	var schema string
	var creates bool
	if err := s.db.QueryRowContext(ctx, `SELECT current_user, coalesce(current_schema(), ''), coalesce(has_schema_privilege(current_schema(), 'CREATE'), false)`).
		Scan(&login, &schema, &creates); err != nil {
		return nil, "", err
	}
	if schema == "" {
		return []string{"GRANT USAGE ON SCHEMA public TO " + roleName(login)}, login, nil
	}
	if role == Collects && !creates {
		missing = append(missing, "GRANT CREATE ON SCHEMA "+roleName(schema)+" TO "+roleName(login))
	}
	windows, err := s.has(ctx, s.db, "windows")
	if err != nil {
		return nil, "", err
	}
	owner := true
	if windows {
		if err := s.db.QueryRowContext(ctx, `SELECT pg_get_userbyid(relowner) = current_user FROM pg_class WHERE oid = to_regclass('windows')`).Scan(&owner); err != nil {
			return nil, "", err
		}
	}
	var absent []string
	for _, g := range grantsOf[role] {
		var without []string
		for table := range strings.SplitSeq(g.tables, ", ") {
			var there, may bool
			query := `SELECT to_regclass($1) IS NOT NULL, coalesce(true`
			for p := range strings.SplitSeq(g.privileges, ", ") {
				query += ` AND has_table_privilege(to_regclass($1), '` + p + `')`
			}
			if err := s.db.QueryRowContext(ctx, query+`, false)`, table).Scan(&there, &may); err != nil {
				return nil, "", err
			}
			switch {
			case !there:
				absent = append(absent, table)
			case !may:
				without = append(without, table)
			}
		}
		if len(without) > 0 {
			missing = append(missing, fmt.Sprintf("GRANT %s ON %s TO %s", g.privileges, strings.Join(without, ", "), roleName(login)))
		}
	}
	if role == Collects && !owner {
		// only the owner of windows adds what a later version brings
		for _, col := range slices.Sorted(maps.Keys(s.missing)) {
			absent = append(absent, "the column "+col)
		}
		if len(absent) > 0 {
			missing = append(missing, "start a collector of this version once with the login that owns the tables, which creates "+strings.Join(absent, ", ")+", then grant "+roleName(login)+" their use")
		}
	}
	return missing, login, nil
}
