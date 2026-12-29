package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lib/pq" // the one file that names the driver, its error codes and its arrays

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// storeVersion is the store version this binary reads and writes. A database
// whose meta.min_version is above it was migrated by a newer binary in a way
// this one cannot follow, and is refused.
const storeVersion = 1

// migrationLock keys the advisory lock that lets one collector at a time
// create or migrate the schema, since many start at once.
const migrationLock = 0x6b7267_736368 // "krg" "sch"

// readTimeout bounds each read of the collector's handle, and each snapshot it
// stores, so a slow database fails that and the collector takes its failure
// path.
var readTimeout = 10 * time.Second

// openTimeout bounds connecting, and creating or checking the schema.
const openTimeout = 30 * time.Second

// errPasswordInURL refuses a URL with a password, so none rides on a command
// line or reaches a message.
var errPasswordInURL = errors.New("the database URL holds a password: put it in a file named by --db-password-file, or in PGPASSWORD")

// pgStore is a Postgres database. One type serves the three handles, each
// opened with as many connections as its user needs.
type pgStore struct {
	db *sql.DB
	// name is the URL as Open was given it, for messages. It holds no
	// password.
	name string
	// login is the database role the connections log in as, for messages.
	login string
	// missing maps "table.column" to the value a column a later version
	// added reads as, for a read-only open of a database not yet migrated.
	missing map[string]string
}

// pgConfig parses a postgres:// URL. With no sslmode the connection verifies
// the server's certificate and host name; a weaker mode must be written out.
// Other PG* variables, such as PGSSLROOTCERT, apply as the driver reads them.
func pgConfig(target string) (pq.Config, error) {
	u, err := url.Parse(target)
	if err != nil {
		// The parse error quotes the URL, which may hold a password.
		return pq.Config{}, errors.New("the database URL does not parse as a URL")
	}
	q := u.Query()
	if _, ok := u.User.Password(); ok || q.Has("password") || q.Has("sslpassword") {
		return pq.Config{}, errPasswordInURL
	}
	if !q.Has("sslmode") {
		q.Set("sslmode", "verify-full")
		u.RawQuery = q.Encode()
	}
	return pq.NewConfig(u.String())
}

// pgConnector opens each connection with the password file read again.
type pgConnector struct {
	cfg          pq.Config
	passwordFile string
}

func (c pgConnector) Connect(ctx context.Context) (driver.Conn, error) {
	cfg := c.cfg
	if c.passwordFile != "" {
		b, err := os.ReadFile(c.passwordFile)
		if err != nil {
			return nil, fmt.Errorf("read the database password: %w", err)
		}
		cfg.Password = strings.TrimRight(string(b), "\r\n")
	}
	conn, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return nil, err
	}
	return conn.Connect(ctx)
}

func (pgConnector) Driver() driver.Driver { return pq.Driver{} }

func dialPostgres(target string, o options, conns int) (*pgStore, error) {
	cfg, err := pgConfig(target)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(pgConnector{cfg: cfg, passwordFile: o.passwordFile})
	db.SetMaxOpenConns(conns)
	db.SetMaxIdleConns(conns)
	return &pgStore{db: db, name: target, login: cfg.User}, nil
}

// openPostgres opens the collector's handle, one connection, and creates or
// migrates the schema in one transaction under the migration lock.
func openPostgres(target string, o options) (*pgStore, error) {
	s, err := dialPostgres(target, o, 1)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
	defer cancel()
	if err := s.migrate(ctx); err != nil {
		s.db.Close()
		return nil, err
	}
	return s, nil
}

// openPostgresReadOnly opens the handle of report, generate and serve, with
// up to four connections. It never creates or migrates the schema.
func openPostgresReadOnly(target string, o options) (*pgStore, error) {
	s, err := dialPostgres(target, o, 4)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
	defer cancel()
	have, err := s.check(ctx, s.db)
	if err != nil {
		s.db.Close()
		return nil, err
	}
	s.missing = map[string]string{}
	for _, col := range added {
		if have[col.table] && !have[col.table+"."+col.name] {
			s.missing[col.table+"."+col.name] = col.zero
		}
	}
	return s, nil
}

// openPostgresExceptionWriter opens the UI's handle, one connection. It never
// creates or migrates the schema.
func openPostgresExceptionWriter(target string, o options) (*pgStore, error) {
	s, err := dialPostgres(target, o, 1)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
	defer cancel()
	if _, err := s.check(ctx, s.db); err != nil {
		s.db.Close()
		return nil, err
	}
	return s, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// check returns the tables and columns the database has, as "table" and
// "table.column". It refuses a database whose min_version is above
// storeVersion, and one whose meta the login cannot read.
func (s *pgStore) check(ctx context.Context, q querier) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = current_schema()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	have := map[string]bool{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			return nil, err
		}
		have[table], have[table+"."+column] = true, true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// information_schema leaves out a table the login has no privilege on.
	// to_regclass finds it, on the search_path the store's statements use.
	var found bool
	if err := q.QueryRowContext(ctx, `SELECT to_regclass('meta') IS NOT NULL`).Scan(&found); err != nil {
		return nil, err
	}
	if !found {
		return have, nil
	}
	var v int64
	err = q.QueryRowContext(ctx, `SELECT value FROM meta WHERE name = 'min_version'`).Scan(&v)
	if pq.As(err, "42501") != nil {
		return nil, fmt.Errorf("%s: this login has no SELECT on the table meta, so this kuberbacguard cannot tell whether it is too old for the database: "+
			"as the table's owner, run GRANT SELECT ON meta TO <login>: %w", s.name, err)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if v > storeVersion {
		return nil, fmt.Errorf("%s needs a newer kuberbacguard: its store version is at least %d, and this binary's is %d", s.name, v, storeVersion)
	}
	return have, nil
}

// migrate creates the schema and adds the columns later versions introduced.
// The advisory lock is a statement of its own, so no read of the schema
// comes before it. A login that does not own the table windows creates none
// of ownersTables.
func (s *pgStore) migrate(ctx context.Context) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, setLockTimeout()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`SELECT pg_advisory_xact_lock(%d)`, migrationLock)); err != nil {
		return fmt.Errorf("lock the schema: %w", err)
	}
	if _, err := s.check(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, postgresSchema); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}
	have, err := s.check(ctx, tx)
	if err != nil {
		return err
	}
	for _, col := range added {
		if !have[col.table+"."+col.name] {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE `+col.table+` ADD COLUMN `+col.name+` `+postgresDDL(col.def)); err != nil {
				return fmt.Errorf("migrate schema: %w", err)
			}
		}
	}
	var owner bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_get_userbyid(relowner) = current_user FROM pg_class WHERE oid = to_regclass('windows')`).Scan(&owner); err != nil {
		return fmt.Errorf("read the owner of the table windows: %w", err)
	}
	if owner {
		if _, err := tx.ExecContext(ctx, postgresDDL(ownersTables)); err != nil {
			return fmt.Errorf("create the tables history and births: %w", err)
		}
	}
	return tx.Commit()
}

// setLockTimeout makes a lock wait of the transaction fail after
// busyTimeout, the wait SQLite gives a writer. SET LOCAL holds through a
// pooler in transaction mode, where a session setting does not.
func setLockTimeout() string {
	return fmt.Sprintf(`SET LOCAL lock_timeout = %d`, busyTimeout.Milliseconds())
}

func (s *pgStore) Close() error { return s.db.Close() }

// Flush runs the shared flush. It refuses a flush with no cluster identity,
// since replicas of one cluster and other clusters share the database. A
// connection that failed before COMMIT was sent committed nothing, so the
// flush runs once more on a new connection, which reads the password file
// again; if that fails too, the error is temporary. A lock wait past
// busyTimeout, a deadlock or a serialization failure is temporary. A failed
// COMMIT, a refused identity and data Postgres refuses are permanent.
func (s *pgStore) Flush(ctx context.Context, deltas []rbac.Usage, w rbac.Window, c rbac.Cursor) error {
	if w.ClusterUID == "" {
		return s.noIdentity(w.Cluster)
	}
	err := flush(ctx, s.db, s, s.name, deltas, w, c)
	var commit commitError
	if lostConnection(err) && !errors.As(err, &commit) && ctx.Err() == nil {
		err = flush(ctx, s.db, s, s.name, deltas, w, c)
	}
	switch {
	case err == nil || errors.As(err, &commit):
		return err
	case mayPass(err):
		return temporaryError{err}
	case strings.HasPrefix(sqlState(err), "22"):
		return fmt.Errorf("%w%s", err, notText(deltas, w, c))
	}
	return err
}

func (s *pgStore) noIdentity(cluster string) error {
	return fmt.Errorf("flush of cluster %q into %s carries no cluster identity: pass --cluster-uid, or let collect read RBAC", cluster, s.name)
}

// mayPass reports an error of a write that wrote nothing and may succeed when
// tried again: a lost connection, a lock wait past busyTimeout, a deadlock or
// a serialization failure.
func mayPass(err error) bool {
	return lostConnection(err) || pq.As(err, "40001", "40P01", "55P03") != nil
}

// lostConnection reports an error of a connection that failed or ended
// before the answer to a statement came. lib/pq gives one that ended while
// idle as *net.OpError, which database/sql does not retry.
func lostConnection(err error) bool {
	if err == nil {
		return false
	}
	var op *net.OpError
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &op) {
		return true
	}
	code := sqlState(err)
	return strings.HasPrefix(code, "08") || code == "57P01" || code == "57P02" || code == "57P03"
}

func sqlState(err error) string {
	if e := pq.As(err); e != nil {
		return e.SQLState()
	}
	return ""
}

// undefinedTable reports a read of a table the schema does not have yet.
func undefinedTable(err error) bool { return pq.As(err, "42P01") != nil }

// guideError is an error of Postgres with what the operator does about it.
type guideError struct {
	msg string
	err error
}

func (e guideError) Error() string  { return e.msg }
func (e guideError) Unwrap() error  { return e.err }
func (guideError) NeedsGrant() bool { return true }

// NeedsGrant reports an error that lasts until the owner of a Postgres
// database creates a table or grants the login its use. The error says how.
func NeedsGrant(err error) bool {
	var g interface{ NeedsGrant() bool }
	return errors.As(err, &g) && g.NeedsGrant()
}

// refused gives an error of a login without a privilege the SQL that grants
// it, and leaves any other error as it is.
func (s *pgStore) refused(err error, privileges string) error {
	e := pq.As(err, "42501")
	if e == nil {
		return err
	}
	return guideError{fmt.Sprintf("%s: GRANT %s TO %s (docs/deploy.md)", e.Message, privileges, roleName(s.login)), err}
}

// withheld says what keeps the collector's login from table, one of
// ownersTables.
func (s *pgStore) withheld(err error, table string) error {
	if undefinedTable(err) {
		return guideError{fmt.Sprintf("there is no table %s, and %s does not create it, since another login owns the table windows: "+
			"start a collector of this version once with that login, then GRANT SELECT, INSERT, UPDATE ON %[1]s TO %[2]s (docs/deploy.md)", table, roleName(s.login)), err}
	}
	return s.refused(err, "SELECT, INSERT, UPDATE ON "+table)
}

var plainRole = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// roleName writes a role as SQL takes it.
func roleName(login string) string {
	if plainRole.MatchString(login) {
		return login
	}
	return pq.QuoteIdentifier(login)
}

// notText names the first string of a flush that Postgres text cannot hold.
// Keys are made text by the normalizer, so this names a bug, not an event.
func notText(deltas []rbac.Usage, w rbac.Window, c rbac.Cursor) string {
	bad := func(s string) bool { return !utf8.ValidString(s) || strings.ContainsRune(s, 0) }
	for _, d := range deltas {
		k := d.AccessKey
		fields := []string{string(k.Subject.Kind), k.Subject.Namespace, k.Subject.Name, k.Verb, k.APIGroup, k.Resource,
			k.Subresource, k.Namespace, k.Name, k.NonResourceURL}
		if slices.ContainsFunc(fields, bad) {
			return fmt.Sprintf(" (the key %q)", strings.Join(fields, " "))
		}
	}
	for _, f := range []string{w.Cluster, w.ClusterUID, c.Source} {
		if bad(f) {
			return fmt.Sprintf(" (%q)", f)
		}
	}
	return ""
}

// keyHash is the SHA-256 of a usage key's fields, each after its length, so
// two keys share a hash only if they are equal.
func keyHash(k rbac.AccessKey) []byte {
	h := sha256.New()
	var n [binary.MaxVarintLen64]byte
	for _, f := range []string{k.Cluster, string(k.Subject.Kind), k.Subject.Namespace, k.Subject.Name, k.Verb, k.APIGroup,
		k.Resource, k.Subresource, k.Namespace, k.Name, k.NonResourceURL} {
		h.Write(n[:binary.PutUvarint(n[:], uint64(len(f)))])
		_, _ = io.WriteString(h, f)
	}
	return h.Sum(nil)
}

// lockWindow sets the transaction's lock timeout, then locks the cluster's
// windows row and reads it in one statement. Postgres reads a row again
// after waiting for its lock, so the window read is never older than the
// lock. A cluster with no row gets an empty one; when this flush inserted it,
// the cluster has no window yet, and when another flush did, that flush has
// committed and the row is locked and read again.
func (s *pgStore) lockWindow(ctx context.Context, tx *sql.Tx, cluster string) (rbac.Window, bool, error) {
	if _, err := tx.ExecContext(ctx, setLockTimeout()); err != nil {
		return rbac.Window{Cluster: cluster}, false, err
	}
	w, found, err := s.readWindow(ctx, tx, cluster, " FOR UPDATE")
	if found || err != nil {
		return w, found, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO windows (cluster, start_at, end_at, events_seen, events_counted, events_denied,
		events_malformed, sources, named_resources, gaps) VALUES ($1, 0, 0, 0, 0, 0, 0, '[]', '[]', '[]') ON CONFLICT (cluster) DO NOTHING`, cluster)
	if err != nil {
		return w, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return w, false, err
	}
	return s.readWindow(ctx, tx, cluster, " FOR UPDATE")
}

// readUsage reads the stored rows of every key in one statement.
func (s *pgStore) readUsage(ctx context.Context, tx *sql.Tx, keys []rbac.AccessKey) (map[rbac.AccessKey]rbac.Usage, error) {
	out := map[rbac.AccessKey]rbac.Usage{}
	if len(keys) == 0 {
		return out, nil
	}
	byHash := make(map[string]rbac.AccessKey, len(keys))
	hashes := make([][]byte, 0, len(keys))
	for _, k := range keys {
		h := keyHash(k)
		if _, ok := byHash[string(h)]; !ok {
			byHash[string(h)] = k
			hashes = append(hashes, h)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT key_hash, count, first_seen, last_seen, groups, common_groups FROM usage
		WHERE cluster = $1 AND key_hash = ANY($2)`, keys[0].Cluster, pq.Array(hashes))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h []byte
		var u rbac.Usage
		var first, last int64
		var groups, common string
		if err := rows.Scan(&h, &u.Count, &first, &last, &groups, &common); err != nil {
			return nil, err
		}
		u.AccessKey = byHash[string(h)]
		u.FirstSeen, u.LastSeen = fromNanos(first), fromNanos(last)
		if err := json.Unmarshal([]byte(groups), &u.Groups); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(common), &u.CommonGroups); err != nil {
			return nil, err
		}
		out[u.AccessKey] = u
	}
	return out, rows.Err()
}

// writeUsage writes every row in one statement, one array a column. Each row
// has a key of its own, as one INSERT ... ON CONFLICT needs.
func (s *pgStore) writeUsage(ctx context.Context, tx *sql.Tx, rows []rbac.Usage) error {
	if len(rows) == 0 {
		return nil
	}
	n := len(rows)
	hashes := make([][]byte, n)
	text := make([][]string, 12)
	for i := range text {
		text[i] = make([]string, n)
	}
	counts, firsts, lasts := make([]int64, n), make([]int64, n), make([]int64, n)
	for i, u := range rows {
		k := u.AccessKey
		hashes[i] = keyHash(k)
		gj, _ := json.Marshal(nonNil(u.Groups))
		cj, _ := json.Marshal(nonNil(u.CommonGroups))
		for j, v := range []string{string(k.Subject.Kind), k.Subject.Namespace, k.Subject.Name, k.Verb, k.APIGroup, k.Resource,
			k.Subresource, k.Namespace, k.Name, k.NonResourceURL, string(gj), string(cj)} {
			text[j][i] = v
		}
		counts[i], firsts[i], lasts[i] = u.Count, toNanos(u.FirstSeen), toNanos(u.LastSeen)
	}
	args := []any{rows[0].Cluster, pq.Array(hashes)}
	for _, col := range text[:10] {
		args = append(args, pq.Array(col))
	}
	args = append(args, pq.Array(counts), pq.Array(firsts), pq.Array(lasts), pq.Array(text[10]), pq.Array(text[11]))
	_, err := tx.ExecContext(ctx, `INSERT INTO usage (cluster, key_hash, subject_kind, subject_namespace, subject_name, verb, api_group,
		resource, subresource, namespace, name, non_resource_url, count, first_seen, last_seen, groups, common_groups)
		SELECT $1::text, * FROM unnest($2::bytea[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[],
			$9::text[], $10::text[], $11::text[], $12::text[], $13::bigint[], $14::bigint[], $15::bigint[], $16::text[], $17::text[])
		ON CONFLICT (cluster, key_hash) DO UPDATE SET count = excluded.count, first_seen = excluded.first_seen,
		last_seen = excluded.last_seen, groups = excluded.groups, common_groups = excluded.common_groups`, args...)
	return err
}

// windowUpsert writes a whole windows row, its columns numbered after
// cluster as windowValues gives them.
var windowUpsert = func() string {
	cols := append([]string{"cluster"}, windowColumns...)
	values := make([]string, len(cols))
	for i := range cols {
		values[i] = fmt.Sprintf("$%d", i+1)
	}
	set := make([]string, len(windowColumns))
	for i, c := range windowColumns {
		set[i] = c + " = excluded." + c
	}
	return `INSERT INTO windows (` + strings.Join(cols, ", ") + `) VALUES (` + strings.Join(values, ", ") +
		`) ON CONFLICT (cluster) DO UPDATE SET ` + strings.Join(set, ", ")
}()

func (s *pgStore) writeWindow(ctx context.Context, tx *sql.Tx, w rbac.Window) error {
	_, err := tx.ExecContext(ctx, windowUpsert, windowValues(w)...)
	return err
}

func (s *pgStore) writeCursor(ctx context.Context, tx *sql.Tx, cluster string, c rbac.Cursor) error {
	pending, _ := json.Marshal(nonNil(c.Pending))
	_, err := tx.ExecContext(ctx, `INSERT INTO cursors (cluster, source, position, pending) VALUES ($1, $2, $3, $4)
		ON CONFLICT (cluster, source) DO UPDATE SET position = excluded.position, pending = excluded.pending`,
		cluster, c.Source, c.Position, string(pending))
	return err
}

// readWindow reads the cluster's window; lock is " FOR UPDATE" in a flush.
func (s *pgStore) readWindow(ctx context.Context, q querier, cluster, lock string) (rbac.Window, bool, error) {
	w := rbac.Window{Cluster: cluster}
	var r windowRow
	err := q.QueryRowContext(ctx, `SELECT `+selectList(s.missing, "windows", windowColumns...)+` FROM windows WHERE cluster = $1`+lock,
		cluster).Scan(r.dest(&w)...)
	if errors.Is(err, sql.ErrNoRows) {
		return w, false, nil
	}
	if undefinedTable(err) {
		return w, false, noSchemaError{err}
	}
	if err != nil {
		return w, false, err
	}
	if err := r.decode(&w); err != nil {
		return w, false, err
	}
	return w, true, nil
}

// Window reads the cluster's window within readTimeout.
func (s *pgStore) Window(ctx context.Context, cluster string) (rbac.Window, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	w, _, err := s.readWindow(ctx, s.db, cluster, "")
	return w, err
}

func (s *pgStore) Cursor(ctx context.Context, cluster, source string) (rbac.Cursor, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	c := rbac.Cursor{Source: source}
	var pending string
	err := s.db.QueryRowContext(ctx, `SELECT position, pending FROM cursors WHERE cluster = $1 AND source = $2`, cluster, source).
		Scan(&c.Position, &pending)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	err = decodePending(&c, pending)
	return c, err
}

func (s *pgStore) Cursors(ctx context.Context, cluster string) ([]rbac.Cursor, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	return s.cursors(ctx, s.db, cluster)
}

func (s *pgStore) cursors(ctx context.Context, q querier, cluster string) ([]rbac.Cursor, error) {
	rows, err := q.QueryContext(ctx, `SELECT source, position, pending FROM cursors WHERE cluster = $1 ORDER BY source`, cluster)
	if err != nil {
		return nil, err
	}
	return scanCursors(rows)
}

func (s *pgStore) MoveCursor(ctx context.Context, cluster, from, to string) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, setLockTimeout()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cursors WHERE cluster = $1 AND source = $2`, cluster, to); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE cursors SET source = $1 WHERE cluster = $2 AND source = $3`, to, cluster, from)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("no cursor saved for %s in cluster %q", from, cluster)
	}
	return tx.Commit()
}

// Usage reads the window and the rows in one repeatable-read transaction, so
// both come from the same flushes.
func (s *pgStore) Usage(ctx context.Context, cluster string) ([]rbac.Usage, rbac.Window, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, rbac.Window{Cluster: cluster}, err
	}
	defer tx.Rollback()
	w, _, err := s.readWindow(ctx, tx, cluster, "")
	if err != nil {
		return nil, w, err
	}
	us, err := s.usage(ctx, tx, cluster)
	return us, w, err
}

func (s *pgStore) usage(ctx context.Context, q querier, cluster string) ([]rbac.Usage, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+selectList(s.missing, "usage", usageColumns...)+` FROM usage WHERE cluster = $1
		ORDER BY subject_kind, subject_namespace, subject_name, verb, api_group, resource, subresource, namespace, name, non_resource_url`, cluster)
	if err != nil {
		return nil, err
	}
	return scanUsage(rows, cluster)
}

func (s *pgStore) Clusters(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cluster FROM windows WHERE events_seen > 0 ORDER BY cluster`)
	if undefinedTable(err) {
		return nil, noSchemaError{err}
	}
	if err != nil {
		return nil, err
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

func (s *pgStore) Exceptions(ctx context.Context, cluster string) ([]rbac.Exception, error) {
	return s.exceptions(ctx, s.db, cluster)
}

func (s *pgStore) exceptions(ctx context.Context, q querier, cluster string) ([]rbac.Exception, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+exceptionColumns+` FROM exceptions WHERE cluster = $1 ORDER BY created_at, id`, cluster)
	if undefinedTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return scanExceptions(rows)
}

func (s *pgStore) Put(ctx context.Context, es ...rbac.Exception) error {
	err := putExceptions(ctx, s.db, s, es)
	if undefinedTable(err) {
		return ErrNoExceptionsTable
	}
	return err
}

func (s *pgStore) deleteTarget(ctx context.Context, tx *sql.Tx, target []any) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM exceptions WHERE cluster = $1 AND subject_kind = $2 AND subject_namespace = $3
		AND subject_name = $4 AND binding_kind = $5 AND binding_namespace = $6 AND binding_name = $7 AND role_kind = $8
		AND role_namespace = $9 AND role_name = $10 AND scope = $11`, target...)
	return err
}

func (s *pgStore) insertException(ctx context.Context, tx *sql.Tx, e rbac.Exception, target []any) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO exceptions (`+exceptionColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`, exceptionValues(e, target)...)
	return err
}

func (s *pgStore) Delete(ctx context.Context, cluster string, ids ...string) ([]string, error) {
	missing, err := deleteExceptions(ctx, s.db, `DELETE FROM exceptions WHERE cluster = $1 AND id = $2`, cluster, ids)
	if undefinedTable(err) {
		return ids, nil
	}
	return missing, err
}
