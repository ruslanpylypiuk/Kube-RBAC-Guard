package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// adminDB connects to the Postgres server KRG_TEST_POSTGRES names, and skips
// the test without one.
func adminDB(t *testing.T) *sql.DB {
	t.Helper()
	if os.Getenv("KRG_TEST_POSTGRES") == "" {
		t.Skip("KRG_TEST_POSTGRES names no Postgres server; hack/pg.sh starts one")
	}
	db, err := sql.Open("postgres", os.Getenv("KRG_TEST_POSTGRES"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// pgTarget makes a schema of its own for the test, as storetest.Postgres
// does, which this package's tests cannot import, and returns its URL.
func pgTarget(t *testing.T) string {
	t.Helper()
	db := adminDB(t)
	schema := "krg_" + strings.ToLower(rand.Text())
	if _, err := db.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Error(err)
		}
	})
	return withParam(t, os.Getenv("KRG_TEST_POSTGRES"), "search_path", schema)
}

// withParam returns the URL with one query parameter set.
func withParam(t *testing.T, target, key, value string) string {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func openPG(t *testing.T, target string) *pgStore {
	t.Helper()
	s, err := openPostgres(target, options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func pgFlush(s *pgStore, i int, keys int) error {
	deltas := make([]rbac.Usage, keys)
	for k := range deltas {
		deltas[k] = usage(fmt.Sprintf("verb-%d", k), 1, t0.Add(time.Duration(i)*time.Second))
	}
	return s.Flush(context.Background(), deltas, rbac.Window{Cluster: "kind", ClusterUID: "uid-a", Start: t0, End: t0.Add(time.Duration(i) * time.Second),
		EventsSeen: int64(keys), EventsCounted: int64(keys)}, rbac.Cursor{Source: "webhook", Position: fmt.Appendf(nil, "%d", i)})
}

// pgState is what a flush changes: the requests, the counted events and the
// cursor.
func pgState(t *testing.T, s *pgStore) (requests, counted int64, cursor string) {
	t.Helper()
	us, w, err := s.Usage(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		requests += u.Count
	}
	c, err := s.Cursor(context.Background(), "kind", "webhook")
	if err != nil {
		t.Fatal(err)
	}
	return requests, w.EventsCounted, string(c.Position)
}

func TestPostgresURL(t *testing.T) {
	for _, target := range []string{
		"postgres://krg:s3cret@db.example/krg",
		"postgresql://krg:@db.example/krg",
		"postgres://krg@db.example/krg?password=s3cret",
		"postgres://krg@db.example/krg?sslmode=verify-full&sslpassword=s3cret",
	} {
		for _, open := range []func(string, ...Option) error{
			func(t string, o ...Option) error { _, err := Open(t, o...); return err },
			func(t string, o ...Option) error { _, err := OpenReadOnly(t, o...); return err },
			func(t string, o ...Option) error { _, err := OpenExceptionWriter(t, o...); return err },
		} {
			err := open(target)
			if err == nil || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), "--db-password-file") ||
				!strings.Contains(err.Error(), "PGPASSWORD") {
				t.Errorf("%s: %v, want a refusal that names --db-password-file and PGPASSWORD and not the password", target, err)
			}
		}
	}
	if _, err := Open("postgres://krg:s%zzcret@db.example/krg"); err == nil || strings.Contains(err.Error(), "zz") {
		t.Errorf("a URL that does not parse: %v, want a refusal that quotes none of it", err)
	}
	for target, want := range map[string]pq.SSLMode{
		"postgres://krg@db.example/krg":                     pq.SSLModeVerifyFull,
		"postgres://krg@db.example/krg?application_name=x":  pq.SSLModeVerifyFull,
		"postgres://krg@db.example/krg?sslmode=require":     pq.SSLModeRequire,
		"postgresql://krg@db.example/krg?sslmode=verify-ca": pq.SSLModeVerifyCA,
	} {
		cfg, err := pgConfig(target)
		if err != nil || cfg.SSLMode != want {
			t.Errorf("%s: sslmode %q, %v; want %q", target, cfg.SSLMode, err, want)
		}
	}
	if _, err := Open(filepath.Join(t.TempDir(), "kbg.db"), PasswordFile("/etc/krg/password")); err == nil {
		t.Error("a SQLite file opened with a password file")
	}
}

// Every text column of the Postgres schema sorts by byte, and the two
// stores end up with the same columns, Postgres's key_hash and meta aside.
func TestPostgresSchema(t *testing.T) {
	target := pgTarget(t)
	s := openPG(t, target)
	rows, err := s.db.Query(`SELECT table_name, column_name, data_type, coalesce(collation_name, '') FROM information_schema.columns
		WHERE table_schema = current_schema()`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	pg := map[string]bool{}
	for rows.Next() {
		var table, column, typ, collation string
		if err := rows.Scan(&table, &column, &typ, &collation); err != nil {
			t.Fatal(err)
		}
		if typ == "text" && collation != "C" {
			t.Errorf("%s.%s is text with collation %q, want C", table, column, collation)
		}
		if table != "meta" && column != "key_hash" {
			pg[table+"."+column] = true
		}
	}
	lite := map[string]bool{}
	for table, columns := range schemaOf(t, open(t).path) {
		for _, c := range columns {
			lite[table+"."+c] = true
		}
	}
	if !maps.Equal(pg, lite) {
		t.Errorf("Postgres columns %v\nSQLite columns %v", slices.Sorted(maps.Keys(pg)), slices.Sorted(maps.Keys(lite)))
	}
}

// Postgres refuses a flush with no cluster identity, and writes nothing.
// SQLite takes it (TestFlushWithoutAnIdentity).
func TestPostgresFlushWithoutAnIdentity(t *testing.T) {
	s := openPG(t, pgTarget(t))
	if err := s.RecordBirths(context.Background(), "kind", "", []rbac.Birth{{Namespace: "demo", Name: "late", At: t0}}); err == nil || temporaryOf(err) || !strings.Contains(err.Error(), "no cluster identity") {
		t.Errorf("a birth with no identity: %v, want a permanent refusal", err)
	}
	err := s.Flush(context.Background(), []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "kind", EventsSeen: 1}, rbac.Cursor{Source: "webhook"})
	if err == nil || temporaryOf(err) || !strings.Contains(err.Error(), "no cluster identity") {
		t.Fatalf("flush with no identity: %v, want a permanent refusal", err)
	}
	if n, counted, cursor := pgState(t, s); n != 0 || counted != 0 || cursor != "" {
		t.Fatalf("the refused flush wrote %d requests, %d events, cursor %q", n, counted, cursor)
	}
}

// Collectors that start at once on a new database leave one schema.
func TestPostgresMigrationsAtOnce(t *testing.T) {
	target := pgTarget(t)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	start := make(chan struct{})
	for i := range errs {
		wg.Go(func() {
			<-start
			s, err := openPostgres(target, options{})
			if err == nil {
				s.Close()
			}
			errs[i] = err
		})
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("open %d: %v", i, err)
		}
	}
	s := openPG(t, target)
	var tables, versions int
	if err := s.db.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema()`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM meta`).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if tables != 8 || versions != 1 {
		t.Errorf("%d tables and %d meta rows, want 8 and 1", tables, versions)
	}
}

// A database a newer binary fenced off with min_version is refused by every
// handle, and not migrated.
func TestPostgresMinVersion(t *testing.T) {
	target := pgTarget(t)
	s := openPG(t, target)
	if _, err := s.db.Exec(`UPDATE meta SET value = $1 WHERE name = 'min_version'`, storeVersion+1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`ALTER TABLE windows DROP COLUMN cluster_uid`); err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]func() error{
		"Open":                func() error { _, err := Open(target); return err },
		"OpenReadOnly":        func() error { _, err := OpenReadOnly(target); return err },
		"OpenExceptionWriter": func() error { _, err := OpenExceptionWriter(target); return err },
	} {
		if err := open(); err == nil || !strings.Contains(err.Error(), "needs a newer kuberbacguard") {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema()
		AND table_name = 'windows' AND column_name = 'cluster_uid'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the refused open migrated the schema: %d, %v", n, err)
	}
}

// guideSQL returns the statements of the SQL blocks under a heading of
// docs/deploy.md, up to the next heading.
func guideSQL(t *testing.T, heading string) []string {
	t.Helper()
	guide, err := os.ReadFile("../../docs/deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(guide), "\n"+heading+"\n")
	section, _, _ = strings.Cut(section, "\n#")
	blocks := strings.Split(section, "```sql\n")
	if !found || len(blocks) == 1 {
		t.Fatalf("docs/deploy.md has no SQL under %q", heading)
	}
	var out []string
	for _, b := range blocks[1:] {
		b, _, _ = strings.Cut(b, "```")
		for q := range strings.SplitSeq(b, ";\n") {
			if q = strings.TrimSpace(q); q != "" {
				out = append(out, q)
			}
		}
	}
	return out
}

// guideDB is a database made by the deployment guide's SQL, on a server that
// grants PUBLIC nothing, with logins of the test's own.
type guideDB struct {
	t                            *testing.T
	owner, report, ui, collector string
	password                     string
	db                           *sql.DB // as the superuser
	opts                         options
}

func newGuideDB(t *testing.T) *guideDB {
	t.Helper()
	admin := adminDB(t)
	id := strings.ToLower(rand.Text())
	g := &guideDB{t: t, owner: "krg_owner_" + id, report: "krg_report_" + id, ui: "krg_ui_" + id, collector: "krg_collector_" + id,
		password: rand.Text(), opts: options{passwordFile: filepath.Join(t.TempDir(), "password")}}
	t.Cleanup(func() {
		g.run(admin, `DROP DATABASE IF EXISTS kuberbacguard WITH (FORCE)`, `DROP ROLE IF EXISTS kuberbacguard, krg_report, krg_ui, krg_collector`)
	})
	g.run(admin, guideSQL(t, "## Postgres")...)
	db, err := sql.Open("postgres", g.url(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	g.db = db
	g.run(db, `REVOKE ALL ON DATABASE kuberbacguard FROM PUBLIC`, `REVOKE ALL ON SCHEMA public FROM PUBLIC`)
	if err := os.WriteFile(g.opts.passwordFile, []byte(g.password), 0o600); err != nil {
		t.Fatal(err)
	}
	return g
}

// run runs statements of the guide, its names replaced by the test's.
func (g *guideDB) run(db *sql.DB, statements ...string) {
	g.t.Helper()
	rename := strings.NewReplacer("kuberbacguard", g.owner, "krg_report", g.report, "krg_ui", g.ui, "krg_collector", g.collector, "...", g.password)
	for _, q := range statements {
		if _, err := db.Exec(rename.Replace(q)); err != nil {
			g.t.Fatalf("%s: %v", q, err)
		}
	}
}

func (g *guideDB) url(user *url.Userinfo) string {
	g.t.Helper()
	u, err := url.Parse(os.Getenv("KRG_TEST_POSTGRES"))
	if err != nil {
		g.t.Fatal(err)
	}
	if user != nil {
		u.User = user
	}
	u.Path = "/" + g.owner
	return u.String()
}

func (g *guideDB) open(how func(string, options) (*pgStore, error), login string) *pgStore {
	g.t.Helper()
	s, err := how(g.url(url.User(login)), g.opts)
	if err != nil {
		g.t.Fatalf("open as %s: %v", login, err)
	}
	g.t.Cleanup(func() { s.Close() })
	return s
}

// The deployment guide's SQL gives each login what its command needs, on a
// server that grants PUBLIC nothing: collectors flush, store their RBAC and
// keep its history, whether or not they own the tables, report reads, and the
// UI also writes exceptions. Postgres refuses them every other write, and the
// store refuses each of them a newer database and one whose meta it cannot
// read.
func TestPostgresLoginsOfTheDeploymentGuide(t *testing.T) {
	g := newGuideDB(t)
	owner, report, ui, collector := g.owner, g.report, g.ui, g.collector
	run, open, db := g.run, g.open, g.db
	collect := func(login string, i int) {
		t.Helper()
		s := open(openPostgres, login)
		if err := pgFlush(s, i, 2); err != nil {
			t.Fatalf("flush as %s: %v", login, err)
		}
		if err := publish(s, oneRole(login), "uid-a", time.Now()); err != nil {
			t.Fatalf("store RBAC as %s: %v", login, err)
		}
		if err := s.RecordBirths(context.Background(), "kind", "uid-a", []rbac.Birth{{Namespace: "demo", Name: login, At: t0.Add(time.Duration(i))}, {Namespace: "demo", Name: "late", At: t0.Add(time.Duration(i))}}); err != nil {
			t.Fatalf("store births as %s: %v", login, err)
		}
	}
	collect(owner, 1)
	run(db, guideSQL(t, "### A login for each component")...)
	collect(collector, 2)

	ctx := context.Background()
	reader, writer := open(openPostgresReadOnly, report), open(openPostgresExceptionWriter, ui)
	for _, id := range []string{"a", "b"} {
		if err := writer.Put(ctx, exception(id, rbac.BindingScope(), time.Time{})); err != nil {
			t.Fatalf("put as %s: %v", ui, err)
		}
	}
	for _, r := range []*pgStore{reader, open(openPostgresReadOnly, ui)} {
		us, w, err := r.Usage(ctx, "kind")
		if err != nil || len(us) != 2 || w.EventsCounted != 4 {
			t.Errorf("%s: %d usage rows, %d events counted, %v; want 2 and 4", r.name, len(us), w.EventsCounted, err)
		}
		if es, err := r.Exceptions(ctx, "kind"); err != nil || len(es) != 1 || es[0].ID != "b" {
			t.Errorf("%s: exceptions %v, %v; want b alone", r.name, es, err)
		}
		if snap, found, err := r.Snapshot(ctx, "kind"); err != nil || !found || snap.RBAC.ClusterRoles[0].Name != collector {
			t.Errorf("%s: stored RBAC found %v, %v; want the last collector's", r.name, found, err)
		}
		if h, _, found, err := r.History(ctx, "kind"); err != nil || !found || h.Objects[0].Ref.Name != collector {
			t.Errorf("%s: history found %v, %v, %+v; want the last collector's", r.name, found, err, h)
		}
		if births, err := r.Births(ctx, "kind"); err != nil || len(births) != 3 || !births[2].At.Equal(t0.Add(2)) {
			t.Errorf("%s: births %v, %v; want those of both collectors", r.name, births, err)
		}
		if infos, err := r.ClusterInfos(ctx); err != nil || len(infos) != 1 || infos[0].RBACCheckedAt.IsZero() {
			t.Errorf("%s: clusters %+v, %v; want one with stored RBAC", r.name, infos, err)
		}
	}
	if missing, err := writer.Delete(ctx, "kind", "b"); err != nil || len(missing) != 0 {
		t.Errorf("delete as %s: missing %q, %v", ui, missing, err)
	}

	refused := func(what string, err error) {
		t.Helper()
		if sqlState(err) != "42501" {
			t.Errorf("%s: %v, want permission denied", what, err)
		}
	}
	refused("put as report", open(openPostgresExceptionWriter, report).Put(ctx, exception("c", rbac.BindingScope(), time.Time{})))
	for _, login := range []string{report, ui} {
		_, err := openPostgres(g.url(url.User(login)), g.opts)
		refused("collect as "+login, err)
		s := open(openPostgresReadOnly, login)
		for _, q := range []string{`UPDATE usage SET count = 0`, `DELETE FROM usage`, `UPDATE windows SET events_counted = 0`,
			`DELETE FROM cursors`, `UPDATE snapshots SET checked_at = 0`, `UPDATE history SET checked_at = 0`,
			`DELETE FROM history`, `INSERT INTO history SELECT * FROM history`, `UPDATE births SET born_at = 0`,
			`DELETE FROM births`, `INSERT INTO births SELECT * FROM births`, `UPDATE meta SET value = 0`, `CREATE TABLE t (x int)`} {
			_, err := s.db.Exec(q)
			refused(q+" as "+login, err)
		}
	}
	_, err := open(openPostgres, collector).db.Exec(`DELETE FROM exceptions`)
	refused("DELETE FROM exceptions as "+collector, err)

	refusedToOpen := func(when, want string, logins ...string) {
		t.Helper()
		for _, h := range []struct {
			login string
			open  func(string, options) (*pgStore, error)
		}{{report, openPostgresReadOnly}, {ui, openPostgresReadOnly}, {ui, openPostgresExceptionWriter}, {collector, openPostgres}} {
			if !slices.Contains(logins, h.login) {
				continue
			}
			s, err := h.open(g.url(url.User(h.login)), g.opts)
			if err == nil {
				s.Close()
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("open %s as %s: %v, want a refusal with %q", when, h.login, err, want)
			}
		}
	}
	run(db, fmt.Sprintf(`UPDATE meta SET value = %d`, storeVersion+1))
	refusedToOpen("a newer database", "needs a newer kuberbacguard", report, ui, collector)
	// The login's own schema comes first in the default search_path.
	run(db, `CREATE SCHEMA AUTHORIZATION krg_report`)
	refusedToOpen("a newer database, with a schema of its own,", "needs a newer kuberbacguard", report)

	run(db, fmt.Sprintf(`UPDATE meta SET value = %d`, storeVersion), `REVOKE ALL ON meta FROM krg_report, krg_ui, krg_collector`)
	refusedToOpen("without a grant on meta", "GRANT SELECT ON meta", report, ui, collector)
	run(db, `GRANT INSERT ON meta TO krg_collector`)
	refusedToOpen("with INSERT alone on meta", "GRANT SELECT ON meta", collector)
}

// An upgrade from 0.3.0 by the deployment guide. A collector whose login does
// not own the tables creates neither table history nor births, and until it
// has its grants it counts and stores its snapshot, keeps no history and no
// birth, and says what is missing. It needs no restart after the guide's SQL.
func TestPostgresUpgradeOfTheDeploymentGuide(t *testing.T) {
	ctx := context.Background()
	g := newGuideDB(t)
	g.open(openPostgres, g.owner)
	// 0.3.0 had the same SQL and neither table.
	g.run(g.db, `DROP TABLE history, births`)
	for _, q := range guideSQL(t, "### A login for each component") {
		g.run(g.db, strings.Replace(q, ", history, births", "", 1))
	}
	tables := func(want int) {
		t.Helper()
		var n int
		if err := g.db.QueryRow(`SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename IN ('history', 'births') AND tableowner = $1`, g.owner).Scan(&n); err != nil || n != want {
			t.Fatalf("%d tables history and births of the owner, %v; want %d", n, err, want)
		}
		if err := g.db.QueryRow(`SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner <> $1`, g.owner).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%d tables of another owner, %v", n, err)
		}
	}
	reader := g.open(openPostgresReadOnly, g.report)
	s := g.open(openPostgres, g.collector)
	tables(0)
	// read is what report, generate, mcp and serve do, as each login.
	read := func(check func(login string, d Dated, err error)) {
		t.Helper()
		for _, login := range []string{g.report, g.ui} {
			d, err := UsageAfter(ctx, g.open(openPostgresReadOnly, login), "kind", func(context.Context) (CurrentRBAC, error) {
				return CurrentRBAC{Snapshot: oneRole("c").RBAC}, nil
			})
			check(login, d, err)
		}
	}
	refused := func(role, state string, says ...string) {
		t.Helper()
		r := readOf(oneRole(role), time.Now())
		r.Publish = true
		o := s.Observe(ctx, r)
		if o.Result != ReadFailed || o.Snapshot != nil || sqlState(o.History) != state {
			t.Fatalf("read of %s: %+v, want the snapshot stored and %s for the history", role, o, state)
		}
		for _, w := range append(says, "GRANT SELECT, INSERT, UPDATE ON history TO "+g.collector+" (docs/deploy.md)") {
			if !strings.Contains(o.History.Error(), w) {
				t.Errorf("%q does not say %q", o.History, w)
			}
		}
		if snap, found, err := reader.Snapshot(ctx, "kind"); err != nil || !found || snap.RBAC.ClusterRoles[0].Name != role {
			t.Errorf("stored RBAC found %v, %v, %+v; want %s", found, err, snap.RBAC, role)
		}
		born := s.RecordBirths(ctx, "kind", "uid-a", []rbac.Birth{{Namespace: "demo", Name: "late", At: t0}})
		if !NeedsGrant(born) || temporaryOf(born) || sqlState(born) != state {
			t.Errorf("a birth: %v, want %s", born, state)
		}
		for _, w := range append(says, "GRANT SELECT, INSERT, UPDATE ON history TO "+g.collector+" (docs/deploy.md)") {
			if w = strings.ReplaceAll(w, "history", "births"); !strings.Contains(born.Error(), w) {
				t.Errorf("%q does not say %q", born, w)
			}
		}
		if err := pgFlush(s, 1, 2); err != nil {
			t.Errorf("a flush beside it: %v", err)
		}
	}
	refused("a", "42P01", "there is no table history")
	read(func(login string, d Dated, err error) {
		if err != nil || d.Dates.From.By != rbac.ByNone || d.Dates.Births != nil {
			t.Errorf("%s without the tables: %+v, %v; want the objects' own dates", login, d.Dates, err)
		}
	})

	g.open(openPostgres, g.owner)
	tables(2)
	refused("b", "42501", "permission denied for table history: ")
	read(func(login string, d Dated, err error) {
		if err == nil || err.Error() != "permission denied for table history: GRANT SELECT ON history TO "+login+" (docs/deploy.md)" || d.Usage != nil {
			t.Errorf("%s without the grant: %+v, %v; want it refused with the grant", login, d, err)
		}
	})

	// The grants of the history alone are not enough for a reader either.
	g.run(g.db, `GRANT SELECT ON history TO krg_report, krg_ui`)
	read(func(login string, d Dated, err error) {
		if err == nil || err.Error() != "permission denied for table births: GRANT SELECT ON births TO "+login+" (docs/deploy.md)" || d.Usage != nil {
			t.Errorf("%s without the grant on births: %+v, %v; want it refused with the grant", login, d, err)
		}
	})
	g.run(g.db, `GRANT SELECT ON cursors TO krg_report`)
	if _, err := ExportCluster(ctx, g.url(url.User(g.report)), "kind", PasswordFile(g.opts.passwordFile)); err == nil || !strings.Contains(err.Error(), "GRANT SELECT ON births TO "+g.report) {
		t.Errorf("a copy by a login without the grant on births: %v, want it refused with the grant", err)
	}

	g.run(g.db, guideSQL(t, "### Grant the history after an upgrade")...)
	if err := publish(s, oneRole("c"), "uid-a", time.Now()); err != nil {
		t.Errorf("after the grant: %v", err)
	}
	if err := s.RecordBirths(ctx, "kind", "uid-a", []rbac.Birth{{Namespace: "demo", Name: "late", At: t0}}); err != nil {
		t.Errorf("a birth after the grant: %v", err)
	}
	read(func(login string, d Dated, err error) {
		if err != nil || d.Dates.From.By != rbac.ByRead || len(d.Dates.Objects) != 1 || len(d.Dates.Births) != 1 || len(d.Usage) == 0 {
			t.Errorf("%s with the grants: %+v, %v; want the collector's history and birth", login, d, err)
		}
	})
}

// The deployment guide's SQL for a retired cluster leaves nothing of it in any
// table, and everything of the others.
func TestPostgresRetiredClusterOfTheDeploymentGuide(t *testing.T) {
	ctx := context.Background()
	s := openPG(t, pgTarget(t))
	for _, cluster := range []string{"kind", "old-prod"} {
		u, e, snap := usage("get", 1, t0), exception(cluster, rbac.BindingScope(), time.Time{}), oneRole("a")
		u.Cluster, e.Cluster, snap.Cluster = cluster, cluster, cluster
		if err := s.Flush(ctx, []rbac.Usage{u}, rbac.Window{Cluster: cluster, ClusterUID: "uid-" + cluster, Start: t0, End: t0, EventsSeen: 1, EventsCounted: 1},
			rbac.Cursor{Source: "webhook"}); err != nil {
			t.Fatal(err)
		}
		if err := publish(s, snap, "uid-"+cluster, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordBirths(ctx, cluster, "uid-"+cluster, []rbac.Birth{{Namespace: "demo", Name: "late", At: t0}}); err != nil {
			t.Fatal(err)
		}
		if err := s.Put(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	// Every table that names a cluster, so one added later is not forgotten.
	rows := func() map[string]int {
		t.Helper()
		var tables []string
		if err := s.db.QueryRow(`SELECT array_agg(table_name::text) FROM information_schema.columns
			WHERE table_schema = current_schema() AND column_name = 'cluster'`).Scan(pq.Array(&tables)); err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, table := range tables {
			for _, cluster := range []string{"kind", "old-prod"} {
				var n int
				if err := s.db.QueryRow(`SELECT count(*) FROM `+table+` WHERE cluster = $1`, cluster).Scan(&n); err != nil {
					t.Fatal(err)
				}
				out[table+" "+cluster] = n
			}
		}
		return out
	}
	want := rows()
	for at, n := range want {
		if n != 1 {
			t.Fatalf("%s: %d rows before, want 1", at, n)
		}
		if strings.HasSuffix(at, "old-prod") {
			want[at] = 0
		}
	}
	if _, err := s.db.Exec(strings.Join(guideSQL(t, "### Remove a retired cluster"), ";\n")); err != nil {
		t.Fatal(err)
	}
	if got := rows(); len(got) != 14 || !maps.Equal(got, want) {
		t.Errorf("rows left %v, want %v", got, want)
	}
}

// A read-only handle reads a database an older collector wrote, a column
// added since at its default, and never adds it.
func TestPostgresReadOnlyReadsAnOlderSchema(t *testing.T) {
	target := pgTarget(t)
	w := openPG(t, target)
	if err := pgFlush(w, 1, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := w.db.Exec(`ALTER TABLE windows DROP COLUMN cluster_uid; ALTER TABLE windows DROP COLUMN audit_policies; ALTER TABLE usage DROP COLUMN common_groups`); err != nil {
		t.Fatal(err)
	}
	r, err := openPostgresReadOnly(target, options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	us, win, err := r.Usage(context.Background(), "kind")
	if err != nil || len(us) != 2 || win.EventsCounted != 2 || win.ClusterUID != "" {
		t.Fatalf("read of an older schema: %d rows, %+v, %v", len(us), win, err)
	}
	if _, err := openPostgres(target, options{}); err != nil {
		t.Fatal(err)
	}
	if win, err = r.Window(context.Background(), "kind"); err != nil {
		t.Fatalf("the migrated database through the older handle: %v", err)
	}
}

// A read of a database no collector created a schema in is ErrNoSchema, and
// has no exceptions.
func TestPostgresReadBeforeTheSchema(t *testing.T) {
	r, err := openPostgresReadOnly(pgTarget(t), options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, _, err := r.Usage(context.Background(), "kind"); !errors.Is(err, ErrNoSchema) {
		t.Errorf("Usage: %v, want ErrNoSchema", err)
	}
	if _, err := r.Clusters(context.Background()); !errors.Is(err, ErrNoSchema) {
		t.Errorf("Clusters: %v, want ErrNoSchema", err)
	}
	if _, err := r.ClusterInfos(context.Background()); !errors.Is(err, ErrNoSchema) {
		t.Errorf("ClusterInfos: %v, want ErrNoSchema", err)
	}
	if es, err := r.Exceptions(context.Background(), "kind"); es != nil || err != nil {
		t.Errorf("Exceptions: %v, %v", es, err)
	}
}

// A window read that waits past readTimeout fails, so the collector takes
// its failure path instead of holding its lock.
func TestPostgresWindowReadTimeout(t *testing.T) {
	target := pgTarget(t)
	s := openPG(t, target)
	if err := pgFlush(s, 1, 1); err != nil {
		t.Fatal(err)
	}
	defer func(d time.Duration) { readTimeout = d }(readTimeout)
	readTimeout = 300 * time.Millisecond
	admin := adminDB(t)
	tx, err := admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`LOCK TABLE ` + schemaName(t, target) + `.windows IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	_, err = s.Window(context.Background(), "kind")
	if err == nil || time.Since(began) > 5*time.Second {
		t.Fatalf("Window under a lock: %v after %v, want an error after about %v", err, time.Since(began), readTimeout)
	}
	tx.Rollback()
	if w, err := s.Window(context.Background(), "kind"); err != nil || w.End.Location() != time.UTC {
		t.Fatalf("Window after the lock: %+v, %v", w, err)
	}
}

func schemaName(t *testing.T, target string) string {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("search_path")
}

func temporaryOf(err error) bool {
	var tmp interface{ Temporary() bool }
	return errors.As(err, &tmp) && tmp.Temporary()
}

// A connection that Postgres ended while the collector was idle, as a
// restart or a failover does, costs no flush: it commits on a new
// connection, which reads the password file again.
func TestPostgresFlushAfterTheConnectionEnded(t *testing.T) {
	target := withParam(t, pgTarget(t), "application_name", "krg-terminated")
	admin := adminDB(t)
	schema := schemaName(t, target)
	if _, err := admin.Exec(`DROP ROLE IF EXISTS krg_rotated`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE ROLE krg_rotated LOGIN PASSWORD 'first'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP OWNED BY krg_rotated; DROP ROLE krg_rotated`); err != nil {
			t.Error(err)
		}
	})
	if _, err := admin.Exec(`GRANT ALL ON SCHEMA ` + schema + ` TO krg_rotated`); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(target)
	u.User = url.User("krg_rotated")
	password := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(password, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := openPostgres(u.String(), options{passwordFile: password})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pid := func() (pid int) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	for i := 1; i <= 3; i++ {
		before := pid()
		next := fmt.Sprintf("rotated-%d", i)
		if _, err := admin.Exec(`ALTER ROLE krg_rotated PASSWORD '` + next + `'`); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(password, []byte(next), 0o600); err != nil {
			t.Fatal(err)
		}
		var ended bool
		if err := admin.QueryRow(`SELECT pg_terminate_backend($1)`, before).Scan(&ended); err != nil || !ended {
			t.Fatalf("terminate %d: %v %v", before, ended, err)
		}
		time.Sleep(100 * time.Millisecond)
		if err := pgFlush(s, i, 3); err != nil {
			t.Fatalf("flush %d after the connection ended: %v", i, err)
		}
		if after := pid(); after == before {
			t.Fatalf("flush %d ran on the ended connection %d", i, before)
		}
	}
	if n, counted, cursor := pgState(t, s); n != 9 || counted != 9 || cursor != "3" {
		t.Fatalf("after three flushes: %d requests, %d events, cursor %q", n, counted, cursor)
	}
}

// proxy forwards connections to Postgres and reads what the client sends,
// one message at a time. cut, when set, sees each statement and decides
// whether its connection ends before it reaches the server, or after with
// its answer lost.
type proxy struct {
	addr     string
	upstream string
	mu       sync.Mutex
	// statements counts every query and parse message sent upstream.
	statements int
	cut        func(sql string) cut
}

type cut int

const (
	pass cut = iota
	before
	answerLost
)

func newProxy(t *testing.T, target string) (*proxy, string) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &proxy{addr: ln.Addr().String(), upstream: u.Host}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	u.Host = p.addr
	return p, u.String()
}

func (p *proxy) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.statements
}

func (p *proxy) set(cut func(sql string) cut) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cut = cut
}

func (p *proxy) serve(client net.Conn) {
	defer client.Close()
	server, err := net.Dial("tcp", p.upstream)
	if err != nil {
		return
	}
	defer server.Close()
	var mute sync.Mutex // held while an answer is to be lost
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := server.Read(buf)
			mute.Lock()
			if n > 0 {
				if _, werr := client.Write(buf[:n]); werr != nil && err == nil {
					err = werr
				}
			}
			mute.Unlock()
			if err != nil {
				client.Close()
				return
			}
		}
	}()
	// The startup message has a length and no type.
	var size [4]byte
	if _, err := io.ReadFull(client, size[:]); err != nil {
		return
	}
	startup := make([]byte, binary.BigEndian.Uint32(size[:])-4)
	if _, err := io.ReadFull(client, startup); err != nil {
		return
	}
	if _, err := server.Write(append(size[:], startup...)); err != nil {
		return
	}
	for {
		var head [5]byte
		if _, err := io.ReadFull(client, head[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(head[1:])-4)
		if _, err := io.ReadFull(client, body); err != nil {
			return
		}
		action := pass
		if head[0] == 'Q' || head[0] == 'P' {
			query := body
			if head[0] == 'P' { // a statement name, then the query
				query = body[bytes.IndexByte(body, 0)+1:]
			}
			query = query[:bytes.IndexByte(query, 0)]
			p.mu.Lock()
			p.statements++
			if p.cut != nil {
				action = p.cut(string(query))
			}
			p.mu.Unlock()
		}
		switch action {
		case before:
			return
		case answerLost:
			mute.Lock()
			_, _ = server.Write(append(head[:], body...))
			time.Sleep(200 * time.Millisecond)
			client.Close()
			mute.Unlock()
			return
		}
		if _, err := server.Write(append(head[:], body...)); err != nil {
			return
		}
	}
}

// statementsOf returns the statements one call sent.
func (p *proxy) statementsOf(t *testing.T, do func() error) int {
	t.Helper()
	before := p.count()
	if err := do(); err != nil {
		t.Fatal(err)
	}
	return p.count() - before
}

// A flush is 8 statements whatever the number of keys, and a cluster's first
// flush 9: BEGIN, SET LOCAL lock_timeout, the lock with the window read, the
// insert of the empty window, the read of the delta's keys, the write of all
// rows, the window, the cursor, COMMIT. One that finds another flush made the
// row first locks it again, 10.
func TestPostgresStatementsPerFlush(t *testing.T) {
	p, target := newProxy(t, pgTarget(t))
	s := openPG(t, target)
	got := map[string]int{
		"first flush, 50 keys": p.statementsOf(t, func() error { return pgFlush(s, 1, 50) }),
		"50 keys":              p.statementsOf(t, func() error { return pgFlush(s, 2, 50) }),
		"5,000 keys":           p.statementsOf(t, func() error { return pgFlush(s, 3, 5000) }),
	}
	t.Logf("statements per flush: %v", got)
	if got["first flush, 50 keys"] != 9 || got["50 keys"] != 8 || got["5,000 keys"] != 8 {
		t.Errorf("statements per flush %v, want 9 for the first, 8 at 50 keys and at 5,000", got)
	}

	// A first flush that finds the row another flush made, held by a
	// transaction of the test that the flush waits for.
	target = pgTarget(t)
	p, proxied := newProxy(t, target)
	other := openPG(t, target)
	s = openPG(t, proxied)
	tx, err := other.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO windows (cluster, start_at, end_at, events_seen, events_counted, events_denied,
		events_malformed, sources, named_resources, gaps, cluster_uid) VALUES ('kind', 0, 0, 1, 0, 0, 0, '[]', '[]', '[]', 'uid-a')`); err != nil {
		t.Fatal(err)
	}
	committed := make(chan error, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		committed <- tx.Commit()
	}()
	if n := p.statementsOf(t, func() error { return pgFlush(s, 1, 50) }); n != 10 {
		t.Errorf("a first flush that waited for another: %d statements, want 10", n)
	}
	if err := <-committed; err != nil {
		t.Fatal(err)
	}
	if _, w, err := s.Usage(context.Background(), "kind"); err != nil || w.EventsSeen != 51 {
		t.Errorf("window after both: %+v, %v", w, err)
	}
}

// A connection that ends between two statements of a flush, and again on
// the new connection, leaves the flush temporary and nothing committed. The
// next flush commits everything.
func TestPostgresConnectionEndsInAFlush(t *testing.T) {
	p, target := newProxy(t, pgTarget(t))
	s := openPG(t, target)
	if err := pgFlush(s, 1, 2); err != nil {
		t.Fatal(err)
	}
	var cuts int
	p.set(func(sql string) cut {
		if strings.HasPrefix(sql, "SELECT key_hash") { // after BEGIN, SET LOCAL and the lock
			cuts++
			return before
		}
		return pass
	})
	err := pgFlush(s, 2, 2)
	p.set(nil)
	if err == nil || !temporaryOf(err) || cuts != 2 {
		t.Fatalf("flush whose connection ended twice: %v (temporary %v) after %d cuts, want temporary after 2", err, temporaryOf(err), cuts)
	}
	if n, counted, cursor := pgState(t, s); n != 2 || counted != 2 || cursor != "1" {
		t.Fatalf("the failed flush committed: %d requests, %d events, cursor %q", n, counted, cursor)
	}
	if err := pgFlush(s, 3, 2); err != nil {
		t.Fatal(err)
	}
	if n, counted, cursor := pgState(t, s); n != 4 || counted != 4 || cursor != "3" {
		t.Fatalf("the next flush: %d requests, %d events, cursor %q", n, counted, cursor)
	}
}

// A COMMIT that fails, or whose answer is lost, is permanent and runs once:
// whether it landed is not known, and the restart learns it from the cursor.
func TestPostgresFailedCommitIsPermanent(t *testing.T) {
	for _, c := range []struct {
		how     cut
		landed  bool
		message string
	}{{before, false, "COMMIT never reached the server"}, {answerLost, true, "COMMIT landed and its answer was lost"}} {
		p, target := newProxy(t, pgTarget(t))
		s := openPG(t, target)
		if err := pgFlush(s, 1, 2); err != nil {
			t.Fatal(err)
		}
		commits := 0
		p.set(func(sql string) cut {
			if sql == "COMMIT" {
				commits++
				return c.how
			}
			return pass
		})
		err := pgFlush(s, 2, 2)
		p.set(nil)
		var commit commitError
		if err == nil || temporaryOf(err) || !errors.As(err, &commit) || commits != 1 {
			t.Errorf("%s: %v after %d commits, want one permanent commit error", c.message, err, commits)
		}
		want := map[bool]string{false: "1", true: "2"}[c.landed]
		if _, _, cursor := pgState(t, s); cursor != want {
			t.Errorf("%s: cursor %q, want %q", c.message, cursor, want)
		}
	}
}
