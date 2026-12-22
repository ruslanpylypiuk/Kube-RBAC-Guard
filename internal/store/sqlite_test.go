package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

var t0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func usage(verb string, count int64, at time.Time, groups ...string) rbac.Usage {
	return rbac.Usage{
		AccessKey: rbac.AccessKey{Cluster: "kind", Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
			Verb: verb, Resource: "pods", Namespace: "demo"},
		Count: count, FirstSeen: at, LastSeen: at, Groups: groups,
	}
}

func open(t *testing.T) *sqliteStore {
	t.Helper()
	s, err := openSQLite(filepath.Join(t.TempDir(), "kbg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// A flush that starts while another connection, such as the UI adding an
// exception, holds the write lock waits for it instead of failing, which
// would stop the collector.
func TestFlushWaitsForAnotherWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kbg.db")
	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	conn, err := other.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM exceptions`); err != nil {
		t.Fatal(err)
	}
	committed := make(chan error, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, err := conn.ExecContext(ctx, `COMMIT`)
		committed <- err
	}()

	err = s.Flush(ctx, []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "kind", EventsSeen: 1}, rbac.Cursor{Source: "a"})
	if cerr := <-committed; cerr != nil {
		t.Fatal(cerr)
	}
	if err != nil {
		t.Fatalf("flush while another connection writes: %v", err)
	}
	if us, _, err := s.Usage(ctx, "kind"); err != nil || len(us) != 1 {
		t.Fatalf("usage after the flush = %v, %v", us, err)
	}
}

// A flush that finds the database locked for longer than the store waits
// fails with an error the collector retries; other errors are not.
func TestFlushLockedPastTheWaitIsTemporary(t *testing.T) {
	defer func(d time.Duration) { busyTimeout = d }(busyTimeout)
	busyTimeout = 50 * time.Millisecond
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kbg.db")
	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	conn, err := other.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM exceptions`); err != nil {
		t.Fatal(err)
	}
	temporary := func(err error) bool {
		var temp interface{ Temporary() bool }
		return errors.As(err, &temp) && temp.Temporary()
	}
	err = s.Flush(ctx, []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "kind", EventsSeen: 1}, rbac.Cursor{Source: "a"})
	if err == nil || !temporary(err) {
		t.Fatalf("flush while another connection holds the lock: %v, want a temporary error", err)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(ctx, []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "kind", EventsSeen: 1}, rbac.Cursor{Source: "a"}); err != nil {
		t.Fatalf("flush once the lock is free: %v", err)
	}
	err = s.Flush(ctx, []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "other"}, rbac.Cursor{Source: "a"})
	if err == nil || temporary(err) {
		t.Fatalf("flush of a usage for another cluster: %v, want a permanent error", err)
	}
}

// The database is the file named, whatever URI characters its name holds.
func TestOpenPathWithURICharacters(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"prod#1.db", "what?.db", "100%25.db"} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		s, err := openSQLite(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = s.Flush(ctx, nil, rbac.Window{Cluster: "kind", EventsSeen: 1}, rbac.Cursor{Source: "a"})
		s.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		w, err := openSQLiteExceptionWriter(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = w.Put(ctx, exception("a", rbac.BindingScope(), time.Time{}))
		w.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ro, err := openSQLiteReadOnly(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, win, werr := ro.Usage(ctx, "kind")
		ex, eerr := ro.Exceptions(ctx, "kind")
		ro.Close()
		if werr != nil || eerr != nil || win.EventsSeen != 1 || len(ex) != 1 {
			t.Errorf("%s: read back %d events, %d exceptions: %v, %v", name, win.EventsSeen, len(ex), werr, eerr)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() != name && e.Name() != name+"-wal" && e.Name() != name+"-shm" {
				t.Errorf("%s: stray file %q", name, e.Name())
			}
		}
	}
}

// A usage row stored before common groups were kept has none: which groups
// each of its requests had is unknown, so later requests cannot add one.
func TestOpenMigratesUsageWithoutCommonGroups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE usage (cluster TEXT NOT NULL, subject_kind TEXT NOT NULL, subject_namespace TEXT NOT NULL,
		subject_name TEXT NOT NULL, verb TEXT NOT NULL, api_group TEXT NOT NULL, resource TEXT NOT NULL, subresource TEXT NOT NULL,
		namespace TEXT NOT NULL, name TEXT NOT NULL, non_resource_url TEXT NOT NULL, count BIGINT NOT NULL, first_seen BIGINT NOT NULL,
		last_seen BIGINT NOT NULL, groups TEXT NOT NULL,
		PRIMARY KEY (cluster, subject_kind, subject_namespace, subject_name, verb, api_group, resource, subresource, namespace, name, non_resource_url));
		INSERT INTO usage VALUES ('kind', 'ServiceAccount', 'demo', 'excess', 'get', '', 'pods', '', 'demo', '', '', 3, 1, 1, '["devs"]');`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	u := usage("get", 1, t0, "devs")
	u.CommonGroups = []string{"devs"}
	if err := s.Flush(ctx, []rbac.Usage{u}, rbac.Window{Cluster: "kind"}, rbac.Cursor{Source: "file:/a"}); err != nil {
		t.Fatal(err)
	}
	us, _, err := s.Usage(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if len(us) != 1 || us[0].Count != 4 || !reflect.DeepEqual(us[0].Groups, []string{"devs"}) || us[0].CommonGroups != nil {
		t.Fatalf("usage after migration %+v, want 4 requests in devs, none known to be in it on every one", us)
	}
}

// A database written by phase 1 has no webhook batch columns; opening it adds
// them and keeps the stored window.
func TestOpenMigratesPhase1Database(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE windows (cluster TEXT NOT NULL PRIMARY KEY, start_at BIGINT NOT NULL, end_at BIGINT NOT NULL,
		events_seen BIGINT NOT NULL, events_counted BIGINT NOT NULL, events_denied BIGINT NOT NULL, events_malformed BIGINT NOT NULL,
		sources TEXT NOT NULL, named_resources TEXT NOT NULL, gaps TEXT NOT NULL);
		INSERT INTO windows VALUES ('kind', 0, 0, 7, 5, 1, 0, '[]', '[]', '["2026-01-02T03:04:05Z: audit.log is gone"]');`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.Flush(ctx, nil, rbac.Window{Cluster: "kind", EventsSeen: 1, WebhookBatches: rbac.WebhookBatches{Received: 1}},
		rbac.Cursor{Source: "webhook"}); err != nil {
		t.Fatal(err)
	}
	_, w, err := s.Usage(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if w.EventsSeen != 8 || w.WebhookBatches != (rbac.WebhookBatches{Received: 1}) ||
		!reflect.DeepEqual(w.Gaps, []rbac.Gap{{Msg: "2026-01-02T03:04:05Z: audit.log is gone"}}) || w.Seen != nil || !w.Settled.IsZero() {
		t.Fatalf("window after migration = %+v", w)
	}
}

// report and serve read a database an older collector wrote, before a
// collector of this version has migrated it: the columns added since read
// as their defaults, and the schema is left as it is.
func TestOpenReadOnlyReadsAnOlderDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE usage (cluster TEXT NOT NULL, subject_kind TEXT NOT NULL, subject_namespace TEXT NOT NULL,
		subject_name TEXT NOT NULL, verb TEXT NOT NULL, api_group TEXT NOT NULL, resource TEXT NOT NULL, subresource TEXT NOT NULL,
		namespace TEXT NOT NULL, name TEXT NOT NULL, non_resource_url TEXT NOT NULL, count BIGINT NOT NULL, first_seen BIGINT NOT NULL,
		last_seen BIGINT NOT NULL, groups TEXT NOT NULL,
		PRIMARY KEY (cluster, subject_kind, subject_namespace, subject_name, verb, api_group, resource, subresource, namespace, name, non_resource_url));
		CREATE TABLE windows (cluster TEXT NOT NULL PRIMARY KEY, start_at BIGINT NOT NULL, end_at BIGINT NOT NULL,
		events_seen BIGINT NOT NULL, events_counted BIGINT NOT NULL, events_denied BIGINT NOT NULL, events_malformed BIGINT NOT NULL,
		sources TEXT NOT NULL, named_resources TEXT NOT NULL, gaps TEXT NOT NULL);
		INSERT INTO usage VALUES ('kind', 'ServiceAccount', 'demo', 'excess', 'get', '', 'pods', '', 'demo', '', '', 3, 1, 1, '["devs"]');
		INSERT INTO windows VALUES ('kind', 1, 2, 7, 5, 1, 0, '["file:/a"]', '[]', '[]');`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	ro, err := openSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	ctx := context.Background()
	us, w, err := ro.Usage(ctx, "kind")
	if err != nil {
		t.Fatalf("usage of an older database: %v", err)
	}
	if len(us) != 1 || us[0].Count != 3 || !reflect.DeepEqual(us[0].Groups, []string{"devs"}) || us[0].CommonGroups != nil {
		t.Errorf("usage = %+v", us)
	}
	if w.EventsSeen != 7 || w.EventsCounted != 5 || w.WebhookBatches != (rbac.WebhookBatches{}) || w.EventsTruncated != 0 ||
		w.Seen != nil || !w.Settled.IsZero() || !reflect.DeepEqual(w.Sources, []string{"file:/a"}) {
		t.Errorf("window = %+v", w)
	}
	if ex, err := ro.Exceptions(ctx, "kind"); err != nil || ex != nil {
		t.Errorf("exceptions = %v, %v", ex, err)
	}
	var columns int
	if err := ro.db.QueryRow(`SELECT count(*) FROM pragma_table_info('windows')`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 10 {
		t.Fatalf("read-only open changed the schema: %d columns in windows", columns)
	}
}

func TestOpenReadOnlyMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	if _, err := openSQLiteReadOnly(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want fs.ErrNotExist", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("OpenReadOnly created %s", path)
	}
}

// A read-only open neither migrates nor writes.
func TestOpenReadOnlyNeverWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE windows (cluster TEXT NOT NULL PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	ro, err := openSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	ctx := context.Background()
	if err := ro.Flush(ctx, nil, rbac.Window{Cluster: "kind", EventsSeen: 1}, rbac.Cursor{Source: "a"}); err == nil {
		t.Error("Flush on a read-only store succeeded")
	}
	var tables, columns int
	if err := ro.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := ro.db.QueryRow(`SELECT count(*) FROM pragma_table_info('windows')`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if tables != 1 || columns != 1 {
		t.Fatalf("read-only open changed the schema: %d tables, %d columns in windows", tables, columns)
	}
}

// A new database and its -wal and -shm are group-writable whatever the
// umask, so a reader in the same group can take read locks.
func TestOpenCreatesGroupWritableFiles(t *testing.T) {
	old := syscall.Umask(0o027)
	defer syscall.Umask(old)
	path := filepath.Join(t.TempDir(), "kbg.db")
	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Flush(context.Background(), []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "kind", EventsSeen: 1},
		rbac.Cursor{Source: "a"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o660 {
			t.Errorf("%s has mode %v, want 0660", filepath.Base(f), fi.Mode().Perm())
		}
	}
}

// A database created 0644 by an earlier version, with its -wal and -shm,
// is group-writable after Open.
func TestOpenMakesExistingFilesGroupWritable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background(), []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "kind", EventsSeen: 1},
		rbac.Cursor{Source: "a"}); err != nil {
		t.Fatal(err)
	}
	files := []string{path, path + "-wal", path + "-shm"}
	for _, f := range files {
		if err := os.Chmod(f, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s2, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	defer s.Close()
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o664 {
			t.Errorf("%s has mode %v, want 0664", filepath.Base(f), fi.Mode().Perm())
		}
	}
}

// A read of a file the collector has created but not yet given a schema
// matches ErrNoSchema and keeps the database's message.
func TestReadBeforeTheSchemaIsErrNoSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	if err := os.WriteFile(path, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	ro, err := openSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	ctx := context.Background()
	_, _, uerr := ro.Usage(ctx, "kind")
	_, cerr := ro.Clusters(ctx)
	_, ierr := ro.ClusterInfos(ctx)
	for _, err := range []error{uerr, cerr, ierr} {
		if !errors.Is(err, ErrNoSchema) || !strings.Contains(err.Error(), "no such table") {
			t.Errorf("read before the schema: %v, want ErrNoSchema with the database's message", err)
		}
	}
	if _, _, err := open(t).Usage(ctx, "kind"); errors.Is(err, ErrNoSchema) {
		t.Errorf("read of a database with its schema: %v", err)
	}
}
