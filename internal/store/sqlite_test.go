package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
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

func open(t *testing.T) *SQLite {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "kbg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestFlushMergesUsageWindowAndCursor(t *testing.T) {
	ctx := context.Background()
	s := open(t)

	c, err := s.Cursor(ctx, "kind", "file:/a")
	if err != nil || c.Position != nil || c.Source != "file:/a" {
		t.Fatalf("empty cursor = %+v, %v", c, err)
	}

	w1 := rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Minute), EventsSeen: 10, EventsCounted: 7, EventsDenied: 1,
		EventsUndecided: 1, EventsUnauthenticated: 1, Sources: []string{"file:/a"}, NamedResources: []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}},
		WebhookBatches: rbac.WebhookBatches{Received: 2, Rejected: 1, Throttled: 4}}
	err = s.Flush(ctx, []rbac.Usage{usage("get", 2, t0, "b", "a"), usage("list", 1, t0)}, w1,
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"inode":1,"offset":10}`), Pending: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	w2 := rbac.Window{Cluster: "kind", Start: t0.Add(2 * time.Minute), End: t0.Add(3 * time.Minute), EventsSeen: 5, EventsCounted: 5,
		EventsMalformed: 1, EventsUnauthenticated: 2, Sources: []string{"file:/a"}, Gaps: []rbac.Gap{{From: t0, To: t0.Add(time.Minute), Msg: "g"}},
		NamedResources: []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}, {APIGroup: "", Resource: "secrets", Since: t0.Add(time.Minute)}},
		WebhookBatches: rbac.WebhookBatches{Received: 3}, EventsTruncated: 2, Settled: t0.Add(2 * time.Minute),
		Seen: map[string]rbac.Span{"verb:get": {First: t0.Add(2 * time.Minute), Last: t0.Add(3 * time.Minute)}}}
	err = s.Flush(ctx, []rbac.Usage{usage("get", 3, t0.Add(2*time.Minute), "c")}, w2,
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"inode":1,"offset":20}`)})
	if err != nil {
		t.Fatal(err)
	}

	us, w, err := s.Usage(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if len(us) != 2 {
		t.Fatalf("got %d usage rows", len(us))
	}
	get := us[0]
	if get.Verb != "get" || get.Count != 5 || !get.FirstSeen.Equal(t0) || !get.LastSeen.Equal(t0.Add(2*time.Minute)) ||
		!reflect.DeepEqual(get.Groups, []string{"a", "b", "c"}) {
		t.Fatalf("merged get = %+v", get)
	}
	if us[1].Groups != nil {
		t.Errorf("empty groups should read back as nil, got %v", us[1].Groups)
	}
	want := rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(3 * time.Minute), EventsSeen: 15, EventsCounted: 12, EventsDenied: 1,
		EventsMalformed: 1, EventsUndecided: 1, EventsUnauthenticated: 3, Sources: []string{"file:/a"}, Gaps: []rbac.Gap{{From: t0, To: t0.Add(time.Minute), Msg: "g"}},
		NamedResources: []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}, {APIGroup: "", Resource: "secrets", Since: t0.Add(time.Minute)}},
		WebhookBatches: rbac.WebhookBatches{Received: 5, Rejected: 1, Throttled: 4}, EventsTruncated: 2, Settled: t0.Add(2 * time.Minute),
		Seen: map[string]rbac.Span{"verb:get": {First: t0.Add(2 * time.Minute), Last: t0.Add(3 * time.Minute)}}}
	if !reflect.DeepEqual(w, want) {
		t.Fatalf("window\n got %+v\nwant %+v", w, want)
	}
	c, err = s.Cursor(ctx, "kind", "file:/a")
	if err != nil || string(c.Position) != `{"inode":1,"offset":20}` || c.Pending != nil {
		t.Fatalf("cursor = %+v, %v", c, err)
	}
}

func TestFlushIsOneTransaction(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	good := usage("get", 1, t0)
	bad := usage("get", 1, t0)
	bad.Cluster = "other"
	err := s.Flush(ctx, []rbac.Usage{good, bad}, rbac.Window{Cluster: "kind", EventsSeen: 2},
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"offset":99}`)})
	if err == nil {
		t.Fatal("flush with a foreign cluster succeeded")
	}
	us, w, _ := s.Usage(ctx, "kind")
	c, _ := s.Cursor(ctx, "kind", "file:/a")
	if len(us) != 0 || w.EventsSeen != 0 || c.Position != nil {
		t.Fatalf("failed flush left state behind: %v %+v %+v", us, w, c)
	}
}

// A flush that starts while another connection, such as the UI adding an
// exception, holds the write lock waits for it instead of failing, which
// would stop the collector.
func TestFlushWaitsForAnotherWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kbg.db")
	s, err := Open(path)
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
	s, err := Open(path)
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
		s, err := Open(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = s.Flush(ctx, nil, rbac.Window{Cluster: "kind", EventsSeen: 1}, rbac.Cursor{Source: "a"})
		s.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		w, err := OpenExceptionWriter(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = w.Put(ctx, exception("a", rbac.BindingScope(), time.Time{}))
		w.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ro, err := OpenReadOnly(path)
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

func TestMergeWindowNamedResources(t *testing.T) {
	later := t0.Add(time.Hour)
	stored := rbac.Window{NamedResources: []rbac.NamedResource{
		{APIGroup: "", Resource: "a"},
		{APIGroup: "", Resource: "b", Since: later},
		{APIGroup: "", Resource: "dropped"},
	}}
	delta := rbac.Window{NamedResources: []rbac.NamedResource{
		{APIGroup: "", Resource: "a"},
		{APIGroup: "", Resource: "b"},
		{APIGroup: "", Resource: "new", Since: t0},
	}}
	got := MergeWindow(stored, delta).NamedResources
	want := []rbac.NamedResource{{APIGroup: "", Resource: "a"}, {APIGroup: "", Resource: "b", Since: later}, {APIGroup: "", Resource: "new", Since: t0}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// Flushes of one key keep the groups of any request and the groups of every
// request.
func TestFlushKeepsTheGroupsOfEveryRequest(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	flush := func(u rbac.Usage, common ...string) {
		t.Helper()
		u.CommonGroups = common
		if err := s.Flush(ctx, []rbac.Usage{u}, rbac.Window{Cluster: "kind"}, rbac.Cursor{Source: "file:/a"}); err != nil {
			t.Fatal(err)
		}
	}
	flush(usage("get", 2, t0, "a", "b", "c"), "a", "b")
	flush(usage("get", 1, t0, "b", "d"), "b", "d")
	flush(usage("list", 1, t0, "a"), "a")
	us, _, err := s.Usage(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if got := us[0]; !reflect.DeepEqual(got.Groups, []string{"a", "b", "c", "d"}) || !reflect.DeepEqual(got.CommonGroups, []string{"b"}) {
		t.Errorf("merged get: groups %v, common %v; want [a b c d], [b]", got.Groups, got.CommonGroups)
	}
	if got := us[1]; !reflect.DeepEqual(got.CommonGroups, []string{"a"}) {
		t.Errorf("list: common %v, want [a]", got.CommonGroups)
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

	s, err := Open(path)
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

	s, err := Open(path)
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

// Pieces of one silence, reported as the source settles them or again after
// a restart, are stored as one gap. Pieces of another class or message, and
// gaps with an unknown end, stay apart.
func TestMergeWindowJoinsGaps(t *testing.T) {
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	quiet := func(from, to int, class string) rbac.Gap {
		return rbac.Gap{From: at(from), To: at(to), Class: class, Msg: "quiet"}
	}
	w := MergeWindow(rbac.Window{Gaps: []rbac.Gap{quiet(0, 10, ""), {Msg: "old"}}},
		rbac.Window{Gaps: []rbac.Gap{quiet(10, 20, ""), quiet(5, 15, ""), quiet(10, 20, "verb:get"), quiet(30, 40, ""),
			{From: at(20), Msg: "quiet"}}})
	want := []rbac.Gap{{Msg: "old"}, quiet(0, 20, ""), quiet(10, 20, "verb:get"), {From: at(20), Msg: "quiet"}, quiet(30, 40, "")}
	if !reflect.DeepEqual(w.Gaps, want) {
		t.Fatalf("gaps\n got %+v\nwant %+v", w.Gaps, want)
	}
	seen := MergeWindow(rbac.Window{Seen: map[string]rbac.Span{"verb:get": {First: at(5), Last: at(6)}}},
		rbac.Window{Seen: map[string]rbac.Span{"verb:get": {First: at(1), Last: at(2)}, "verb:list": {First: at(3), Last: at(4)}}}).Seen
	if !reflect.DeepEqual(seen, map[string]rbac.Span{"verb:get": {First: at(1), Last: at(6)}, "verb:list": {First: at(3), Last: at(4)}}) {
		t.Fatalf("seen = %+v", seen)
	}
}

// A quiet stretch, in which nothing was written, and a lost one, in which
// the log was not read, mean different things: they are never joined, and a
// flush keeps them apart.
func TestMergeWindowKeepsQuietGapsApart(t *testing.T) {
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	lost := rbac.Gap{From: at(0), To: at(10), Msg: "gap"}
	quiet := rbac.Gap{From: at(10), To: at(20), Quiet: true, Msg: "gap"}
	want := []rbac.Gap{lost, quiet}
	if got := MergeWindow(rbac.Window{Gaps: []rbac.Gap{lost}}, rbac.Window{Gaps: []rbac.Gap{quiet}}).Gaps; !reflect.DeepEqual(got, want) {
		t.Fatalf("merged gaps\n got %+v\nwant %+v", got, want)
	}
	s := open(t)
	ctx := context.Background()
	for _, g := range want {
		if err := s.Flush(ctx, nil, rbac.Window{Cluster: "kind", Start: at(0), End: at(20), EventsSeen: 1, Gaps: []rbac.Gap{g}}, rbac.Cursor{Source: "file:x"}); err != nil {
			t.Fatal(err)
		}
	}
	_, w, err := s.Usage(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w.Gaps, want) {
		t.Fatalf("stored gaps\n got %+v\nwant %+v", w.Gaps, want)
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

	ro, err := OpenReadOnly(path)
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
	if _, err := OpenReadOnly(path); !errors.Is(err, fs.ErrNotExist) {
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

	ro, err := OpenReadOnly(path)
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
	s, err := Open(path)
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
	s, err := Open(path)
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
	s2, err := Open(path)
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

// Every read sees the counts and the window of one flush, while a writer
// in another connection keeps flushing. Each flush adds one counted event
// and one request, so the two totals are always equal.
func TestUsageReadsOneFlush(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kbg.db")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	flush := func(i int) error {
		return w.Flush(ctx, []rbac.Usage{usage("get", 1, t0.Add(time.Duration(i)*time.Second))},
			rbac.Window{Cluster: "kind", EventsSeen: 1, EventsCounted: 1}, rbac.Cursor{Source: "a"})
	}
	if err := flush(0); err != nil {
		t.Fatal(err)
	}
	// The writer's connection is closed between runs in production too, so
	// the reader must also cope with -wal and -shm being absent.
	w.Close()
	if w, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	r, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	const flushes = 300
	done := make(chan error, 1)
	go func() {
		for i := 1; i <= flushes; i++ {
			if err := flush(i); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	reads := 0
	for writing := true; writing; reads++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			writing = false
		default:
		}
		us, win, err := r.Usage(ctx, "kind")
		if err != nil {
			t.Fatal(err)
		}
		var requests int64
		for _, u := range us {
			requests += u.Count
		}
		if requests != win.EventsCounted {
			t.Fatalf("read %d tore across flushes: %d requests, window counted %d", reads, requests, win.EventsCounted)
		}
		if !writing && requests != flushes+1 {
			t.Fatalf("final read: %d requests, want %d", requests, flushes+1)
		}
	}
	t.Logf("%d consistent reads during %d flushes", reads, flushes)
}
