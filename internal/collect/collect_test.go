package collect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

var base = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func line(id, stage, verb, user, resource string, sec int, decision string) string {
	return fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":%q,"stage":%q,"verb":%q,`+
		`"requestURI":"/api/v1/namespaces/demo/%s","user":{"username":%q,"groups":["system:serviceaccounts","system:authenticated"]},`+
		`"objectRef":{"resource":%q,"namespace":"demo","name":"x","apiVersion":"v1"},"requestReceivedTimestamp":%q,"stageTimestamp":%q,`+
		`"annotations":{"authorization.k8s.io/decision":%q}}`+"\n",
		id, stage, verb, resource, user, resource, base.Add(time.Duration(sec)*time.Second).Format("2006-01-02T15:04:05.000000Z07:00"),
		base.Add(time.Duration(sec)*time.Second).Format("2006-01-02T15:04:05.000000Z07:00"), decision)
}

// stream interleaves single-stage requests with watches whose
// ResponseComplete arrives three lines after their ResponseStarted, so every
// split point is likely to separate the two stages of some request.
func stream(n int) []string {
	var out []string
	users := []string{"system:serviceaccount:demo:a", "system:serviceaccount:demo:b", "alice"}
	var open []string
	for i := range n {
		u := users[i%len(users)]
		switch i % 4 {
		case 0, 1:
			out = append(out, line(fmt.Sprintf("r%d", i), "ResponseComplete", "get", u, "pods", i, "allow"))
		case 2:
			id := fmt.Sprintf("w%d", i)
			out = append(out, line(id, "ResponseStarted", "watch", u, "configmaps", i, "allow"))
			open = append(open, line(id, "ResponseComplete", "watch", u, "configmaps", i, "allow"))
		case 3:
			out = append(out, line(fmt.Sprintf("d%d", i), "ResponseComplete", "list", u, "secrets", i, "forbid"))
		}
		if len(open) > 0 && i%4 == 1 {
			out = append(out, open[0])
			open = open[1:]
		}
	}
	return append(out, open...)
}

func appendFile(t *testing.T, path string, lines []string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(strings.Join(lines, "")); err != nil {
		t.Fatal(err)
	}
}

// dbStore is the collector's handle on a new database, with the path to read
// it back from.
type dbStore struct {
	store.Writer
	path string
}

func openStore(t *testing.T, dir string) *dbStore {
	t.Helper()
	path := filepath.Join(dir, "kbg.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return &dbStore{Writer: s, path: path}
}

func collect(t *testing.T, st store.Writer, src Source, id string) error {
	t.Helper()
	c := New(Config{Cluster: "kind", SourceID: id, FlushInterval: time.Hour}, st)
	return c.Run(context.Background(), src)
}

func result(t *testing.T, st *dbStore) ([]rbac.Usage, rbac.Window) {
	t.Helper()
	r, err := store.OpenReadOnly(st.path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	us, w, err := r.Usage(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	return us, w
}

func uninterrupted(t *testing.T, lines []string) ([]rbac.Usage, rbac.Window) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendFile(t, path, lines)
	st := openStore(t, dir)
	src := &source.File{Path: path}
	if err := collect(t, st, src, src.ID()); err != nil {
		t.Fatal(err)
	}
	return result(t, st)
}

func compare(t *testing.T, gotU []rbac.Usage, gotW rbac.Window, wantU []rbac.Usage, wantW rbac.Window) {
	t.Helper()
	if !reflect.DeepEqual(gotU, wantU) {
		t.Errorf("usage differs from an uninterrupted run\n got %+v\nwant %+v", gotU, wantU)
	}
	gotW.Gaps, wantW.Gaps = nil, nil
	gotW.Sources, wantW.Sources = nil, nil
	if !reflect.DeepEqual(gotW, wantW) {
		t.Errorf("window differs\n got %+v\nwant %+v", gotW, wantW)
	}
}

// Write, checkpoint, keep writing, rename the file, keep writing, resume.
func TestRotationCountsEqualUninterruptedRun(t *testing.T) {
	lines := stream(40)
	wantU, wantW := uninterrupted(t, lines)
	if len(wantU) == 0 || wantW.EventsDenied == 0 {
		t.Fatalf("degenerate fixture: %d keys, window %+v", len(wantU), wantW)
	}

	for split := 1; split < len(lines)-1; split += 3 {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		st := openStore(t, dir)
		src := &source.File{Path: path}

		first, rest := lines[:split], lines[split:]
		mid := len(rest) / 2
		appendFile(t, path, first)
		if err := collect(t, st, src, src.ID()); err != nil {
			t.Fatal(err)
		}
		appendFile(t, path, rest[:mid])
		if err := os.Rename(path, filepath.Join(dir, "audit-2026-12-14T09-30-00.000.log")); err != nil {
			t.Fatal(err)
		}
		appendFile(t, path, rest[mid:])
		if err := collect(t, st, src, src.ID()); err != nil {
			t.Fatal(err)
		}
		gotU, gotW := result(t, st)
		compare(t, gotU, gotW, wantU, wantW)
		if t.Failed() {
			t.Fatalf("split at line %d", split)
		}
	}
}

var errCrash = errors.New("crash")

type crashingStore struct {
	*dbStore
	crashed bool
}

func (s *crashingStore) Flush(ctx context.Context, d []rbac.Usage, w rbac.Window, c rbac.Cursor) error {
	if s.crashed {
		return errCrash
	}
	return s.dbStore.Flush(ctx, d, w, c)
}

// crashingSource checkpoints after `flushAt` events and dies after `dieAt`,
// losing the unflushed batch.
type crashingSource struct {
	inner          Source
	collector      *Collector
	store          *crashingStore
	flushAt, dieAt int
}

func (s *crashingSource) Run(ctx context.Context, from rbac.Cursor, emit func(*auditv1.Event, rbac.Cursor) error) error {
	n := 0
	return s.inner.Run(ctx, from, func(ev *auditv1.Event, c rbac.Cursor) error {
		if err := emit(ev, c); err != nil {
			return err
		}
		n++
		if n == s.flushAt {
			if err := s.collector.Flush(ctx); err != nil {
				return err
			}
		}
		if n == s.dieAt {
			s.store.crashed = true
			return errCrash
		}
		return nil
	})
}

func TestCrashLosesOnlyTheUnflushedBatch(t *testing.T) {
	lines := stream(40)
	wantU, wantW := uninterrupted(t, lines)

	for flushAt := 1; flushAt < len(lines)-2; flushAt += 4 {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		appendFile(t, path, lines)
		st := &crashingStore{dbStore: openStore(t, dir)}
		file := &source.File{Path: path}
		c := New(Config{Cluster: "kind", SourceID: file.ID(), FlushInterval: time.Hour}, st)
		crash := &crashingSource{inner: file, collector: c, store: st, flushAt: flushAt, dieAt: flushAt + 2}
		if err := c.Run(context.Background(), crash); !errors.Is(err, errCrash) {
			t.Fatalf("crash run returned %v", err)
		}
		st.crashed = false
		if err := collect(t, st, file, file.ID()); err != nil {
			t.Fatal(err)
		}
		gotU, gotW := result(t, st.dbStore)
		compare(t, gotU, gotW, wantU, wantW)
		if t.Failed() {
			t.Fatalf("flush at event %d", flushAt)
		}
	}
}

// The API server takes Audit-ID from a client header verbatim, so distinct
// requests can share an auditID. Each must count once, while the later stage
// of one request, or a redelivered batch, must not count again.
func TestSharedAuditIDCountsEachRequest(t *testing.T) {
	lines := []string{
		line("shared", "ResponseStarted", "watch", "system:serviceaccount:demo:a", "configmaps", 1, "allow"),
		line("shared", "ResponseComplete", "get", "system:serviceaccount:demo:b", "secrets", 2, "allow"),
		line("shared", "ResponseComplete", "watch", "system:serviceaccount:demo:a", "configmaps", 1, "allow"),
		line("shared", "ResponseComplete", "get", "alice", "pods", 3, "allow"),
	}
	want := map[string]int64{"a watch configmaps": 1, "b get secrets": 1, "alice get pods": 1}
	counts := func(us []rbac.Usage) map[string]int64 {
		out := map[string]int64{}
		for _, u := range us {
			out[u.Subject.Name+" "+u.Verb+" "+u.Resource] += u.Count
		}
		return out
	}

	t.Run("file", func(t *testing.T) {
		us, _ := uninterrupted(t, lines)
		if got := counts(us); !reflect.DeepEqual(got, want) {
			t.Fatalf("counts %v, want %v", got, want)
		}
	})
	t.Run("webhook", func(t *testing.T) {
		st := openStore(t, t.TempDir())
		run := startWebhook(t, st)
		for range 2 {
			if code := run.post(t, eventList(lines)); code != http.StatusOK {
				t.Fatalf("POST = %d", code)
			}
		}
		run.finish(t)
		us, _ := result(t, st)
		if got := counts(us); !reflect.DeepEqual(got, want) {
			t.Fatalf("counts %v, want %v", got, want)
		}
	})
}

type replay []*auditv1.Event

func (r replay) Run(_ context.Context, _ rbac.Cursor, emit func(*auditv1.Event, rbac.Cursor) error) error {
	for _, ev := range r {
		if err := emit(ev, rbac.Cursor{}); err != nil {
			return err
		}
	}
	return nil
}

// A key keeps the groups of any of its requests and, apart, the groups of
// every one: a Group binding allowed all of them only if its group is in both.
func TestUsageKeepsTheGroupsOfEveryRequest(t *testing.T) {
	get := func(id string, groups ...string) *auditv1.Event {
		at := metav1.NewMicroTime(base)
		return &auditv1.Event{AuditID: types.UID(id), Stage: auditv1.StageResponseComplete, Verb: "get", RequestURI: "/" + id,
			User:      authnv1.UserInfo{Username: "alice", Groups: groups},
			ObjectRef: &auditv1.ObjectReference{Resource: "pods", Namespace: "demo", Name: "x"}, RequestReceivedTimestamp: at, StageTimestamp: at,
			Annotations: map[string]string{"authorization.k8s.io/decision": "allow"}}
	}
	st := openStore(t, t.TempDir())
	if err := collect(t, st, replay{get("1", "ops", "devs"), get("2", "qa", "devs", "ops"), get("3", "devs")}, "file:x"); err != nil {
		t.Fatal(err)
	}
	us, _ := result(t, st)
	if len(us) != 1 || !reflect.DeepEqual(us[0].Groups, []string{"devs", "ops", "qa"}) || !reflect.DeepEqual(us[0].CommonGroups, []string{"devs"}) {
		t.Fatalf("usage %+v, want groups [devs ops qa] of which [devs] on every request", us)
	}
}

type slowStore struct {
	*dbStore
	entered, release chan struct{}
}

func (s *slowStore) Flush(ctx context.Context, d []rbac.Usage, w rbac.Window, c rbac.Cursor) error {
	close(s.entered)
	<-s.release
	return s.dbStore.Flush(ctx, d, w, c)
}

// Liveness reads Err, so it must answer while a slow flush holds the lock.
func TestErrDoesNotWaitForAFlush(t *testing.T) {
	st := &slowStore{dbStore: openStore(t, t.TempDir()), entered: make(chan struct{}), release: make(chan struct{})}
	c := New(Config{Cluster: "kind", SourceID: "webhook", FlushInterval: time.Hour}, st)
	c.normalizer = audit.NewNormalizer("kind", nil, nil, 0)
	c.usage = map[rbac.AccessKey]*rbac.Usage{}
	c.RecordGap(rbac.Gap{Msg: "make the collector dirty"})
	flushed := make(chan error, 1)
	go func() { flushed <- c.Flush(context.Background()) }()
	<-st.entered
	answered := make(chan error, 1)
	go func() { answered <- c.Err() }()
	select {
	case err := <-answered:
		if err != nil {
			t.Fatalf("Err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Err blocked while a flush was in progress")
	}
	close(st.release)
	if err := <-flushed; err != nil {
		t.Fatal(err)
	}
}

// A gap of the whole log has no class, and its log line no stray space.
func TestGapLogLine(t *testing.T) {
	var got []string
	c := New(Config{Logf: func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) }}, nil)
	c.RecordGap(rbac.Gap{From: base, To: base.Add(time.Minute), Msg: "no events"})
	c.RecordGap(rbac.Gap{From: base, To: base.Add(time.Minute), Class: "verb:get", Msg: "no get requests"})
	want := []string{
		"gap from 2026-12-14T09:00:00Z to 2026-12-14T09:01:00Z: no events",
		"gap from 2026-12-14T09:00:00Z to 2026-12-14T09:01:00Z (get): no get requests",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// errBusy is the store's error for a database another writer held locked for
// longer than the store waits.
type errBusy struct{}

func (errBusy) Error() string   { return "database is locked (5) (SQLITE_BUSY)" }
func (errBusy) Temporary() bool { return true }

// busyStore refuses its next busy flushes as locked.
type busyStore struct {
	*dbStore
	busy, calls int
}

func (s *busyStore) Flush(ctx context.Context, d []rbac.Usage, w rbac.Window, c rbac.Cursor) error {
	s.calls++
	if s.busy > 0 {
		s.busy--
		return errBusy{}
	}
	return s.dbStore.Flush(ctx, d, w, c)
}

// A database another writer keeps locked for a while is retried: the counts
// commit once it is free, and the collector does not stop.
func TestBusyStoreIsRetried(t *testing.T) {
	lines := stream(20)
	wantU, wantW := uninterrupted(t, lines)
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendFile(t, path, lines)
	st := &busyStore{dbStore: openStore(t, dir), busy: 2}
	file := &source.File{Path: path}
	if err := collect(t, st, file, file.ID()); err != nil {
		t.Fatalf("run with a store busy for two flushes: %v", err)
	}
	gotU, gotW := result(t, st.dbStore)
	compare(t, gotU, gotW, wantU, wantW)
}

// One that stays locked stops the collector after a few tries, like any
// other store error.
func TestStoreBusyTooLongStops(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendFile(t, path, stream(4))
	st := &busyStore{dbStore: openStore(t, dir), busy: 1000}
	file := &source.File{Path: path}
	c := New(Config{Cluster: "kind", SourceID: file.ID(), FlushInterval: time.Hour}, st)
	if err := c.Run(context.Background(), file); !errors.As(err, new(errBusy)) {
		t.Fatalf("run with a store that stays busy returned %v", err)
	}
	if st.calls != 3 || c.Err() == nil {
		t.Fatalf("%d flushes tried, Err %v; want 3 and the busy error", st.calls, c.Err())
	}
}

// Changing the path the collector reads the same log through, as a new
// auditLogDir in the chart does, resumes where the old path stopped instead
// of counting the log again from its start.
func TestSameLogUnderAnotherPathCountsOnce(t *testing.T) {
	lines := stream(30)
	wantU, wantW := uninterrupted(t, lines)
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendFile(t, path, lines[:18])
	st := openStore(t, dir)
	old := &source.File{Path: path}
	if err := collect(t, st, old, old.ID()); err != nil {
		t.Fatal(err)
	}
	appendFile(t, path, lines[18:])

	link := filepath.Join(t.TempDir(), "mnt")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	moved := &source.File{Path: filepath.Join(link, "audit.log")}
	if err := collect(t, st, moved, moved.ID()); err != nil {
		t.Fatal(err)
	}
	gotU, gotW := result(t, st)
	compare(t, gotU, gotW, wantU, wantW)
	if c, err := st.Cursor(context.Background(), "kind", old.ID()); err != nil || len(c.Position) != 0 {
		t.Fatalf("the old path keeps a position %s (%v): going back to it would count again", c.Position, err)
	}
}
