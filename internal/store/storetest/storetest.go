// Package storetest holds the behaviour tests every store passes. Each test
// takes a function that names a new, empty database, which it opens through
// store.Open, store.OpenReadOnly and store.OpenExceptionWriter.
package storetest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// NewDB returns the target of a new, empty database that lives as long as
// the test.
type NewDB func(tb testing.TB) string

var t0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// uid is the cluster identity the tests flush with. Postgres refuses a flush
// with none.
const uid = "uid-a"

func usage(verb string, count int64, at time.Time, groups ...string) rbac.Usage {
	return rbac.Usage{
		AccessKey: rbac.AccessKey{Cluster: "kind", Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
			Verb: verb, Resource: "pods", Namespace: "demo"},
		Count: count, FirstSeen: at, LastSeen: at, Groups: groups,
	}
}

func open(tb testing.TB, target string) store.Writer {
	tb.Helper()
	s, err := store.Open(target)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { s.Close() })
	return s
}

// read returns the usage and the window of cluster kind, read through a
// handle of their own.
func read(t *testing.T, target string) ([]rbac.Usage, rbac.Window) {
	t.Helper()
	r, err := store.OpenReadOnly(target)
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

func temporary(err error) bool {
	var t interface{ Temporary() bool }
	return errors.As(err, &t) && t.Temporary()
}

func FlushMergesUsageWindowAndCursor(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	s := open(t, target)

	c, err := s.Cursor(ctx, "kind", "file:/a")
	if err != nil || c.Position != nil || c.Source != "file:/a" {
		t.Fatalf("empty cursor = %+v, %v", c, err)
	}

	w1 := rbac.Window{Cluster: "kind", ClusterUID: uid, Start: t0, End: t0.Add(time.Minute), EventsSeen: 10, EventsCounted: 7, EventsDenied: 1,
		EventsUndecided: 1, EventsUnauthenticated: 1, Sources: []string{"file:/a"}, NamedResources: []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}},
		WebhookBatches: rbac.WebhookBatches{Received: 2, Rejected: 1, Throttled: 4}}
	err = s.Flush(ctx, []rbac.Usage{usage("get", 2, t0, "b", "a"), usage("list", 1, t0)}, w1,
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"inode":1,"offset":10}`), Pending: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	w2 := rbac.Window{Cluster: "kind", ClusterUID: uid, Start: t0.Add(2 * time.Minute), End: t0.Add(3 * time.Minute), EventsSeen: 5, EventsCounted: 5,
		EventsMalformed: 1, EventsUnauthenticated: 2, Sources: []string{"file:/a"}, Gaps: []rbac.Gap{{From: t0, To: t0.Add(time.Minute), Msg: "g"}},
		NamedResources: []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}, {APIGroup: "", Resource: "secrets", Since: t0.Add(time.Minute)}},
		WebhookBatches: rbac.WebhookBatches{Received: 3}, EventsTruncated: 2, Settled: t0.Add(2 * time.Minute),
		Seen: map[string]rbac.Span{"verb:get": {First: t0.Add(2 * time.Minute), Last: t0.Add(3 * time.Minute)}}}
	err = s.Flush(ctx, []rbac.Usage{usage("get", 3, t0.Add(2*time.Minute), "c")}, w2,
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"inode":1,"offset":20}`)})
	if err != nil {
		t.Fatal(err)
	}

	us, w := read(t, target)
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
	want := rbac.Window{Cluster: "kind", ClusterUID: uid, Start: t0, End: t0.Add(3 * time.Minute), EventsSeen: 15, EventsCounted: 12, EventsDenied: 1,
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

func FlushIsOneTransaction(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	s := open(t, target)
	good := usage("get", 1, t0)
	bad := usage("get", 1, t0)
	bad.Cluster = "other"
	err := s.Flush(ctx, []rbac.Usage{good, bad}, rbac.Window{Cluster: "kind", ClusterUID: uid, EventsSeen: 2},
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"offset":99}`)})
	if err == nil {
		t.Fatal("flush with a foreign cluster succeeded")
	}
	if temporary(err) {
		t.Errorf("flush of a usage for another cluster: %v, want a permanent error", err)
	}
	us, w := read(t, target)
	c, _ := s.Cursor(ctx, "kind", "file:/a")
	if len(us) != 0 || w.EventsSeen != 0 || c.Position != nil {
		t.Fatalf("failed flush left state behind: %v %+v %+v", us, w, c)
	}
}

// Flushes of one key keep the groups of any request and the groups of every
// request.
func FlushKeepsTheGroupsOfEveryRequest(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	s := open(t, target)
	flush := func(u rbac.Usage, common ...string) {
		t.Helper()
		u.CommonGroups = common
		if err := s.Flush(ctx, []rbac.Usage{u}, rbac.Window{Cluster: "kind", ClusterUID: uid}, rbac.Cursor{Source: "file:/a"}); err != nil {
			t.Fatal(err)
		}
	}
	flush(usage("get", 2, t0, "a", "b", "c"), "a", "b")
	flush(usage("get", 1, t0, "b", "d"), "b", "d")
	flush(usage("list", 1, t0, "a"), "a")
	us, _ := read(t, target)
	if got := us[0]; !reflect.DeepEqual(got.Groups, []string{"a", "b", "c", "d"}) || !reflect.DeepEqual(got.CommonGroups, []string{"b"}) {
		t.Errorf("merged get: groups %v, common %v; want [a b c d], [b]", got.Groups, got.CommonGroups)
	}
	if got := us[1]; !reflect.DeepEqual(got.CommonGroups, []string{"a"}) {
		t.Errorf("list: common %v, want [a]", got.CommonGroups)
	}
}

// A key twice in one flush counts as it would in two flushes.
func FlushOfAKeyTwice(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	once, twice := newDB(t), newDB(t)
	first := usage("get", 2, t0.Add(time.Minute), "b", "a")
	first.CommonGroups = []string{"a", "b"}
	second := usage("get", 3, t0, "c", "a")
	second.CommonGroups = []string{"a", "c"}
	stored := usage("get", 1, t0.Add(2*time.Minute), "a", "z")
	stored.CommonGroups = []string{"a", "z"}
	flush := func(s store.Writer, deltas ...rbac.Usage) {
		t.Helper()
		if err := s.Flush(ctx, deltas, rbac.Window{Cluster: "kind", ClusterUID: uid, EventsSeen: 1}, rbac.Cursor{Source: "file:/a"}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := open(t, once), open(t, twice)
	flush(a, stored)
	flush(a, first, second)
	flush(b, stored)
	flush(b, first)
	flush(b, second)
	got, _ := read(t, once)
	want, _ := read(t, twice)
	if !reflect.DeepEqual(got, want) || len(got) != 1 || got[0].Count != 6 {
		t.Fatalf("one flush with the key twice:\n %+v\ntwo flushes:\n %+v", got, want)
	}
}

// Window reads the window Usage reads, and one with only its cluster set for
// a cluster the database has no window of.
func WindowIsTheStoredWindow(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	s := open(t, target)
	if w, err := s.Window(ctx, "kind"); err != nil || !reflect.DeepEqual(w, rbac.Window{Cluster: "kind"}) {
		t.Fatalf("window of a new database = %+v, %v", w, err)
	}
	for i := range 2 {
		at := t0.Add(time.Duration(i) * time.Minute)
		if err := s.Flush(ctx, []rbac.Usage{usage("get", 1, at)}, rbac.Window{Cluster: "kind", ClusterUID: uid, Start: at, End: at,
			EventsSeen: 1, EventsCounted: 1, Sources: []string{"file:/a"}, Gaps: []rbac.Gap{{From: at, To: at.Add(time.Second), Msg: "g"}},
			Seen:          map[string]rbac.Span{"verb:get": {First: at, Last: at}},
			AuditPolicies: []rbac.AuditPolicy{{First: at, Last: at, Policy: `{"rules":[{"level":"Metadata","users":["é","\u0000"]}]}`}}}, rbac.Cursor{Source: "file:/a"}); err != nil {
			t.Fatal(err)
		}
	}
	w, err := s.Window(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if _, want := read(t, target); !reflect.DeepEqual(w, want) || w.EventsSeen != 2 {
		t.Fatalf("Window\n got %+v\nUsage's window\n %+v", w, want)
	}
	policies := []rbac.AuditPolicy{{First: t0, Last: t0.Add(time.Minute), Policy: `{"rules":[{"level":"Metadata","users":["é","\u0000"]}]}`}}
	if !reflect.DeepEqual(w.AuditPolicies, policies) {
		t.Errorf("audit policies\n got %+v\nwant %+v", w.AuditPolicies, policies)
	}
	if w.End.Location() != time.UTC || !w.End.Equal(t0.Add(time.Minute)) {
		t.Errorf("Window's end = %v, want %v in UTC", w.End, t0.Add(time.Minute))
	}
	if other, err := s.Window(ctx, "other"); err != nil || !reflect.DeepEqual(other, rbac.Window{Cluster: "other"}) {
		t.Fatalf("window of a cluster with none = %+v, %v", other, err)
	}
}

// A quiet stretch, in which nothing was written, and a lost one, in which
// the log was not read, mean different things: they are never joined, and a
// flush keeps them apart.
func MergeWindowKeepsQuietGapsApart(t *testing.T, newDB NewDB) {
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	lost := rbac.Gap{From: at(0), To: at(10), Msg: "gap"}
	quiet := rbac.Gap{From: at(10), To: at(20), Quiet: true, Msg: "gap"}
	want := []rbac.Gap{lost, quiet}
	if got := store.MergeWindow(rbac.Window{Gaps: []rbac.Gap{lost}}, rbac.Window{Gaps: []rbac.Gap{quiet}}).Gaps; !reflect.DeepEqual(got, want) {
		t.Fatalf("merged gaps\n got %+v\nwant %+v", got, want)
	}
	target := newDB(t)
	s := open(t, target)
	ctx := context.Background()
	for _, g := range want {
		if err := s.Flush(ctx, nil, rbac.Window{Cluster: "kind", ClusterUID: uid, Start: at(0), End: at(20), EventsSeen: 1, Gaps: []rbac.Gap{g}},
			rbac.Cursor{Source: "file:x"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, w := read(t, target); !reflect.DeepEqual(w.Gaps, want) {
		t.Fatalf("stored gaps\n got %+v\nwant %+v", w.Gaps, want)
	}
}

// A gap a source reports again, such as after a restart, is stored once,
// whether or not its ends are known.
func FlushStoresAGapOnce(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	s := open(t, target)
	gaps := []rbac.Gap{{From: t0, To: t0.Add(time.Minute), Msg: "lost"}, {From: t0.Add(2 * time.Minute), Msg: "position lost"}, {Msg: "old"}}
	for range 2 {
		if err := s.Flush(ctx, nil, rbac.Window{Cluster: "kind", ClusterUID: uid, EventsSeen: 1, Gaps: gaps}, rbac.Cursor{Source: "file:x"}); err != nil {
			t.Fatal(err)
		}
	}
	want := []rbac.Gap{gaps[2], gaps[0], gaps[1]}
	if _, w := read(t, target); !reflect.DeepEqual(w.Gaps, want) {
		t.Fatalf("stored gaps\n got %+v\nwant %+v", w.Gaps, want)
	}
}

// Every read sees the counts and the window of one flush, while a writer
// in another connection flushes in a loop. Each flush adds one counted event
// and one request, so the two totals are always equal.
func UsageReadsOneFlush(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	w, err := store.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	flush := func(i int) error {
		return w.Flush(ctx, []rbac.Usage{usage([]string{"get", "list", "watch"}[i%3], 1, t0.Add(time.Duration(i)*time.Second))},
			rbac.Window{Cluster: "kind", ClusterUID: uid, EventsSeen: 1, EventsCounted: 1}, rbac.Cursor{Source: "a"})
	}
	if err := flush(0); err != nil {
		t.Fatal(err)
	}
	// The writer's connection is closed between runs in production too, so
	// the reader must also cope with the writer having gone.
	w.Close()
	if w, err = store.Open(target); err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	const reads = 1000
	stop := make(chan struct{})
	flushed := make(chan int, 1)
	failed := make(chan error, 1)
	go func() {
		i := 1
		for ; ; i++ {
			select {
			case <-stop:
				flushed <- i - 1
				return
			default:
			}
			if err := flush(i); err != nil {
				failed <- err
				flushed <- i - 1
				return
			}
		}
	}()
	check := func(n int) int64 {
		t.Helper()
		us, win, err := r.Usage(ctx, "kind")
		if err != nil {
			t.Fatal(err)
		}
		var requests int64
		for _, u := range us {
			requests += u.Count
		}
		if requests != win.EventsCounted {
			t.Fatalf("read %d tore across flushes: %d requests, window counted %d", n, requests, win.EventsCounted)
		}
		return requests
	}
	first := check(0)
	for n := 1; n < reads; n++ {
		check(n)
	}
	close(stop)
	n := <-flushed
	select {
	case err := <-failed:
		t.Fatal(err)
	default:
	}
	if got := check(reads); got != int64(n)+1 || got == first {
		t.Fatalf("final read: %d requests, want %d, and more than the %d of the first read", got, n+1, first)
	}
	t.Logf("%d consistent reads during %d flushes", reads, n)
}

// UsageAfterReadsRBACFirst checks that UsageAfter returns what a collector
// stores while RBAC is read, and reads no RBAC while no request is counted.
func UsageAfterReadsRBACFirst(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	s := open(t, target)
	flush := func(ctx context.Context, verb string) error {
		return s.Flush(ctx, []rbac.Usage{usage(verb, 1, t0)},
			rbac.Window{Cluster: "kind", ClusterUID: uid, Start: t0, End: t0.Add(time.Minute), EventsSeen: 1, EventsCounted: 1}, rbac.Cursor{Source: "a"})
	}
	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	read := func(f func() error) func(context.Context) (store.CurrentRBAC, error) {
		return func(context.Context) (store.CurrentRBAC, error) { return store.CurrentRBAC{}, f() }
	}
	got, err := store.UsageAfter(ctx, r, "kind", read(func() error { return errors.New("RBAC was read") }))
	if err != nil || len(got.Usage) != 0 || got.Dates != nil || got.Window.Cluster != "kind" || got.Window.EventsSeen != 0 {
		t.Errorf("nothing counted: %+v, %v", got, err)
	}
	if err := flush(ctx, "get"); err != nil {
		t.Fatal(err)
	}
	got, err = store.UsageAfter(ctx, r, "kind", read(func() error { return flush(ctx, "list") }))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Usage) != 2 || got.Usage[1].Verb != "list" || got.Window.EventsCounted != 2 {
		t.Errorf("a request stored while RBAC was read is missing: usage %+v, %d counted", got.Usage, got.Window.EventsCounted)
	}
	down := errors.New("the API is down")
	if got, err := store.UsageAfter(ctx, r, "kind", read(func() error { return down })); !errors.Is(err, down) || got.Usage != nil || got.Dates != nil {
		t.Errorf("a failed read of RBAC gives %+v and %v", got, err)
	}
}

func flushAs(t *testing.T, s store.Writer, uid, offset string) error {
	t.Helper()
	return s.Flush(context.Background(), []rbac.Usage{usage("get", 1, t0)},
		rbac.Window{Cluster: "kind", ClusterUID: uid, Start: t0, End: t0, EventsSeen: 1, Sources: []string{"file:/a"}},
		rbac.Cursor{Source: "file:/a", Position: []byte(offset)})
}

type state struct {
	usage  []rbac.Usage
	window rbac.Window
	cursor rbac.Cursor
}

func stateOf(t *testing.T, target string, s store.Writer) state {
	t.Helper()
	us, w := read(t, target)
	c, err := s.Cursor(context.Background(), "kind", "file:/a")
	if err != nil {
		t.Fatal(err)
	}
	return state{us, w, c}
}

// A flush from another cluster under the window's name fails for good,
// names both identities, and changes nothing.
func FlushRefusesAnotherCluster(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	if err := flushAs(t, s, "uid-a", "1"); err != nil {
		t.Fatal(err)
	}
	before := stateOf(t, target, s)
	err := flushAs(t, s, "uid-b", "2")
	if err == nil {
		t.Fatal("a flush from another cluster succeeded")
	}
	if temporary(err) {
		t.Errorf("refusal %v is temporary, want permanent", err)
	}
	for _, want := range []string{`cluster "kind"`, target, "uid-a", "uid-b", "--cluster"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %s", err, want)
		}
	}
	if after := stateOf(t, target, s); !reflect.DeepEqual(after, before) {
		t.Fatalf("the refused flush changed the store\n got %+v\nwant %+v", after, before)
	}
}

// The first flush that carries an identity claims the window, whether or
// not the window exists; later flushes of that cluster pass.
func FirstFlushWithAnIdentityClaims(t *testing.T, newDB NewDB) {
	for _, unclaimed := range []bool{false, true} {
		target := newDB(t)
		if unclaimed && store.IsPostgres(target) {
			continue // Postgres refuses a flush with no identity, so it never holds an unclaimed window
		}
		s := open(t, target)
		if unclaimed {
			if err := flushAs(t, s, "", "1"); err != nil {
				t.Fatal(err)
			}
		}
		for i, off := range []string{"2", "3"} {
			if err := flushAs(t, s, "uid-a", off); err != nil {
				t.Fatalf("flush %d: %v", i, err)
			}
		}
		want := int64(2)
		if unclaimed {
			want = 3
		}
		if got := stateOf(t, target, s); got.window.ClusterUID != "uid-a" || got.usage[0].Count != want {
			t.Errorf("unclaimed window first %v: owner %q, count %d", unclaimed, got.window.ClusterUID, got.usage[0].Count)
		}
	}
}

// Two collectors of different clusters that flush a new window at once
// leave one owner and one refusal.
func FirstFlushesOfTwoClusters(t *testing.T, newDB NewDB) {
	for range 20 {
		target := newDB(t)
		var stores [2]store.Writer
		for i := range stores {
			stores[i] = open(t, target)
		}
		var wg sync.WaitGroup
		var errs [2]error
		uids := [2]string{"uid-a", "uid-b"}
		for i := range stores {
			wg.Go(func() { errs[i] = flushAs(t, stores[i], uids[i], "1") })
		}
		wg.Wait()
		owner := stateOf(t, target, stores[0]).window.ClusterUID
		switch {
		case errs[0] == nil && errs[1] != nil && owner == "uid-a":
		case errs[1] == nil && errs[0] != nil && owner == "uid-b":
		default:
			t.Fatalf("owner %q, errors %v", owner, errs)
		}
	}
}

func exception(id string, scope rbac.Scope, until time.Time) rbac.Exception {
	return rbac.Exception{ID: id, Cluster: "kind", Target: rbac.Target{
		Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
		Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "demo", Name: "excess"},
		Role:    rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "demo", Name: "excess"},
		Scope:   scope,
	}, Until: until, Reason: "monthly backup", CreatedBy: "alice", CreatedAt: t0}
}

// The collector's schema has the table; the UI writes it through a handle
// that only knows exceptions, and reads it read-only.
func ExceptionsRoundTrip(t *testing.T, newDB NewDB) {
	target := newDB(t)
	open(t, target)
	w, err := store.OpenExceptionWriter(target)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	secrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	week := exception("a", secrets, t0.Add(7*24*time.Hour))
	never := exception("b", rbac.BindingScope(), time.Time{})
	other := exception("c", rbac.BindingScope(), time.Time{})
	other.Cluster = "prod"
	for _, e := range []rbac.Exception{week, never, other} {
		if err := w.Put(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	ro, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	got, err := ro.Exceptions(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []rbac.Exception{week, never}) {
		t.Fatalf("read back %+v", got)
	}

	// Excepting the same target again replaces the exception.
	month := exception("d", secrets, t0.Add(30*24*time.Hour))
	month.Reason = "quarterly"
	if err := w.Put(ctx, month); err != nil {
		t.Fatal(err)
	}
	got, _ = ro.Exceptions(ctx, "kind")
	if len(got) != 2 || got[0].ID != "b" || got[1].ID != "d" || got[1].Reason != "quarterly" {
		t.Fatalf("after replacing: %+v", got)
	}

	if missing, err := w.Delete(ctx, "kind", "b"); err != nil || len(missing) != 0 {
		t.Fatalf("delete: missing %q, %v", missing, err)
	}
	if got, _ := ro.Exceptions(ctx, "kind"); len(got) != 1 || got[0].ID != "d" {
		t.Fatalf("after delete: %+v", got)
	}

	// A subject's exception names no binding or role; it reads back the
	// same, and excepting the subject again replaces it.
	all := exception("f", rbac.SubjectScope(), time.Time{})
	all.Binding, all.Role = rbac.ObjectRef{}, rbac.ObjectRef{}
	again := all
	again.ID, again.Reason = "g", "rotated weekly"
	for _, e := range []rbac.Exception{all, again} {
		if err := w.Put(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := ro.Exceptions(ctx, "kind"); len(got) != 2 || !reflect.DeepEqual(got[1], again) {
		t.Fatalf("subject exception read back as %+v", got)
	}

	bad := exception("e", rbac.BindingScope(), time.Time{})
	bad.Reason = "two\nlines"
	if err := w.Put(ctx, bad); err == nil {
		t.Error("a reason with a newline was stored")
	}
}

// ExceptionsPutTogether puts two exceptions at once, the second with an ID
// another cluster's exception has. The store refuses it and changes nothing:
// the exception the first would replace is still there. With an ID of its
// own the second goes in with the first.
func ExceptionsPutTogether(t *testing.T, newDB NewDB) {
	target := newDB(t)
	taken, held := exception("x", rbac.BindingScope(), time.Time{}), exception("a", rbac.BindingScope(), time.Time{})
	taken.Cluster = "prod"
	putExceptions(t, target, taken, held)

	w, err := store.OpenExceptionWriter(target)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	secrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	ids := func() (out []string) {
		for _, e := range stateOfCluster(t, target, "kind").Exceptions {
			out = append(out, e.ID)
		}
		return out
	}
	first, second := exception("b", rbac.BindingScope(), t0.Add(7*24*time.Hour)), exception("x", secrets, time.Time{})
	if err := w.Put(ctx, first, second); err == nil {
		t.Fatal("an exception with a taken ID was stored")
	}
	if got := ids(); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("a refused put left exceptions %q, want a alone", got)
	}

	second.ID = "c"
	if err := w.Put(ctx, first, second); err != nil {
		t.Fatal(err)
	}
	if got := ids(); !slices.Equal(got, []string{"b", "c"}) {
		t.Fatalf("a put of b and c left exceptions %q", got)
	}
}

// ExceptionsDeletedTogether deletes three exceptions at once. While the
// database refuses the last, and with an id that no exception or only another
// cluster's has, every one of them stays. Without those they go, and only
// they do.
func ExceptionsDeletedTogether(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	var kept []rbac.Exception
	for i, id := range []string{"a", "b", "c", "d"} {
		scope, err := rbac.PermissionScope(i, "get", "", "secrets", "")
		if err != nil {
			t.Fatal(err)
		}
		kept = append(kept, exception(id, scope, time.Time{}))
	}
	other := exception("x", rbac.BindingScope(), time.Time{})
	other.Cluster = "prod"
	putExceptions(t, target, append(kept, other)...)
	w, err := store.OpenExceptionWriter(target)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	holds := func(after string, want []rbac.Exception) {
		t.Helper()
		if got := stateOfCluster(t, target, "kind").Exceptions; !reflect.DeepEqual(got, want) {
			t.Fatalf("%s left exceptions\n %+v\nwant\n %+v", after, got, want)
		}
		if got := stateOfCluster(t, target, "prod").Exceptions; !reflect.DeepEqual(got, []rbac.Exception{other}) {
			t.Fatalf("%s left the other cluster's exceptions %+v", after, got)
		}
	}

	allow := refuseDelete(t, target, "c")
	if missing, err := w.Delete(ctx, "kind", "a", "b", "c"); err == nil || !strings.Contains(err.Error(), "refused by the test") {
		t.Fatalf("a delete the database refuses: missing %q, %v", missing, err)
	}
	holds("a refused delete", kept)
	allow()

	if missing, err := w.Delete(ctx, "kind", "a", "x", "b", "nosuch", "c"); err != nil || !slices.Equal(missing, []string{"nosuch", "x"}) {
		t.Fatalf("a delete with ids the cluster lacks: missing %q, %v; want nosuch and x", missing, err)
	}
	holds("a delete with ids the cluster lacks", kept)

	if missing, err := w.Delete(ctx, "kind", "c", "a", "b", "a"); err != nil || len(missing) != 0 {
		t.Fatalf("delete of c, a, b and a again: missing %q, %v", missing, err)
	}
	holds("a delete of a, b and c", kept[3:])
}

// refuseDelete makes the database at target fail a delete of the exception id
// until allow is called.
func refuseDelete(t *testing.T, target, id string) (allow func()) {
	t.Helper()
	create, drop := `CREATE TRIGGER refuse BEFORE DELETE ON exceptions WHEN OLD.id = '%s'
		BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`, `DROP TRIGGER refuse`
	if store.IsPostgres(target) {
		create, drop = `CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql
			AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;
			CREATE TRIGGER refuse BEFORE DELETE ON exceptions FOR EACH ROW WHEN (OLD.id = '%s') EXECUTE FUNCTION refuse()`,
			`DROP TRIGGER refuse ON exceptions`
	}
	execSQL(t, target, fmt.Sprintf(create, id))
	return func() { t.Helper(); execSQL(t, target, drop) }
}

// execSQL runs q in the database at target, past the store.
func execSQL(t *testing.T, target, q string) {
	t.Helper()
	driver := "sqlite"
	if store.IsPostgres(target) {
		driver = "postgres"
	}
	db, err := sql.Open(driver, target)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), q); err != nil {
		t.Fatal(err)
	}
}

// BenchmarkFlush reports the median time of one flush of 400 and of 5,000
// keys into a database that holds 20,000 rows, every key one it holds. Run
// it with -benchtime=30x.
func BenchmarkFlush(b *testing.B, newDB NewDB) {
	const stored = 20000
	keys := make([]rbac.Usage, stored)
	for i := range keys {
		keys[i] = rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "kind",
			Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: fmt.Sprintf("ns-%d", i%20), Name: fmt.Sprintf("sa-%d", i%50)},
			Verb:    []string{"get", "list", "watch", "update"}[i%4], Resource: fmt.Sprintf("res-%d", i), Namespace: fmt.Sprintf("ns-%d", i%20)},
			Count: 1, FirstSeen: t0, LastSeen: t0, Groups: []string{"system:serviceaccounts", "system:authenticated"}}
	}
	window := func(at time.Time) rbac.Window {
		return rbac.Window{Cluster: "kind", ClusterUID: "uid-a", Start: at, End: at, EventsSeen: 1, EventsCounted: 1, Sources: []string{"file:/a"}}
	}
	for _, n := range []int{400, 5000} {
		b.Run(fmt.Sprintf("keys=%d", n), func(b *testing.B) {
			ctx := context.Background()
			s := open(b, newDB(b))
			for chunk := range slices.Chunk(keys, 5000) {
				if err := s.Flush(ctx, chunk, window(t0), rbac.Cursor{Source: "file:/a"}); err != nil {
					b.Fatal(err)
				}
			}
			var took []time.Duration
			for i := 0; b.Loop(); i++ {
				at := t0.Add(time.Duration(i) * time.Second)
				delta := slices.Clone(keys[(i*n)%stored:][:n])
				for j := range delta {
					delta[j].FirstSeen, delta[j].LastSeen = at, at
				}
				start := time.Now()
				err := s.Flush(ctx, delta, window(at), rbac.Cursor{Source: "file:/a", Position: []byte(fmt.Sprint(i))})
				took = append(took, time.Since(start))
				if err != nil {
					b.Fatal(err)
				}
			}
			slices.Sort(took)
			b.ReportMetric(float64(took[len(took)/2].Microseconds())/1000, "p50-ms")
		})
	}
}
