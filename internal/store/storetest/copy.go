package storetest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// SQLite is a NewDB for a new SQLite file in the test's directory.
func SQLite(tb testing.TB) string { return filepath.Join(tb.TempDir(), "kbg.db") }

// copyCluster runs the two halves of a copy.
func copyCluster(from, to, cluster string) error {
	ctx := context.Background()
	x, err := store.ExportCluster(ctx, from, cluster)
	if err != nil {
		return err
	}
	return store.ImportCluster(ctx, to, x)
}

// clusterState is everything a store gives back of one cluster.
type clusterState struct {
	Usage      []rbac.Usage
	Window     rbac.Window
	Stored     rbac.Window
	Cursors    []rbac.Cursor
	Exceptions []rbac.Exception
	Clusters   []string
}

func stateOfCluster(t *testing.T, target, cluster string) clusterState {
	t.Helper()
	ctx := context.Background()
	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	w := open(t, target)
	var s clusterState
	if s.Usage, s.Window, err = r.Usage(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	if s.Stored, err = w.Window(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	if s.Cursors, err = w.Cursors(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	if s.Exceptions, err = r.Exceptions(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	if s.Clusters, err = r.Clusters(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

func putExceptions(t *testing.T, target string, es ...rbac.Exception) {
	t.Helper()
	open(t, target)
	x, err := store.OpenExceptionWriter(target)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	for _, e := range es {
		if err := x.Put(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
}

// CopyKeepsEverything fills a database with two clusters from random
// flushes, 2,500 more rows, cursor moves and exceptions, copies one cluster to another
// database, and reads back the same usage, window, cursors and exceptions
// from both, in the same order. The other cluster stays behind.
func CopyKeepsEverything(t *testing.T, from, to NewDB) {
	ctx := context.Background()
	src, dst := from(t), to(t)
	s := open(t, src)
	rng := rand.New(rand.NewPCG(6, 12))
	pick := func(list []string) string { return list[rng.IntN(len(list))] }
	var es []rbac.Exception
	for seq, cluster := range []string{"prod", "other"} {
		for range 30 {
			deltas, w, c := randomFlush(rng, pick, cluster, seq)
			if err := s.Flush(ctx, deltas, w, c); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 5 {
			es = append(es, randomException(rng, pick, cluster, fmt.Sprintf("%s-%d", cluster, i)))
		}
	}
	// More rows than one statement of an import writes.
	many := make([]rbac.Usage, 2500)
	for i := range many {
		many[i] = usage("get", 1, t0)
		many[i].Cluster, many[i].Resource = "prod", fmt.Sprintf("r%04d", i)
	}
	if err := s.Flush(ctx, many, rbac.Window{Cluster: "prod", ClusterUID: "uid-0", EventsSeen: 2500}, rbac.Cursor{Source: "webhook"}); err != nil {
		t.Fatal(err)
	}
	cursors, err := s.Cursors(ctx, "prod")
	if err != nil || len(cursors) < 2 {
		t.Fatalf("cursors %+v, %v; want two at least", cursors, err)
	}
	if err := s.MoveCursor(ctx, "prod", cursors[0].Source, "moved"); err != nil {
		t.Fatal(err)
	}
	putExceptions(t, src, es...)

	if err := copyCluster(src, dst, "prod"); err != nil {
		t.Fatal(err)
	}
	want, got := stateOfCluster(t, src, "prod"), stateOfCluster(t, dst, "prod")
	if len(want.Usage) < 2550 || len(want.Cursors) < 2 || len(want.Exceptions) == 0 || want.Window.ClusterUID == "" {
		t.Fatalf("too little to copy: %d rows, %d cursors, %d exceptions, identity %q",
			len(want.Usage), len(want.Cursors), len(want.Exceptions), want.Window.ClusterUID)
	}
	want.Clusters = []string{"prod"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("copy of %s in %s:\n %+v\nthe source:\n %+v", "prod", dst, got, want)
	}
	if other := stateOfCluster(t, dst, "other"); len(other.Usage) != 0 || len(other.Cursors) != 0 || len(other.Exceptions) != 0 {
		t.Fatalf("the other cluster was copied too: %+v", other)
	}
}

// CopyRefusesATargetThatHoldsTheCluster copies into a database that holds
// the cluster's window, into one that holds only an exception of it, and a
// second time into one it copied to. Each is refused and leaves the target
// as it was.
func CopyRefusesATargetThatHoldsTheCluster(t *testing.T, from, to NewDB) {
	src := from(t)
	if err := flushAs(t, open(t, src), uid, "1"); err != nil {
		t.Fatal(err)
	}
	putExceptions(t, src, exception("x", rbac.BindingScope(), time.Time{}))

	flushed := to(t)
	if err := flushAs(t, open(t, flushed), uid, "7"); err != nil {
		t.Fatal(err)
	}
	excepted := to(t)
	putExceptions(t, excepted, exception("y", rbac.BindingScope(), time.Time{}))
	copied := to(t)
	if err := copyCluster(src, copied, "kind"); err != nil {
		t.Fatal(err)
	}

	for name, dst := range map[string]string{"a window": flushed, "an exception": excepted, "a copy": copied} {
		before := stateOfCluster(t, dst, "kind")
		err := copyCluster(src, dst, "kind")
		if err == nil {
			t.Fatalf("a copy into a database that holds %s of the cluster succeeded", name)
		}
		for _, want := range []string{dst, `cluster "kind"`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("refusal %q does not name %s", err, want)
			}
		}
		if after := stateOfCluster(t, dst, "kind"); !reflect.DeepEqual(after, before) {
			t.Fatalf("the refused copy into a database with %s changed it\n got %+v\nwant %+v", name, after, before)
		}
	}
	if got := stateOfCluster(t, copied, "kind"); got.Usage[0].Count != 1 || got.Window.EventsSeen != 1 {
		t.Fatalf("after a second copy: count %d, %d events seen; want 1 and 1", got.Usage[0].Count, got.Window.EventsSeen)
	}
}

// CopyThatFailsWritesNothing copies into a database where an exception of
// another cluster has the ID of one being copied. Its insert, the last
// write, fails, and the target holds nothing of the cluster.
func CopyThatFailsWritesNothing(t *testing.T, from, to NewDB) {
	src, dst := from(t), to(t)
	if err := flushAs(t, open(t, src), uid, "1"); err != nil {
		t.Fatal(err)
	}
	putExceptions(t, src, exception("x", rbac.BindingScope(), time.Time{}))
	taken := exception("x", rbac.BindingScope(), time.Time{})
	taken.Cluster = "prod"
	putExceptions(t, dst, taken)

	if err := copyCluster(src, dst, "kind"); err == nil || !strings.Contains(err.Error(), "exception x") {
		t.Fatalf("copy with a taken exception ID: %v, want the insert of exception x to fail", err)
	}
	want := clusterState{Stored: rbac.Window{Cluster: "kind"}, Window: rbac.Window{Cluster: "kind"}}
	if got := stateOfCluster(t, dst, "kind"); !reflect.DeepEqual(got, want) {
		t.Fatalf("a failed copy left\n %+v", got)
	}
	if got := stateOfCluster(t, dst, "prod").Exceptions; !reflect.DeepEqual(got, []rbac.Exception{taken}) {
		t.Fatalf("the other cluster's exceptions: %+v", got)
	}
}

// ExportReadsOneMoment exports 200 times while a writer flushes in a loop.
// Each flush adds one request and one counted event, and saves the cursor at
// the number of flushes so far, so in every export the cursor, the counts and
// the window agree.
func ExportReadsOneMoment(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	target := newDB(t)
	w := open(t, target)
	flush := func(i int) error {
		return w.Flush(ctx, []rbac.Usage{usage([]string{"get", "list", "watch"}[i%3], 1, t0.Add(time.Duration(i)*time.Second))},
			rbac.Window{Cluster: "kind", ClusterUID: uid, EventsSeen: 1, EventsCounted: 1}, rbac.Cursor{Source: "a", Position: []byte(strconv.Itoa(i + 1))})
	}
	if err := flush(0); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for i := 1; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := flush(i); err != nil {
				done <- err
				return
			}
		}
	}()
	const exports = 200
	var torn []string
	var first, last int64
	for n := range exports {
		x, err := store.ExportCluster(ctx, target, "kind")
		if err != nil {
			close(stop)
			t.Fatal(err)
		}
		var requests int64
		for _, u := range x.Usage {
			requests += u.Count
		}
		cursor := int64(-1)
		if len(x.Cursors) == 1 {
			cursor, _ = strconv.ParseInt(string(x.Cursors[0].Position), 10, 64)
		}
		if cursor != requests || x.Window.EventsCounted != requests {
			torn = append(torn, fmt.Sprintf("export %d: cursor %d, %d requests, window counted %d", n, cursor, requests, x.Window.EventsCounted))
		}
		if n == 0 {
			first = requests
		}
		last = requests
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(torn) > 0 {
		t.Fatalf("%d of %d exports tore across flushes, the first: %s", len(torn), exports, torn[0])
	}
	if last == first {
		t.Fatalf("no flush landed during the %d exports", exports)
	}
	t.Logf("%d consistent exports while the count went from %d to %d", exports, first, last)
}

// CopyMakesKeysText copies rows a SQLite database written before keys were
// text may hold. A key with \xff, a NUL or Latin-1 arrives escaped, and a row
// whose escaped key another row has is merged into it.
func CopyMakesKeysText(t *testing.T, to NewDB) {
	ctx := context.Background()
	src, dst := SQLite(t), to(t)
	api := func(url string, count int64, at time.Time, groups ...string) rbac.Usage {
		u := usage("get", count, at, groups...)
		u.Namespace, u.Resource, u.NonResourceURL = "", "", url
		return u
	}
	pod := func(resource, name string) rbac.Usage {
		u := usage("get", 1, t0)
		u.Resource, u.Name = resource, name
		return u
	}
	rows := []rbac.Usage{api("/api/\xff", 2, t0, "a"), api("/api/%FF", 3, t0.Add(time.Hour), "b"), pod("caf\xe9", "a\x00b")}
	if err := open(t, src).Flush(ctx, rows, rbac.Window{Cluster: "kind", ClusterUID: uid, EventsSeen: 6, EventsCounted: 6},
		rbac.Cursor{Source: "webhook"}); err != nil {
		t.Fatal(err)
	}
	if got := stateOfCluster(t, src, "kind").Usage; len(got) != 3 {
		t.Fatalf("the source holds %d rows, want 3: %+v", len(got), got)
	}
	if err := copyCluster(src, dst, "kind"); err != nil {
		t.Fatal(err)
	}
	merged := api("/api/%FF", 5, t0, "a", "b")
	merged.LastSeen = t0.Add(time.Hour)
	want := []rbac.Usage{merged, pod("caf%E9", "a%00b")}
	if got := stateOfCluster(t, dst, "kind").Usage; !reflect.DeepEqual(got, want) {
		t.Fatalf("copied rows\n got %+v\nwant %+v", got, want)
	}
}
