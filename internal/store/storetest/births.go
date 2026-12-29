package storetest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// manyBirths are of n ServiceAccounts, in the order Births returns them, each
// a nanosecond later than the one before.
func manyBirths(n int, at time.Time) []rbac.Birth {
	out := make([]rbac.Birth, n)
	for i := range out {
		out[i] = rbac.Birth{Namespace: fmt.Sprintf("ns-%02d", i*20/n), Name: fmt.Sprintf("sa-%05d", i), At: at.Add(time.Duration(i))}
	}
	return out
}

func recordBirths(t *testing.T, w store.Writer, births ...rbac.Birth) {
	t.Helper()
	if err := w.RecordBirths(context.Background(), "kind", uid, births); err != nil {
		t.Fatal(err)
	}
}

func birthsOf(t *testing.T, target, cluster string) []rbac.Birth {
	t.Helper()
	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	births, err := r.Births(context.Background(), cluster)
	if err != nil {
		t.Fatal(err)
	}
	return births
}

// BirthsRoundTrip stores more births than one statement writes and reads them
// back by namespace and name. A later time replaces an earlier one, and an
// earlier one, or the same again, changes nothing.
func BirthsRoundTrip(t *testing.T, newDB NewDB) {
	target := newDB(t)
	w := open(t, target)
	if got := birthsOf(t, target, "kind"); got != nil {
		t.Fatalf("births of a new database: %v", got)
	}
	want := manyBirths(2500, t0)
	shuffled := slices.Clone(want)
	rand.New(rand.NewPCG(7, 8)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	recordBirths(t, w, shuffled...)
	if got := birthsOf(t, target, "kind"); !reflect.DeepEqual(got, want) {
		t.Fatalf("%d births read back differ from the %d stored", len(got), len(want))
	}

	again, earlier := want[0], want[1]
	again.At, earlier.At = again.At.Add(time.Nanosecond), earlier.At.Add(-time.Hour)
	recordBirths(t, w, again, earlier, want[2])
	recordBirths(t, w)
	want[0] = again
	if got := birthsOf(t, target, "kind"); !reflect.DeepEqual(got, want) {
		t.Fatalf("after a later, an earlier and an equal birth: %v", got[:3])
	}
	if got := birthsOf(t, target, "other"); got != nil {
		t.Errorf("births of another cluster: %v", got)
	}
}

// BirthsKeepTheLatest has four collectors, each with a handle of its own,
// store births of the same 300 ServiceAccounts at random times, in random
// order, while they flush. The latest of each is left.
func BirthsKeepTheLatest(t *testing.T, newDB NewDB) {
	const writers, rounds, accounts = 4, 15, 300
	target := newDB(t)
	want := manyBirths(accounts, t0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for n := range writers {
		w := open(t, target)
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(n), 78))
			for range rounds {
				births := make([]rbac.Birth, 0, accounts)
				for _, i := range rng.Perm(accounts)[:accounts/2] {
					b := rbac.Birth{Namespace: want[i].Namespace, Name: want[i].Name, At: t0.Add(time.Duration(rng.IntN(1e9)))}
					births = append(births, b)
					mu.Lock()
					if b.At.After(want[i].At) {
						want[i].At = b.At
					}
					mu.Unlock()
				}
				write := func() error {
					if err := w.RecordBirths(context.Background(), "kind", uid, births); err != nil {
						return err
					}
					return flushAs(t, w, uid, "1")
				}
				err := write()
				for try := 1; try < 3 && temporary(err); try++ {
					err = write()
				}
				if err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	recordBirths(t, open(t, target), manyBirths(accounts, t0)...) // those that no round drew
	if got := birthsOf(t, target, "kind"); !reflect.DeepEqual(got, want) {
		t.Fatalf("births\n got %v\nwant %v", got, want)
	}
}

// UsageAfterHasTheBirths reads the births beside the usage whether the RBAC is
// of the cluster or of a file, and with a history or none.
func UsageAfterHasTheBirths(t *testing.T, newDB NewDB) {
	target := newDB(t)
	w := open(t, target)
	want := manyBirths(3, t0)
	recordBirths(t, w, want...)
	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	read := func(what string, fromFile bool, from rbac.DatedBy) {
		t.Helper()
		d, err := store.UsageAfter(context.Background(), r, "kind", func(context.Context) (store.CurrentRBAC, error) {
			return store.CurrentRBAC{Snapshot: granting(ownTime, "get").RBAC, FromFile: fromFile}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if d.Dates == nil || !reflect.DeepEqual(d.Dates.Births, want) || d.Dates.From.By != from {
			t.Errorf("%s: dates %+v, want them from %q with 3 births", what, d.Dates, from)
		}
	}
	if err := w.Flush(context.Background(), []rbac.Usage{usage("get", 1, t0)}, rbac.Window{Cluster: "kind", ClusterUID: uid, Start: t0, End: t0.Add(time.Hour), EventsSeen: 1, EventsCounted: 1},
		rbac.Cursor{Source: "file:/a"}); err != nil {
		t.Fatal(err)
	}
	read("no history", false, rbac.ByNone)
	folds(t, w, unpublished(granting(ownTime, "get"), time.Now()), store.ReadFolded)
	read("a history", false, rbac.ByRead)
	read("a file", true, rbac.ByNone)
}

// BirthsOfAnotherClusterAreRefused claims a database with births, as a flush
// does, and has another cluster under the same name store none there.
func BirthsOfAnotherClusterAreRefused(t *testing.T, newDB NewDB) {
	target := newDB(t)
	w := open(t, target)
	want := manyBirths(1, t0)
	recordBirths(t, w, want...)
	if _, window := read(t, target); window.ClusterUID != uid || window.EventsSeen != 0 {
		t.Fatalf("window after the first birth: %+v, want it empty and claimed by %s", window, uid)
	}
	later := manyBirths(2, t0.Add(time.Hour))
	if err := w.RecordBirths(context.Background(), "kind", "uid-b", later); err == nil || !strings.Contains(err.Error(), "uid-b") || temporary(err) || store.NeedsGrant(err) {
		t.Errorf("births of another cluster: %v, want a refusal for good that names it", err)
	}
	if got := birthsOf(t, target, "kind"); !reflect.DeepEqual(got, want) {
		t.Errorf("after the refusal %v, want %v", got, want)
	}
}

// DatabaseWithoutBirths has none in a database that 0.3.0 wrote, which has no
// table for them, and copies it without them. The next collector makes the
// table.
func DatabaseWithoutBirths(t *testing.T, newDB NewDB) {
	target, copied := newDB(t), newDB(t)
	if err := flushAs(t, open(t, target), uid, "1"); err != nil {
		t.Fatal(err)
	}
	execSQL(t, target, `DROP TABLE births`)
	if got := birthsOf(t, target, "kind"); got != nil {
		t.Errorf("births %v of a database without the table", got)
	}
	x, err := store.ExportCluster(context.Background(), target, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ImportCluster(context.Background(), copied, x); err != nil || x.Births != nil {
		t.Errorf("a copy with births %v: %v", x.Births, err)
	}
	want := manyBirths(1, t0)
	recordBirths(t, open(t, target), want...)
	if got := birthsOf(t, target, "kind"); !reflect.DeepEqual(got, want) {
		t.Errorf("births %v after an upgrade, want %v", got, want)
	}
}

// BenchmarkBirths measures what births add to a flush, by their number, and
// what a reader pays for those of a cluster with 15,400 ServiceAccounts.
func BenchmarkBirths(b *testing.B, newDB NewDB) {
	const stored = 15400
	ctx := context.Background()
	target := newDB(b)
	w := open(b, target)
	all := manyBirths(stored, t0)
	if err := w.RecordBirths(ctx, "kind", uid, all); err != nil {
		b.Fatal(err)
	}
	r, err := store.OpenReadOnly(target)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { r.Close() })
	p50 := func(b *testing.B, f func(i int) error) {
		var took []time.Duration
		for i := 0; b.Loop(); i++ {
			start := time.Now()
			err := f(i)
			took = append(took, time.Since(start))
			if err != nil {
				b.Fatal(err)
			}
		}
		slices.Sort(took)
		b.ReportMetric(float64(took[len(took)/2].Microseconds())/1000, "p50-ms")
	}
	for _, n := range []int{1, 1000} {
		b.Run(fmt.Sprintf("record=%d", n), func(b *testing.B) {
			p50(b, func(i int) error {
				births := slices.Clone(all[i*n%(stored-n):][:n])
				for j := range births {
					births[j].At = t0.Add(time.Duration(i+1) * time.Hour)
				}
				return w.RecordBirths(ctx, "kind", uid, births)
			})
		})
	}
	b.Run(fmt.Sprintf("read=%d", stored), func(b *testing.B) {
		p50(b, func(int) error {
			births, err := r.Births(ctx, "kind")
			if len(births) != stored && err == nil {
				err = fmt.Errorf("%d births, want %d", len(births), stored)
			}
			return err
		})
	})
}
