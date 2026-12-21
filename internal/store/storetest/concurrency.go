package storetest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// ConcurrentFlushesLoseNothing is the contention probe of the plan: four
// writers of one cluster, each with a handle of its own, flush 150 times 50
// keys as fast as they can. "shared" draws every writer's keys from one 100,
// "own" gives each writer its own 100. No count, event, gap or cursor is
// lost, whatever order the flushes take. SQLite runs one writer at a time,
// and under -race a flush there takes a quarter of a second, so each writer
// flushes 20 times: a writer then never waits for the others longer than
// the collector's three tries.
func ConcurrentFlushesLoseNothing(t *testing.T, newDB NewDB) {
	const writers, keys, pool = 4, 50, 100
	for _, shared := range []bool{true, false} {
		t.Run(map[bool]string{true: "shared", false: "own"}[shared], func(t *testing.T) {
			target := newDB(t)
			flushes := 150
			if !store.IsPostgres(target) {
				flushes = 20
			}
			ctx := context.Background()
			key := func(w, i int) rbac.AccessKey {
				if shared {
					w = 0
				}
				return rbac.AccessKey{Cluster: "kind", Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: fmt.Sprintf("w%d", w)},
					Verb: "get", Resource: fmt.Sprintf("r%03d", i), Namespace: "demo"}
			}
			want := map[rbac.AccessKey]int64{}
			var mu sync.Mutex
			var wg sync.WaitGroup
			errs := make(chan error, writers)
			for w := range writers {
				s := open(t, target)
				wg.Go(func() {
					rng := rand.New(rand.NewPCG(uint64(w), 7))
					for i := range flushes {
						at := t0.Add(time.Duration(w*flushes+i) * 2 * time.Minute)
						var deltas []rbac.Usage
						for _, k := range rng.Perm(pool)[:keys] {
							deltas = append(deltas, rbac.Usage{AccessKey: key(w, k), Count: 1, FirstSeen: at, LastSeen: at})
						}
						win := rbac.Window{Cluster: "kind", ClusterUID: uid, Start: at, End: at.Add(time.Minute), EventsSeen: keys, EventsCounted: keys,
							Sources: []string{fmt.Sprintf("webhook-%d", w)}, Gaps: []rbac.Gap{{From: at, To: at.Add(time.Minute), Msg: "lost"}}}
						cursor := rbac.Cursor{Source: fmt.Sprintf("webhook-%d", w), Position: fmt.Appendf(nil, "%d", i+1)}
						// A temporary failure commits nothing, and the collector
						// flushes the same deltas again, up to three times.
						err := s.Flush(ctx, deltas, win, cursor)
						for try := 1; try < 3 && temporary(err); try++ {
							err = s.Flush(ctx, deltas, win, cursor)
						}
						if err != nil {
							errs <- fmt.Errorf("writer %d, flush %d: %w", w, i, err)
							return
						}
						mu.Lock()
						for _, d := range deltas {
							want[d.AccessKey]++
						}
						mu.Unlock()
					}
				})
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}

			us, win := read(t, target)
			got := map[rbac.AccessKey]int64{}
			for _, u := range us {
				got[u.AccessKey] = u.Count
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%d keys stored, %d sent; counts differ", len(got), len(want))
			}
			total := int64(writers * flushes * keys)
			if win.EventsSeen != total || win.EventsCounted != total || len(win.Gaps) != writers*flushes || len(win.Sources) != writers {
				t.Errorf("window: %d seen and %d counted of %d, %d gaps of %d, sources %v",
					win.EventsSeen, win.EventsCounted, total, len(win.Gaps), writers*flushes, win.Sources)
			}
			if last := t0.Add(time.Duration(writers*flushes-1)*2*time.Minute + time.Minute); !win.Start.Equal(t0) || !win.End.Equal(last) {
				t.Errorf("window %v to %v, want %v to %v", win.Start, win.End, t0, last)
			}
			cursors, err := open(t, target).Cursors(ctx, "kind")
			if err != nil {
				t.Fatal(err)
			}
			if len(cursors) != writers || slices.ContainsFunc(cursors, func(c rbac.Cursor) bool { return string(c.Position) != fmt.Sprint(flushes) }) {
				t.Errorf("cursors %+v, want %d at %d", cursors, writers, flushes)
			}
		})
	}
}

// FirstFlushesOfOneClusterRace starts eight writers of one cluster at once
// on a new database, five times. Every first flush lands.
func FirstFlushesOfOneClusterRace(t *testing.T, newDB NewDB) {
	const writers = 8
	for run := range 5 {
		target := newDB(t)
		stores := make([]store.Writer, writers)
		for i := range stores {
			stores[i] = open(t, target)
		}
		start := make(chan struct{})
		errs := make([]error, writers)
		var wg sync.WaitGroup
		for i, s := range stores {
			wg.Go(func() {
				<-start
				errs[i] = flushAs(t, s, uid, fmt.Sprint(i))
			})
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("run %d, writer %d: %v", run, i, err)
			}
		}
		us, w := read(t, target)
		if len(us) != 1 || us[0].Count != writers || w.EventsSeen != writers || w.ClusterUID != uid {
			t.Fatalf("run %d: rows %+v, window %+v", run, us, w)
		}
	}
}
