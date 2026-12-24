package collect

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// reads counts the results a collector reports. Its map is read once the
// collector has stopped, and n at any time.
type reads struct {
	nopObserver
	results map[string]int
	n       atomic.Int64
}

func (r *reads) RBACRead(result string) {
	r.results[result]++
	r.n.Add(1)
}

func kept(t *testing.T, st *dbStore) rbac.History {
	t.Helper()
	r, err := store.OpenReadOnly(st.path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, _, _, err := r.History(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// A collector that does not publish folds its read at start and at every
// refresh, and stores no snapshot. A list that failed is a failed read.
func TestCollectorKeepsTheHistory(t *testing.T) {
	cs := fake.NewClientset(clusterAdmin("uid-a"))
	st := openStore(t, t.TempDir())
	var logged []string
	cfg := publishing(cs, &logged)
	cfg.Workloads = nil
	run := func(cfg Config, src Source) map[string]int {
		t.Helper()
		time.Sleep(2 * time.Millisecond) // past the last run's reads, by SQLite's clock of milliseconds
		seen := &reads{results: map[string]int{}}
		cfg.Observer = seen
		if src == nil {
			src = until(func() bool { return seen.n.Load() >= 3 })
		}
		if err := New(cfg, st).Run(context.Background(), src); err != nil {
			t.Fatal(err)
		}
		return seen.results
	}
	starts := func(what, want string) {
		t.Helper()
		if got := run(cfg, replay{}); !maps.Equal(got, map[string]int{want: 1}) {
			t.Errorf("%s: %v, want one %s", what, got, want)
		}
	}
	starts("the first read", "folded")
	first := kept(t, st)
	if len(first.Objects) != 1 || first.Gap != rbac.GapFor(5*time.Minute) {
		t.Fatalf("history %+v, want cluster-admin alone and the gap of the default refresh", first)
	}
	starts("an unchanged cluster", "unchanged")
	if err := cs.Tracker().Add(&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "added"}}); err != nil {
		t.Fatal(err)
	}
	starts("a role added", "folded")
	h := kept(t, st)
	if len(h.Objects) != 2 || h.From != first.From || h.Unbroken != first.From {
		t.Errorf("after a role was added %+v, was %+v", h, first)
	}

	often := cfg
	often.SnapshotRefresh = 10 * time.Millisecond
	if got := run(often, nil); got["folded"]+got["unchanged"] < 3 || len(got) > 2 {
		t.Errorf("a start and refreshes: %v, want 3 reads or more", got)
	}

	cfg.Snapshot = func(context.Context) (rbac.Snapshot, error) {
		return rbac.Snapshot{}, errors.New("the API server is down")
	}
	starts("a list that failed", "failed")
	if s, found := stored(t, st); found {
		t.Errorf("a collector that does not publish stored %+v", s)
	}
	if slices.ContainsFunc(logged, func(l string) bool { return strings.Contains(l, "history") }) {
		t.Errorf("logged %q", logged)
	}
}

// failing is a store whose Observe gives the next of errs, then succeeds.
type failing struct {
	store.Writer
	errs []error
}

func (f *failing) Observe(context.Context, store.RBACRead) store.Observed {
	if len(f.errs) == 0 {
		return store.Observed{Result: store.ReadUnchanged}
	}
	err := f.errs[0]
	f.errs = f.errs[1:]
	if err == nil {
		return store.Observed{Result: store.ReadFolded}
	}
	return store.Observed{Result: store.ReadFailed, History: err}
}

// Why the history is not kept is logged once, however many reads it lasts,
// and again when it changes or comes back. A list that failed is counted.
func TestHistoryThatIsNotKeptIsLoggedOnce(t *testing.T) {
	grant, full := errors.New("permission denied"), errors.New("disk full")
	st := &failing{Writer: openStore(t, t.TempDir()), errs: []error{grant, grant, grant, full, full, nil, nil, full}}
	var logged []string
	seen := &reads{results: map[string]int{}}
	n := 0
	cfg := Config{Cluster: "prod", SourceID: "test", FlushInterval: time.Hour, SnapshotRefresh: time.Millisecond, Observer: seen,
		Logf: func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) },
		Snapshot: func(context.Context) (rbac.Snapshot, error) {
			if n++; n == 2 {
				return rbac.Snapshot{}, errors.New("the API server is down")
			}
			return rbac.Snapshot{}, nil
		}}
	if err := New(cfg, st).Run(context.Background(), until(func() bool { return seen.n.Load() > 10 })); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`the history of cluster "prod" is not kept: permission denied`,
		`the history of cluster "prod" is not kept: disk full`,
		`the history of cluster "prod" is kept from this read on`,
		`the history of cluster "prod" is not kept: disk full`,
		`the history of cluster "prod" is kept from this read on`,
	}
	if got := slices.DeleteFunc(logged, func(l string) bool { return !strings.Contains(l, "history") }); !slices.Equal(got, want) {
		t.Errorf("logged %q, want %q", got, want)
	}
	if seen.results["failed"] != 7 || seen.results["folded"] != 2 || seen.results["unchanged"] == 0 {
		t.Errorf("results %v, want 7 failed, the list among them, and 2 folded", seen.results)
	}
}

// With an hour or more between two reads none is watched, and the collector
// says so at its start.
func TestCollectorWarnsOfReadsTooFarApart(t *testing.T) {
	for refresh, warns := range map[time.Duration]bool{5 * time.Minute: false, 59 * time.Minute: false, time.Hour: true, 2 * time.Hour: true} {
		var logged []string
		cfg := publishing(fake.NewClientset(clusterAdmin("uid-a")), &logged)
		cfg.SnapshotRefresh, cfg.Identity = refresh, kube.Identity
		if err := New(cfg, openStore(t, t.TempDir())).Run(context.Background(), replay{}); err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(logged, func(l string) bool {
			return strings.HasPrefix(l, "the RBAC is read every "+refresh.String())
		}); got != warns {
			t.Errorf("--snapshot-refresh %v: logged %q, want a warning: %v", refresh, logged, warns)
		}
	}
}
