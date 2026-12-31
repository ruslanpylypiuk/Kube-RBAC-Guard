package collect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// stored reads cluster "kind"'s snapshot as report does.
func stored(t *testing.T, st *dbStore) (store.StoredSnapshot, bool) {
	t.Helper()
	r, err := store.OpenReadOnly(st.path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s, found, err := r.Snapshot(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	return s, found
}

// publishing is a collector's configuration that reads cs and publishes.
func publishing(cs *fake.Clientset, logged *[]string) Config {
	return Config{Cluster: "kind", SourceID: "test", FlushInterval: time.Hour, Identity: kube.Identity,
		Logf:      func(format string, args ...any) { *logged = append(*logged, fmt.Sprintf(format, args...)) },
		Snapshot:  func(ctx context.Context) (rbac.Snapshot, error) { return kube.LoadSnapshot(ctx, cs) },
		Workloads: func(ctx context.Context) (rbac.Workloads, error) { return kube.ListWorkloads(ctx, cs) }}
}

// until is a source that has no events and ends when done says so.
type until func() bool

func (done until) Run(_ context.Context, _ rbac.Cursor, _ func(*auditv1.Event, rbac.Cursor) error) error {
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			return errors.New("the collector did not do it within 10s")
		}
	}
	return nil
}

// A publishing collector stores the RBAC and the workloads at its start, and
// at every refresh what the cluster has by then.
func TestCollectorPublishesAtStartAndAtEachRefresh(t *testing.T) {
	cs := fake.NewClientset(clusterAdmin("uid-a"), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "target"},
		Spec: corev1.PodSpec{ServiceAccountName: "excess"}})
	st := openStore(t, t.TempDir())
	var logged []string
	cfg := publishing(cs, &logged)
	if err := New(cfg, st).Run(context.Background(), replay{}); err != nil {
		t.Fatal(err)
	}
	first, found := stored(t, st)
	if !found || len(first.RBAC.ClusterRoles) != 1 || !first.Workloads.Read || len(first.Workloads.Items) != 1 || first.Workloads.Items[0].ServiceAccount != "excess" {
		t.Fatalf("stored at start: %v %+v", found, first)
	}
	if _, w := result(t, st); w.ClusterUID != "uid-a" {
		t.Errorf("the window belongs to %q, want uid-a", w.ClusterUID)
	}

	cfg.SnapshotRefresh = 10 * time.Millisecond
	err := New(cfg, st).Run(context.Background(), until(func() bool {
		s, _ := stored(t, st)
		return s.CheckedAt.After(first.CheckedAt.Add(20 * time.Millisecond))
	}))
	if err != nil {
		t.Fatalf("refreshing an unchanged cluster: %v", err)
	}
	if s, _ := stored(t, st); !s.TakenAt.Equal(first.TakenAt) {
		t.Errorf("unchanged RBAC taken at %v, was %v", s.TakenAt, first.TakenAt)
	}
	add := sync.OnceFunc(func() {
		if err := cs.Tracker().Add(&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "added"}}); err != nil {
			t.Error(err)
		}
	})
	err = New(cfg, st).Run(context.Background(), until(func() bool {
		add()
		s, _ := stored(t, st)
		return len(s.RBAC.ClusterRoles) == 2
	}))
	if err != nil {
		t.Fatalf("a role added while collecting: %v", err)
	}
	if slices.ContainsFunc(logged, func(l string) bool { return strings.Contains(l, "not stored") }) {
		t.Errorf("logged %q", logged)
	}
}

// Workloads that cannot be listed leave the RBAC, which the verdicts need.
func TestCollectorPublishesRBACWithoutWorkloads(t *testing.T) {
	st := openStore(t, t.TempDir())
	var logged []string
	cfg := publishing(fake.NewClientset(clusterAdmin("uid-a")), &logged)
	cfg.Workloads = func(context.Context) (rbac.Workloads, error) { return rbac.Workloads{}, errors.New("forbidden") }
	if err := New(cfg, st).Run(context.Background(), replay{}); err != nil {
		t.Fatal(err)
	}
	if s, found := stored(t, st); !found || len(s.RBAC.ClusterRoles) != 1 || s.Workloads.Read {
		t.Errorf("stored %v %+v, want the RBAC and no workloads read", found, s)
	}
	if !slices.Contains(logged, "workloads unavailable, storing the RBAC snapshot without them: forbidden") {
		t.Errorf("logged %q", logged)
	}
}

// A login of an older chart may not list some kinds. The collector stores
// which, and logs them once, not at every read.
func TestCollectorSaysWhichWorkloadsItMayNotList(t *testing.T) {
	st := openStore(t, t.TempDir())
	var logged []string
	cfg := publishing(fake.NewClientset(clusterAdmin("uid-a")), &logged)
	reads := 0
	cfg.Workloads = func(context.Context) (rbac.Workloads, error) {
		reads++
		return rbac.Workloads{Read: true, Unlisted: []string{"cronjobs", "deployments"}}, nil
	}
	cfg.SnapshotRefresh = 5 * time.Millisecond
	first := time.Time{}
	if err := New(cfg, st).Run(context.Background(), until(func() bool {
		s, _ := stored(t, st)
		if first.IsZero() {
			first = s.CheckedAt
		}
		return s.CheckedAt.After(first)
	})); err != nil {
		t.Fatal(err)
	}
	if s, _ := stored(t, st); !s.Workloads.Read || !slices.Equal(s.Workloads.Unlisted, []string{"cronjobs", "deployments"}) {
		t.Errorf("stored %+v", s.Workloads)
	}
	said := 0
	for _, l := range logged {
		if strings.HasPrefix(l, "this login may not list cronjobs, deployments, so") {
			said++
		}
	}
	if said != 1 || reads < 2 {
		t.Errorf("%d reads logged it %d times: %q", reads, said, logged)
	}
}

// A collector that cannot read RBAC any more, or may not write under this
// name, leaves the stored snapshot to grow old, and says so.
func TestCollectorLeavesTheSnapshotItCannotReplace(t *testing.T) {
	st := openStore(t, t.TempDir())
	var logged []string
	if err := New(publishing(fake.NewClientset(clusterAdmin("uid-a")), &logged), st).Run(context.Background(), replay{}); err != nil {
		t.Fatal(err)
	}
	want, _ := stored(t, st)

	unread := publishing(nil, &logged)
	unread.Snapshot = func(context.Context) (rbac.Snapshot, error) { return rbac.Snapshot{}, errors.New("forbidden") }
	for why, cfg := range map[string]Config{
		"RBAC snapshot unavailable":            unread,
		`"kind" in ` + st.path + ` belongs to`: publishing(fake.NewClientset(clusterAdmin("uid-b")), &logged),
		"carries no cluster identity":          publishing(fake.NewClientset(), &logged),
	} {
		logged = nil
		_ = New(cfg, st).Run(context.Background(), replay{})
		if !slices.ContainsFunc(logged, func(l string) bool { return strings.Contains(l, why) }) {
			t.Errorf("logged %q, want %q", logged, why)
		}
		if got, _ := stored(t, st); !got.CheckedAt.Equal(want.CheckedAt) || got.RBAC.ClusterRoles[0].UID != "uid-a" {
			t.Errorf("%s: checked at %v, was %v; RBAC of %s", why, got.CheckedAt, want.CheckedAt, got.RBAC.ClusterRoles[0].UID)
		}
	}
}
