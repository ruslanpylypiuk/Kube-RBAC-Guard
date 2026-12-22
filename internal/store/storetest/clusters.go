package storetest

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

func infosOf(t *testing.T, target string) []store.ClusterInfo {
	t.Helper()
	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	infos, err := r.ClusterInfos(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return infos
}

// flushUntil stores an hour of cluster's audit log that ends at end.
func flushUntil(t *testing.T, s store.Writer, cluster string, end time.Time) {
	t.Helper()
	u := usage("get", 1, end)
	u.Cluster = cluster
	w := rbac.Window{Cluster: cluster, ClusterUID: uid, Start: end.Add(-time.Hour), End: end, EventsSeen: 1, EventsCounted: 1, Sources: []string{"file:/a"}}
	if err := s.Flush(context.Background(), []rbac.Usage{u}, w, rbac.Cursor{Source: "file:/a"}); err != nil {
		t.Fatal(err)
	}
}

// ClusterInfosTellBothAges stores four clusters: one whose collector keeps
// the RBAC fresh beside a log that stands still, one whose log goes on after
// the last check of its RBAC, one with no snapshot, and one with a snapshot
// and no event. Each comes with the ages it has, in the order of the names'
// bytes.
func ClusterInfosTellBothAges(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	if got := infosOf(t, target); len(got) != 0 {
		t.Fatalf("an empty database: %+v", got)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	const age, lag = 10 * time.Minute, 24 * time.Hour
	flushUntil(t, s, "lags", now.Add(-age-lag))
	put(t, s, clusterSnapshot("lags", "get"), now.Add(-age))
	put(t, s, clusterSnapshot("goes-on", "get"), now.Add(-age))
	flushUntil(t, s, "goes-on", now)
	flushUntil(t, s, "Unpublished", now)
	put(t, s, clusterSnapshot("silent", "get"), now)

	infos := infosOf(t, target)
	want := []store.ClusterInfo{
		{Name: "Unpublished", UID: uid, Start: now.Add(-time.Hour), End: now, Sources: []string{"file:/a"}},
		{Name: "goes-on", UID: uid, Start: now.Add(-time.Hour), End: now, Sources: []string{"file:/a"}},
		{Name: "lags", UID: uid, Start: now.Add(-age - lag - time.Hour), End: now.Add(-age - lag), Sources: []string{"file:/a"}},
		{Name: "silent", UID: uid, Sources: []string{}},
	}
	if len(infos) != len(want) {
		t.Fatalf("%d clusters, want %d: %+v", len(infos), len(want), infos)
	}
	about := func(what string, got, want time.Duration) {
		t.Helper()
		if off := got - want; off < -10*time.Millisecond || off > time.Minute {
			t.Errorf("%s %v, want %v", what, got, want)
		}
	}
	for i, got := range infos {
		if snap, found := snapshotOf(t, target, got.Name); !got.RBACCheckedAt.Equal(snap.CheckedAt) || found == got.RBACCheckedAt.IsZero() {
			t.Errorf("%s: RBAC checked at %v, the snapshot at %v", got.Name, got.RBACCheckedAt, snap.CheckedAt)
		}
		switch got.Name {
		case "lags":
			about("RBAC age of lags", got.RBACAge, age)
			about("lag of lags", got.AuditLag, lag)
		case "goes-on":
			about("RBAC age of goes-on", got.RBACAge, age)
			if got.AuditLag != 0 {
				t.Errorf("a log that ends after the check lags %v", got.AuditLag)
			}
		case "silent":
			about("RBAC age of silent", got.RBACAge, 0)
			if got.AuditLag != 0 {
				t.Errorf("a cluster with no log lags %v", got.AuditLag)
			}
		default:
			if got.RBACAge != 0 || got.AuditLag != 0 {
				t.Errorf("a cluster with no snapshot: age %v, lag %v", got.RBACAge, got.AuditLag)
			}
		}
		got.RBACCheckedAt, got.RBACAge, got.AuditLag = time.Time{}, 0, 0
		if !reflect.DeepEqual(got, want[i]) {
			t.Errorf("cluster %d\n got %+v\nwant %+v", i, got, want[i])
		}
	}

	// dated ahead of the database's clock, as after it was set back
	put(t, s, clusterSnapshot("silent", "list"), now.Add(time.Hour))
	if got := infosOf(t, target)[3]; got.RBACAge > -59*time.Minute {
		t.Errorf("age of RBAC dated in an hour: %v, want about -1h", got.RBACAge)
	}
}
