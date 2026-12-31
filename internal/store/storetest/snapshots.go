package storetest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// clusterSnapshot is a snapshot of cluster with every field the analysis and
// the map read, and one Role that grants verb on secrets.
func clusterSnapshot(cluster, verb string) store.Snapshot {
	meta := func(ns, name string) metav1.ObjectMeta {
		dated := rbactest.Entry(time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC).Local(), "rules")
		return metav1.ObjectMeta{ManagedFields: []metav1.ManagedFieldsEntry{dated, rbactest.Entry(time.Time{}, "subjects")},
			Namespace: ns, Name: name, UID: types.UID("uid-of-" + name), ResourceVersion: "41",
			CreationTimestamp: metav1.NewTime(time.Date(2026, 12, 1, 8, 30, 15, 0, time.UTC).Local()),
			Labels:            map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults", "équipe": "ops"},
			Annotations:       map[string]string{"rbac.authorization.kubernetes.io/autoupdate": "true", "note": "a\x00b <&> \"q\""}}
	}
	return store.Snapshot{
		Cluster: cluster,
		RBAC: rbac.Snapshot{
			Roles: []rbacv1.Role{{ObjectMeta: meta("demo", "excess"), Rules: []rbacv1.PolicyRule{
				{Verbs: []string{verb}, APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"tls"}}}},
				{ObjectMeta: meta("demo", "empty")}},
			ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: meta("", "cluster-admin"),
				Rules: []rbacv1.PolicyRule{{Verbs: []string{"*"}, NonResourceURLs: []string{"/api/*"}}},
				AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{
					{MatchLabels: map[string]string{"aggregate": "true"}}}}}},
			RoleBindings: []rbacv1.RoleBinding{{ObjectMeta: meta("demo", "excess"), RoleRef: rbacv1.RoleRef{Kind: rbac.KindRole, Name: "excess"},
				Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "demo", Name: "excess"}}}},
			ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "admins"),
				RoleRef: rbacv1.RoleRef{Kind: rbac.KindClusterRole, Name: "cluster-admin"}, Subjects: []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "ops"}}}},
		},
		Workloads: rbac.Workloads{Read: true, Unlisted: []string{"daemonsets"}, Items: []rbac.Workload{
			{Namespace: "demo", Kind: "Deployment", Name: "excess", ServiceAccount: "excess", Pods: []string{"excess-1", "excess-2"},
				Started: time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC), Replicas: new(int32(2))},
			{Namespace: "demo", Kind: "Deployment", Name: "off", ServiceAccount: "off", Pods: []string{}, Replicas: new(int32(0))},
			{Namespace: "demo", Kind: "CronJob", Name: "report", ServiceAccount: "report", Pods: []string{}, Suspended: true, Schedule: "0 3 1 * *",
				Created: time.Date(2026, 6, 2, 8, 0, 0, 0, time.UTC), LastRun: time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)},
			{Namespace: "demo", Kind: "Pod", Name: "target", Pods: []string{"target"}}}},
	}
}

// published is a read of a collector with the default refresh that publishes
// its snapshot.
func published(snap store.Snapshot, clusterUID string, readAt time.Time) store.RBACRead {
	return store.RBACRead{Snapshot: snap, ClusterUID: clusterUID, Began: readAt, Gap: rbac.GapFor(5 * time.Minute), Publish: true}
}

// observe gives s a read, and fails the test if either part of it does.
// clockStep is longer than a step of SQLite's clock, which counts
// milliseconds. Two folds within one step share a date.
const clockStep = 2 * time.Millisecond

// observe stores r. The next read it stores gets a later time.
func observe(t *testing.T, s store.Writer, r store.RBACRead) store.ReadResult {
	t.Helper()
	o := s.Observe(context.Background(), r)
	time.Sleep(clockStep)
	if err := errors.Join(o.History, o.Snapshot); err != nil {
		t.Fatal(err)
	}
	return o.Result
}

func put(t *testing.T, s store.Writer, snap store.Snapshot, readAt time.Time) {
	t.Helper()
	observe(t, s, published(snap, uid, readAt))
}

// snapshotOf reads the cluster's snapshot through a read-only handle.
func snapshotOf(t *testing.T, target, cluster string) (store.StoredSnapshot, bool) {
	t.Helper()
	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s, found, err := r.Snapshot(context.Background(), cluster)
	if err != nil {
		t.Fatal(err)
	}
	return s, found
}

// SnapshotRoundTrips stores two clusters' snapshots, one without its
// workloads, and reads each back whole. A cluster with none has none.
func SnapshotRoundTrips(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	want, other := clusterSnapshot("kind", "get"), clusterSnapshot("Prod", "list")
	other.Workloads = rbac.Workloads{}
	put(t, s, want, time.Now())
	put(t, s, other, time.Now())
	for _, want := range []store.Snapshot{want, other} {
		got, found := snapshotOf(t, target, want.Cluster)
		if !found || !reflect.DeepEqual(got.Snapshot, want) {
			t.Errorf("cluster %s, found %v:\n got %+v\nwant %+v", want.Cluster, found, got.Snapshot, want)
		}
	}
	if got, found := snapshotOf(t, target, "prod"); found || !reflect.DeepEqual(got, store.StoredSnapshot{}) {
		t.Errorf("a cluster with no snapshot: %v %+v", found, got)
	}
}

// UnchangedSnapshotMovesItsCheck stores one snapshot three times: the time it
// was taken stays, the last check moves. A new grant is a new body, taken
// anew. A pod that is gone, or workloads that can no longer be listed, are
// stored beside RBAC that was taken when it was.
func UnchangedSnapshotMovesItsCheck(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	start := time.Now().Add(-time.Hour)
	put(t, s, clusterSnapshot("kind", "get"), start)
	first, _ := snapshotOf(t, target, "kind")
	if !first.TakenAt.Equal(first.CheckedAt) {
		t.Errorf("a new body taken at %v, checked at %v", first.TakenAt, first.CheckedAt)
	}
	last := first
	for i := 1; i <= 2; i++ {
		put(t, s, clusterSnapshot("kind", "get"), start.Add(time.Duration(i)*5*time.Minute))
		got, _ := snapshotOf(t, target, "kind")
		if !got.TakenAt.Equal(first.TakenAt) {
			t.Errorf("check %d of an unchanged snapshot stored its body again: taken at %v, was %v", i, got.TakenAt, first.TakenAt)
		}
		if moved := got.CheckedAt.Sub(last.CheckedAt); moved < 4*time.Minute || moved > 6*time.Minute {
			t.Errorf("check %d moved the last check by %v, want 5m", i, moved)
		}
		last = got
	}

	granted := clusterSnapshot("kind", "list")
	put(t, s, granted, start.Add(15*time.Minute))
	last, _ = snapshotOf(t, target, "kind")
	if !last.TakenAt.Equal(last.CheckedAt) || !last.TakenAt.After(first.TakenAt) || !reflect.DeepEqual(last.Snapshot, granted) {
		t.Errorf("a new grant: taken at %v, checked at %v, was %v\n got %+v\nwant %+v", last.TakenAt, last.CheckedAt, first.TakenAt, last.Snapshot, granted)
	}

	gone, unread, none, listed, podless := granted, granted, granted, granted, granted
	gone.Workloads.Items = gone.Workloads.Items[:1]
	unread.Workloads = rbac.Workloads{}
	none.Workloads.Items = nil
	listed.Workloads.Unlisted = nil
	podless.Workloads.Unlisted = rbac.PodKinds
	for i, changed := range []store.Snapshot{gone, unread, none, listed, podless} {
		put(t, s, changed, start.Add(time.Duration(i+4)*5*time.Minute))
		got, _ := snapshotOf(t, target, "kind")
		if !got.TakenAt.Equal(last.TakenAt) || !got.CheckedAt.After(last.CheckedAt) || !reflect.DeepEqual(got.Snapshot, changed) {
			t.Errorf("other workloads %d: taken at %v, was %v, checked at %v, was %v\n got %+v\nwant %+v", i, got.TakenAt, last.TakenAt, got.CheckedAt, last.CheckedAt, got.Snapshot, changed)
		}
		last = got
	}
}

// LaterCheckWins has two collectors of one cluster read the API a minute
// apart and store in the other order. The RBAC and the check of the later
// read stay, whether or not the two read the same RBAC.
func LaterCheckWins(t *testing.T, newDB NewDB) {
	for _, slowRead := range []string{"get", "list"} {
		target := newDB(t)
		slow, quick := open(t, target), open(t, target)
		read := time.Now().Add(-5 * time.Minute)
		put(t, quick, clusterSnapshot("kind", "list"), read.Add(time.Minute))
		want, _ := snapshotOf(t, target, "kind")
		put(t, slow, clusterSnapshot("kind", slowRead), read)
		got, _ := snapshotOf(t, target, "kind")
		if verb := got.RBAC.Roles[0].Rules[0].Verbs[0]; verb != "list" || !got.CheckedAt.Equal(want.CheckedAt) || !got.TakenAt.Equal(want.TakenAt) {
			t.Errorf("after the older read of %q: the role grants %q, checked at %v; want list, checked at %v", slowRead, verb, got.CheckedAt, want.CheckedAt)
		}
	}
}

// ConcurrentSnapshotsKeepTheLatest has four collectors of one cluster store
// 20 snapshots each, all at once and in random order. The one read last is
// the one that stays, whole and with its own check.
func ConcurrentSnapshotsKeepTheLatest(t *testing.T, newDB NewDB) {
	const writers, each = 4, 20
	target := newDB(t)
	base := time.Now().Add(-writers * each * time.Second)
	order := rand.New(rand.NewPCG(6, 13)).Perm(writers * each)
	errs := make([]error, writers)
	var wg sync.WaitGroup
	for w := range writers {
		s := open(t, target)
		wg.Go(func() {
			for _, i := range order[w*each:][:each] {
				o := s.Observe(context.Background(), published(clusterSnapshot("kind", fmt.Sprintf("v%d", i)), uid, base.Add(time.Duration(i)*time.Second)))
				if errs[w] = errors.Join(o.History, o.Snapshot); errs[w] != nil {
					return
				}
			}
		})
	}
	wg.Wait()
	for w, err := range errs {
		if err != nil {
			t.Fatalf("writer %d: %v", w, err)
		}
	}
	got, _ := snapshotOf(t, target, "kind")
	want := clusterSnapshot("kind", fmt.Sprintf("v%d", writers*each-1))
	if !reflect.DeepEqual(got.Snapshot, want) || !got.TakenAt.Equal(got.CheckedAt) {
		t.Errorf("the role grants %v, taken at %v, checked at %v; want %v", got.RBAC.Roles[0].Rules[0].Verbs, got.TakenAt, got.CheckedAt, want.RBAC.Roles[0].Rules[0].Verbs)
	}
}

// SnapshotAgeCountsFromTheRead stores a snapshot whose read of the API began
// ten minutes ago: it is ten minutes old, not new.
func SnapshotAgeCountsFromTheRead(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	const age = 10 * time.Minute
	readAt := time.Now().Add(-age)
	put(t, s, clusterSnapshot("kind", "get"), readAt)
	got, _ := snapshotOf(t, target, "kind")
	if atMost := time.Since(readAt); got.Age < age || got.Age > atMost+10*time.Millisecond {
		t.Errorf("age %v, want %v to %v", got.Age, age, atMost)
	}
}

// MisdatedSnapshotIsReplaced has a snapshot dated an hour ahead of the
// database's clock, as after that clock was set back. Its age is negative, so
// no reader takes it for fresh, and the next collector to store one replaces
// it, though it was read "before".
func MisdatedSnapshotIsReplaced(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	put(t, s, clusterSnapshot("kind", "get"), time.Now().Add(time.Hour))
	if got, _ := snapshotOf(t, target, "kind"); got.Age > -59*time.Minute {
		t.Errorf("age of a snapshot dated in an hour: %v, want about -1h", got.Age)
	}
	for _, verb := range []string{"get", "list"} {
		put(t, s, clusterSnapshot("kind", verb), time.Now())
		got, _ := snapshotOf(t, target, "kind")
		if v := got.RBAC.Roles[0].Rules[0].Verbs[0]; v != verb || got.Age < 0 || got.Age > time.Minute || got.TakenAt.After(got.CheckedAt) {
			t.Errorf("stored now with %s: grants %s, age %v, taken at %v, checked at %v", verb, v, got.Age, got.TakenAt, got.CheckedAt)
		}
	}
}

// SnapshotOfAnotherClusterIsRefused keeps one cluster's RBAC away from
// another's usage. A snapshot is refused where a flush of its cluster is,
// and one that comes before any flush claims the window as a flush does.
func SnapshotOfAnotherClusterIsRefused(t *testing.T, newDB NewDB) {
	ctx := context.Background()
	refused := func(what string, err error, want ...string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: stored", what)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q does not name %s", what, err, w)
			}
		}
	}

	flushed := newDB(t)
	s := open(t, flushed)
	if err := flushAs(t, s, uid, "1"); err != nil {
		t.Fatal(err)
	}
	put(t, s, clusterSnapshot("kind", "get"), time.Now())
	before, _ := snapshotOf(t, flushed, "kind")
	refused("a snapshot of uid-b beside the usage of uid-a", s.Observe(ctx, published(clusterSnapshot("kind", "list"), "uid-b", time.Now())).Snapshot,
		`cluster "kind"`, flushed, uid, "uid-b", "--cluster")
	refused("a snapshot with no identity", s.Observe(ctx, published(clusterSnapshot("kind", "list"), "", time.Now())).Snapshot, "--cluster-uid")
	after, _ := snapshotOf(t, flushed, "kind")
	if after.Age = before.Age; !reflect.DeepEqual(after, before) {
		t.Errorf("a refused snapshot changed the stored one\n got %+v\nwant %+v", after, before)
	}

	// The snapshot comes first: the window is its cluster's, and holds the
	// first flush as one that was never claimed would.
	claimed, plain := newDB(t), newDB(t)
	s = open(t, claimed)
	put(t, s, clusterSnapshot("kind", "get"), time.Now())
	refused("a flush of uid-b beside the snapshot of uid-a", flushAs(t, s, "uid-b", "1"), uid, "uid-b")
	p := open(t, plain)
	for _, w := range []store.Writer{s, p} {
		if err := flushAs(t, w, uid, "1"); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := stateOf(t, claimed, s), stateOf(t, plain, p); !reflect.DeepEqual(got, want) {
		t.Errorf("a first flush after a snapshot\n got %+v\nwithout one\n %+v", got, want)
	}
}

// CopyLeavesTheSnapshotBehind copies a cluster that has a stored snapshot.
// The copy has none, so nobody reads RBAC there that no collector keeps
// current, until the cluster's collector stores one. A database that holds
// only a snapshot of the cluster is refused as a target.
func CopyLeavesTheSnapshotBehind(t *testing.T, from, to NewDB) {
	src, dst, taken := from(t), to(t), to(t)
	s := open(t, src)
	if err := flushAs(t, s, uid, "1"); err != nil {
		t.Fatal(err)
	}
	put(t, s, clusterSnapshot("kind", "get"), time.Now())
	if err := copyCluster(src, dst, "kind"); err != nil {
		t.Fatal(err)
	}
	if got, want := stateOfCluster(t, dst, "kind"), stateOfCluster(t, src, "kind"); !reflect.DeepEqual(got, want) {
		t.Errorf("copy\n got %+v\nwant %+v", got, want)
	}
	if _, found := snapshotOf(t, src, "kind"); !found {
		t.Error("the copy took the snapshot out of the source")
	}
	if got, found := snapshotOf(t, dst, "kind"); found {
		t.Errorf("the copy brought a snapshot %v old along", got.Age)
	}
	put(t, open(t, dst), clusterSnapshot("kind", "list"), time.Now())
	if got, found := snapshotOf(t, dst, "kind"); !found || got.RBAC.Roles[0].Rules[0].Verbs[0] != "list" {
		t.Errorf("the collector's own snapshot in the copy: %v %+v", found, got)
	}

	put(t, open(t, taken), clusterSnapshot("kind", "get"), time.Now())
	if err := copyCluster(src, taken, "kind"); err == nil || !strings.Contains(err.Error(), "already holds cluster") {
		t.Errorf("copy into a database that holds a snapshot of the cluster: %v, want a refusal", err)
	}
}
