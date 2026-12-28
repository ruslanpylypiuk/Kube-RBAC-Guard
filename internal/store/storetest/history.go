package storetest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// grows is the role of these tests. Its rule on pods gains and loses verbs.
var grows = rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "demo", Name: "grows"}

// ownTime is when a manager last wrote the role grows.
var ownTime = time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)

// granting is a cluster whose role grows was written at own and grants verbs
// on pods.
func granting(own time.Time, verbs ...string) store.Snapshot {
	return store.Snapshot{Cluster: "kind", RBAC: rbac.Snapshot{Roles: []rbacv1.Role{{
		ObjectMeta: metav1.ObjectMeta{Namespace: grows.Namespace, Name: grows.Name, UID: "1", ManagedFields: []metav1.ManagedFieldsEntry{rbactest.Entry(own, "rules")}},
		Rules:      []rbacv1.PolicyRule{{Verbs: verbs, APIGroups: []string{""}, Resources: []string{"pods"}}}}}}}
}

// unpublished is a read of a collector with the default refresh that keeps
// the history alone.
func unpublished(snap store.Snapshot, began time.Time) store.RBACRead {
	r := published(snap, uid, began)
	r.Publish = false
	return r
}

// historyOf reads the cluster's history through a read-only handle.
func historyOf(t *testing.T, target, cluster string) (rbac.History, time.Duration) {
	t.Helper()
	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, age, found, err := r.History(context.Background(), cluster)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("no history of cluster %q", cluster)
	}
	return h, age
}

// heldSince is since when the role grows holds the verb.
func heldSince(h rbac.History, verb string) rbac.Date {
	return h.Held(grows, rbac.ResourceAtom{Verb: verb, Resource: "pods"})
}

func folds(t *testing.T, s store.Writer, r store.RBACRead, want store.ReadResult) {
	t.Helper()
	if got := observe(t, s, r); got != want {
		t.Fatalf("the read is %s, want %s", got, want)
	}
}

// HistoryRoundTrips folds one read of two clusters and reads each history
// back as rbac.Fold gives it, with the read's own times. A cluster no
// collector read has none, and one with no RBAC has an empty one.
func HistoryRoundTrips(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	began := time.Now().Add(-10 * time.Second)
	empty := store.Snapshot{Cluster: "empty"}
	for _, snap := range []store.Snapshot{clusterSnapshot("kind", "get"), clusterSnapshot("Prod", "list"), empty} {
		folds(t, s, unpublished(snap, began), store.ReadFolded)
		h, age := historyOf(t, target, snap.Cluster)
		want := rbac.Fold(rbac.History{}, rbac.ReadOf(snap.RBAC, h.CheckedAt, h.From), false)
		want.Gap = rbac.GapFor(5 * time.Minute)
		if len(want.Objects) == 0 {
			want.Objects = nil
		}
		if !reflect.DeepEqual(h, want) {
			t.Errorf("cluster %s\n got %+v\nwant %+v", snap.Cluster, h, want)
		}
		if h.From.By != rbac.ByRead || h.From.At.Sub(h.CheckedAt) < 9*time.Second || age < 10*time.Second || age > time.Since(began)+10*time.Millisecond {
			t.Errorf("cluster %s: from %v, checked at %v, age %v; want a read that began 10s before it was folded", snap.Cluster, h.From, h.CheckedAt, age)
		}
		if _, found := snapshotOf(t, target, snap.Cluster); found {
			t.Errorf("cluster %s: a read that is not published left a snapshot", snap.Cluster)
		}
	}
	r, err := store.OpenReadOnly(target)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if h, _, found, err := r.History(context.Background(), "prod"); found || err != nil || h.Objects != nil {
		t.Errorf("a cluster nobody read: %v, %v, %+v", found, err, h)
	}
}

// HistoryFollowsTheReads folds the reads of one collector. An unchanged read
// moves the check alone, a new verb is dated by the read that found it, a verb
// taken away and added back is new, and a read later than the gap ends the
// unbroken stretch.
func HistoryFollowsTheReads(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	start := time.Now().Add(-time.Hour)
	at := func(m int, verbs ...string) store.RBACRead {
		return unpublished(granting(ownTime, verbs...), start.Add(time.Duration(m)*time.Minute))
	}
	folds(t, s, at(0, "get"), store.ReadFolded)
	first, _ := historyOf(t, target, "kind")
	old := rbac.Date{At: ownTime, By: rbac.ByOwn}
	if got := heldSince(first, "get"); got != old {
		t.Errorf("the first read dates get %v, want %v", got, old)
	}

	folds(t, s, at(5, "get"), store.ReadUnchanged)
	h, _ := historyOf(t, target, "kind")
	if moved := h.CheckedAt.Sub(first.CheckedAt); moved < 4*time.Minute || moved > 6*time.Minute {
		t.Errorf("an unchanged read moved the check by %v, want 5m", moved)
	}
	if h.CheckedAt = first.CheckedAt; !reflect.DeepEqual(h, first) {
		t.Errorf("an unchanged read changed the history\n got %+v\nwant %+v", h, first)
	}

	folds(t, s, at(10, "get", "list"), store.ReadFolded)
	h, _ = historyOf(t, target, "kind")
	list := heldSince(h, "list")
	if list.By != rbac.ByRead || !list.At.After(first.From.At) || heldSince(h, "get") != old {
		t.Errorf("get is held since %v and list since %v", heldSince(h, "get"), list)
	}
	folds(t, s, at(15, "get"), store.ReadFolded)
	folds(t, s, at(20, "get", "list"), store.ReadFolded)
	h, _ = historyOf(t, target, "kind")
	if again := heldSince(h, "list"); !again.At.After(list.At) || h.Unbroken != first.From {
		t.Errorf("list was taken away and is held since %v, was %v; unbroken since %v, want %v", again, list, h.Unbroken, first.From)
	}

	folds(t, s, at(40, "get", "list"), store.ReadFolded)
	broken, _ := historyOf(t, target, "kind")
	if !broken.Unbroken.At.After(h.Unbroken.At) || broken.From != h.From || heldSince(broken, "list") != heldSince(h, "list") {
		t.Errorf("after 20 minutes unread\n got %+v\n was %+v\nwant a later Unbroken, and the dates the role's own time vouches for", broken, h)
	}
}

// EarlierReadChangesNothing has a slow collector store a read that began
// before the last one folded, equal to it or not.
func EarlierReadChangesNothing(t *testing.T, newDB NewDB) {
	target := newDB(t)
	slow, quick := open(t, target), open(t, target)
	began := time.Now().Add(-5 * time.Minute)
	folds(t, quick, published(granting(ownTime, "get", "list"), uid, began.Add(time.Minute)), store.ReadFolded)
	want, _ := historyOf(t, target, "kind")
	for _, verbs := range [][]string{{"get"}, {"get", "list"}, {"get", "list", "watch"}} {
		folds(t, slow, published(granting(ownTime, verbs...), uid, began), store.ReadDropped)
		if got, _ := historyOf(t, target, "kind"); !reflect.DeepEqual(got, want) {
			t.Errorf("an earlier read of %q changed the history\n got %+v\nwant %+v", verbs, got, want)
		}
		if snap, _ := snapshotOf(t, target, "kind"); !snap.CheckedAt.Equal(want.CheckedAt) || len(snap.RBAC.Roles[0].Rules[0].Verbs) != 2 {
			t.Errorf("an earlier read of %q changed the snapshot: %+v", verbs, snap)
		}
	}
}

// ReadEqualToTheCollectorsOwnLastIsFolded has collector A fold a role, B fold
// it with one more verb, and A read it again as A knows it. A must compare
// with the store, not with its own last read, or list keeps its date when it
// comes back.
func ReadEqualToTheCollectorsOwnLastIsFolded(t *testing.T, newDB NewDB) {
	target := newDB(t)
	a, b := open(t, target), open(t, target)
	start := time.Now().Add(-10 * time.Minute)
	one, two := granting(ownTime, "get"), granting(ownTime, "get", "list")
	folds(t, a, unpublished(one, start), store.ReadFolded)
	folds(t, b, unpublished(two, start.Add(time.Minute)), store.ReadFolded)
	before, _ := historyOf(t, target, "kind")
	folds(t, a, unpublished(one, start.Add(2*time.Minute)), store.ReadFolded)
	h, _ := historyOf(t, target, "kind")
	if d := heldSince(h, "list"); d.By != rbac.ByNone {
		t.Errorf("the role grants get alone and holds list since %v", d)
	}
	folds(t, b, unpublished(two, start.Add(3*time.Minute)), store.ReadFolded)
	h, _ = historyOf(t, target, "kind")
	if was, is := heldSince(before, "list"), heldSince(h, "list"); !is.At.After(was.At) {
		t.Errorf("list was gone for one read of A and is held since %v, was %v", is, was)
	}
}

// WritersFoldInOrder has two collectors of one cluster fold 40 reads at once.
// Read i finds i+1 verbs. Whatever reads were dropped, the history is what
// folding the others in the order they began gives: the verbs that a read
// found first have one date, later than those of the reads before it.
func WritersFoldInOrder(t *testing.T, newDB NewDB) {
	const reads = 40
	target := newDB(t)
	base := time.Now().Add(-reads * time.Second)
	verb := func(i int) string { return fmt.Sprintf("v%02d", i) }
	type folded struct {
		read        int
		start, done time.Time
	}
	var next atomic.Int64
	var mu sync.Mutex
	count := map[store.ReadResult]int{}
	var kept []folded
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for w := range errs {
		s := open(t, target)
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < reads; i = int(next.Add(1)) - 1 {
				var verbs []string
				for v := range i + 1 {
					verbs = append(verbs, verb(v))
				}
				start := time.Now()
				o := s.Observe(context.Background(), unpublished(granting(ownTime, verbs...), base.Add(time.Duration(i)*time.Second)))
				done := time.Now()
				if errs[w] = o.History; o.History != nil {
					return
				}
				mu.Lock()
				count[o.Result]++
				if o.Result == store.ReadFolded {
					kept = append(kept, folded{i, start, done})
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(kept, func(a, b folded) int { return a.read - b.read })
	if count[store.ReadFolded]+count[store.ReadDropped] != reads || kept[len(kept)-1].read != reads-1 {
		t.Fatalf("results %v, folded %v; want %d folded or dropped, the last read folded", count, kept, reads)
	}
	t.Logf("results %v", count)

	h, _ := historyOf(t, target, "kind")
	var before rbac.Date
	v := 0
	for n, k := range kept {
		since := heldSince(h, verb(k.read))
		for ; v <= k.read; v++ {
			if got := heldSince(h, verb(v)); got != since {
				t.Errorf("%s is held since %v, want %v as all that read %d found", verb(v), got, since, k.read)
			}
		}
		if n > 0 {
			// Two folds within a step of the store's clock share a date.
			apart := k.start.Sub(kept[n-1].done) > clockStep
			if since.By != rbac.ByRead || since.At.Before(before.At) || apart && since.At.Equal(before.At) {
				t.Errorf("read %d dates by %v, read %d before it by %v", k.read, since, kept[n-1].read, before)
			}
		}
		before = since
	}
}

// HistoryOfAnotherClusterIsRefused keeps one cluster's reads out of another's
// history, whichever of a flush and a read came first. A refused read, or one
// with no identity, changes neither table.
func HistoryOfAnotherClusterIsRefused(t *testing.T, newDB NewDB) {
	for _, first := range []string{"flush", "read"} {
		target := newDB(t)
		s := open(t, target)
		if first == "flush" {
			if err := flushAs(t, s, uid, "1"); err != nil {
				t.Fatal(err)
			}
		}
		folds(t, s, published(granting(ownTime, "get"), uid, time.Now()), store.ReadFolded)
		if err := flushAs(t, s, "uid-b", "1"); err == nil {
			t.Errorf("%s first: a flush of uid-b beside the history of uid-a is stored", first)
		}
		want, _ := historyOf(t, target, "kind")
		snap, _ := snapshotOf(t, target, "kind")
		for id, says := range map[string][]string{"uid-b": {`cluster "kind"`, target, uid, "uid-b", "--cluster"}, "": {`cluster "kind"`, "--cluster-uid"}} {
			for _, publish := range []bool{true, false} {
				r := published(granting(ownTime, "get", "list"), id, time.Now())
				r.Publish = publish
				o := s.Observe(context.Background(), r)
				if o.Result != store.ReadFailed || o.History == nil || (o.Snapshot != nil) != publish {
					t.Fatalf("%s first: a read of %q: %+v, want it refused", first, id, o)
				}
				for _, w := range says {
					if !strings.Contains(o.History.Error(), w) {
						t.Errorf("a read of %q: %q does not name %s", id, o.History, w)
					}
				}
			}
		}
		if got, _ := historyOf(t, target, "kind"); !reflect.DeepEqual(got, want) {
			t.Errorf("%s first: a refused read changed the history\n got %+v\nwant %+v", first, got, want)
		}
		if got, _ := snapshotOf(t, target, "kind"); !got.CheckedAt.Equal(snap.CheckedAt) {
			t.Errorf("%s first: a refused read moved the snapshot's check to %v", first, got.CheckedAt)
		}
	}
}

// MisdatedHistoryIsNotFrozen has a history dated an hour ahead of the
// database's clock, as after that clock was set back. The next read is not
// dropped. It ends an unread stretch, and no date stays later than its own.
func MisdatedHistoryIsNotFrozen(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	ahead := time.Now().Add(time.Hour)
	folds(t, s, unpublished(granting(ahead, "get"), ahead), store.ReadFolded)
	was, age := historyOf(t, target, "kind")
	if age > -59*time.Minute || heldSince(was, "get").By != rbac.ByOwn {
		t.Fatalf("age %v, get held since %v; want a history an hour ahead", age, heldSince(was, "get"))
	}
	folds(t, s, unpublished(granting(ahead, "get"), time.Now()), store.ReadFolded)
	h, age := historyOf(t, target, "kind")
	if age < 0 || age > time.Minute || !h.Unbroken.At.After(was.Unbroken.At) {
		t.Errorf("age %v, unbroken since %v, was %v; want the read to end an unread stretch", age, h.Unbroken, was.Unbroken)
	}
	if d := heldSince(h, "get"); d.At.After(h.Unbroken.At) {
		t.Errorf("get is held since %v, after the read of %v", d, h.Unbroken)
	}
	folds(t, s, unpublished(granting(ahead, "get"), time.Now()), store.ReadUnchanged)
}

// LabelAloneIsAFold has a label written on a role: its own time moves and its
// rules do not. The history and the stored snapshot are both written again,
// with one check, and no date moves.
func LabelAloneIsAFold(t *testing.T, newDB NewDB) {
	target := newDB(t)
	s := open(t, target)
	start := time.Now().Add(-10 * time.Minute)
	folds(t, s, published(granting(ownTime, "get"), uid, start), store.ReadFolded)
	was, _ := historyOf(t, target, "kind")
	taken, _ := snapshotOf(t, target, "kind")

	same := func(what string, h rbac.History, snap store.StoredSnapshot) {
		t.Helper()
		if !snap.CheckedAt.Equal(h.CheckedAt) {
			t.Errorf("%s: the snapshot was checked at %v, the history at %v", what, snap.CheckedAt, h.CheckedAt)
		}
	}
	same("the first read", was, taken)

	labelled := granting(ownTime.AddDate(0, 0, 9), "get")
	labelled.RBAC.Roles[0].Labels = map[string]string{"team": "ops"}
	folds(t, s, published(labelled, uid, start.Add(5*time.Minute)), store.ReadFolded)
	h, _ := historyOf(t, target, "kind")
	snap, _ := snapshotOf(t, target, "kind")
	same("a label", h, snap)
	if !snap.TakenAt.After(taken.TakenAt) || snap.RBAC.Roles[0].Labels["team"] != "ops" || !h.CheckedAt.After(was.CheckedAt) {
		t.Errorf("a label: snapshot taken at %v, was %v, labels %v", snap.TakenAt, taken.TakenAt, snap.RBAC.Roles[0].Labels)
	}
	if !h.Objects[0].Own.Changed.Equal(ownTime.AddDate(0, 0, 9)) || !reflect.DeepEqual(h.Objects[0].Dated, was.Objects[0].Dated) {
		t.Errorf("a label\n got %+v\n was %+v\nwant another own time and the same dates", h.Objects[0], was.Objects[0])
	}

	folds(t, s, published(labelled, uid, start.Add(6*time.Minute)), store.ReadUnchanged)
	h, _ = historyOf(t, target, "kind")
	again, _ := snapshotOf(t, target, "kind")
	same("an unchanged read", h, again)
	if !again.TakenAt.Equal(snap.TakenAt) {
		t.Errorf("an unchanged read took the snapshot again, at %v", again.TakenAt)
	}
}

// clockApart is a store whose database's clock is off by so much from this
// machine's.
type clockApart struct {
	store.Reader
	off time.Duration
}

func (c clockApart) History(ctx context.Context, cluster string) (rbac.History, time.Duration, bool, error) {
	h, age, found, err := c.Reader.History(ctx, cluster)
	if found {
		h.CheckedAt = h.CheckedAt.Add(c.off)
	}
	return h, age, found, err
}

// UsageAfterDatesTheRBAC has a reader read RBAC by each of its ways beside a
// history. It is dated by the history with that read folded in, by the
// database's clock, and the store keeps the history it had.
func UsageAfterDatesTheRBAC(t *testing.T, newDB NewDB) {
	const m = time.Minute
	moved := ownTime.AddDate(0, 0, 1)
	// read is one of a collector, that long ago.
	type read struct {
		ago   time.Duration
		own   time.Time
		verbs []string
		gap   time.Duration // the default refresh's when zero
	}
	get := []string{"get"}
	own, seen, reader := rbac.ByOwn, rbac.ByRead, rbac.ByReader
	for _, tc := range []struct {
		name  string
		reads []read
		// current is what the reader finds, checked at the history's last
		// check plus after. Without checked it reads the API now.
		current       store.Snapshot
		checked, file bool
		after         time.Duration
		// meanwhile are reads that a collector folds once the reader has read.
		meanwhile []read
		want      map[string]rbac.DatedBy
		unbroken  rbac.DatedBy
	}{
		{name: "live, within the gap", reads: []read{{6 * m, ownTime, get, 0}, {m, moved, []string{"get", "list"}, 0}}, current: granting(moved, "get", "list", "watch"),
			want: map[string]rbac.DatedBy{"get": own, "list": seen, "watch": reader}, unbroken: seen},
		{name: "live, past the gap and unchanged", reads: []read{{60 * m, ownTime, get, 0}}, current: granting(ownTime, "get"),
			want: map[string]rbac.DatedBy{"get": own}, unbroken: reader},
		{name: "live, past the gap and changed", reads: []read{{60 * m, ownTime, get, 0}}, current: granting(moved, "get", "list"),
			want: map[string]rbac.DatedBy{"get": reader, "list": reader}, unbroken: reader},
		{name: "a stored gap of a day, after 59 minutes", reads: []read{{59 * m, ownTime, get, 24 * time.Hour}}, current: granting(moved, "get"),
			want: map[string]rbac.DatedBy{"get": own}, unbroken: seen},
		{name: "and after 61", reads: []read{{61 * m, ownTime, get, 24 * time.Hour}}, current: granting(moved, "get"),
			want: map[string]rbac.DatedBy{"get": reader}, unbroken: reader},
		{name: "a history dated after the database's time", reads: []read{{-60 * m, ownTime, get, 0}}, current: granting(moved, "get"),
			want: map[string]rbac.DatedBy{"get": reader}, unbroken: reader},
		{name: "stored with the history's last read, an hour ago", reads: []read{{60 * m, ownTime, get, 0}, {55 * m, moved, []string{"get", "list"}, 0}}, checked: true, current: granting(moved, "get", "list"),
			want: map[string]rbac.DatedBy{"get": own, "list": seen}, unbroken: seen},
		{name: "stored before it", reads: []read{{10 * m, ownTime, get, 0}, {5 * m, moved, []string{"get", "list"}, 0}}, checked: true, after: -5 * m, current: granting(ownTime, "get", "watch"),
			want: map[string]rbac.DatedBy{"get": own, "watch": reader}, unbroken: seen},
		{name: "stored within the gap after it", reads: []read{{60 * m, ownTime, get, 0}}, checked: true, after: 5 * m, current: granting(moved, "get", "list"),
			want: map[string]rbac.DatedBy{"get": own, "list": reader}, unbroken: seen},
		{name: "stored past the gap after it", reads: []read{{60 * m, ownTime, get, 0}}, checked: true, after: 30 * m, current: granting(moved, "get", "list"),
			want: map[string]rbac.DatedBy{"get": reader, "list": reader}, unbroken: reader},
		{name: "a file", reads: []read{{m, ownTime, get, 0}}, file: true, current: granting(moved, "get", "list"),
			want: map[string]rbac.DatedBy{"get": own, "list": own}, unbroken: rbac.ByNone},
		{name: "a file without managedFields", reads: []read{{m, ownTime, get, 0}}, file: true, current: granting(time.Time{}, "get"),
			want: map[string]rbac.DatedBy{"get": rbac.ByNone}, unbroken: rbac.ByNone},
		{name: "no history", current: granting(ownTime, "get"),
			want: map[string]rbac.DatedBy{"get": own}, unbroken: rbac.ByNone},
		{name: "a rule that went and came back since the reader read it", reads: []read{{10 * m, ownTime, []string{"get", "list"}, 0}}, current: granting(ownTime, "get", "list"),
			meanwhile: []read{{2 * m, moved, get, 0}, {m, moved, []string{"get", "list"}, 0}},
			want:      map[string]rbac.DatedBy{"get": own, "list": seen}, unbroken: seen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newDB(t)
			s := open(t, target)
			end := time.Now().Add(-2 * time.Hour)
			if err := s.Flush(t.Context(), []rbac.Usage{usage("get", 1, end)},
				rbac.Window{Cluster: "kind", ClusterUID: uid, Start: end, End: end, EventsSeen: 1, EventsCounted: 1}, rbac.Cursor{Source: "a"}); err != nil {
				t.Fatal(err)
			}
			collect := func(reads []read) {
				for _, r := range reads {
					u := unpublished(granting(r.own, r.verbs...), time.Now().Add(-r.ago))
					if r.gap > 0 {
						u.Gap = r.gap
					}
					folds(t, s, u, store.ReadFolded)
				}
			}
			collect(tc.reads)
			db, err := store.OpenReadOnly(target)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			before, _, found, err := db.History(t.Context(), "kind")
			if err != nil || found != (len(tc.reads) > 0) {
				t.Fatalf("history found %v, %v", found, err)
			}
			// The reader's own clock may be a day before or after the database's.
			var got store.Dated
			for _, off := range []time.Duration{-24 * time.Hour, 24 * time.Hour, 0} {
				if off != 0 && len(tc.meanwhile) > 0 {
					continue
				}
				got, err = store.UsageAfter(t.Context(), clockApart{db, off}, "kind", func(context.Context) (store.CurrentRBAC, error) {
					collect(tc.meanwhile)
					c := store.CurrentRBAC{Snapshot: tc.current.RBAC, FromFile: tc.file}
					if tc.checked {
						c.CheckedAt = before.CheckedAt.Add(tc.after + off)
					}
					return c, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, v := range []string{"get", "list", "watch"} {
					want := cmp.Or(tc.want[v], rbac.ByNone)
					if since := heldSince(*got.Dates, v); since.By != want {
						t.Errorf("clocks %v apart: %s is held since %v, want by %s", off, v, since, want)
					}
				}
				if got.Dates.Unbroken.By != tc.unbroken {
					t.Errorf("clocks %v apart: unbroken since %v, want by %s", off, got.Dates.Unbroken, tc.unbroken)
				}
			}
			after, _, _, err := db.History(t.Context(), "kind")
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.meanwhile) > 0 {
				if was, is := heldSince(before, "list"), heldSince(*got.Dates, "list"); !is.At.After(was.At) || is != heldSince(after, "list") {
					t.Errorf("list is held since %v, was %v; want the date of the read that found it back", is, was)
				}
			} else if !reflect.DeepEqual(after, before) {
				t.Errorf("a reader changed the history\n got %+v\nwant %+v", after, before)
			}
		})
	}
}

// WhileFolding names databases into which another collector of cluster kind
// folds one changed read after another, as long as the test runs. The pause
// between them is for SQLite, whose lock is not fair: without it the writers
// under test starve.
func WhileFolding(newDB NewDB) NewDB {
	n := 0
	return whileFolding(newDB, 2*time.Millisecond, func() store.RBACRead {
		n++
		return unpublished(granting(ownTime, "get", fmt.Sprint(n)), time.Now())
	})
}

// WhileFoldingALargeCluster is WhileFolding with 15,400 objects and no pause,
// for BenchmarkFlush.
func WhileFoldingALargeCluster(newDB NewDB) NewDB { return whileFolding(newDB, 0, changing()) }

func whileFolding(newDB NewDB, pause time.Duration, next func() store.RBACRead) NewDB {
	return func(tb testing.TB) string {
		target := newDB(tb)
		s, err := store.Open(target)
		if err != nil {
			tb.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		folded := 0
		go func() {
			defer close(done)
			for ctx.Err() == nil {
				o := s.Observe(ctx, next())
				if o.History != nil && ctx.Err() == nil && !strings.Contains(o.History.Error(), "SQLITE_BUSY") {
					tb.Errorf("fold %d: %v", folded, o.History)
					return
				}
				folded++
				time.Sleep(pause)
			}
		}()
		tb.Cleanup(func() {
			stop()
			<-done
			s.Close()
			tb.Logf("%d reads folded meanwhile", folded)
			if folded == 0 {
				tb.Error("no read was folded meanwhile")
			}
		})
		return target
	}
}

// cluster15k is the RBAC of a cluster of 15,400 objects.
func cluster15k() store.Snapshot {
	var s rbac.Snapshot
	meta := func(ns, kind, field string, i int) metav1.ObjectMeta {
		return metav1.ObjectMeta{Namespace: ns, Name: fmt.Sprintf("system:controller:%s-%05d", kind, i), UID: types.UID(fmt.Sprintf("%08d-%s-0000", i, kind)),
			CreationTimestamp: metav1.NewTime(ownTime), ManagedFields: []metav1.ManagedFieldsEntry{rbactest.Entry(ownTime, field)}}
	}
	for i := range 8400 {
		var rules []rbacv1.PolicyRule
		for j := range 1 + i%6 {
			rules = append(rules, rbacv1.PolicyRule{Verbs: []string{"get", "list", "watch"}, APIGroups: []string{"example.com"},
				Resources: []string{fmt.Sprintf("widgets%d", j), fmt.Sprintf("widgets%d/status", j), fmt.Sprintf("gadgets%d", j)}})
		}
		s.ClusterRoles = append(s.ClusterRoles, rbacv1.ClusterRole{ObjectMeta: meta("", "role", "rules", i), Rules: rules})
	}
	for i := range 7000 {
		m := meta("", "binding", "subjects", i)
		s.ClusterRoleBindings = append(s.ClusterRoleBindings, rbacv1.ClusterRoleBinding{ObjectMeta: m,
			Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "kube-system", Name: m.Name}}})
	}
	return store.Snapshot{Cluster: "kind", RBAC: s}
}

// changing returns the reads of a cluster of 15,400 objects in which one role
// changes before every read.
func changing() func() store.RBACRead {
	snap := cluster15k()
	n := 0
	return func() store.RBACRead {
		n++
		snap.RBAC.ClusterRoles = slices.Clone(snap.RBAC.ClusterRoles)
		snap.RBAC.ClusterRoles[5].Rules = []rbacv1.PolicyRule{{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{fmt.Sprintf("res-%d", n)}}}
		return unpublished(snap, time.Now())
	}
}

// BenchmarkHistory times a collector's read of 15,400 objects into the store,
// unchanged and with one role changed, and a reader's read of the history.
func BenchmarkHistory(b *testing.B, newDB NewDB) {
	ctx := context.Background()
	target := newDB(b)
	s := open(b, target)
	next := changing()
	fold := func(b *testing.B, r store.RBACRead, want store.ReadResult) {
		b.Helper()
		if o := s.Observe(ctx, r); o.History != nil || o.Result != want {
			b.Fatalf("%s: %v", o.Result, o.History)
		}
	}
	last := next()
	fold(b, last, store.ReadFolded)
	b.Run("observe unchanged", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			last.Began = time.Now()
			fold(b, last, store.ReadUnchanged)
		}
	})
	b.Run("observe one changed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			fold(b, next(), store.ReadFolded)
		}
	})
	b.Run("read", func(b *testing.B) {
		r, err := store.OpenReadOnly(target)
		if err != nil {
			b.Fatal(err)
		}
		defer r.Close()
		b.ReportAllocs()
		for b.Loop() {
			if h, _, found, err := r.History(ctx, "kind"); err != nil || !found || len(h.Objects) != 15400 {
				b.Fatal(found, err, len(h.Objects))
			}
		}
	})
}
