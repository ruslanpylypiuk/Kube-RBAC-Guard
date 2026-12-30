package store

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func TestMergeUsage(t *testing.T) {
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	for _, tc := range []struct {
		name                string
		stored, delta, want rbac.Usage
	}{
		{"counts add",
			rbac.Usage{Count: 3, FirstSeen: at(0), LastSeen: at(1)}, rbac.Usage{Count: 2, FirstSeen: at(0), LastSeen: at(1)},
			rbac.Usage{Count: 5, FirstSeen: at(0), LastSeen: at(1)}},
		{"first and last seen widen to a later delta",
			rbac.Usage{Count: 1, FirstSeen: at(1), LastSeen: at(2)}, rbac.Usage{Count: 1, FirstSeen: at(3), LastSeen: at(4)},
			rbac.Usage{Count: 2, FirstSeen: at(1), LastSeen: at(4)}},
		{"first and last seen widen to an earlier delta",
			rbac.Usage{Count: 1, FirstSeen: at(3), LastSeen: at(4)}, rbac.Usage{Count: 1, FirstSeen: at(1), LastSeen: at(2)},
			rbac.Usage{Count: 2, FirstSeen: at(1), LastSeen: at(4)}},
		{"groups union",
			rbac.Usage{Groups: []string{"b", "d"}}, rbac.Usage{Groups: []string{"c", "a", "b"}},
			rbac.Usage{Groups: []string{"a", "b", "c", "d"}}},
		{"common groups intersect",
			rbac.Usage{Groups: []string{"a", "b"}, CommonGroups: []string{"a", "b"}}, rbac.Usage{Groups: []string{"b", "c"}, CommonGroups: []string{"b", "c"}},
			rbac.Usage{Groups: []string{"a", "b", "c"}, CommonGroups: []string{"b"}}},
		{"a row stored with no common groups keeps none",
			rbac.Usage{Groups: []string{"a"}}, rbac.Usage{Groups: []string{"a"}, CommonGroups: []string{"a"}},
			rbac.Usage{Groups: []string{"a"}}},
		{"the key is the delta's",
			rbac.Usage{AccessKey: rbac.AccessKey{Verb: "get"}, Count: 1}, rbac.Usage{AccessKey: rbac.AccessKey{Verb: "get", Cluster: "kind"}, Count: 1},
			rbac.Usage{AccessKey: rbac.AccessKey{Verb: "get", Cluster: "kind"}, Count: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := MergeUsage(tc.stored, tc.delta)
			if len(got.CommonGroups) == 0 {
				got.CommonGroups = nil
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// A pattern is never dropped. Its start is the later of the two windows'
// starts for it, and no earlier than the end of the window that lacks it.
func TestMergeWindowNamedResources(t *testing.T) {
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	named := func(resource string, since time.Time) rbac.NamedResource {
		return rbac.NamedResource{APIGroup: "", Resource: resource, Since: since}
	}
	for _, tc := range []struct {
		name          string
		stored, delta rbac.Window
		want          []rbac.NamedResource
	}{
		{"a pattern in both keeps the later start",
			rbac.Window{End: at(10), NamedResources: []rbac.NamedResource{named("a", time.Time{}), named("b", at(5))}},
			rbac.Window{End: at(20), NamedResources: []rbac.NamedResource{named("a", time.Time{}), named("b", time.Time{})}},
			[]rbac.NamedResource{named("a", time.Time{}), named("b", at(5))}},
		{"a pattern the delta lacks starts no earlier than the delta's end",
			rbac.Window{End: at(10), NamedResources: []rbac.NamedResource{named("a", time.Time{}), named("b", at(30))}},
			rbac.Window{End: at(20)},
			[]rbac.NamedResource{named("a", at(20)), named("b", at(30))}},
		{"a pattern new to the window starts no earlier than the stored end",
			rbac.Window{End: at(10)},
			rbac.Window{End: at(20), NamedResources: []rbac.NamedResource{named("a", time.Time{}), named("b", at(15))}},
			[]rbac.NamedResource{named("a", at(10)), named("b", at(15))}},
		{"a delta with no event moves no start",
			rbac.Window{End: at(10), NamedResources: []rbac.NamedResource{named("a", time.Time{})}},
			rbac.Window{},
			[]rbac.NamedResource{named("a", time.Time{})}},
		{"a pattern listed twice is kept once, at its later start",
			rbac.Window{NamedResources: []rbac.NamedResource{named("a", at(5)), named("a", time.Time{})}},
			rbac.Window{NamedResources: []rbac.NamedResource{named("a", time.Time{})}},
			[]rbac.NamedResource{named("a", at(5))}},
		{"the list is ordered by group and resource",
			rbac.Window{NamedResources: []rbac.NamedResource{{APIGroup: "apps", Resource: "a"}, named("c", time.Time{})}},
			rbac.Window{NamedResources: []rbac.NamedResource{named("b", time.Time{}), {APIGroup: "apps", Resource: "a"}}},
			[]rbac.NamedResource{named("b", time.Time{}), named("c", time.Time{}), {APIGroup: "apps", Resource: "a"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := MergeWindow(tc.stored, tc.delta).NamedResources; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// Random window deltas, such as several writers of one cluster flush, merged
// in every order give one window. Every pattern any delta lists is kept, and
// starts at the latest of the starts the deltas give it and the ends of the
// deltas that lack it: a pattern one writer has and another lacks is never
// dated before the end of that writer's last flush.
func TestMergeWindowInAnyOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	at := func() time.Time {
		if rng.IntN(4) == 0 {
			return time.Time{}
		}
		return t0.Add(time.Duration(rng.IntN(30)) * time.Minute)
	}
	patterns := []rbac.NamedResource{{Resource: "configmaps"}, {Resource: "secrets"}, {APIGroup: "apps", Resource: "deployments"}}
	delta := func() rbac.Window {
		w := rbac.Window{EventsSeen: rng.Int64N(5), EventsCounted: rng.Int64N(5), EventsDenied: rng.Int64N(2),
			Sources: []string{[]string{"a", "b"}[rng.IntN(2)]}, Settled: at(), Seen: map[string]rbac.Span{}}
		if rng.IntN(4) != 0 {
			w.Start = t0.Add(time.Duration(rng.IntN(20)) * time.Minute)
			w.End = w.Start.Add(time.Duration(rng.IntN(10)) * time.Minute)
			w.Seen[[]string{"verb:get", "verb:list"}[rng.IntN(2)]] = rbac.Span{First: w.Start, Last: w.End}
			if rng.IntN(2) == 0 {
				w.AuditPolicies = []rbac.AuditPolicy{{First: w.Start, Last: w.End, Policy: []string{"a", "b"}[rng.IntN(2)]}}
			}
		}
		for _, p := range patterns {
			if rng.IntN(2) == 0 {
				p.Since = at()
				w.NamedResources = append(w.NamedResources, p)
			}
		}
		for range rng.IntN(3) {
			w.Gaps = append(w.Gaps, rbac.Gap{From: at(), To: at(), Msg: []string{"a", "b"}[rng.IntN(2)], Quiet: rng.IntN(3) == 0})
		}
		return w
	}
	for range 1000 {
		deltas := make([]rbac.Window, 1+rng.IntN(5))
		starts := map[[2]string]time.Time{}
		for i := range deltas {
			deltas[i] = delta()
			for _, p := range deltas[i].NamedResources {
				starts[[2]string{p.APIGroup, p.Resource}] = time.Time{}
			}
		}
		var named []rbac.NamedResource
		for k := range starts {
			for _, d := range deltas {
				s := d.End
				if i := slices.IndexFunc(d.NamedResources, func(n rbac.NamedResource) bool { return n.APIGroup == k[0] && n.Resource == k[1] }); i >= 0 {
					s = d.NamedResources[i].Since
				}
				starts[k] = latest(starts[k], s)
			}
			named = append(named, rbac.NamedResource{APIGroup: k[0], Resource: k[1], Since: starts[k]})
		}
		slices.SortFunc(named, func(a, b rbac.NamedResource) int {
			return cmp.Or(cmp.Compare(a.APIGroup, b.APIGroup), cmp.Compare(a.Resource, b.Resource))
		})

		var want rbac.Window
		for i, order := range permutations(len(deltas)) {
			var w rbac.Window
			for _, d := range order {
				w = MergeWindow(w, deltas[d])
			}
			if i == 0 {
				want = w
				if !reflect.DeepEqual(w.NamedResources, named) {
					t.Fatalf("deltas %+v\ngive patterns\n %+v\nwant\n %+v", deltas, w.NamedResources, named)
				}
			} else if !reflect.DeepEqual(w, want) {
				t.Fatalf("deltas %+v\nin order %v give\n %+v\nin order %v\n %+v", deltas, order, w, permutations(len(deltas))[0], want)
			}
		}
	}
}

// Two writers of one cluster. Writer A records the object names of
// configmaps from the start. Writer B does not know that pattern, so the
// three gets of ConfigMap x it counted were stored without the name.
// Whichever writer flushed last, the named grant that allowed them reads
// Unobservable for its object names, never Unused.
func TestNamedGrantUsedThroughAWriterWithoutItsPattern(t *testing.T) {
	ctx := context.Background()
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	sa := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "named"}
	snap := rbac.Snapshot{
		Roles: []rbacv1.Role{{ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "named"},
			Rules: []rbacv1.PolicyRule{{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"x"}}}}},
		RoleBindings: []rbacv1.RoleBinding{{ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "named"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "demo", Name: "named"}},
			RoleRef:  rbacv1.RoleRef{Kind: rbac.KindRole, Name: "named"}}},
	}
	// flush writes the minutes from-to of writer a or b.
	flush := func(t *testing.T, s Writer, writer string, from, to int) {
		t.Helper()
		w := rbac.Window{Cluster: "kind", Start: at(from), End: at(to), EventsSeen: 3, EventsCounted: 3, Sources: []string{writer}}
		var deltas []rbac.Usage
		if writer == "a" {
			w.NamedResources = []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}}
		} else {
			deltas = []rbac.Usage{{AccessKey: rbac.AccessKey{Cluster: "kind", Subject: sa, Verb: "get", Resource: "configmaps", Namespace: "demo"},
				Count: 3, FirstSeen: at(from), LastSeen: at(to)}}
		}
		if err := s.Flush(ctx, deltas, w, rbac.Cursor{Source: writer}); err != nil {
			t.Fatal(err)
		}
	}
	for _, order := range []string{"aba", "ab", "ba", "bab"} {
		t.Run(order, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "kbg.db")
			writers := map[string]Writer{}
			for _, name := range []string{"a", "b"} {
				s, err := Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { s.Close() })
				writers[name] = s
			}
			for i, writer := range strings.Split(order, "") {
				flush(t, writers[writer], writer, 2*i, 2*i+1)
			}
			r, err := OpenReadOnly(path)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			us, w, err := r.Usage(ctx, "kind")
			if err != nil {
				t.Fatal(err)
			}
			f := analyze.Analyze(snap, us, w, analyze.Options{}).Findings
			if len(f) != 1 {
				t.Fatalf("%d findings, want the named grant's", len(f))
			}
			if f[0].Verdict != rbac.Unobservable || !strings.Contains(f[0].Reason, "object names for configmaps were not recorded") {
				t.Fatalf("the named grant reads %s %q, want Unobservable for its object names (window from %s, names %+v)",
					f[0].Verdict, f[0].Reason, w.Start.Format(time.TimeOnly), w.NamedResources)
			}
		})
	}
}

// Pieces of one silence, reported as the source settles them or again after
// a restart, are stored as one gap. Pieces of another class or message, and
// gaps with an unknown end, stay apart.
func TestMergeWindowJoinsGaps(t *testing.T) {
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	quiet := func(from, to int, class string) rbac.Gap {
		return rbac.Gap{From: at(from), To: at(to), Class: class, Msg: "quiet"}
	}
	w := MergeWindow(rbac.Window{Gaps: []rbac.Gap{quiet(0, 10, ""), {Msg: "old"}}},
		rbac.Window{Gaps: []rbac.Gap{quiet(10, 20, ""), quiet(5, 15, ""), quiet(10, 20, "verb:get"), quiet(30, 40, ""),
			{From: at(20), Msg: "quiet"}}})
	want := []rbac.Gap{{Msg: "old"}, quiet(0, 20, ""), quiet(10, 20, "verb:get"), {From: at(20), Msg: "quiet"}, quiet(30, 40, "")}
	if !reflect.DeepEqual(w.Gaps, want) {
		t.Fatalf("gaps\n got %+v\nwant %+v", w.Gaps, want)
	}
	seen := MergeWindow(rbac.Window{Seen: map[string]rbac.Span{"verb:get": {First: at(5), Last: at(6)}}},
		rbac.Window{Seen: map[string]rbac.Span{"verb:get": {First: at(1), Last: at(2)}, "verb:list": {First: at(3), Last: at(4)}}}).Seen
	if !reflect.DeepEqual(seen, map[string]rbac.Span{"verb:get": {First: at(1), Last: at(6)}, "verb:list": {First: at(3), Last: at(4)}}) {
		t.Fatalf("seen = %+v", seen)
	}
}

// BenchmarkMergeWindowNamedResources folds a delta of 200 name patterns into
// a window that holds 200, each list sorted as the collector sends it: 100
// patterns in both, and 100 in each alone.
func BenchmarkMergeWindowNamedResources(b *testing.B) {
	patterns := func(from int) []rbac.NamedResource {
		out := make([]rbac.NamedResource, 200)
		for i := range out {
			out[i] = rbac.NamedResource{APIGroup: "example.com", Resource: fmt.Sprintf("r%03d", from+i), Since: t0.Add(time.Duration(i) * time.Second)}
		}
		return out
	}
	stored := rbac.Window{Start: t0, End: t0.Add(time.Hour), NamedResources: patterns(0)}
	delta := rbac.Window{Start: t0.Add(time.Hour), End: t0.Add(2 * time.Hour), NamedResources: patterns(100)}
	for b.Loop() {
		MergeWindow(stored, delta)
	}
}
