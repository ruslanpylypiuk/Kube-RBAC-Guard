package store

import (
	"fmt"
	"reflect"
	"testing"
	"time"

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

func TestMergeWindowNamedResources(t *testing.T) {
	later := t0.Add(time.Hour)
	stored := rbac.Window{NamedResources: []rbac.NamedResource{
		{APIGroup: "", Resource: "a"},
		{APIGroup: "", Resource: "b", Since: later},
		{APIGroup: "", Resource: "dropped"},
	}}
	delta := rbac.Window{NamedResources: []rbac.NamedResource{
		{APIGroup: "", Resource: "a"},
		{APIGroup: "", Resource: "b"},
		{APIGroup: "", Resource: "new", Since: t0},
	}}
	got := MergeWindow(stored, delta).NamedResources
	want := []rbac.NamedResource{{APIGroup: "", Resource: "a"}, {APIGroup: "", Resource: "b", Since: later}, {APIGroup: "", Resource: "new", Since: t0}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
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
