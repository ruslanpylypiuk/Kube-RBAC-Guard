package store

import (
	"context"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Two gaps with one start, one of them with no end, give one list whichever
// flush came first.
func TestMergeWindowGapsWithOneStart(t *testing.T) {
	ended := rbac.Gap{From: t0, To: t0.Add(time.Minute), Msg: "gap"}
	unended := rbac.Gap{From: t0, Msg: "gap"}
	a := MergeWindow(rbac.Window{Gaps: []rbac.Gap{ended}}, rbac.Window{Gaps: []rbac.Gap{unended}}).Gaps
	b := MergeWindow(rbac.Window{Gaps: []rbac.Gap{unended}}, rbac.Window{Gaps: []rbac.Gap{ended}}).Gaps
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("gaps depend on the order of the flushes:\n %+v\n %+v", a, b)
	}
}

// Folding the same gap deltas into a window in any order gives one gap list.
func TestMergeWindowGapsInAnyOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	at := func() time.Time {
		if rng.IntN(4) == 0 {
			return time.Time{}
		}
		return t0.Add(time.Duration(rng.IntN(6)) * time.Minute)
	}
	gap := func() rbac.Gap {
		return rbac.Gap{From: at(), To: at(), Class: []string{"", "verb:get"}[rng.IntN(2)],
			Msg: []string{"a", "b"}[rng.IntN(2)], Quiet: rng.IntN(3) == 0}
	}
	for range 2000 {
		deltas := make([][]rbac.Gap, 1+rng.IntN(5))
		for i := range deltas {
			for range rng.IntN(4) {
				deltas[i] = append(deltas[i], gap())
			}
		}
		var want []rbac.Gap
		for i, order := range permutations(len(deltas)) {
			var w rbac.Window
			for _, d := range order {
				w = MergeWindow(w, rbac.Window{Gaps: slices.Clone(deltas[d])})
			}
			if i == 0 {
				want = w.Gaps
			} else if !reflect.DeepEqual(w.Gaps, want) {
				t.Fatalf("deltas %+v\nin order %v give\n %+v\nin order %v\n %+v", deltas, order, w.Gaps, permutations(len(deltas))[0], want)
			}
		}
	}
}

func permutations(n int) [][]int {
	if n == 0 {
		return [][]int{nil}
	}
	var out [][]int
	for _, p := range permutations(n - 1) {
		for i := range n {
			out = append(out, slices.Insert(slices.Clone(p), i, n-1))
		}
	}
	return out
}

// A gap a source reports again, such as after a restart, is stored once,
// whether or not its ends are known.
func TestFlushStoresAGapOnce(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	gaps := []rbac.Gap{{From: t0, To: t0.Add(time.Minute), Msg: "lost"}, {From: t0.Add(2 * time.Minute), Msg: "position lost"}, {Msg: "old"}}
	for range 2 {
		if err := s.Flush(ctx, nil, rbac.Window{Cluster: "kind", EventsSeen: 1, Gaps: gaps}, rbac.Cursor{Source: "file:x"}); err != nil {
			t.Fatal(err)
		}
	}
	_, w, err := s.Usage(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	want := []rbac.Gap{gaps[2], gaps[0], gaps[1]}
	if !reflect.DeepEqual(w.Gaps, want) {
		t.Fatalf("stored gaps\n got %+v\nwant %+v", w.Gaps, want)
	}
}

// BenchmarkMergeWindow folds 10 new gaps into a window that holds 1,000.
func BenchmarkMergeWindow(b *testing.B) {
	stored := rbac.Window{}
	for i := range 1000 {
		from := t0.Add(time.Duration(i) * time.Hour)
		stored.Gaps = append(stored.Gaps, rbac.Gap{From: from, To: from.Add(20 * time.Minute), Quiet: i%2 == 0, Msg: "gap"})
	}
	delta := rbac.Window{}
	for i := range 10 {
		from := t0.Add(time.Duration(i*97)*time.Hour + 10*time.Minute)
		delta.Gaps = append(delta.Gaps, rbac.Gap{From: from, To: from.Add(30 * time.Minute), Msg: "gap"})
	}
	for b.Loop() {
		MergeWindow(stored, delta)
	}
}
