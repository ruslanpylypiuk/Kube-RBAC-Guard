package ui

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

func parsed(t *testing.T, yaml string) rbac.Snapshot {
	t.Helper()
	s, err := rbactest.ParseSnapshot([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// watched fills a new store with 40 days of a log, whose first request is
// long before any preset, and a collector's read of the RBAC 10 minutes ago.
func watched(t *testing.T) (*Loader, func(rbac.Snapshot, time.Time)) {
	t.Helper()
	db := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now()
	excess := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
	early, late := use(excess, "list", "pods", "demo"), use(excess, "get", "pods", "demo")
	early.FirstSeen, early.LastSeen = now.AddDate(0, 0, -40), now.AddDate(0, 0, -40)
	late.FirstSeen, late.LastSeen = now, now
	if err := st.Flush(t.Context(), []rbac.Usage{early, late}, rbactest.Heard(rbac.Window{Cluster: "kind", ClusterUID: "uid", Start: early.FirstSeen, End: now,
		EventsSeen: 4, EventsCounted: 4}), rbac.Cursor{Source: "a"}); err != nil {
		t.Fatal(err)
	}
	observe := func(s rbac.Snapshot, began time.Time) {
		t.Helper()
		o := st.Observe(t.Context(), store.RBACRead{Snapshot: store.Snapshot{Cluster: "kind", RBAC: s, Workloads: rbac.Workloads{Read: true}}, ClusterUID: "uid",
			Began: began, Gap: time.Hour, Publish: true})
		if err := errors.Join(o.History, o.Snapshot); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond) // a step of SQLite's clock
	}
	observe(parsed(t, snapshotYAML), now.Add(-10*time.Minute))
	l := loader(t, db)
	return l, observe
}

// While a collector checks RBAC that stays as it is, the page's views, their
// date and their entity tags stay too, although the history's last check moves
// before every read. All presets, and what was used before one, go by one fold
// per read. The page of one cluster and the fleet's are the same in this.
func TestAMovingCheckChangesNoView(t *testing.T) {
	l, observe := watched(t)
	one, c := newServer(auth.None{}, l.Fetch)
	fleet := &Fleet{Config: one.Config, DB: l.DB, InMemory: 1}
	for name, tc := range map[string]struct {
		h    http.Handler
		s    func() *Server
		wait func()
	}{
		"one cluster": {one.Handler(), func() *Server { return one }, one.bg.Wait},
		"fleet":       {fleet.Handler(), func() *Server { return fleet.open[0].Server }, func() { fleet.open[0].bg.Wait() }},
	} {
		t.Run(name, func(t *testing.T) {
			tags := func() string {
				t.Helper()
				var out []string
				for _, idle := range []string{"", "3d", "7d", "30d"} {
					w := get(tc.h, "/api/v1/view?cluster=kind&idle="+idle)
					if w.Code != http.StatusOK || idle != "" && !strings.Contains(w.Body.String(), `"earlier":[{`) {
						t.Fatalf("idle=%s: %d, or nothing used earlier: %s", idle, w.Code, w.Body)
					}
					out = append(out, w.Header().Get("ETag"))
				}
				return strings.Join(out, " ")
			}
			folds := rbac.Folds.Load()
			first := tags()
			cur := tc.s().cur
			if cur.in.Dates == nil || cur.in.Dates.From.By != rbac.ByRead {
				t.Fatalf("dates %+v, want the collector's", cur.in.Dates)
			}
			if n := rbac.Folds.Load() - folds; n != 1 {
				t.Errorf("%d folds for four views and their earlier uses, want 1", n)
			}
			for range 12 { // an hour
				observe(parsed(t, snapshotYAML), time.Now())
				folds = rbac.Folds.Load()
				c.add(5 * time.Minute)
				tags() // served while the read runs
				tc.wait()
				if got := tags(); got != first {
					t.Fatalf("entity tags %s, want %s", got, first)
				}
				if n := rbac.Folds.Load() - folds; n != 1 {
					t.Errorf("%d folds for one read, want 1", n)
				}
				if next := tc.s().cur; !next.in.At.Equal(cur.in.At) || !next.expires.After(cur.expires) {
					t.Fatalf("inputs of %v that expire at %v, want those of %v, checked again", next.in.At, next.expires, cur.in.At)
				}
			}

			// A new rule changes them, and its date is the collector's read.
			observe(parsed(t, strings.Replace(snapshotYAML, "[get, list, delete]", "[get, list, delete, patch]", 1)), time.Now())
			c.add(5 * time.Minute)
			if tc.s() == one {
				l.Snapshot = func(context.Context) (rbac.Snapshot, error) {
					return parsed(t, strings.Replace(snapshotYAML, "[get, list, delete]", "[get, list, delete, patch]", 1)), nil
				}
			}
			tags()
			tc.wait()
			w := get(tc.h, "/api/v1/view?cluster=kind")
			if !strings.Contains(w.Body.String(), "patch pods was first read in Role demo/excess at") || !strings.Contains(w.Body.String(), `"heldSince":{"at":"`) {
				t.Errorf("a new rule: %s", w.Body)
			}
			observe(parsed(t, snapshotYAML), time.Now())
		})
	}
}

// A summary is not counted again for a history whose check moved: only for
// inputs that changed, or once it is as old as the refresh.
func TestAMovingCheckRecountsNoSummary(t *testing.T) {
	ft := newFleet(t, "a")
	ft.view(t, "a")
	ft.summaries(t)
	first := ft.f.counts["a"]
	for range 4 {
		ft.exec(t, `UPDATE snapshots SET checked_at = checked_at + 1000000`)
		ft.exec(t, `UPDATE history SET checked_at = checked_at + 1000000`)
		ft.c.add(time.Minute)
		s := ft.f.open[0].Server
		if _, err := s.read(); err != nil {
			t.Fatal(err)
		}
		if _, counting := ft.listing(t); counting || !ft.f.counts["a"].at.Equal(first.at) {
			t.Fatalf("counting %v, counted from %v, want %v", counting, ft.f.counts["a"].at, first.at)
		}
	}
}
