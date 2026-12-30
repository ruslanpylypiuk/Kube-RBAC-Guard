package collect

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// record is an allowed request of alice, received at received and written to
// the log at written.
func record(id, verb string, received, written time.Time) *auditv1.Event {
	return &auditv1.Event{AuditID: types.UID(id), Stage: auditv1.StageResponseComplete, Verb: verb, RequestURI: "/api/v1/namespaces/demo/pods",
		User:      authnv1.UserInfo{Username: "alice"},
		ObjectRef: &auditv1.ObjectReference{Resource: "pods", Namespace: "demo"}, RequestReceivedTimestamp: metav1.NewMicroTime(received),
		StageTimestamp: metav1.NewMicroTime(written), Annotations: map[string]string{"authorization.k8s.io/decision": "allow"}}
}

// A watch opened before logging began ends inside the log with its old
// request time. The window starts when the log does, at the first record
// written; the watch's usage keeps its request time.
func TestWindowStartsAtTheFirstRecordWritten(t *testing.T) {
	opened := time.Date(2026, 12, 18, 19, 56, 55, 0, time.UTC)
	written := time.Date(2026, 12, 18, 20, 49, 0, 0, time.UTC)
	get := written.Add(22 * time.Second)
	st := openStore(t, t.TempDir())
	if err := collect(t, st, replay{record("w", "watch", opened, written), record("g", "get", get, get)}, "file:x"); err != nil {
		t.Fatal(err)
	}
	us, w := result(t, st)
	if !w.Start.Equal(written) || !w.End.Equal(get) {
		t.Errorf("window %s to %s, want %s to %s", w.Start, w.End, written, get)
	}
	if s := w.Seen["verb:watch"]; !s.First.Equal(written) {
		t.Errorf("first watch seen at %s, want %s", s.First, written)
	}
	for _, u := range us {
		if u.Verb == "watch" && !u.FirstSeen.Equal(opened) {
			t.Errorf("watch usage first seen %s, want its request time %s", u.FirstSeen, opened)
		}
	}
}

// A record dated long before the log was read, from a clock that jumped or
// from a sender that made it up, says nothing about the time between. It adds
// its usage, and leaves the window where it was, in the first run and in one
// that resumes.
func TestOldRecordAddsUsageAndNoCoverage(t *testing.T) {
	day := 24 * time.Hour
	start, end := base, base.Add(day)
	old := record("old", "list", base.Add(-20*day), base.Add(-20*day))
	late := record("late", "get", base.Add(-5*time.Second), base.Add(-5*time.Second))
	log := replay{record("a", "get", start, start), late, record("b", "get", end, end)}
	for _, tc := range []struct {
		name string
		runs []replay
	}{
		{"in the first run", []replay{append(slices.Clone(log), old)}},
		{"in a flush of its own", []replay{log, {old}}},
		{"first after a restart", []replay{log, {old, record("c", "get", end, end)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openStore(t, t.TempDir())
			for _, run := range tc.runs {
				if err := collect(t, st, run, "file:x"); err != nil {
					t.Fatal(err)
				}
			}
			us, w := result(t, st)
			if want := late.StageTimestamp.Time; !w.Start.Equal(want) || !w.End.Equal(end) {
				t.Errorf("window %s to %s, want %s to %s", w.Start, w.End, want, end)
			}
			if s, ok := w.Seen["verb:list"]; ok {
				t.Errorf("list requests seen %+v, want none inside the window", s)
			}
			if !slices.ContainsFunc(us, func(u rbac.Usage) bool { return u.Verb == "list" && u.Count == 1 }) {
				t.Errorf("the old request was not counted: %+v", us)
			}
		})
	}
}

// A silence of the log longer than QuietGap, between two records or since
// the stored window's end, is recorded as a quiet gap: nothing was written.
func TestSilenceIsRecordedAsAQuietGap(t *testing.T) {
	at := base.Add
	records := func(offsets ...time.Duration) replay {
		var out replay
		for i, d := range offsets {
			out = append(out, record(string(rune('a'+i)), "get", at(d), at(d)))
		}
		return out
	}
	for _, tc := range []struct {
		name     string
		quietGap time.Duration
		stored   time.Time
		src      replay
		want     []rbac.Gap
	}{
		{"three hours without a record", 10 * time.Minute, time.Time{}, records(0, 10*time.Second, 3*time.Hour+10*time.Second),
			[]rbac.Gap{{From: at(10 * time.Second), To: at(3*time.Hour + 10*time.Second), Quiet: true}}},
		{"records four minutes apart", 10 * time.Minute, time.Time{}, records(0, 4*time.Minute, 8*time.Minute), nil},
		{"quiet gaps off", 0, time.Time{}, records(0, 3*time.Hour), nil},
		{"downtime across a collector restart", 10 * time.Minute, at(-2 * time.Hour), records(0, time.Minute),
			[]rbac.Gap{{From: at(-2 * time.Hour), To: at(0), Quiet: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openStore(t, t.TempDir())
			if !tc.stored.IsZero() {
				if err := st.Flush(context.Background(), nil, rbac.Window{Cluster: "kind", Start: tc.stored, End: tc.stored, EventsSeen: 1},
					rbac.Cursor{Source: "file:x"}); err != nil {
					t.Fatal(err)
				}
			}
			c := New(Config{Cluster: "kind", SourceID: "file:x", FlushInterval: time.Hour, QuietGap: tc.quietGap}, st)
			if err := c.Run(context.Background(), tc.src); err != nil {
				t.Fatal(err)
			}
			_, w := result(t, st)
			if len(w.Gaps) != len(tc.want) {
				t.Fatalf("gaps %+v, want %+v", w.Gaps, tc.want)
			}
			for i, g := range w.Gaps {
				want := tc.want[i]
				if !g.From.Equal(want.From) || !g.To.Equal(want.To) || g.Quiet != want.Quiet || g.Class != "" || g.Msg == "" {
					t.Errorf("gap %+v, want a quiet gap from %s to %s", g, want.From, want.To)
				}
			}
		})
	}
}

// windowReads is a store that counts its Window reads and, once fail is
// set, fails them.
type windowReads struct {
	store.Writer
	reads int
	fail  bool
}

func (s *windowReads) Window(ctx context.Context, cluster string) (rbac.Window, error) {
	s.reads++
	if s.fail {
		return rbac.Window{}, errors.New("window unavailable")
	}
	return s.Writer.Window(ctx, cluster)
}

// meanwhile emits first, runs between and emits then. between stands for
// what happens elsewhere while the collector gets nothing.
type meanwhile struct {
	first, then replay
	between     func() error
}

func (m meanwhile) Run(ctx context.Context, from rbac.Cursor, emit func(*auditv1.Event, rbac.Cursor) error) error {
	if err := m.first.Run(ctx, from, emit); err != nil {
		return err
	}
	if err := m.between(); err != nil {
		return err
	}
	return m.then.Run(ctx, from, emit)
}

// Two writers of one cluster, such as webhook replicas: one gets nothing for
// twelve minutes while the other flushes records. The silence is measured
// from the later of its own last record and the stored window's end.
func TestQuietGapIsMeasuredFromTheClustersWindow(t *testing.T) {
	at := base.Add
	// every returns the other writer's records, one each 30s up to last.
	every := func(last time.Duration) replay {
		var out replay
		for d := 30 * time.Second; d <= last; d += 30 * time.Second {
			out = append(out, record(fmt.Sprintf("b%d", d/time.Second), "get", at(d), at(d)))
		}
		return out
	}
	for _, tc := range []struct {
		name     string
		other    replay
		failRead bool
		want     *rbac.Gap
	}{
		{"no other writer", nil, false, &rbac.Gap{From: at(0), To: at(12 * time.Minute)}},
		{"the other writer was busy", every(11*time.Minute + 30*time.Second), false, nil},
		{"the other writer went silent too", every(time.Minute), false, &rbac.Gap{From: at(time.Minute), To: at(12 * time.Minute)}},
		{"the window cannot be read", every(11*time.Minute + 30*time.Second), true, &rbac.Gap{From: at(0), To: at(12 * time.Minute)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openStore(t, t.TempDir())
			st := &windowReads{Writer: db}
			src := meanwhile{
				first: replay{record("a0", "get", at(0), at(0))},
				then:  replay{record("a12", "get", at(12*time.Minute), at(12*time.Minute))},
				between: func() error {
					st.fail = tc.failRead
					if tc.other == nil {
						return nil
					}
					return collect(t, db, tc.other, "file:b")
				},
			}
			c := New(Config{Cluster: "kind", SourceID: "file:a", FlushInterval: time.Hour, QuietGap: 10 * time.Minute}, st)
			if err := c.Run(context.Background(), src); err != nil {
				t.Fatal(err)
			}
			_, w := result(t, db)
			var quiet []rbac.Gap
			for _, g := range w.Gaps {
				if g.Quiet {
					quiet = append(quiet, g)
				}
			}
			switch {
			case tc.want == nil && len(quiet) > 0:
				t.Errorf("quiet gaps %+v, want none: the cluster's window has a record every 30s", quiet)
			case tc.want != nil && (len(quiet) != 1 || !quiet[0].From.Equal(tc.want.From) || !quiet[0].To.Equal(tc.want.To)):
				t.Errorf("quiet gaps %+v, want one from %s to %s", quiet, tc.want.From, tc.want.To)
			}
		})
	}
}

// A run without silence reads the window once, at start.
func TestWindowIsReadOnceWithoutSilence(t *testing.T) {
	st := &windowReads{Writer: openStore(t, t.TempDir())}
	var src replay
	for i := range 10000 {
		at := base.Add(time.Duration(i) * time.Second)
		src = append(src, record(fmt.Sprintf("r%d", i), "get", at, at))
	}
	c := New(Config{Cluster: "kind", SourceID: "file:x", FlushInterval: time.Hour, QuietGap: 10 * time.Minute}, st)
	if err := c.Run(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	if st.reads != 1 {
		t.Errorf("%d window reads in a run without silence, want 1, at start", st.reads)
	}
}

// The policy the collector is given is stored for the events it read with it.
// A run that reads nothing stores none, and a run without one keeps it.
func TestCollectStoresTheAuditPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendFile(t, path, nil)
	st := openStore(t, dir)
	run := func(policy string) rbac.Window {
		t.Helper()
		src := &source.File{Path: path}
		if err := New(Config{Cluster: "kind", SourceID: src.ID(), FlushInterval: time.Hour, AuditPolicy: policy}, st).Run(context.Background(), src); err != nil {
			t.Fatal(err)
		}
		_, w := result(t, st)
		return w
	}
	if w := run("a"); w.AuditPolicies != nil {
		t.Errorf("a run that read nothing stored %+v", w.AuditPolicies)
	}
	lines := stream(12)
	appendFile(t, path, lines[:4])
	w := run("a")
	a := rbac.AuditPolicy{First: w.Start, Last: w.End, Policy: "a"}
	if w.Start.IsZero() || !reflect.DeepEqual(w.AuditPolicies, []rbac.AuditPolicy{a}) {
		t.Fatalf("policies %+v, want a from %v to %v", w.AuditPolicies, w.Start, w.End)
	}
	appendFile(t, path, lines[4:8])
	if w = run(""); !reflect.DeepEqual(w.AuditPolicies, []rbac.AuditPolicy{a}) {
		t.Errorf("a run without a policy left %+v, want %+v", w.AuditPolicies, a)
	}
	appendFile(t, path, lines[8:])
	if w = run("b"); len(w.AuditPolicies) != 2 || w.AuditPolicies[0] != a || w.AuditPolicies[1].Policy != "b" || !w.AuditPolicies[1].First.After(a.Last) || !w.AuditPolicies[1].Last.Equal(w.End) {
		t.Errorf("policies %+v, want a, then b to %v", w.AuditPolicies, w.End)
	}
}
