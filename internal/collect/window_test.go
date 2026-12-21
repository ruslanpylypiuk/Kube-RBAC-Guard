package collect

import (
	"context"
	"fmt"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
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

// windowReads is a store that counts its Window reads.
type windowReads struct {
	store.Writer
	reads int
}

func (s *windowReads) Window(ctx context.Context, cluster string) (rbac.Window, error) {
	s.reads++
	return s.Writer.Window(ctx, cluster)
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
