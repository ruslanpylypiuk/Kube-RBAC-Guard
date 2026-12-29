package collect

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// timedStore keeps nothing but the times of its flushes.
type timedStore struct {
	store.Writer
	flushes []time.Duration
	began   time.Time
}

func (*timedStore) Window(context.Context, string) (rbac.Window, error) { return rbac.Window{}, nil }

func (*timedStore) Cursor(context.Context, string, string) (rbac.Cursor, error) {
	return rbac.Cursor{}, nil
}

func (s *timedStore) Flush(context.Context, []rbac.Usage, rbac.Window, rbac.Cursor) error {
	s.flushes = append(s.flushes, time.Since(s.began))
	return nil
}

// ticking changes the window every second for the given time.
type ticking struct {
	c       *Collector
	run     time.Duration
	started time.Time
}

func (s *ticking) Run(context.Context, rbac.Cursor, func(*auditv1.Event, rbac.Cursor) error) error {
	s.started = time.Now()
	for time.Since(s.started) < s.run {
		s.c.RecordThrottled()
		time.Sleep(time.Second)
	}
	return nil
}

// An API server that takes the list and never answers keeps neither the log
// from being read nor what was read from being stored.
func TestHungRBACReadStopsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &timedStore{began: time.Now()}
		c := New(Config{Cluster: "c", SourceID: "s", Snapshot: func(ctx context.Context) (rbac.Snapshot, error) {
			<-ctx.Done()
			return rbac.Snapshot{}, ctx.Err()
		}}, st)
		src := &ticking{c: c, run: 20 * time.Minute}
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := c.Run(ctx, src); err != nil {
			t.Fatal(err)
		}
		if wait := src.started.Sub(st.began); wait != readTimeout {
			t.Errorf("the source started after %s, want %s", wait, readTimeout)
		}
		longest := time.Duration(0)
		for i := range st.flushes[1:] {
			longest = max(longest, st.flushes[i+1]-st.flushes[i])
		}
		if longest > 2*c.cfg.FlushInterval {
			t.Errorf("no flush for %s, want one every %s: %v", longest, c.cfg.FlushInterval, st.flushes)
		}
	})
}
