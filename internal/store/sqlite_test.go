package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

var t0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func usage(verb string, count int64, at time.Time, groups ...string) rbac.Usage {
	return rbac.Usage{
		AccessKey: rbac.AccessKey{Cluster: "kind", Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
			Verb: verb, Resource: "pods", Namespace: "demo"},
		Count: count, FirstSeen: at, LastSeen: at, Groups: groups,
	}
}

func open(t *testing.T) *SQLite {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "kbg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestFlushMergesUsageWindowAndCursor(t *testing.T) {
	ctx := context.Background()
	s := open(t)

	c, err := s.Cursor(ctx, "kind", "file:/a")
	if err != nil || c.Position != nil || c.Source != "file:/a" {
		t.Fatalf("empty cursor = %+v, %v", c, err)
	}

	w1 := rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Minute), EventsSeen: 10, EventsCounted: 7, EventsDenied: 1,
		Sources: []string{"file:/a"}, NamedResources: []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}},
		WebhookBatches: rbac.WebhookBatches{Received: 2, Rejected: 1, Throttled: 4}}
	err = s.Flush(ctx, []rbac.Usage{usage("get", 2, t0, "b", "a"), usage("list", 1, t0)}, w1,
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"inode":1,"offset":10}`), Pending: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	w2 := rbac.Window{Cluster: "kind", Start: t0.Add(2 * time.Minute), End: t0.Add(3 * time.Minute), EventsSeen: 5, EventsCounted: 5,
		EventsMalformed: 1, Sources: []string{"file:/a"}, Gaps: []string{"g"},
		NamedResources: []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}, {APIGroup: "", Resource: "secrets", Since: t0.Add(time.Minute)}},
		WebhookBatches: rbac.WebhookBatches{Received: 3}}
	err = s.Flush(ctx, []rbac.Usage{usage("get", 3, t0.Add(2*time.Minute), "c")}, w2,
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"inode":1,"offset":20}`)})
	if err != nil {
		t.Fatal(err)
	}

	us, w, err := s.Usage(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if len(us) != 2 {
		t.Fatalf("got %d usage rows", len(us))
	}
	get := us[0]
	if get.Verb != "get" || get.Count != 5 || !get.FirstSeen.Equal(t0) || !get.LastSeen.Equal(t0.Add(2*time.Minute)) ||
		!reflect.DeepEqual(get.Groups, []string{"a", "b", "c"}) {
		t.Fatalf("merged get = %+v", get)
	}
	if us[1].Groups != nil {
		t.Errorf("empty groups should read back as nil, got %v", us[1].Groups)
	}
	want := rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(3 * time.Minute), EventsSeen: 15, EventsCounted: 12, EventsDenied: 1,
		EventsMalformed: 1, Sources: []string{"file:/a"}, Gaps: []string{"g"},
		NamedResources: []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}, {APIGroup: "", Resource: "secrets", Since: t0.Add(time.Minute)}},
		WebhookBatches: rbac.WebhookBatches{Received: 5, Rejected: 1, Throttled: 4}}
	if !reflect.DeepEqual(w, want) {
		t.Fatalf("window\n got %+v\nwant %+v", w, want)
	}
	c, err = s.Cursor(ctx, "kind", "file:/a")
	if err != nil || string(c.Position) != `{"inode":1,"offset":20}` || c.Pending != nil {
		t.Fatalf("cursor = %+v, %v", c, err)
	}
}

func TestFlushIsOneTransaction(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	good := usage("get", 1, t0)
	bad := usage("get", 1, t0)
	bad.Cluster = "other"
	err := s.Flush(ctx, []rbac.Usage{good, bad}, rbac.Window{Cluster: "kind", EventsSeen: 2},
		rbac.Cursor{Source: "file:/a", Position: []byte(`{"offset":99}`)})
	if err == nil {
		t.Fatal("flush with a foreign cluster succeeded")
	}
	us, w, _ := s.Usage(ctx, "kind")
	c, _ := s.Cursor(ctx, "kind", "file:/a")
	if len(us) != 0 || w.EventsSeen != 0 || c.Position != nil {
		t.Fatalf("failed flush left state behind: %v %+v %+v", us, w, c)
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

// A database written by phase 1 has no webhook batch columns; opening it adds
// them and keeps the stored window.
func TestOpenMigratesPhase1Database(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE windows (cluster TEXT NOT NULL PRIMARY KEY, start_at BIGINT NOT NULL, end_at BIGINT NOT NULL,
		events_seen BIGINT NOT NULL, events_counted BIGINT NOT NULL, events_denied BIGINT NOT NULL, events_malformed BIGINT NOT NULL,
		sources TEXT NOT NULL, named_resources TEXT NOT NULL, gaps TEXT NOT NULL);
		INSERT INTO windows VALUES ('kind', 0, 0, 7, 5, 1, 0, '[]', '[]', '[]');`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.Flush(ctx, nil, rbac.Window{Cluster: "kind", EventsSeen: 1, WebhookBatches: rbac.WebhookBatches{Received: 1}},
		rbac.Cursor{Source: "webhook"}); err != nil {
		t.Fatal(err)
	}
	_, w, err := s.Usage(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if w.EventsSeen != 8 || w.WebhookBatches != (rbac.WebhookBatches{Received: 1}) {
		t.Fatalf("window after migration = %+v", w)
	}
}
