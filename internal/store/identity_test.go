package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func flushAs(t *testing.T, s *sqliteStore, uid, offset string) error {
	t.Helper()
	return s.Flush(context.Background(), []rbac.Usage{usage("get", 1, t0)},
		rbac.Window{Cluster: "kind", ClusterUID: uid, Start: t0, End: t0, EventsSeen: 1, Sources: []string{"file:/a"}},
		rbac.Cursor{Source: "file:/a", Position: []byte(offset)})
}

type state struct {
	usage  []rbac.Usage
	window rbac.Window
	cursor rbac.Cursor
}

func stateOf(t *testing.T, s *sqliteStore) state {
	t.Helper()
	us, w, err := s.Usage(context.Background(), "kind")
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Cursor(context.Background(), "kind", "file:/a")
	if err != nil {
		t.Fatal(err)
	}
	return state{us, w, c}
}

// A flush from another cluster under the window's name fails for good,
// names both identities, and changes nothing.
func TestFlushRefusesAnotherCluster(t *testing.T) {
	s := open(t)
	if err := flushAs(t, s, "uid-a", "1"); err != nil {
		t.Fatal(err)
	}
	before := stateOf(t, s)
	err := flushAs(t, s, "uid-b", "2")
	if err == nil {
		t.Fatal("a flush from another cluster succeeded")
	}
	if temporary := (interface{ Temporary() bool })(nil); errors.As(err, &temporary) && temporary.Temporary() {
		t.Errorf("refusal %v is temporary, want permanent", err)
	}
	for _, want := range []string{`cluster "kind"`, s.path, "uid-a", "uid-b", "--cluster"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %s", err, want)
		}
	}
	if after := stateOf(t, s); !reflect.DeepEqual(after, before) {
		t.Fatalf("the refused flush changed the store\n got %+v\nwant %+v", after, before)
	}
}

// The first flush that carries an identity claims the window, whether or
// not the window exists; later flushes of that cluster pass.
func TestFirstFlushWithAnIdentityClaims(t *testing.T) {
	for _, unclaimed := range []bool{false, true} {
		s := open(t)
		if unclaimed {
			if err := flushAs(t, s, "", "1"); err != nil {
				t.Fatal(err)
			}
		}
		for i, off := range []string{"2", "3"} {
			if err := flushAs(t, s, "uid-a", off); err != nil {
				t.Fatalf("flush %d: %v", i, err)
			}
		}
		want := int64(2)
		if unclaimed {
			want = 3
		}
		if got := stateOf(t, s); got.window.ClusterUID != "uid-a" || got.usage[0].Count != want {
			t.Errorf("unclaimed window first %v: owner %q, count %d", unclaimed, got.window.ClusterUID, got.usage[0].Count)
		}
	}
}

// A collector with no identity flushes into a claimed and an unclaimed
// window and changes neither identity.
func TestFlushWithoutAnIdentity(t *testing.T) {
	for _, owner := range []string{"", "uid-a"} {
		s := open(t)
		if err := flushAs(t, s, owner, "1"); err != nil {
			t.Fatal(err)
		}
		if err := flushAs(t, s, "", "2"); err != nil {
			t.Fatalf("owner %q: %v", owner, err)
		}
		if got := stateOf(t, s); got.window.ClusterUID != owner || got.usage[0].Count != 2 {
			t.Errorf("owner %q: after a flush with no identity the owner is %q, count %d", owner, got.window.ClusterUID, got.usage[0].Count)
		}
	}
}

// Two collectors of different clusters that flush a new window at once
// leave one owner and one refusal.
func TestFirstFlushesOfTwoClusters(t *testing.T) {
	for range 20 {
		path := filepath.Join(t.TempDir(), "kbg.db")
		var stores [2]*sqliteStore
		for i := range stores {
			s, err := openSQLite(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			stores[i] = s
		}
		var wg sync.WaitGroup
		var errs [2]error
		uids := [2]string{"uid-a", "uid-b"}
		for i := range stores {
			wg.Go(func() { errs[i] = flushAs(t, stores[i], uids[i], "1") })
		}
		wg.Wait()
		owner := stateOf(t, stores[0]).window.ClusterUID
		switch {
		case errs[0] == nil && errs[1] != nil && owner == "uid-a":
		case errs[1] == nil && errs[0] != nil && owner == "uid-b":
		default:
			t.Fatalf("owner %q, errors %v", owner, errs)
		}
	}
}

// A database written before the window kept an identity opens, keeps its
// window, and is claimed by its first flush.
func TestFirstFlushClaimsAnOlderDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	trunk := strings.Replace(schema, ",\n\tcluster_uid      TEXT   NOT NULL DEFAULT ''", "", 1)
	if trunk == schema {
		t.Fatal("the schema has no cluster_uid column to leave out")
	}
	if _, err := db.Exec(trunk + `INSERT INTO windows (cluster, start_at, end_at, events_seen, events_counted, events_denied,
		events_malformed, sources, named_resources, gaps) VALUES ('kind', 0, 0, 7, 5, 1, 0, '[]', '[]', '[]');`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := flushAs(t, s, "uid-a", "1"); err != nil {
		t.Fatal(err)
	}
	if w := stateOf(t, s).window; w.ClusterUID != "uid-a" || w.EventsSeen != 8 {
		t.Fatalf("window after the first flush: owner %q, %d events; want uid-a, 8", w.ClusterUID, w.EventsSeen)
	}
	if err := flushAs(t, s, "uid-b", "2"); err == nil {
		t.Fatal("a flush from another cluster succeeded")
	}
}
