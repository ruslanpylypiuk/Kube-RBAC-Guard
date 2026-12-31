package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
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

// A database written before the window kept an identity opens, keeps its
// window, and is claimed by its first flush.
func TestFirstFlushClaimsAnOlderDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	trunk := strings.Replace(schema, ",\n\tcluster_uid      TEXT   NOT NULL DEFAULT '',\n\taudit_policies   TEXT   NOT NULL DEFAULT '[]'", "", 1)
	if trunk == schema {
		t.Fatal("the schema has no cluster_uid and audit_policies columns to leave out")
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
