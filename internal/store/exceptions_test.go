package store

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func exception(id string, scope rbac.Scope, until time.Time) rbac.Exception {
	return rbac.Exception{ID: id, Cluster: "kind", Target: rbac.Target{
		Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
		Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "demo", Name: "excess"},
		Role:    rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "demo", Name: "excess"},
		Scope:   scope,
	}, Until: until, Reason: "monthly backup", CreatedBy: "alice", CreatedAt: t0}
}

// A database the collector created before exceptions existed reads as
// having none, and the writer neither creates the table nor the file.
func TestExceptionsBeforeTheCollectorMigrates(t *testing.T) {
	dir := t.TempDir()
	if _, err := openSQLiteExceptionWriter(filepath.Join(dir, "missing.db")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "missing.db")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the writer created the database")
	}

	path := filepath.Join(dir, "old.db")
	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE exceptions`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	ctx := context.Background()
	ro, err := openSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if got, err := ro.Exceptions(ctx, "kind"); err != nil || got != nil {
		t.Fatalf("old database: %v %v", got, err)
	}
	w, err := openSQLiteExceptionWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.Put(ctx, exception("a", rbac.BindingScope(), time.Time{})); !errors.Is(err, ErrNoExceptionsTable) {
		t.Fatalf("put on an old database: %v", err)
	}
	if missing, err := w.Delete(ctx, "kind", "a", "b"); len(missing) != 2 || err != nil {
		t.Fatalf("delete on an old database: missing %q, %v; want both", missing, err)
	}
	var tables int
	if err := ro.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table'`).Scan(&tables); err != nil || tables != 4 {
		t.Fatalf("the writer changed the schema: %d tables (%v)", tables, err)
	}

	// The collector's next start adds the table.
	if s, err = openSQLite(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := w.Put(ctx, exception("a", rbac.BindingScope(), time.Time{})); err != nil {
		t.Fatalf("put after the collector opened the database: %v", err)
	}
}
