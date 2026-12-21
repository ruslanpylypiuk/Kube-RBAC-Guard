package store

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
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

// The collector's schema has the table; the UI writes it through a
// connection that only knows exceptions, and reads it read-only.
func TestExceptionsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kbg.db")
	s, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	w, err := openSQLiteExceptionWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	secrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	week := exception("a", secrets, t0.Add(7*24*time.Hour))
	never := exception("b", rbac.BindingScope(), time.Time{})
	other := exception("c", rbac.BindingScope(), time.Time{})
	other.Cluster = "prod"
	for _, e := range []rbac.Exception{week, never, other} {
		if err := w.Put(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	ro, err := openSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	got, err := ro.Exceptions(ctx, "kind")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []rbac.Exception{week, never}) {
		t.Fatalf("read back %+v", got)
	}

	// Excepting the same target again replaces the exception.
	month := exception("d", secrets, t0.Add(30*24*time.Hour))
	month.Reason = "quarterly"
	if err := w.Put(ctx, month); err != nil {
		t.Fatal(err)
	}
	got, _ = ro.Exceptions(ctx, "kind")
	if len(got) != 2 || got[0].ID != "b" || got[1].ID != "d" || got[1].Reason != "quarterly" {
		t.Fatalf("after replacing: %+v", got)
	}

	if ok, err := w.Delete(ctx, "kind", "c"); err != nil || ok {
		t.Fatalf("deleted another cluster's exception: %v %v", ok, err)
	}
	if ok, err := w.Delete(ctx, "kind", "b"); err != nil || !ok {
		t.Fatalf("delete: %v %v", ok, err)
	}
	if got, _ := ro.Exceptions(ctx, "kind"); len(got) != 1 || got[0].ID != "d" {
		t.Fatalf("after delete: %+v", got)
	}

	// A subject's exception names no binding or role; it reads back the
	// same, and excepting the subject again replaces it.
	all := exception("f", rbac.SubjectScope(), time.Time{})
	all.Binding, all.Role = rbac.ObjectRef{}, rbac.ObjectRef{}
	again := all
	again.ID, again.Reason = "g", "rotated weekly"
	for _, e := range []rbac.Exception{all, again} {
		if err := w.Put(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := ro.Exceptions(ctx, "kind"); len(got) != 2 || !reflect.DeepEqual(got[1], again) {
		t.Fatalf("subject exception read back as %+v", got)
	}

	bad := exception("e", rbac.BindingScope(), time.Time{})
	bad.Reason = "two\nlines"
	if err := w.Put(ctx, bad); err == nil {
		t.Error("a reason with a newline was stored")
	}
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
	if ok, err := w.Delete(ctx, "kind", "a"); ok || err != nil {
		t.Fatalf("delete on an old database: %v %v", ok, err)
	}
	var tables int
	if err := ro.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table'`).Scan(&tables); err != nil || tables != 3 {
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
