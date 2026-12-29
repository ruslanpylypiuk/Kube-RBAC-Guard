package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store/storetest"
)

// seedFixture writes the report fixture's usage and window, as cluster
// "fixture", and an exception into a new SQLite database.
func seedFixture(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	raw, err := os.ReadFile("../../internal/report/testdata/usage.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Window rbac.Window  `json:"window"`
		Usage  []rbac.Usage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "from.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Flush(ctx, in.Usage, in.Window, rbac.Cursor{Source: "webhook"}); err != nil {
		t.Fatal(err)
	}
	w, err := store.OpenExceptionWriter(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	getSecrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	if err := w.Put(ctx, rbac.Exception{ID: "x", Cluster: "fixture", Target: rbac.Target{
		Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
		Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "demo", Name: "excess"},
		Role:    rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "demo", Name: "excess"},
		Scope:   getSecrets,
	}, Reason: "monthly backup", CreatedBy: "alice", CreatedAt: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	return db
}

// reportOf returns the JSON report of cluster "fixture" in db, without
// generatedAt.
func reportOf(t *testing.T, db string, flags ...string) map[string]any {
	t.Helper()
	var out bytes.Buffer
	args := append([]string{"--db", db, "--cluster", "fixture", "--snapshot-file", fixtureSnapshot, "--format", "json"}, flags...)
	if err := runReport(context.Background(), args, &out); err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	delete(r, "generatedAt")
	return r
}

// A cluster copied to SQLite, and to Postgres with the password in a file,
// reports as its source does, exceptions included, and a second copy is
// refused.
func TestCopyReportsAsTheSource(t *testing.T) {
	ctx := context.Background()
	from := seedFixture(t)
	want := reportOf(t, from)
	if s, ok := want["summary"].(map[string]any); !ok || s["excepted"] == float64(0) {
		t.Fatalf("the fixture's report excepts nothing: %v", want["summary"])
	}
	type target struct{ db, passwordFile string }
	targets := []target{{db: filepath.Join(t.TempDir(), "to.db")}}
	if os.Getenv("KRG_TEST_POSTGRES") != "" {
		pw := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(pw, []byte(os.Getenv("PGPASSWORD")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, target{storetest.Postgres(t), pw})
		t.Setenv("PGPASSWORD", "not-the-password")
	}
	for _, to := range targets {
		args := []string{"--from", from, "--to", to.db, "--cluster", "fixture"}
		var reportFlags []string
		if to.passwordFile != "" {
			args = append(args, "--to-password-file", to.passwordFile)
			reportFlags = []string{"--db-password-file", to.passwordFile}
		}
		if err := runCopy(ctx, args); err != nil {
			t.Fatal(err)
		}
		if got := reportOf(t, to.db, reportFlags...); !reflect.DeepEqual(got, want) {
			t.Errorf("the report from %s differs from the source's", to.db)
		}
		err := runCopy(ctx, args)
		if err == nil || !strings.Contains(err.Error(), `already holds cluster "fixture"`) {
			t.Errorf("a second copy into %s: %v, want a refusal", to.db, err)
		}
		if got := reportOf(t, to.db, reportFlags...); !reflect.DeepEqual(got, want) {
			t.Errorf("the refused copy changed the report from %s", to.db)
		}
	}
}

// The log of a copy says since when the history it carried goes back, or that
// the source keeps none, and how many births it carried.
func TestCopyLogsTheHistoryItCarried(t *testing.T) {
	dir, from := t.TempDir(), seedFixture(t)
	logs := func(to, want string) {
		t.Helper()
		if _, stderr, code := kbg(t, dir, "copy", "--from", from, "--to", to, "--cluster", "fixture"); code != 0 || !strings.HasSuffix(stderr, want+"\n") {
			t.Errorf("exit %d, stderr %q; want it to end with %q", code, stderr, want)
		}
	}
	logs("without.db", "1 exceptions, 0 ServiceAccount creations, no RBAC history")

	st, err := store.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if o := st.Observe(context.Background(), store.RBACRead{Snapshot: store.Snapshot{Cluster: "fixture"}, ClusterUID: "uid", Began: time.Now()}); o.History != nil {
		t.Fatal(o.History)
	}
	if err := st.RecordBirths(context.Background(), "fixture", "uid", []rbac.Birth{{Namespace: "demo", Name: "late", At: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	x, err := store.ExportCluster(context.Background(), from, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	logs("with.db", "1 exceptions, 1 ServiceAccount creations, RBAC history since "+x.HistoryFrom().Format(time.RFC3339))
}

// Missing flags are a usage error, and a copy that cannot read its source,
// or would send a password where none goes, says why, prints no password and
// creates no target.
func TestCopyRefusals(t *testing.T) {
	dir := t.TempDir()
	from := seedFixture(t)
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "kuberbacguard copy: --from and --to are required\nrun 'kuberbacguard copy -h' for the flags\n"},
		{[]string{"--from", from}, 2, "--from and --to are required"},
		{[]string{"--from", "missing.db", "--to", "new.db"}, 1, "missing.db: no such file or directory"},
		{[]string{"--from", from, "--to", "new.db"}, 1, `holds no window of cluster "default"; it has clusters fixture (pass --cluster)`},
		{[]string{"--from", from, "--to", "new.db", "--cluster", "fixture", "--from-password-file", "pw"}, 1, "a password file is for a postgres:// database"},
		{[]string{"--from", from, "--to", "new.db", "--cluster", "fixture", "--to-password-file", "pw"}, 1, "a password file is for a postgres:// database"},
		{[]string{"--from", "postgres://krg:hunter2@127.0.0.1/krg", "--to", "new.db"}, 1, "the database URL holds a password"},
	} {
		_, stderr, code := kbg(t, dir, append([]string{"copy"}, c.args...)...)
		if code != c.code || !strings.Contains(stderr, c.want) || strings.Contains(stderr, "hunter2") {
			t.Errorf("copy %q: exit %d, stderr %q; want %d and %q", c.args, code, stderr, c.code, c.want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "new.db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a copy that read nothing created its target: %v", err)
	}
	stdout, _, code := kbg(t, dir, "copy", "-h")
	if code != 0 || !strings.Contains(stdout, "usage: kuberbacguard copy") || !strings.Contains(stdout, "-to-password-file") {
		t.Errorf("copy -h: exit %d, stdout %q", code, stdout)
	}
}
