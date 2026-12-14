package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// report applies the exceptions in force at its clock, says so in the
// Markdown, and --ignore-exceptions reports as if there were none.
func TestReportHonoursExceptions(t *testing.T) {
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
	db := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(ctx, in.Usage, in.Window, rbac.Cursor{Source: "file"}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	w, err := store.OpenExceptionWriter(db)
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	getSecrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	if err := w.Put(ctx, rbac.Exception{ID: "x", Cluster: "fixture", Target: rbac.Target{
		Subject: rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"},
		Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "demo", Name: "excess"},
		Role:    rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "demo", Name: "excess"},
		Scope:   getSecrets,
	}, Until: created.Add(7 * 24 * time.Hour), Reason: "monthly backup", CreatedBy: "alice", CreatedAt: created}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	defer func() { now = time.Now }()

	run := func(at time.Time, format string, extra ...string) string {
		t.Helper()
		now = func() time.Time { return at }
		var out bytes.Buffer
		args := append([]string{"--db", db, "--cluster", "fixture", "--snapshot-file", "../../internal/report/testdata/snapshot.yaml", "--format", format}, extra...)
		if err := runReport(ctx, args, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	secrets := func(js string) (rbac.Verdict, int) {
		t.Helper()
		var r report.Report
		if err := json.Unmarshal([]byte(js), &r); err != nil {
			t.Fatal(err)
		}
		for _, s := range r.Subjects {
			if s.Subject.Name == "excess" {
				return s.Bindings[0].Rules[1].Verdict, r.Summary.Excepted
			}
		}
		t.Fatal("no demo/excess in the report")
		return 0, 0
	}

	day := created.Add(24 * time.Hour)
	md := run(day, "markdown")
	for _, want := range []string{
		"| 1 | `get on secrets` | Excepted | 0 |  |  |",
		"- Rule 1, get secrets: Excepted until 2026-12-21 by alice (monthly backup).",
		"## Exceptions",
		"| ServiceAccount:demo/excess | RoleBinding demo/excess → Role demo/excess | get secrets in rule 1 | Excepted until 2026-12-21 by alice (monthly backup) | alice | 2026-12-14 |",
		"19 grants: 10 used, 4 unused, 3 unobservable, 1 redundant, 1 excepted.",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if v, n := secrets(run(day, "json")); v != rbac.Excepted || n != 1 {
		t.Errorf("json: secrets %v, %d excepted", v, n)
	}

	ignored := run(day, "markdown", "--ignore-exceptions")
	if strings.Contains(ignored, "Excepted") || !strings.Contains(ignored, "| 1 | `get on secrets` | Unused | 0 |  | Remove Role demo/excess rule 1 |") {
		t.Errorf("--ignore-exceptions still applies the exception")
	}
	if v, n := secrets(run(day, "json", "--ignore-exceptions")); v != rbac.Unused || n != 0 {
		t.Errorf("json --ignore-exceptions: secrets %v, %d excepted", v, n)
	}

	// A week later the exception has lapsed.
	if v, _ := secrets(run(created.Add(7*24*time.Hour), "json")); v != rbac.Unused {
		t.Errorf("after the week: secrets %v", v)
	}
}
