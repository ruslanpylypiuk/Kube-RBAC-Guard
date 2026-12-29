package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/ui"
)

// The demo shows one of each: a verdict of every kind, a dangerous permission
// to remove, and a grant too new to judge.
func TestDemoReport(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	var out bytes.Buffer
	if err := runDemo(context.Background(), nil, &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"| `get,list,watch on configmaps` | Used | 31 |",
		"| Critical | ServiceAccount:ci/deployer | ClusterRoleBinding deployer → ClusterRole deployer rule 1 | `get secrets, list secrets, watch secrets` |",
		"| 1 | `get,list,watch on secrets` | Unused | 0 |  | Remove ClusterRole deployer rule 1 |",
		"| `bind,escalate on clusterroles.rbac.authorization.k8s.io` | Unobservable | 0 |",
		"| `get,list,watch on configmaps` | Redundant | 17 |",
		"Rule 1 is unobservable: RoleBinding payments/refund-report was created at ",
		"| ClusterRoleBinding old-backup | ClusterRole old-backup | Delete the binding ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(got)
	}
	if left, err := os.ReadDir(tmp); err != nil || len(left) > 0 {
		t.Errorf("the demo left %v behind (%v)", left, err)
	}
}

// The sample looks collected just now, whenever the demo runs.
func TestDemoEndsNow(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "demo.db")
	if err := collectDemo(context.Background(), dir, db); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runReport(context.Background(), []string{"--db", db, "--cluster", demoCluster, "--rbac", "stored", "--format", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r report.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if age := time.Since(r.Window.End); age < 0 || age > 5*time.Minute {
		t.Errorf("the audit log ends %s ago", age)
	}
	if n := r.Window.EventsMalformed + r.Window.EventsDenied; n > 0 || r.Window.EventsCounted != r.Window.EventsSeen {
		t.Errorf("some of the sample's requests are not counted: %+v", r.Window)
	}
	if len(r.Warnings) > 0 {
		t.Errorf("the report warns: %q", r.Warnings)
	}
	if len(r.Risks.Remove) == 0 || r.Risks.Remove[0].Level != rbac.Critical {
		t.Errorf("no Critical permission to remove: %+v", r.Risks.Remove)
	}
}

func TestDemoServe(t *testing.T) {
	addr, _, what, stop := startServer(t, func(ctx context.Context, args []string) error { return runDemo(ctx, args, io.Discard) },
		"--serve", "--listen", "127.0.0.1:0")
	if what != "auth none, exceptions writable" {
		t.Errorf("serves %q", what)
	}
	code, body := get(t, "http://"+addr+"/api/v1/view?cluster="+demoCluster, nil)
	if code != 200 {
		t.Fatalf("view: %d %s", code, body)
	}
	var v ui.View
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	if v.Held != nil || len(v.Workloads) == 0 || v.DefaultIdle != "7d" || len(v.Report.Risks.Remove) == 0 {
		t.Errorf("held %v, %d workloads, default idle %q, %d risks to remove", v.Held, len(v.Workloads), v.DefaultIdle, len(v.Report.Risks.Remove))
	}
	stop()
}

func TestDemoListenNeedsServe(t *testing.T) {
	_, stderr, code := kbg(t, t.TempDir(), "demo", "--listen", "127.0.0.1:9999")
	if code != 2 || !strings.Contains(stderr, "--listen needs --serve") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}
