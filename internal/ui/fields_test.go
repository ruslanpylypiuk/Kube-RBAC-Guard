package ui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

// The snapshot and the workloads are read at once.
func TestFetchReadsSnapshotAndWorkloadsAtOnce(t *testing.T) {
	l := loader(t, collected(t))
	snapshot, workloads := l.Snapshot, l.Workloads
	snapStarted, workStarted := make(chan struct{}), make(chan struct{})
	together := func(mine, other chan struct{}) bool {
		close(mine)
		select {
		case <-other:
			return true
		case <-time.After(time.Second):
			return false
		}
	}
	var snapSaw, workSaw bool
	l.Snapshot = func(ctx context.Context) (rbac.Snapshot, error) {
		snapSaw = together(snapStarted, workStarted)
		return snapshot(ctx)
	}
	l.Workloads = func(ctx context.Context) ([]kube.Workload, error) {
		workSaw = together(workStarted, snapStarted)
		return workloads(ctx)
	}
	in, err := l.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !snapSaw || !workSaw || len(in.Workloads) != 1 {
		t.Errorf("snapshot saw the workloads read %v, workloads saw the snapshot read %v, %d workloads", snapSaw, workSaw, len(in.Workloads))
	}
}

// The view says whether the workloads were listed, so the page does not
// call an identity podless when they were not.
func TestViewSaysWhetherWorkloadsWereRead(t *testing.T) {
	db := collected(t)
	for name, c := range map[string]struct {
		workloads func(context.Context) ([]kube.Workload, error)
		want      bool
	}{
		"listed":        {nil, true},
		"snapshot file": {func(context.Context) ([]kube.Workload, error) { panic("not set") }, false},
		"list failed":   {func(context.Context) ([]kube.Workload, error) { return nil, errors.New("pods is forbidden") }, false},
	} {
		l := loader(t, db)
		switch name {
		case "snapshot file":
			l.Workloads = nil
		case "list failed":
			l.Workloads = c.workloads
		}
		v, err := load(l, 0)
		if err != nil || v.WorkloadsRead != c.want || v.Workloads == nil || len(v.Report.Subjects) != 2 {
			t.Errorf("%s: %v, workloadsRead %v, want %v, %d workloads", name, err, v.WorkloadsRead, c.want, len(v.Workloads))
		}
	}
	v, err := load(loader(t, filepath.Join(t.TempDir(), "none.db")), 0)
	if err != nil || v.WorkloadsRead {
		t.Errorf("before the collector counted anything: %v, workloadsRead %v", err, v.WorkloadsRead)
	}
}

// Coverage is of the whole window, whatever the idle threshold.
func TestViewCoverage(t *testing.T) {
	in := inputsWith(2)
	in.Window.Start = t0.Add(-48 * time.Hour)
	in.Window.Gaps = []rbac.Gap{
		{From: t0.Add(-30 * time.Hour), To: t0.Add(-28 * time.Hour), Quiet: true, Msg: "no record"},
		{From: t0.Add(-10 * time.Hour), To: t0.Add(-9 * time.Hour), Msg: "audit.log was replaced"},
	}
	want := Coverage{Covered: 45 * 3600, Unread: 3600, Quiet: 2 * 3600}
	for _, idle := range []time.Duration{0, 3 * time.Hour} {
		if got := in.View(idle).Coverage; got != want {
			t.Errorf("idle %v: coverage %+v, want %+v", idle, got, want)
		}
	}
}

// The view carries the requests of only the rules whose requests the page
// names: wildcards, and with an idle threshold the rules used before it.
func TestViewSendsTheUsesThePageReads(t *testing.T) {
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- {apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: plain, namespace: demo}, rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: both, namespace: demo}, rules: [{apiGroups: [""], resources: [services], verbs: [get, list]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: wild}, rules: [{apiGroups: [""], resources: [configmaps], verbs: ["*"]}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: plain, namespace: demo}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: plain}, subjects: [{kind: ServiceAccount, name: app, namespace: demo}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: both, namespace: demo}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: both}, subjects: [{kind: ServiceAccount, name: app, namespace: demo}]}
- {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: wild}, roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: wild}, subjects: [{kind: ServiceAccount, name: app, namespace: demo}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	app := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "app"}
	at := func(verb, resource string, last time.Time) rbac.Usage {
		u := use(app, verb, resource, "demo")
		u.FirstSeen, u.LastSeen = last, last
		return u
	}
	in := inputsWith(4)
	in.Snapshot, in.Window.Start = snap, t0.Add(-10*24*time.Hour)
	in.Usage = []rbac.Usage{at("get", "pods", t0), at("get", "configmaps", t0), at("get", "services", t0), at("list", "services", t0.Add(-5*24*time.Hour))}
	bindings := func(uses []RuleUse) []string {
		var out []string
		for _, u := range uses {
			out = append(out, u.Binding.Name)
		}
		slices.Sort(out)
		return out
	}
	whole := in.View(0)
	if got := bindings(whole.Used); strings.Join(got, ",") != "wild" || whole.Earlier != nil {
		t.Errorf("whole window: uses through %v, earlier %v; want only the wildcard's", got, whole.Earlier)
	}
	idle := in.View(3 * 24 * time.Hour)
	if got, earlier := bindings(idle.Used), bindings(idle.Earlier); strings.Join(got, ",") != "both,wild" || strings.Join(earlier, ",") != "both" {
		t.Errorf("3d: uses through %v, earlier through %v; want both,wild and both", got, earlier)
	}
}

// One POST adds several exceptions, all checked before any is stored, and
// one DELETE removes several; each drops the cached views once.
func TestExceptionsInABatch(t *testing.T) {
	db := collected(t)
	s, _, _ := exceptionServer(t, auth.None{}, db)
	h := s.Handler()
	listPods := strings.Replace(deletePods, `"verb":"delete"`, `"verb":"list"`, 1)
	notBound := strings.Replace(deletePods, `"name":"excess"},
		"binding"`, `"name":"other"},
		"binding"`, 1)
	for name, c := range map[string]struct{ body, want string }{
		"empty":       {`[]`, "send between 1 and 500 exceptions"},
		"invalid":     {`[` + deletePods + `,` + strings.Replace(listPods, `"7d"`, `"1d"`, 1) + `]`, "exception 2: duration must be one of 7d, 30d, never"},
		"repeated":    {`[` + deletePods + `,` + deletePods + `]`, "exception 2: the same target as exception 1"},
		"not granted": {`[` + deletePods + `,` + notBound + `]`, "exception 2: ServiceAccount:demo/other is not bound through"},
		"two arrays":  {`[` + deletePods + `] []`, "one JSON object or array expected"},
	} {
		if w := send(h, "POST", "/api/v1/exceptions", c.body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s, want 400 with %q", name, w.Code, w.Body, c.want)
		}
	}
	if got := listed(t, h); len(got) != 0 || s.Exceptions.written() != 0 {
		t.Fatalf("a refused batch stored %d exceptions, %d writes", len(got), s.Exceptions.written())
	}

	w := send(h, "POST", "/api/v1/exceptions", `[`+deletePods+`,`+listPods+`]`)
	var made []rbac.Exception
	if err := json.Unmarshal(w.Body.Bytes(), &made); w.Code != http.StatusCreated || err != nil || len(made) != 2 || made[0].ID == made[1].ID {
		t.Fatalf("batch: %d %s", w.Code, w.Body)
	}
	if s.Exceptions.written() != 1 {
		t.Errorf("%d cache invalidations for one batch", s.Exceptions.written())
	}
	if got := facts(t, h); got.excess["delete"] != rbac.Excepted || got.excess["list"] != rbac.Excepted || len(got.exceptions) != 2 {
		t.Fatalf("after the batch: %+v", got)
	}

	if w := send(h, "DELETE", "/api/v1/exceptions", ""); w.Code != http.StatusBadRequest {
		t.Errorf("DELETE without ids: %d %s", w.Code, w.Body)
	}
	if w := send(h, "DELETE", "/api/v1/exceptions?id=NOSUCH&id=bad-id", ""); w.Code != http.StatusNotFound || s.Exceptions.written() != 1 {
		t.Errorf("DELETE of unknown ids: %d %s, %d writes", w.Code, w.Body, s.Exceptions.written())
	}
	if w := send(h, "DELETE", "/api/v1/exceptions?id="+made[0].ID+"&id="+made[1].ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("batch DELETE: %d %s", w.Code, w.Body)
	}
	if got := listed(t, h); len(got) != 0 || s.Exceptions.written() != 2 {
		t.Errorf("after the batch DELETE: %d exceptions, %d writes", len(got), s.Exceptions.written())
	}
	if got := facts(t, h); got.excess["delete"] != rbac.Unused {
		t.Errorf("after the batch DELETE: %v", got.excess)
	}
}
