package ui

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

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
	snap, err := kube.ParseSnapshot([]byte(`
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
