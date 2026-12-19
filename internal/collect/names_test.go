package collect

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
)

// A name pattern learned when the collector had read only the window's first
// instant starts there, and the request at that instant was stored without
// its object name. The resourceNames rule that allowed it is not Unused.
func TestNamesLearnedAtTheWindowStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	st := openStore(t, dir)
	src := &source.File{Path: path}

	appendFile(t, path, []string{line("r0", "ResponseComplete", "get", "system:serviceaccount:demo:op", "configmaps", 0, "allow")})
	if err := collect(t, st, src, src.ID()); err != nil { // no snapshot, so no names
		t.Fatal(err)
	}

	snap := rbac.Snapshot{
		Roles: []rbacv1.Role{{ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "leader"},
			Rules: []rbacv1.PolicyRule{{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"x"}}}}},
		RoleBindings: []rbacv1.RoleBinding{{ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "leader"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "demo", Name: "op"}},
			RoleRef:  rbacv1.RoleRef{Kind: rbac.KindRole, Name: "leader"}}},
	}
	appendFile(t, path, []string{line("r1", "ResponseComplete", "get", "alice", "pods", 60, "allow")})
	c := New(Config{Cluster: "kind", SourceID: src.ID(), FlushInterval: time.Hour,
		Snapshot: func(context.Context) (rbac.Snapshot, error) { return snap, nil }}, st)
	if err := c.Run(context.Background(), src); err != nil {
		t.Fatal(err)
	}

	usage, w := result(t, st)
	for _, f := range analyze.Analyze(snap, usage, w, analyze.Options{}).Findings {
		if f.Verdict == rbac.Unused {
			t.Errorf("%s reads Unused, but its get at the window's start %s was stored without a name (names %+v)",
				f.Grant.Binding, w.Start, w.NamedResources)
		}
	}
}
