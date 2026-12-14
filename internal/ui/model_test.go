package ui

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

// The map's rings, the panel's meter and its "Uses X of Y" come from the
// counts web/model.js makes of a view. An unused permission in a binding that
// Kubernetes maintains along with its role is counted as managed, not as a
// removal candidate, and a role Kubernetes manages offers no rule edits. A
// binding of the operator's own to such a role still counts as unused: it can
// be removed.
func TestModelCountsManagedPermissionsApart(t *testing.T) {
	snap, err := kube.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: system:discovery, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules: [{nonResourceURLs: [/api, /version], verbs: [get]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: system:discovery, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:discovery}
  subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: edit, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list, delete]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: ci-edit, namespace: ci}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
  subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: reader, namespace: ci}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: reader, namespace: ci}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: reader}
  subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
`))
	if err != nil {
		t.Fatal(err)
	}
	ci := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "ci", Name: "ci"}
	api := rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "kind", Subject: ci, Verb: "get", NonResourceURL: "/api"}, Count: 3, FirstSeen: t0, LastSeen: t0}
	w := rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 5, EventsCounted: 5}
	usage := []rbac.Usage{api, use(ci, "list", "pods", "ci")}
	nodes := modelNodes(t, analyze.Analyze(snap, usage, w, analyze.Options{IncludeSystem: true}))
	if len(nodes) != 1 || nodes[0].ID != "ci/ci" {
		t.Fatalf("nodes %+v", nodes)
	}
	// system:discovery: get /api used, get /version managed.
	// edit, bound by ci-edit, which is the operator's: list used, get and delete unused.
	// reader: list used, get unused.
	n := nodes[0]
	if n.Stats.Used != 3 || n.Stats.Unused != 3 || n.Stats.Managed != 1 || n.Stats.Unobs != 0 || n.Stats.Total != 7 {
		t.Errorf("stats %+v, want 3 used, 3 unused, 1 managed of 7", n.Stats)
	}
	// Only reader's rule can be narrowed; edit is restored by the API server.
	if n.Actions.Remove != 0 || n.Actions.Narrow != 1 {
		t.Errorf("actions %+v, want one rule to narrow", n.Actions)
	}

	// An excepted permission leaves the removal candidates, so the ring and
	// the counts, and is counted on its own.
	getPods, _ := rbac.PermissionScope(0, "get", "", "pods", "")
	reader := rbac.Exception{ID: "x", Cluster: "kind", Target: rbac.Target{Subject: ci,
		Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "ci", Name: "reader"},
		Role:    rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "ci", Name: "reader"}, Scope: getPods}}
	excepted := modelNodes(t, analyze.Analyze(snap, usage, w, analyze.Options{IncludeSystem: true, Exceptions: []rbac.Exception{reader}}))[0]
	if s := excepted.Stats; s.Used != 3 || s.Unused != 2 || s.Excepted != 1 || s.Managed != 1 || s.Total != 7 {
		t.Errorf("stats with an exception %+v, want 3 used, 2 unused, 1 excepted, 1 managed of 7", s)
	}
	// reader's rule now keeps get: nothing to narrow there.
	if a := excepted.Actions; a.Remove != 0 || a.Narrow != 0 {
		t.Errorf("actions with an exception %+v, want none", a)
	}
}

type modelNode struct {
	ID      string
	Stats   struct{ Used, Unused, Managed, Excepted, Unobs, Total int }
	Actions struct{ Remove, Narrow int }
}

// modelNodes runs web/model.js with node on the view of res and returns its
// nodes' counts.
func modelNodes(t *testing.T, res analyze.Result) []modelNode {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	view := View{Report: report.Build(res, t0), GeneratedAt: t0,
		Workloads: []kube.Workload{{Namespace: "ci", Kind: "Deployment", Name: "ci", ServiceAccount: "ci", Pods: []string{"ci-1"}}}}
	body, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}

	model, err := filepath.Abs("web/model.js")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := json.Marshal("file://" + filepath.ToSlash(model))
	script := `import { buildModel } from ` + string(src) + `;
let input = '';
for await (const chunk of process.stdin) input += chunk;
const m = buildModel(JSON.parse(input), '');
console.log(JSON.stringify(m.nodes.map(n => ({ id: n.id, stats: n.stats, actions: n.actions }))));`
	cmd := exec.Command(node, "--input-type=module", "-e", script)
	cmd.Stdin = bytes.NewReader(body)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, stderr.String())
	}
	var nodes []modelNode
	if err := json.Unmarshal(out, &nodes); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return nodes
}
