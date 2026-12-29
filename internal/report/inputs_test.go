package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

// builtinSnapshot holds Kubernetes' own roles and bindings, marked by the
// bootstrap label, the autoupdate annotation or both, beside roles and
// bindings of the cluster's operators.
const builtinSnapshot = `apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: "system:basic-user", labels: {kubernetes.io/bootstrapping: rbac-defaults}, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules:
  - {apiGroups: [authorization.k8s.io], resources: [selfsubjectaccessreviews, selfsubjectrulesreviews], verbs: [create]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: "system:basic-user", labels: {kubernetes.io/bootstrapping: rbac-defaults}, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:basic-user"}
  subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "system:authenticated"}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: "system:public-info-viewer", labels: {kubernetes.io/bootstrapping: rbac-defaults}, annotations: {rbac.authorization.kubernetes.io/autoupdate: "false"}}
  rules:
  - {apiGroups: [""], resources: [configmaps], verbs: [get]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: "system:public-info-viewer", labels: {kubernetes.io/bootstrapping: rbac-defaults}}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:public-info-viewer"}
  subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "system:authenticated"}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: "system:kube-scheduler", annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules:
  - {apiGroups: [""], resources: [pods], verbs: [get, list, watch]}
  - {apiGroups: [""], resources: [bindings, pods/binding], verbs: [create]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: "system:kube-scheduler", annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:kube-scheduler"}
  subjects: [{apiGroup: rbac.authorization.k8s.io, kind: User, name: "system:kube-scheduler"}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: cluster-admin, labels: {kubernetes.io/bootstrapping: rbac-defaults}, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules:
  - {apiGroups: ["*"], resources: ["*"], verbs: ["*"]}
  - {nonResourceURLs: ["*"], verbs: ["*"]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: alice-admin}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
  subjects: [{apiGroup: rbac.authorization.k8s.io, kind: User, name: alice}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: secret-reader, namespace: legacy}
  rules:
  - {apiGroups: [""], resources: [secrets], verbs: [get, list]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: old-bot, namespace: legacy}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: secret-reader}
  subjects: [{kind: ServiceAccount, name: old-bot, namespace: legacy}]
`

func inputsReport(t *testing.T, snapshot string, usage []rbac.Usage, opts analyze.Options) (Report, map[string]any, string) {
	t.Helper()
	snap, err := rbactest.ParseSnapshot([]byte(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	w := rbactest.Heard(rbac.Window{Cluster: "c", Start: start, End: start.Add(7 * 24 * time.Hour), EventsSeen: 10, EventsCounted: 10,
		NamedResources: []rbac.NamedResource{{Resource: "secrets"}}})
	r := Build(analyze.Analyze(snap, usage, w, opts), start.Add(8*24*time.Hour))
	var js, md bytes.Buffer
	if err := WriteJSON(&js, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteMarkdown(&md, r); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(js.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	return r, raw, md.String()
}

func used(user, verb, resource string, groups ...string) rbac.Usage {
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	return rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "c", Subject: rbac.Subject{Kind: rbac.KindUser, Name: user}, Verb: verb, Resource: resource},
		Groups: append(groups, "system:authenticated"), CommonGroups: append(groups, "system:authenticated"), Count: 1, FirstSeen: at, LastSeen: at}
}

// Kubernetes' own roles and bindings keep their verdicts, but none of them is
// ever proposed for removal, narrowing or deletion: following such advice
// breaks every user or does not last. They count as managed instead. A
// binding of the operator's own to a built-in role stays removable.
func TestBuiltinRBACIsNeverProposedForRemoval(t *testing.T) {
	builtin := map[string]bool{"system:basic-user": true, "system:public-info-viewer": true, "system:kube-scheduler": true, "cluster-admin": true}
	usage := []rbac.Usage{used("alice", "get", "pods"), used("system:kube-scheduler", "list", "pods")}
	for _, system := range []bool{false, true} {
		r, raw, md := inputsReport(t, builtinSnapshot, usage, analyze.Options{IncludeSystem: system})
		for _, rm := range r.RemovableBindings {
			if builtin[rm.Binding.Name] {
				t.Errorf("include-system %v: built-in %s proposed for removal: %+v", system, rm.Binding, rm)
			}
		}
		if len(r.RemovableBindings) != 1 || r.RemovableBindings[0].Binding.Name != "old-bot" {
			t.Errorf("include-system %v: removable bindings %+v, want legacy/old-bot alone", system, r.RemovableBindings)
		}
		if n := raw["managedBindings"]; n != float64(2) {
			t.Errorf("include-system %v: managedBindings = %v, want system:basic-user and system:public-info-viewer", system, n)
		}
		verdicts := 0
		for _, s := range r.Subjects {
			for _, b := range s.Bindings {
				if builtin[b.Role.Name] && !b.Managed.Role {
					t.Errorf("include-system %v: %s not marked managed", system, b.Role)
				}
				for _, rr := range b.Rules {
					if builtin[b.Role.Name] {
						verdicts++
					}
					if rr.Suggestion != nil {
						for _, target := range rr.Suggestion.Targets {
							if builtin[target.Role.Name] {
								t.Errorf("include-system %v: %s → %s rule %d: %s proposed for %v", system, b.Binding, b.Role, rr.RuleIndex, target, rr.Suggestion.Action)
							}
						}
					}
				}
			}
		}
		if verdicts == 0 {
			t.Errorf("include-system %v: the built-in grants lost their verdicts", system)
		}
		for _, row := range append(r.Risks.Remove, r.Risks.Narrow...) {
			if builtin[row.Binding.Name] {
				t.Errorf("include-system %v: risk row proposes changing built-in %s: %+v", system, row.Binding, row)
			}
		}
		for _, bad := range []string{"set the annotation to false", "Remove ClusterRole system:", "Remove ClusterRole cluster-admin", "Delete the binding (subjects: Group:system:authenticated)"} {
			if strings.Contains(md, bad) {
				t.Errorf("include-system %v: markdown says %q", system, bad)
			}
		}
		if want := "Left out: 2 built-in bindings that Kubernetes manages."; !strings.Contains(md, want) {
			t.Errorf("include-system %v: markdown lacks %q", system, want)
		}
	}
}

// A binding to a role that does not exist grants nothing yet, so no finding
// shows it; whoever creates that role grants its rules to the subjects at
// once. Markdown and JSON list it on its own.
func TestBindingsToMissingRolesAreListed(t *testing.T) {
	snapshot := builtinSnapshot + `- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: dangling, namespace: app}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: does-not-exist}
  subjects: [{kind: ServiceAccount, name: ghost}, {kind: ServiceAccount, name: ghost, namespace: app}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: future-admin}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: not-yet}
  subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: ops}]
`
	_, raw, md := inputsReport(t, snapshot, nil, analyze.Options{})
	var got []struct {
		Binding, Role rbac.ObjectRef
		Subjects      []rbac.Subject
	}
	b, _ := json.Marshal(raw["danglingBindings"])
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprint([]any{
		rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: "future-admin"}, rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: "not-yet"},
		[]rbac.Subject{{Kind: rbac.KindGroup, Name: "ops"}},
		rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "app", Name: "dangling"}, rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "app", Name: "does-not-exist"},
		[]rbac.Subject{{Kind: rbac.KindServiceAccount, Namespace: "app", Name: "ghost"}},
	}); len(got) != 2 || fmt.Sprint([]any{got[0].Binding, got[0].Role, got[0].Subjects, got[1].Binding, got[1].Role, got[1].Subjects}) != want {
		t.Errorf("danglingBindings %s", b)
	}
	for _, line := range []string{
		"## Bindings to missing roles",
		"| ClusterRoleBinding future-admin | ClusterRole not-yet | Group:ops |",
		"| RoleBinding app/dangling | Role app/does-not-exist | ServiceAccount:app/ghost |",
	} {
		if !strings.Contains(md, line) {
			t.Errorf("markdown lacks %q", line)
		}
	}

	_, raw, md = inputsReport(t, builtinSnapshot, nil, analyze.Options{})
	if list, ok := raw["danglingBindings"].([]any); !ok || len(list) != 0 {
		t.Errorf("danglingBindings without any: %v", raw["danglingBindings"])
	}
	if strings.Contains(md, "missing roles") {
		t.Error("markdown lists missing roles where there are none")
	}
}
