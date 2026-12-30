package rbac

import (
	"fmt"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSnapshotWith(t *testing.T) {
	verbs := func(v ...string) []rbacv1.PolicyRule {
		return []rbacv1.PolicyRule{{Verbs: v, APIGroups: []string{""}, Resources: []string{"pods"}}}
	}
	meta := func(ns, name string) metav1.ObjectMeta { return metav1.ObjectMeta{Namespace: ns, Name: name} }
	child := metav1.ObjectMeta{Name: "child", Labels: map[string]string{"to": "parent"}}
	// Two parents that select each other end, and a ClusterRole that is not
	// aggregated keeps the rules it has.
	loop := func(name, selects string) rbacv1.ClusterRole {
		return rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"to": name}},
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"to": selects}}}}}
	}
	parent := loop("parent", "parent")
	parent.Rules = verbs("get")
	before := Snapshot{
		Roles:        []rbacv1.Role{{ObjectMeta: meta("a", "r"), Rules: verbs("get")}, {ObjectMeta: meta("b", "r"), Rules: verbs("get")}},
		ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: child, Rules: verbs("get")}, parent, loop("x", "y"), loop("y", "x")},
		RoleBindings: []rbacv1.RoleBinding{{ObjectMeta: meta("a", "b"), RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: KindRole, Name: "r"},
			Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "alice"}, {Kind: "ServiceAccount", Namespace: "a", Name: "bot"}}}},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "b"), RoleRef: rbacv1.RoleRef{Kind: KindClusterRole, Name: "parent"}}},
	}
	diff := func(set Snapshot, deleted ...ObjectRef) string {
		var out string
		for _, c := range Diff(before, before.With(set, deleted)) {
			out += fmt.Sprintf("%s %s", c.Change, c.ObjectRef)
			if c.Rebound {
				out += " rebound"
			}
			out += "; "
		}
		return out
	}
	// The manifest of a binding lacks what the API server fills in, and may
	// list the subjects in another order.
	same := rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "b", Labels: map[string]string{"helm": "2"}}, RoleRef: rbacv1.RoleRef{Kind: KindRole, Name: "r"},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "bot"}, {Kind: "User", Name: "alice"}}}
	rebound := same
	rebound.RoleRef = rbacv1.RoleRef{Kind: KindClusterRole, Name: "child"}
	manifest := loop("parent", "parent") // without the rules, as in git

	for name, tc := range map[string]struct {
		set     Snapshot
		deleted []ObjectRef
		want    string
	}{
		"nothing":                       {},
		"the same objects":              {set: before},
		"what the API server filled in": {set: Snapshot{RoleBindings: []rbacv1.RoleBinding{same}}},
		"an aggregated ClusterRole":     {set: Snapshot{ClusterRoles: []rbacv1.ClusterRole{manifest}}},
		"a child of it": {set: Snapshot{ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: child, Rules: verbs("list")}}},
			want: "changed ClusterRole child; changed ClusterRole parent; "},
		"a child of it deleted": {deleted: []ObjectRef{{Kind: KindClusterRole, Name: "child"}}, want: "deleted ClusterRole child; changed ClusterRole parent; "},
		"one of two namespaces": {set: Snapshot{Roles: []rbacv1.Role{{ObjectMeta: meta("b", "r"), Rules: verbs("list")}}}, want: "changed Role b/r; "},
		"another role":          {set: Snapshot{RoleBindings: []rbacv1.RoleBinding{rebound}}, want: "changed RoleBinding a/b rebound; "},
		"new and deleted": {set: Snapshot{ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{ObjectMeta: meta("", "new")}}},
			deleted: []ObjectRef{{Kind: KindRoleBinding, Namespace: "a", Name: "b"}, {Kind: KindRole, Name: "unknown"}},
			want:    "created ClusterRoleBinding new; deleted RoleBinding a/b; "},
	} {
		if got := diff(tc.set, tc.deleted...); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if got := len(before.Refs()); got != 8 {
		t.Errorf("%d refs, want 8", got)
	}
}
