package rbac

import (
	"reflect"
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The grants to some subjects are those ExpandGrants gives them, whatever else
// their bindings name, and the snapshot stays as it was.
func TestGrantsToSomeSubjects(t *testing.T) {
	rules := []rbacv1.PolicyRule{{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods"}}, {Verbs: []string{"list"}, APIGroups: []string{""}, Resources: []string{"pods"}}}
	bot, alice := rbacv1.Subject{Kind: "ServiceAccount", Name: "bot"}, rbacv1.Subject{Kind: "User", Name: "alice"}
	devs, broken := rbacv1.Subject{Kind: "Group", Name: "devs"}, rbacv1.Subject{Kind: "Robot", Name: "x"}
	s := Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Name: "view"}, Rules: rules},
			{ObjectMeta: metav1.ObjectMeta{Name: "parent"}, Rules: rules[:1], AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{}}}}},
		Roles: []rbacv1.Role{{ObjectMeta: metav1.ObjectMeta{Namespace: "b", Name: "own"}, Rules: rules}},
		RoleBindings: []rbacv1.RoleBinding{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "b", Name: "two"}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "own"}, Subjects: []rbacv1.Subject{alice, broken, bot, bot}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "one"}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}, Subjects: []rbacv1.Subject{bot}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "gone"}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "gone"}, Subjects: []rbacv1.Subject{bot}}},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{ObjectMeta: metav1.ObjectMeta{Name: "all"}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "parent"}, Subjects: []rbacv1.Subject{devs, alice}}},
	}
	all := ExpandGrants(s)
	var subjects []Subject
	for _, g := range all {
		if !slices.Contains(subjects, g.Subject) {
			subjects = append(subjects, g.Subject)
		}
	}
	if len(subjects) < 4 {
		t.Fatalf("subjects %v", subjects)
	}
	for set := range 1 << len(subjects) {
		want := func(s Subject) bool { return set>>slices.Index(subjects, s)&1 == 1 }
		var grants []Grant
		for _, g := range all {
			if want(g.Subject) {
				grants = append(grants, g)
			}
		}
		if got := GrantsTo(s, want); !reflect.DeepEqual(got, grants) {
			t.Errorf("set %b: %+v, want %+v", set, got, grants)
		}
	}
	if !reflect.DeepEqual(ExpandGrants(s), all) || len(s.RoleBindings) != 3 || len(s.RoleBindings[0].Subjects) != 4 {
		t.Error("the snapshot changed")
	}
}
