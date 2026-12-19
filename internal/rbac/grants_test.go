package rbac

import (
	"reflect"
	"strconv"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var (
	rulePodsRead = rbacv1.PolicyRule{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"pods"}}
	ruleSecrets  = rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}}
	ruleDeploys  = rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}}
	ruleHealthz  = rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz*"}}
)

func sa(ns, name string) Subject { return Subject{Kind: KindServiceAccount, Namespace: ns, Name: name} }

func user(name string) Subject { return Subject{Kind: KindUser, Name: name} }

func key(s Subject, verb, group, resource, ns string) AccessKey {
	return AccessKey{Subject: s, Verb: verb, APIGroup: group, Resource: resource, Namespace: ns}
}

func grantsFor(gs []Grant, binding string) []Grant {
	var out []Grant
	for _, g := range gs {
		if g.Binding.Name == binding {
			out = append(out, g)
		}
	}
	return out
}

func TestExpandGrantsGroupSubject(t *testing.T) {
	s := Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Name: "health"}, Rules: []rbacv1.PolicyRule{ruleHealthz}}},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Name: "devs-health"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "devs"}},
			RoleRef:    rbacv1.RoleRef{Kind: KindClusterRole, Name: "health"},
		}},
	}
	gs := ExpandGrants(s)
	if len(gs) != 1 {
		t.Fatalf("got %d grants, want 1", len(gs))
	}
	g := gs[0]
	if g.Subject != (Subject{Kind: KindGroup, Name: "devs"}) {
		t.Fatalf("subject = %+v", g.Subject)
	}
	k := AccessKey{Subject: user("alice"), Verb: "get", NonResourceURL: "/healthz/etcd"}
	if !g.Allows(k, []string{"devs", "system:authenticated"}) {
		t.Error("group member denied")
	}
	if g.Allows(k, []string{"system:authenticated"}) {
		t.Error("non-member allowed")
	}
}

func TestExpandGrantsRoleBindingToClusterRole(t *testing.T) {
	s := Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Name: "reader"}, Rules: []rbacv1.PolicyRule{rulePodsRead, ruleHealthz}}},
		RoleBindings: []rbacv1.RoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Name: "app-reader", Namespace: "app"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "bot"}},
			RoleRef:    rbacv1.RoleRef{Kind: KindClusterRole, Name: "reader"},
		}},
	}
	gs := ExpandGrants(s)
	if len(gs) != 2 {
		t.Fatalf("got %d grants, want 2", len(gs))
	}
	pods := gs[0]
	if pods.Subject != sa("app", "bot") {
		t.Fatalf("SA namespace not defaulted from the RoleBinding: %+v", pods.Subject)
	}
	if pods.Role != (ObjectRef{Kind: KindClusterRole, Name: "reader"}) || pods.Binding.Namespace != "app" {
		t.Fatalf("grant refs = %+v / %+v", pods.Role, pods.Binding)
	}
	bot := sa("app", "bot")
	if !pods.Allows(key(bot, "get", "", "pods", "app"), nil) {
		t.Error("in-namespace request denied")
	}
	if pods.Allows(key(bot, "get", "", "pods", "other"), nil) {
		t.Error("RoleBinding scope leaked to another namespace")
	}
	if pods.Allows(key(bot, "get", "", "pods", ""), nil) {
		t.Error("RoleBinding allowed a cluster-scoped request")
	}
	if gs[1].Allows(AccessKey{Subject: bot, Verb: "get", NonResourceURL: "/healthz"}, nil) {
		t.Error("RoleBinding allowed a non-resource URL")
	}
}

// A binding that lists a subject twice grants it each rule once: the second
// entry adds no access, so it must not read as a second grant.
func TestExpandGrantsListsASubjectOnce(t *testing.T) {
	s := Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Name: "reader"}, Rules: []rbacv1.PolicyRule{rulePodsRead, ruleSecrets}}},
		RoleBindings: []rbacv1.RoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Name: "dup", Namespace: "app"},
			Subjects: []rbacv1.Subject{
				{Kind: rbacv1.ServiceAccountKind, Name: "bot"},
				{Kind: rbacv1.ServiceAccountKind, Name: "bot", Namespace: "app"},
				{Kind: rbacv1.UserKind, Name: "alice"},
				{Kind: rbacv1.UserKind, Name: "alice"},
			},
			RoleRef: rbacv1.RoleRef{Kind: KindClusterRole, Name: "reader"},
		}},
	}
	var got []string
	for _, g := range ExpandGrants(s) {
		got = append(got, g.Subject.String()+" rule "+strconv.Itoa(g.RuleIndex))
	}
	want := []string{"ServiceAccount:app/bot rule 0", "ServiceAccount:app/bot rule 1", "User:alice rule 0", "User:alice rule 1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("grants %q, want %q", got, want)
	}
}

func TestExpandGrantsSubjects(t *testing.T) {
	s := Snapshot{
		Roles: []rbacv1.Role{{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "a"}, Rules: []rbacv1.PolicyRule{ruleSecrets}}},
		ClusterRoles: []rbacv1.ClusterRole{
			{ObjectMeta: metav1.ObjectMeta{Name: "deploys"}, Rules: []rbacv1.PolicyRule{ruleDeploys}},
		},
		RoleBindings: []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "a"},
				Subjects: []rbacv1.Subject{
					{Kind: rbacv1.UserKind, Name: "system:serviceaccount:a:bot"},
					{Kind: rbacv1.ServiceAccountKind, Name: "other", Namespace: "b"},
				},
				RoleRef: rbacv1.RoleRef{Kind: KindRole, Name: "r"},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "dangling", Namespace: "a"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "x"}},
				RoleRef:    rbacv1.RoleRef{Kind: KindRole, Name: "missing"},
			},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Name: "c"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "no-namespace"}, {Kind: rbacv1.UserKind, Name: "bob"}},
			RoleRef:    rbacv1.RoleRef{Kind: KindClusterRole, Name: "deploys"},
		}},
	}
	gs := ExpandGrants(s)
	if len(grantsFor(gs, "dangling")) != 0 {
		t.Error("binding to a missing role produced grants")
	}
	c := grantsFor(gs, "c")
	if len(c) != 1 || c[0].Subject != user("bob") {
		t.Fatalf("ClusterRoleBinding SA without namespace must never match: %+v", c)
	}
	r := grantsFor(gs, "r")
	if len(r) != 2 {
		t.Fatalf("got %d grants for r, want 2", len(r))
	}
	byUserName := r[1]
	if byUserName.Subject != user("system:serviceaccount:a:bot") {
		t.Fatalf("unexpected order: %+v", r)
	}
	if !byUserName.Allows(key(sa("a", "bot"), "get", "", "secrets", "a"), nil) {
		t.Error("User subject named like a ServiceAccount must cover that ServiceAccount")
	}
	if !r[0].Allows(key(sa("b", "other"), "get", "", "secrets", "a"), nil) {
		t.Error("cross-namespace ServiceAccount subject denied in the binding's namespace")
	}
}

func TestTraceAggregation(t *testing.T) {
	r1 := rulePodsRead
	r2 := ruleDeploys
	r3 := ruleSecrets // present in the parent but in no child: stale
	selector := func(k string) *rbacv1.AggregationRule {
		return &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{k: "true"}}}}
	}
	crs := []rbacv1.ClusterRole{
		{ObjectMeta: metav1.ObjectMeta{Name: "agg-admin"}, AggregationRule: selector("to-admin"), Rules: []rbacv1.PolicyRule{r2, r1}},
		{ObjectMeta: metav1.ObjectMeta{Name: "agg-view", Labels: map[string]string{"to-admin": "true"}}, AggregationRule: selector("to-view"), Rules: []rbacv1.PolicyRule{r1, r2, r3}},
		{ObjectMeta: metav1.ObjectMeta{Name: "child-b", Labels: map[string]string{"to-view": "true"}}, Rules: []rbacv1.PolicyRule{r2, r1}},
		{ObjectMeta: metav1.ObjectMeta{Name: "child-a", Labels: map[string]string{"to-view": "true"}}, Rules: []rbacv1.PolicyRule{r1}},
		{ObjectMeta: metav1.ObjectMeta{Name: "unlabelled"}, Rules: []rbacv1.PolicyRule{r1}},
	}
	ref := func(name string, i int) RuleRef {
		return RuleRef{Role: ObjectRef{Kind: KindClusterRole, Name: name}, RuleIndex: i}
	}
	got := TraceAggregation(crs)
	want := map[RuleRef][]RuleRef{
		ref("agg-view", 0):  {ref("child-a", 0), ref("child-b", 1)},
		ref("agg-view", 1):  {ref("child-b", 0)},
		ref("agg-view", 2):  nil,
		ref("agg-admin", 0): {ref("child-b", 0)},
		ref("agg-admin", 1): {ref("child-a", 0), ref("child-b", 1)},
	}
	if len(got) != len(want) {
		t.Fatalf("traced %d rules, want %d: %v", len(got), len(want), got)
	}
	for k, w := range want {
		if !reflect.DeepEqual(got[k], w) {
			t.Errorf("%v traced to %v, want %v", k, got[k], w)
		}
	}

	s := Snapshot{
		ClusterRoles: crs,
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{{
			ObjectMeta: metav1.ObjectMeta{Name: "admins"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice"}},
			RoleRef:    rbacv1.RoleRef{Kind: KindClusterRole, Name: "agg-admin"},
		}},
	}
	gs := ExpandGrants(s)
	if len(gs) != 2 || !reflect.DeepEqual(gs[1].AggregatedFrom, want[ref("agg-admin", 1)]) {
		t.Fatalf("grant on aggregated parent not traced to children: %+v", gs)
	}
}

func TestNamePatterns(t *testing.T) {
	s := Snapshot{
		Roles: []rbacv1.Role{{Rules: []rbacv1.PolicyRule{
			{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps", "secrets"}, ResourceNames: []string{"x"}},
			rulePodsRead,
		}}},
		ClusterRoles: []rbacv1.ClusterRole{{Rules: []rbacv1.PolicyRule{
			{Verbs: []string{"update"}, APIGroups: []string{"apps"}, Resources: []string{"deployments/scale"}, ResourceNames: []string{"web"}},
		}}},
	}
	got := NamePatterns(s)
	want := []NamedResource{
		{APIGroup: "", Resource: "configmaps"},
		{APIGroup: "", Resource: "secrets"},
		{APIGroup: "apps", Resource: "deployments/scale"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
