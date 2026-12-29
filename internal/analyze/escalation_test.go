package analyze

import (
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// The API server lets a subject write a role or a binding only if it holds
// what that grants, or escalate or bind, and logs no such check. What it holds
// where it wrote one may be needed for that, and reads Unused otherwise.
func TestWhatASubjectMayGrantIsUnobservable(t *testing.T) {
	const group = "rbac.authorization.k8s.io"
	op := sa("ops", "operator")
	wrote := func(verb, resource, ns string, groups ...string) []rbac.Usage {
		u := use(op, verb, group, resource, ns, groups...)
		u.CommonGroups = groups
		return []rbac.Usage{u}
	}
	named := rule("bind", group, "clusterroles")
	named.ResourceNames = []string{"view"}
	for _, tc := range []struct {
		name  string
		usage []rbac.Usage
		// extra is bound to the operator in the cluster, or in extraNS.
		extra   *rbacv1.PolicyRule
		extraNS string
		// cluster and inA are the verdicts of get secrets, granted by a
		// ClusterRoleBinding and by a RoleBinding in namespace a.
		cluster, inA rbac.Verdict
	}{
		{"no write", nil, nil, "", rbac.Unused, rbac.Unused},
		{"a role read and deleted", append(wrote("get", "roles", "a"), wrote("delete", "roles", "a")...), nil, "", rbac.Unused, rbac.Unused},
		{"a role created", wrote("create", "roles", "a"), nil, "", rbac.Unobservable, rbac.Unobservable},
		{"a role updated", wrote("update", "roles", "a"), nil, "", rbac.Unobservable, rbac.Unobservable},
		{"a binding patched", wrote("patch", "rolebindings", "a"), nil, "", rbac.Unobservable, rbac.Unobservable},
		{"a role in another namespace", wrote("create", "roles", "b"), nil, "", rbac.Unobservable, rbac.Unused},
		{"a cluster role", wrote("create", "clusterroles", ""), nil, "", rbac.Unobservable, rbac.Unused},
		{"a cluster role binding", wrote("create", "clusterrolebindings", ""), nil, "", rbac.Unobservable, rbac.Unused},
		{"a write of something else", []rbac.Usage{use(op, "create", "", "configmaps", "a")}, nil, "", rbac.Unused, rbac.Unused},

		{"a role, with escalate", wrote("create", "roles", "a"), new(rule("escalate", group, "roles")), "", rbac.Unused, rbac.Unused},
		{"a role, with escalate there", wrote("create", "roles", "a"), new(rule("escalate", group, "roles")), "a", rbac.Unused, rbac.Unused},
		{"a role, with escalate elsewhere", wrote("create", "roles", "a"), new(rule("escalate", group, "roles")), "b", rbac.Unobservable, rbac.Unobservable},
		{"a role, with any verb", wrote("create", "roles", "a"), new(rule("*", group, "*")), "", rbac.Unused, rbac.Unused},
		{"a role, with bind", wrote("create", "roles", "a"), new(rule("bind", group, "roles,clusterroles")), "", rbac.Unobservable, rbac.Unobservable},
		{"a role, with escalate on cluster roles", wrote("create", "roles", "a"), new(rule("escalate", group, "clusterroles")), "", rbac.Unobservable, rbac.Unobservable},
		{"a binding, with bind", wrote("create", "rolebindings", "a"), new(rule("bind", group, "roles,clusterroles")), "", rbac.Unused, rbac.Unused},
		{"a binding, with bind on one kind of role", wrote("create", "rolebindings", "a"), new(rule("bind", group, "clusterroles")), "", rbac.Unobservable, rbac.Unobservable},
		{"a binding, with bind on one role", wrote("create", "rolebindings", "a"), &named, "", rbac.Unobservable, rbac.Unobservable},
		{"a cluster role binding, with bind", wrote("create", "clusterrolebindings", ""), new(rule("bind", group, "clusterroles")), "", rbac.Unused, rbac.Unused},
		{"a role, by system:masters", wrote("create", "roles", "a", "system:masters"), nil, "", rbac.Unused, rbac.Unused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := rbac.Snapshot{
				ClusterRoles:        []rbacv1.ClusterRole{clusterRole("secrets", rule("get", "", "secrets"))},
				ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("cluster", "secrets", saSubject("ops", "operator")), crb("other", "secrets", saSubject("ops", "other"))},
				RoleBindings:        []rbacv1.RoleBinding{roleBinding("a", "in-a", "secrets", saSubject("ops", "operator"))},
			}
			if tc.extra != nil {
				s.ClusterRoles = append(s.ClusterRoles, clusterRole("extra", *tc.extra))
				if tc.extraNS != "" {
					s.RoleBindings = append(s.RoleBindings, roleBinding(tc.extraNS, "extra", "extra", saSubject("ops", "operator")))
				} else {
					s.ClusterRoleBindings = append(s.ClusterRoleBindings, crb("extra", "extra", saSubject("ops", "operator")))
				}
			}
			res := Analyze(s, tc.usage, window(), Options{IncludeSystem: true})
			for binding, want := range map[string]rbac.Verdict{"cluster": tc.cluster, "in-a": tc.inA, "other": rbac.Unused} {
				p := permission(t, res, binding, "get", "secrets")
				if p.Verdict != want || (want == rbac.Unobservable) != strings.Contains(p.Reason, "let it grant only what it holds") {
					t.Errorf("%s: get secrets %s (%q), want %s", binding, p.Verdict, p.Reason, want)
				}
			}
		})
	}
}

// A group's permission counts among what its member holds.
func TestWhatAMemberMayGrantIsUnobservable(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("secrets", rule("get", "", "secrets"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("devs", "secrets", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "devs"}),
			crb("ops", "secrets", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "ops"})},
	}
	write := use(rbac.Subject{Kind: rbac.KindUser, Name: "alice"}, "create", "rbac.authorization.k8s.io", "roles", "a", "devs")
	res := Analyze(s, []rbac.Usage{write}, window(), Options{})
	for binding, want := range map[string]rbac.Verdict{"devs": rbac.Unobservable, "ops": rbac.Unused} {
		if p := permission(t, res, binding, "get", "secrets"); p.Verdict != want {
			t.Errorf("%s: get secrets %s (%q), want %s", binding, p.Verdict, p.Reason, want)
		}
	}
}

// Neither a suggestion nor a plan takes from an operator what it may grant:
// a used wildcard stays as written, as the API server compares whole rules.
func TestPlanKeepsWhatASubjectMayGrant(t *testing.T) {
	op := sa("ops", "operator")
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("operator", rule("get,delete", "", "secrets"), rule("*", "apps", "*"),
			rule("create", "rbac.authorization.k8s.io", "roles"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("operator", "operator", saSubject("ops", "operator"))},
	}
	usage := []rbac.Usage{use(op, "create", "rbac.authorization.k8s.io", "roles", "a"), use(op, "get", "apps", "deployments", "a"), use(op, "get", "", "secrets", "a")}
	res := Analyze(s, usage, window(), Options{})
	for _, f := range res.Findings {
		if f.Suggestion != nil {
			t.Errorf("rule %d: suggested %+v", f.Grant.RuleIndex, f.Suggestion)
		}
	}
	plan := Generate(s, usage, window(), Options{}, nil)[0]
	var rules []rbacv1.PolicyRule
	for _, r := range plan.Roles {
		if r.Namespace == "" {
			for _, pr := range r.Rules {
				rules = append(rules, pr.Rule)
			}
		}
	}
	for _, want := range []rbac.Request{
		{Verb: "get", Resource: "secrets", ResourceRequest: true}, {Verb: "delete", Resource: "secrets", ResourceRequest: true},
		{Verb: "anything", APIGroup: "apps", Resource: "anything", ResourceRequest: true},
		{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "roles", ResourceRequest: true},
	} {
		if !slices.ContainsFunc(rules, func(r rbacv1.PolicyRule) bool { return rbac.RuleAllows(want, &r) }) {
			t.Errorf("the plan drops %s %s in the cluster:\n%s", want.Verb, want.Resource, showPlans([]rbac.Plan{plan}))
		}
	}
}
