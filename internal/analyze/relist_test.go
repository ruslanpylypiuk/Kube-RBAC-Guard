package analyze

import (
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// A client that watches listed first, maybe before the window: its list is
// needed at the next restart, so it never reads Unused.
func TestWatchKeepsList(t *testing.T) {
	x := saSubject("a", "x")
	watch := func(resource, ns string) rbac.Usage { return use(sa("a", "x"), "watch", "", resource, ns) }
	apps := func(verb, resource string) rbac.Usage { return use(sa("a", "x"), verb, "apps", resource, "a") }
	for _, tc := range []struct {
		name  string
		rules []rbacv1.PolicyRule
		usage []rbac.Usage
		rule  int // the rule checked
		list  rbac.Verdict
		want  string // what the rule is narrowed to
	}{
		{"list beside the watch", []rbacv1.PolicyRule{rule("get,list,watch", "", "secrets")},
			[]rbac.Usage{watch("secrets", "a")}, 0, rbac.Unobservable, "list,watch secrets"},
		{"list in another rule", []rbacv1.PolicyRule{rule("watch", "", "secrets"), rule("list", "", "secrets")},
			[]rbac.Usage{watch("secrets", "a")}, 1, rbac.Unobservable, ""},
		{"no watch", []rbacv1.PolicyRule{rule("get,list,watch", "", "secrets")},
			[]rbac.Usage{use(sa("a", "x"), "get", "", "secrets", "a")}, 0, rbac.Unused, "get secrets"},
		{"another resource is watched", []rbacv1.PolicyRule{rule("get,list,watch", "", "secrets"), rule("watch", "", "pods")},
			[]rbac.Usage{watch("pods", "a")}, 0, rbac.Unused, ""},
		{"another subject watches", []rbacv1.PolicyRule{rule("get,list,watch", "", "secrets")},
			[]rbac.Usage{use(sa("a", "y"), "watch", "", "secrets", "a")}, 0, rbac.Unused, ""},
		{"list was seen", []rbacv1.PolicyRule{rule("get,list,watch", "", "secrets")},
			[]rbac.Usage{watch("secrets", "a"), use(sa("a", "x"), "list", "", "secrets", "a")}, 0, rbac.Used, "list,watch secrets"},
		{"wildcard resource, list seen of another", []rbacv1.PolicyRule{rule("list,watch", "apps", "*")},
			[]rbac.Usage{apps("watch", "deployments"), apps("watch", "daemonsets"), apps("list", "daemonsets")}, 0, rbac.Used, "list,watch daemonsets,deployments"},
		{"wildcard resource, no list seen", []rbacv1.PolicyRule{rule("list,watch", "apps", "*")},
			[]rbac.Usage{apps("watch", "deployments")}, 0, rbac.Unobservable, "list,watch deployments"},
		{"wildcard verb", []rbacv1.PolicyRule{rule("*", "apps", "deployments")},
			[]rbac.Usage{apps("watch", "deployments")}, 0, rbac.Used, "list,watch deployments"},
		{"a watch grant never gains list", []rbacv1.PolicyRule{rule("get,watch", "", "secrets")},
			[]rbac.Usage{watch("secrets", "a")}, 0, 0, "watch secrets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", tc.rules...)},
				ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "r", x)}}
			f := findings(Analyze(s, tc.usage, window(), Options{}), "b")[tc.rule]
			var list rbac.Verdict
			for _, p := range f.Permissions {
				if p.Verb == "list" || p.Verb == "*" {
					list = p.Verdict
					if p.Verdict == rbac.Unobservable && !strings.Contains(p.Reason, "clients list before they watch") {
						t.Errorf("reason %q", p.Reason)
					}
				}
			}
			if list != tc.list {
				t.Errorf("list reads %v, want %v", list, tc.list)
			}
			var got string
			if f.Suggestion != nil {
				for _, r := range f.Suggestion.Rules {
					got += strings.Join(r.Verbs, ",") + " " + strings.Join(r.Resources, ",")
				}
			}
			if got != tc.want {
				t.Errorf("narrowed to %q, want %q", got, tc.want)
			}
		})
	}
}

// The watch counts only where the binding reaches.
func TestWatchKeepsListInScope(t *testing.T) {
	s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", rule("list", "", "secrets"))},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "ra", "r", saSubject("a", "x")), roleBinding("b", "rb", "r", saSubject("a", "x"))}}
	res := Analyze(s, []rbac.Usage{use(sa("a", "x"), "watch", "", "secrets", "a")}, window(), Options{})
	if ra, rb := findings(res, "ra")[0], findings(res, "rb")[0]; ra.Verdict != rbac.Unobservable || rb.Verdict != rbac.Unused {
		t.Errorf("verdicts %v %v, want Unobservable in a and Unused in b", ra.Verdict, rb.Verdict)
	} else if ra.Suggestion != nil {
		t.Errorf("the shared rule must stay: %+v", ra.Suggestion)
	}
}

// A grant that alone holds the list a watch implies is not Redundant to one
// that covers the watch.
func TestWatchKeepsListFromRedundant(t *testing.T) {
	x := saSubject("a", "x")
	s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("full", rule("*", "apps", "deployments")), clusterRole("watch", rule("watch", "apps", "deployments"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("full", "full", x), crb("watch", "watch", x)}}
	res := Analyze(s, []rbac.Usage{use(sa("a", "x"), "watch", "apps", "deployments", "a")}, window(), Options{})
	if f := findings(res, "full")[0]; f.Verdict != rbac.Used {
		t.Errorf("full reads %v, want Used", f.Verdict)
	}
	if f := findings(res, "watch")[0]; f.Verdict != rbac.Redundant {
		t.Errorf("watch reads %v, want Redundant", f.Verdict)
	}
}

// The dangerous list follows: list secrets moves from Remove to Review.
func TestWatchMovesListToReview(t *testing.T) {
	s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", rule("get,list,watch", "", "secrets"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "r", saSubject("a", "x"))}}
	risks := Analyze(s, []rbac.Usage{use(sa("a", "x"), "watch", "", "secrets", "a")}, window(), Options{}).Risks
	verbs := func(rows []rbac.RiskRow) string {
		var out []string
		for _, r := range rows {
			for _, p := range r.Permissions {
				out = append(out, p.Verb)
			}
		}
		return strings.Join(out, ",")
	}
	if rm, rv := verbs(risks.Remove), verbs(risks.Review); rm != "get" || rv != "list" {
		t.Errorf("remove %q, review %q; want get and list", rm, rv)
	}
}
