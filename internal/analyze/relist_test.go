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

// A client that gets and updates an object creates it only when it is
// missing, maybe before the window: create is needed when the object is next
// missing, so it never reads Unused.
func TestUpkeepKeepsCreate(t *testing.T) {
	const coord = "coordination.k8s.io"
	x, y := sa("a", "x"), sa("a", "y")
	lockers := rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "lockers"}
	lease := func(s rbac.Subject, verb, ns string, groups ...string) rbac.Usage {
		return use(s, verb, coord, "leases", ns, groups...)
	}
	named := func(verb, name string) rbac.Usage {
		u := lease(x, verb, "a")
		u.Name = name
		return u
	}
	status := func(verb string) rbac.Usage {
		u := lease(x, verb, "a")
		u.Subresource = "status"
		return u
	}
	locks := rule("create,delete,get,patch,update", coord, "leases")
	lockNamed := rbacv1.PolicyRule{Verbs: []string{"get", "update"}, APIGroups: []string{coord}, Resources: []string{"leases"}, ResourceNames: []string{"lock"}}
	applyNamed := rbacv1.PolicyRule{Verbs: []string{"create", "patch"}, APIGroups: []string{coord}, Resources: []string{"leases"}, ResourceNames: []string{"lock"}}
	for _, tc := range []struct {
		name    string
		subject rbacv1.Subject
		names   bool // object names of leases were recorded
		rules   []rbacv1.PolicyRule
		usage   []rbac.Usage
		rule    int // the rule checked
		create  rbac.Verdict
		want    string // what the rule is narrowed to
	}{
		{"get and update", saSubject("a", "x"), false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "get", "a"), lease(x, "update", "a")}, 0, rbac.Unobservable, "create,get,update leases"},
		{"get only", saSubject("a", "x"), false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "get", "a")}, 0, rbac.Unused, "get leases"},
		{"update only", saSubject("a", "x"), false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "update", "a")}, 0, rbac.Unused, "update leases"},
		{"different namespaces", saSubject("a", "x"), false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "get", "a"), lease(x, "update", "b")}, 0, rbac.Unused, "get,update leases"},
		{"one group member", lockers, false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "get", "a", "lockers"), lease(x, "update", "a", "lockers")}, 0, rbac.Unobservable, "create,get,update leases"},
		{"different group members", lockers, false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "get", "a", "lockers"), lease(y, "update", "a", "lockers")}, 0, rbac.Unused, "get,update leases"},
		{"patch instead of update", saSubject("a", "x"), false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "get", "a"), lease(x, "patch", "a")}, 0, rbac.Unobservable, "create,get,patch leases"},
		{"patch only, as server-side apply does", saSubject("a", "x"), false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "patch", "a")}, 0, rbac.Unobservable, "create,patch leases"},
		{"patch of a subresource", saSubject("a", "x"), false, []rbacv1.PolicyRule{rule("create,delete,get,patch,update", coord, "leases,leases/status")},
			[]rbac.Usage{status("patch")}, 0, rbac.Unused, "patch leases/status"},
		{"patch by name, create of that name", saSubject("a", "x"), true, []rbacv1.PolicyRule{applyNamed},
			[]rbac.Usage{named("patch", "lock")}, 0, rbac.Unobservable, ""},
		{"patch of another name", saSubject("a", "x"), true, []rbacv1.PolicyRule{applyNamed, rule("patch", coord, "leases")},
			[]rbac.Usage{named("patch", "other")}, 0, rbac.Unused, ""},
		{"a subresource", saSubject("a", "x"), false, []rbacv1.PolicyRule{rule("create,delete,get,patch,update", coord, "leases,leases/status")},
			[]rbac.Usage{status("get"), status("update")}, 0, rbac.Unused, "get,update leases/status"},
		{"another resource", saSubject("a", "x"), false, []rbacv1.PolicyRule{locks, rule("get,update", "", "configmaps")},
			[]rbac.Usage{use(x, "get", "", "configmaps", "a"), use(x, "update", "", "configmaps", "a")}, 0, rbac.Unused, ""},
		{"create seen", saSubject("a", "x"), false, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{lease(x, "get", "a"), lease(x, "update", "a"), lease(x, "create", "a")}, 0, rbac.Used, "create,get,update leases"},
		{"create in another rule", saSubject("a", "x"), true, []rbacv1.PolicyRule{lockNamed, rule("create", coord, "leases")},
			[]rbac.Usage{named("get", "lock"), named("update", "lock")}, 1, rbac.Unobservable, ""},
		{"names recorded, same object", saSubject("a", "x"), true, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{named("get", "lock"), named("update", "lock")}, 0, rbac.Unobservable, "create,get,update leases"},
		{"names recorded, other objects", saSubject("a", "x"), true, []rbacv1.PolicyRule{locks},
			[]rbac.Usage{named("get", "lock"), named("update", "other")}, 0, rbac.Unused, "get,update leases"},
		{"a resourceNames rule never gains create", saSubject("a", "x"), true,
			[]rbacv1.PolicyRule{{Verbs: []string{"create", "get", "update"}, APIGroups: []string{coord}, Resources: []string{"leases"}, ResourceNames: []string{"lock"}}},
			[]rbac.Usage{named("get", "lock"), named("update", "lock")}, 0, rbac.Unused, "get,update leases"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", tc.rules...)},
				ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "r", tc.subject)}}
			w := window()
			if tc.names {
				w.NamedResources = []rbac.NamedResource{{APIGroup: coord, Resource: "leases"}}
			}
			f := findings(Analyze(s, tc.usage, w, Options{}), "b")[tc.rule]
			var create rbac.Verdict
			for _, p := range f.Permissions {
				if p.Verb == "create" && p.Resource == "leases" {
					create = p.Verdict
					if p.Verdict == rbac.Unobservable && !strings.Contains(p.Reason, "when it is missing") {
						t.Errorf("reason %q", p.Reason)
					}
				}
			}
			if create != tc.create {
				t.Errorf("create reads %v, want %v", create, tc.create)
			}
			var got string
			if f.Suggestion != nil {
				for _, r := range f.Suggestion.Rules {
					got += strings.Join(r.Verbs, ",") + " " + strings.Join(r.Resources, ",")
				}
				if tc.create == rbac.Unobservable && got != "" && !strings.Contains(f.Suggestion.Note, "create is kept: get and update of leases."+coord) &&
					!strings.Contains(f.Suggestion.Note, "create is kept: patch of leases."+coord) {
					t.Errorf("note %q does not say why create is kept", f.Suggestion.Note)
				}
			}
			if got != tc.want {
				t.Errorf("narrowed to %q, want %q", got, tc.want)
			}
		})
	}
}

// The get and update count only where the binding reaches.
func TestUpkeepKeepsCreateInScope(t *testing.T) {
	s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", rule("create", "coordination.k8s.io", "leases"))},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "ra", "r", saSubject("a", "x")), roleBinding("b", "rb", "r", saSubject("a", "x"))}}
	usage := []rbac.Usage{use(sa("a", "x"), "get", "coordination.k8s.io", "leases", "a"), use(sa("a", "x"), "update", "coordination.k8s.io", "leases", "a")}
	res := Analyze(s, usage, window(), Options{})
	if ra, rb := findings(res, "ra")[0], findings(res, "rb")[0]; ra.Verdict != rbac.Unobservable || rb.Verdict != rbac.Unused {
		t.Errorf("verdicts %v %v, want Unobservable in a and Unused in b", ra.Verdict, rb.Verdict)
	} else if ra.Suggestion != nil {
		t.Errorf("the shared rule must stay: %+v", ra.Suggestion)
	}
}

// The dangerous create follows: create pods moves from Remove to Review.
func TestUpkeepMovesCreateToReview(t *testing.T) {
	s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", rule("create,get,update", "", "pods"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "r", saSubject("a", "x"))}}
	usage := []rbac.Usage{use(sa("a", "x"), "get", "", "pods", "a"), use(sa("a", "x"), "update", "", "pods", "a")}
	risks := Analyze(s, usage, window(), Options{}).Risks
	verbs := func(rows []rbac.RiskRow) string {
		var out []string
		for _, r := range rows {
			for _, p := range r.Permissions {
				out = append(out, p.Verb)
			}
		}
		return strings.Join(out, ",")
	}
	if rm, rv := verbs(risks.Remove), verbs(risks.Review); rm != "" || rv != "create" {
		t.Errorf("remove %q, review %q; want none and create", rm, rv)
	}
}
