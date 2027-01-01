package analyze

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

var start = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func window() rbac.Window {
	return rbactest.Heard(rbac.Window{Cluster: "c", Start: start, End: start.Add(24 * time.Hour), EventsSeen: 1})
}

func sa(ns, name string) rbac.Subject {
	return rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: ns, Name: name}
}

func use(s rbac.Subject, verb, group, resource, ns string, groups ...string) rbac.Usage {
	return rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "c", Subject: s, Verb: verb, APIGroup: group, Resource: resource, Namespace: ns},
		Count: 1, FirstSeen: start, LastSeen: start, Groups: groups}
}

func clusterRole(name string, rules ...rbacv1.PolicyRule) rbacv1.ClusterRole {
	return rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name, ManagedFields: rbactest.Old("rules")}, Rules: rules}
}

func roleBinding(ns, name, role string, subjects ...rbacv1.Subject) rbacv1.RoleBinding {
	return rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, ManagedFields: rbactest.Old("subjects")}, Subjects: subjects,
		RoleRef: rbacv1.RoleRef{Kind: rbac.KindClusterRole, Name: role}}
}

func crb(name, role string, subjects ...rbacv1.Subject) rbacv1.ClusterRoleBinding {
	return rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name, ManagedFields: rbactest.Old("subjects")}, Subjects: subjects,
		RoleRef: rbacv1.RoleRef{Kind: rbac.KindClusterRole, Name: role}}
}

func saSubject(ns, name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}
}

func findings(res Result, binding string) []rbac.Finding {
	var out []rbac.Finding
	for _, f := range res.Findings {
		if f.Grant.Binding.Name == binding {
			out = append(out, f)
		}
	}
	return out
}

var podsRead = rbacv1.PolicyRule{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"pods"}}

// A ClusterRole bound in two namespaces is one edit location: usage in one
// namespace keeps the rule, and narrowing uses both bindings' requests.
func TestSharedRoleIsNeverRemovedForOneBinding(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
		RoleBindings: []rbacv1.RoleBinding{
			roleBinding("a", "ra", "pod-reader", saSubject("a", "x")),
			roleBinding("b", "rb", "pod-reader", saSubject("b", "y")),
		},
	}
	usage := []rbac.Usage{
		use(sa("a", "x"), "get", "", "pods", "a"),
		// y's request is in the wrong namespace for its binding: not credited.
		use(sa("b", "y"), "list", "", "pods", "a"),
	}
	res := Analyze(s, usage, window(), Options{})
	ra, rb := findings(res, "ra")[0], findings(res, "rb")[0]
	if ra.Verdict != rbac.Used || rb.Verdict != rbac.Unused {
		t.Fatalf("verdicts %v %v", ra.Verdict, rb.Verdict)
	}
	if rb.Suggestion == nil || rb.Suggestion.Action != rbac.NarrowRule {
		t.Fatalf("unused binding of a used role must not suggest RemoveRule: %+v", rb.Suggestion)
	}
	if !rb.StaysInRole || ra.StaysInRole {
		t.Errorf("stays in role: ra %v, rb %v; want only the unused rb", ra.StaysInRole, rb.StaysInRole)
	}
	if got := rb.Suggestion.Rules[0].Verbs; len(got) != 1 || got[0] != "get" {
		t.Fatalf("narrowed verbs %v", got)
	}
	if len(res.Removals) != 1 || res.Removals[0].Binding.Name != "rb" || !res.Removals[0].WholeBinding {
		t.Fatalf("removals %+v", res.Removals)
	}
}

// Deleting a binding takes it from the control-plane identities in it too, which
// the report leaves out. It then proposes to remove the subjects it shows.
func TestBindingOfAHiddenSubjectIsNotDeleted(t *testing.T) {
	hidden := saSubject("kube-system", "coredns")
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("both", "pod-reader", saSubject("a", "x"), hidden), crb("system", "pod-reader", hidden)},
	}
	for _, all := range []bool{false, true} {
		res := Analyze(s, nil, window(), Options{IncludeSystem: all})
		want := []Removal{{Binding: rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: "both"}, Role: rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: "pod-reader"},
			WholeBinding: all, Subjects: []rbac.Subject{sa("a", "x")}}}
		if all {
			want[0].Subjects = append(want[0].Subjects, sa("kube-system", "coredns"))
			want = append(want, Removal{Binding: rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: "system"}, Role: want[0].Role, WholeBinding: true, Subjects: want[0].Subjects[1:]})
		}
		if !reflect.DeepEqual(res.Removals, want) {
			t.Errorf("include system %t: removals %+v, want %+v", all, res.Removals, want)
		}
	}
}

// Usage of a child role through its own binding keeps the same rule in the
// aggregated parent, and the reverse.
func TestAggregatedRuleUsageIsShared(t *testing.T) {
	parent := clusterRole("agg", podsRead)
	parent.AggregationRule = &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"agg": "true"}}}}
	child := clusterRole("child", podsRead)
	child.Labels = map[string]string{"agg": "true"}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{parent, child},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("to-parent", "agg", saSubject("a", "p")),
			crb("to-child", "child", saSubject("a", "c")),
		},
	}
	for _, who := range []string{"p", "c"} {
		res := Analyze(s, []rbac.Usage{use(sa("a", who), "get", "", "pods", "a")}, window(), Options{})
		for _, f := range res.Findings {
			if f.Suggestion == nil || f.Suggestion.Action != rbac.NarrowRule {
				t.Fatalf("used by %s: %s got %+v, want NarrowRule", who, f.Grant.Binding.Name, f.Suggestion)
			}
			tg := f.Suggestion.Targets
			if len(tg) != 1 || tg[0].Role.Name != "child" {
				t.Fatalf("edit must target the child, got %+v", tg)
			}
		}
	}
	res := Analyze(s, nil, window(), Options{})
	for _, f := range res.Findings {
		if f.Suggestion == nil || f.Suggestion.Action != rbac.RemoveRule || f.Suggestion.Targets[0].Role.Name != "child" {
			t.Fatalf("unused everywhere: %+v", f.Suggestion)
		}
	}
}

// A Group binding stands in for alice's own binding only when she was in
// the group on every request; otherwise the requests without the group
// needed her binding. bob, always in devs, keeps the devs binding Used.
func TestGroupCoversOnlyWhereAlwaysAMember(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
		RoleBindings: []rbacv1.RoleBinding{
			roleBinding("app", "alice", "pod-reader", rbacv1.Subject{Kind: rbacv1.UserKind, Name: "alice"}),
			roleBinding("app", "devs", "pod-reader", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "devs"}),
		},
	}
	for _, c := range []struct {
		common []string
		want   rbac.Verdict
	}{{[]string{"devs"}, rbac.Redundant}, {nil, rbac.Used}} {
		alice := use(rbac.Subject{Kind: rbac.KindUser, Name: "alice"}, "get", "", "pods", "app", "devs")
		alice.CommonGroups = c.common
		bob := use(rbac.Subject{Kind: rbac.KindUser, Name: "bob"}, "get", "", "pods", "app", "devs")
		bob.CommonGroups = []string{"devs"}
		res := Analyze(s, []rbac.Usage{alice, bob}, window(), Options{})
		if got := findings(res, "alice")[0].Verdict; got != c.want {
			t.Errorf("in devs on every request %v: alice's own binding reads %s, want %s", c.common != nil, got, c.want)
		}
		if got := findings(res, "devs")[0].Verdict; got != rbac.Used {
			t.Errorf("in devs on every request %v: the devs binding reads %s, want Used", c.common != nil, got)
		}
	}
}

// Two grants that cover each other: exactly one becomes Redundant.
func TestRedundantKeepsOneCover(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("r1", podsRead), clusterRole("r2", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("b1", "r1", saSubject("a", "x")),
			crb("b2", "r2", saSubject("a", "x")),
		},
	}
	res := Analyze(s, []rbac.Usage{use(sa("a", "x"), "get", "", "pods", "a")}, window(), Options{})
	redundant := 0
	for _, f := range res.Findings {
		if f.Verdict == rbac.Redundant {
			redundant++
			if len(f.CoveredBy) != 1 {
				t.Errorf("coveredBy %+v", f.CoveredBy)
			}
			other := "b1 → ClusterRole r1 rule 0"
			if f.Grant.Binding.Name == "b1" {
				other = "b2 → ClusterRole r2 rule 0"
			}
			if want := "also allowed by ClusterRoleBinding " + other + ";"; !strings.Contains(f.Note, want) || strings.Contains(f.Note, "coveredBy") {
				t.Errorf("note %q, want it to name %q", f.Note, want)
			}
		}
	}
	if redundant != 1 {
		t.Fatalf("%d redundant grants, want 1: %+v", redundant, res.Findings)
	}
}

func TestWildcardVerbReachesUnobservableVerbs(t *testing.T) {
	star := func(group, resource string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{group}, Resources: []string{resource}}
	}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("r",
			star("rbac.authorization.k8s.io", "clusterroles"),
			star("apps", "deployments"),
			star("", "*"),
			rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"nodes/proxy"}},
			rbacv1.PolicyRule{Verbs: []string{"use"}, APIGroups: []string{"policy"}, Resources: []string{"podsecuritypolicies"}},
		)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "r", saSubject("a", "x"))},
	}
	res := Analyze(s, nil, window(), Options{})
	want := []rbac.Verdict{rbac.Unobservable, rbac.Unused, rbac.Unobservable, rbac.Unobservable, rbac.Unobservable}
	for i, f := range res.Findings {
		if f.Verdict != want[i] {
			t.Errorf("rule %d: %v, want %v (%s)", i, f.Verdict, want[i], f.Reason)
		}
		if f.Verdict == rbac.Unobservable && f.Suggestion != nil && f.Suggestion.Action == rbac.RemoveRule {
			t.Errorf("rule %d: unobservable rule proposed for removal", i)
		}
	}
	if len(res.Removals) != 0 {
		t.Errorf("binding with unobservable grants proposed for removal: %+v", res.Removals)
	}
}

func TestResourceNamesWithoutRecordedNamesAreUnobservable(t *testing.T) {
	named := rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"x"}}
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("r", named)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "r", saSubject("a", "x"))},
	}
	// The request happened, but its name was not recorded.
	usage := []rbac.Usage{use(sa("a", "x"), "get", "", "configmaps", "a")}
	for name, w := range map[string]rbac.Window{
		"no snapshot": window(),
		"recorded mid-window": func() rbac.Window {
			w := window()
			w.NamedResources = []rbac.NamedResource{{APIGroup: "", Resource: "configmaps", Since: start.Add(time.Hour)}}
			return w
		}(),
	} {
		f := Analyze(s, usage, w, Options{}).Findings[0]
		if f.Verdict != rbac.Unobservable || f.Suggestion != nil {
			t.Errorf("%s: %v %+v", name, f.Verdict, f.Suggestion)
		}
	}
	w := window()
	w.NamedResources = []rbac.NamedResource{{APIGroup: "", Resource: "configmaps"}}
	if f := Analyze(s, usage, w, Options{}).Findings[0]; f.Verdict != rbac.Unused {
		t.Errorf("names recorded all window: %v", f.Verdict)
	}
}

// Exclusion hides subjects from the report but never removes their usage:
// a group grant used only by an excluded member is still Used.
func TestExclusionDoesNotHideUsage(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{
			clusterRole("r", podsRead),
			clusterRole("other", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}}),
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("group", "r", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "readers"}),
			crb("system", "other", saSubject("kube-system", "ctrl"), rbacv1.Subject{Kind: rbacv1.UserKind, Name: "system:node:n1"},
				rbacv1.Subject{Kind: rbacv1.UserKind, Name: "root"}),
		},
	}
	usage := []rbac.Usage{
		use(sa("kube-system", "ctrl"), "get", "", "pods", "a", "readers"),
		use(rbac.Subject{Kind: rbac.KindUser, Name: "root"}, "list", "", "pods", "", "system:masters"),
	}
	res := Analyze(s, usage, window(), Options{})
	if len(res.Findings) != 1 || res.Findings[0].Grant.Subject.Name != "readers" || res.Findings[0].Verdict != rbac.Used {
		t.Fatalf("findings %+v", res.Findings)
	}
	if res.Excluded != 3 {
		t.Errorf("excluded %d, want 3", res.Excluded)
	}
	if res.Findings[0].System {
		t.Error("a group grant is not a system finding")
	}
	all := Analyze(s, usage, window(), Options{IncludeSystem: true})
	if len(all.Findings) != 4 {
		t.Fatalf("IncludeSystem: %d findings, want 4", len(all.Findings))
	}
	// IncludeSystem flags the excluded subjects and changes no verdict.
	system := map[string]bool{}
	for _, f := range all.Findings {
		system[f.Grant.Subject.Name] = f.System
		if f.Grant.Subject.Name == "readers" && (f.Verdict != res.Findings[0].Verdict || f.MatchedCount != res.Findings[0].MatchedCount) {
			t.Errorf("IncludeSystem changed the readers finding: %+v", f)
		}
	}
	want := map[string]bool{"readers": false, "ctrl": true, "system:node:n1": true, "root": true}
	if len(system) != len(want) {
		t.Fatalf("system flags %v, want %v", system, want)
	}
	for name, w := range want {
		if system[name] != w {
			t.Errorf("System for %s = %v, want %v", name, system[name], w)
		}
	}
}

func TestExcludedControlPlaneSubjects(t *testing.T) {
	user := func(n string) rbac.Subject { return rbac.Subject{Kind: rbac.KindUser, Name: n} }
	cases := []struct {
		s    rbac.Subject
		want bool
	}{
		{user("system:kube-scheduler"), true},
		{user("system:k3s-controller"), true},
		{user("k3s-cloud-controller-manager"), true},
		{user("kube-apiserver"), true},
		{sa("kube-system", "coredns"), true},
		{sa("demo", "excess"), false},
		{user("alice"), false},
	}
	for _, c := range cases {
		if got := excluded(c.s, nil); got != c.want {
			t.Errorf("excluded(%v) = %v, want %v", c.s, got, c.want)
		}
	}
}

// The API server checks constrained impersonation in authentication.k8s.io.
func TestWildcardOverConstrainedImpersonationIsUnobservable(t *testing.T) {
	for _, resource := range []string{"users", "groups", "serviceaccounts", "nodes"} {
		if len(tupleSpots(tuple{verb: "*", apiGroup: "authentication.k8s.io", resource: resource})) == 0 {
			t.Errorf("* on %s.authentication.k8s.io has no reason", resource)
		}
	}
}

// Ten times the cluster should take about ten times as long. Every namespace
// has ten ServiceAccounts with the same five rules, and one more that writes
// roles and bindings in all of them.
func BenchmarkAnalyze(b *testing.B) {
	for _, namespaces := range []int{100, 1000} {
		deployer := sa("deploy", "deployer")
		s := rbac.Snapshot{
			ClusterRoles: []rbacv1.ClusterRole{
				clusterRole("app", podsRead, rule("get,update", "", "configmaps"), rule("get", "", "secrets"), rule("create,patch", "", "events"), rule("list,watch", "apps", "deployments")),
				clusterRole("deployer", rule("get,create,update", rbacGroup, "roles,rolebindings")),
			},
			ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("deployer", "deployer", saSubject("deploy", "deployer"))},
		}
		var usage []rbac.Usage
		for n := range namespaces {
			ns := fmt.Sprint("ns-", n)
			for i := range 10 {
				name := fmt.Sprint("app-", i)
				s.RoleBindings = append(s.RoleBindings, roleBinding(ns, name, "app", saSubject(ns, name)))
				usage = append(usage, use(sa(ns, name), "get", "", "pods", ns, "system:authenticated"))
			}
			usage = append(usage, use(deployer, "create", rbacGroup, "roles", ns), use(deployer, "update", rbacGroup, "rolebindings", ns))
		}
		b.Run(fmt.Sprintf("%d grants", len(rbac.ExpandGrants(s))), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Analyze(s, usage, window(), Options{})
			}
		})
	}
}
