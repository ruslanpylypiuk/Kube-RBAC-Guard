package analyze

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func exceptionFor(id string, f rbac.Finding, scope rbac.Scope) rbac.Exception {
	return rbac.Exception{ID: id, Cluster: "c", Target: rbac.Target{Subject: f.Grant.Subject, Binding: f.Grant.Binding, Role: f.Grant.Role, Scope: scope}}
}

func verdicts(f rbac.Finding) map[string]rbac.Verdict {
	out := map[string]rbac.Verdict{}
	for _, p := range f.Permissions {
		out[p.Verb+" "+p.Resource] = p.Verdict
	}
	return out
}

func narrowedTo(f rbac.Finding) string {
	if f.Suggestion == nil {
		return "-"
	}
	if f.Suggestion.Action == rbac.RemoveRule {
		return "remove"
	}
	var out []string
	for _, r := range f.Suggestion.Rules {
		out = append(out, strings.Join(r.Verbs, ",")+" "+strings.Join(r.Resources, ","))
	}
	return strings.Join(out, "; ")
}

// An exception turns never-used permissions into Excepted, never used or
// unobservable ones. Excepted permissions stay in the narrowed rule, an
// excepted rule is not proposed for removal, and a binding whose only
// never-used grants are excepted is not a removable binding.
func TestExceptionsKeepNeverUsedPermissions(t *testing.T) {
	pods := rbacv1.PolicyRule{Verbs: []string{"get", "list", "watch", "delete"}, APIGroups: []string{""}, Resources: []string{"pods"}}
	secrets := rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}}
	psp := rbacv1.PolicyRule{Verbs: []string{"use"}, APIGroups: []string{"policy"}, Resources: []string{"podsecuritypolicies"}}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("app", pods, secrets, psp), clusterRole("reader", secrets)},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("demo", "excess", "app", saSubject("demo", "excess"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("backup", "reader", saSubject("demo", "backup")),
		},
	}
	usage := []rbac.Usage{use(sa("demo", "excess"), "get", "", "pods", "demo"), use(sa("demo", "excess"), "list", "", "pods", "demo")}
	plain := Analyze(s, usage, window(), Options{})
	rule := func(res Result, binding string, i int) rbac.Finding { return findings(res, binding)[i] }
	removable := func(res Result) []string {
		var out []string
		for _, rm := range res.Removals {
			out = append(out, rm.Binding.Name)
		}
		return out
	}
	if narrowedTo(rule(plain, "excess", 0)) != "get,list pods" || narrowedTo(rule(plain, "excess", 1)) != "remove" ||
		!slices.Equal(removable(plain), []string{"backup"}) {
		t.Fatalf("without exceptions: %s, %s, removable %v", narrowedTo(rule(plain, "excess", 0)), narrowedTo(rule(plain, "excess", 1)), removable(plain))
	}

	excess0, excess1, backup := rule(plain, "excess", 0), rule(plain, "excess", 1), rule(plain, "backup", 0)
	getSecrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	deletePods, _ := rbac.PermissionScope(0, "delete", "", "pods", "")
	rule0, _ := rbac.RuleScope(0)
	opts := Options{Exceptions: []rbac.Exception{
		exceptionFor("secrets", excess1, getSecrets),
		exceptionFor("delete", excess0, deletePods),
		// Another subject's exception covers nothing here.
		exceptionFor("other", backup, rbac.BindingScope()),
	}}
	opts.Exceptions[2].Subject.Name = "someone-else"
	res := Analyze(s, usage, window(), opts)

	r0, r1, r2 := rule(res, "excess", 0), rule(res, "excess", 1), rule(res, "excess", 2)
	if v := verdicts(r0); r0.Verdict != rbac.Used || v["get pods"] != rbac.Used || v["list pods"] != rbac.Used ||
		v["watch pods"] != rbac.Unused || v["delete pods"] != rbac.Excepted || r0.Permissions[3].Exception != "delete" {
		t.Errorf("rule 0: %v %v", r0.Verdict, v)
	}
	if narrowedTo(r0) != "delete,get,list pods" {
		t.Errorf("rule 0 narrowed to %s, want the excepted delete kept and watch dropped", narrowedTo(r0))
	}
	if r1.Verdict != rbac.Excepted || r1.Permissions[0].Verdict != rbac.Excepted || r1.Permissions[0].Exception != "secrets" || r1.Suggestion != nil {
		t.Errorf("rule 1: %v %+v %+v", r1.Verdict, r1.Permissions, r1.Suggestion)
	}
	if r2.Verdict != rbac.Unobservable || r2.Permissions[0].Verdict != rbac.Unobservable {
		t.Errorf("rule 2: %v %+v", r2.Verdict, r2.Permissions)
	}
	if b := rule(res, "backup", 0); b.Verdict != rbac.Unused || !slices.Equal(removable(res), []string{"backup"}) {
		t.Errorf("another subject's exception applied: %v, removable %v", b.Verdict, removable(res))
	}
	if len(res.Exceptions) != 3 {
		t.Errorf("result lists %d exceptions", len(res.Exceptions))
	}

	// A rule or the whole binding excepts only what was never used: used
	// stays used, unobservable stays unobservable, and of overlapping
	// exceptions the one that lasts longest names the permission.
	week := exceptionFor("week", excess0, rule0)
	week.Until = start.Add(7 * 24 * time.Hour)
	wide := Analyze(s, usage, window(), Options{Exceptions: []rbac.Exception{week, exceptionFor("binding", excess0, rbac.BindingScope())}})
	w0, w2 := rule(wide, "excess", 0), rule(wide, "excess", 2)
	if v := verdicts(w0); w0.Verdict != rbac.Used || v["get pods"] != rbac.Used || v["list pods"] != rbac.Used ||
		v["watch pods"] != rbac.Excepted || v["delete pods"] != rbac.Excepted || w0.Permissions[2].Exception != "binding" || w0.Suggestion != nil {
		t.Errorf("rule scope: %v %v %+v", w0.Verdict, v, w0.Suggestion)
	}
	if w2.Verdict != rbac.Unobservable || w2.Permissions[0].Verdict != rbac.Unobservable || w2.Permissions[0].Exception != "" {
		t.Errorf("binding scope on an unobservable rule: %v %+v", w2.Verdict, w2.Permissions)
	}

	// The only never-used grant of a binding, excepted: the binding stays.
	kept := Analyze(s, usage, window(), Options{Exceptions: []rbac.Exception{exceptionFor("b", backup, rbac.BindingScope())}})
	if b := rule(kept, "backup", 0); b.Verdict != rbac.Excepted || len(removable(kept)) != 0 {
		t.Errorf("excepted binding: %v, removable %v", b.Verdict, removable(kept))
	}
}

// A subject scope keeps every never-used permission of the subject, in every
// binding, and leaves used, unobservable and other subjects' permissions be;
// none of its bindings is then removable.
func TestSubjectExceptionKeepsAllItsFindings(t *testing.T) {
	pods := rbacv1.PolicyRule{Verbs: []string{"get", "delete"}, APIGroups: []string{""}, Resources: []string{"pods"}}
	secrets := rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}}
	psp := rbacv1.PolicyRule{Verbs: []string{"use"}, APIGroups: []string{"policy"}, Resources: []string{"podsecuritypolicies"}}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("app", pods, psp), clusterRole("reader", secrets)},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("demo", "app", "app", saSubject("demo", "app"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("reader", "reader", saSubject("demo", "app"), saSubject("demo", "other")),
		},
	}
	usage := []rbac.Usage{use(sa("demo", "app"), "get", "", "pods", "demo")}
	all := rbac.Exception{ID: "all", Cluster: "c", Target: rbac.Target{Subject: sa("demo", "app"), Scope: rbac.SubjectScope()}}
	if err := all.Validate(); err != nil {
		t.Fatal(err)
	}
	res := Analyze(s, usage, window(), Options{Exceptions: []rbac.Exception{all}})
	byBinding := map[string][]map[string]rbac.Verdict{}
	for _, f := range res.Findings {
		byBinding[f.Grant.Subject.Name+"/"+f.Grant.Binding.Name] = append(byBinding[f.Grant.Subject.Name+"/"+f.Grant.Binding.Name], verdicts(f))
	}
	app, reader, other := byBinding["app/app"], byBinding["app/reader"], byBinding["other/reader"]
	if len(app) != 2 || app[0]["get pods"] != rbac.Used || app[0]["delete pods"] != rbac.Excepted || app[1]["use podsecuritypolicies"] != rbac.Unobservable {
		t.Errorf("app's binding: %v", app)
	}
	if len(reader) != 1 || reader[0]["get secrets"] != rbac.Excepted {
		t.Errorf("app's grant through reader: %v", reader)
	}
	if len(other) != 1 || other[0]["get secrets"] != rbac.Unused {
		t.Errorf("another subject of reader: %v", other)
	}
	for _, rm := range res.Removals {
		for _, sub := range rm.Subjects {
			if sub.Name == "app" {
				t.Errorf("app is still to be taken out of %s", rm.Binding)
			}
		}
	}
}

// A rule shared through one role by two subjects is one edit location: one
// subject's exception keeps the permission in the role for both, and the
// other subject is told to leave the binding instead.
func TestExceptionKeepsASharedRule(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("reader", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("a", "reader", saSubject("a", "x")),
			crb("b", "reader", saSubject("b", "y")),
		},
	}
	plain := Analyze(s, nil, window(), Options{})
	getPods, _ := rbac.PermissionScope(0, "get", "", "pods", "")
	res := Analyze(s, nil, window(), Options{Exceptions: []rbac.Exception{exceptionFor("e", findings(plain, "a")[0], getPods)}})
	a, b := findings(res, "a")[0], findings(res, "b")[0]
	if a.Verdict != rbac.Excepted || b.Verdict != rbac.Unused {
		t.Fatalf("verdicts %v %v", a.Verdict, b.Verdict)
	}
	if narrowedTo(a) != "get pods" || narrowedTo(b) != "get pods" {
		t.Errorf("narrowed to %s and %s, want get pods for both", narrowedTo(a), narrowedTo(b))
	}
	if !strings.Contains(b.Note, "excepted through another binding") || !b.StaysInRole || a.StaysInRole {
		t.Errorf("note %q, stays in role: a %v, b %v", b.Note, a.StaysInRole, b.StaysInRole)
	}
	var names []string
	for _, rm := range res.Removals {
		names = append(names, rm.Binding.Name)
	}
	if !slices.Equal(names, []string{"b"}) {
		t.Errorf("removable %v, want only b", names)
	}
}

// A plan keeps an excepted permission cluster-wide, so a binding used in one
// namespace is then narrowed only in part.
func TestExceptionConfinesABindingInPart(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("app", rbacv1.PolicyRule{Verbs: []string{"get", "delete"}, APIGroups: []string{""}, Resources: []string{"pods"}})},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("app", "app", saSubject("demo", "app"))},
	}
	usage := []rbac.Usage{use(sa("demo", "app"), "get", "", "pods", "demo")}
	plain := Analyze(s, usage, window(), Options{})
	deletePods, _ := rbac.PermissionScope(0, "delete", "", "pods", "")
	opts := Options{Exceptions: []rbac.Exception{exceptionFor("e", findings(plain, "app")[0], deletePods)}}
	for partly, res := range map[bool]Result{false: plain, true: Analyze(s, usage, window(), opts)} {
		if len(res.Confined) != 1 || res.Confined[0].Partly != partly || !slices.Equal(res.Confined[0].Namespaces, []string{"demo"}) {
			t.Errorf("%d exceptions: %+v, want demo alone, in part: %t", len(res.Exceptions), res.Confined, partly)
		}
	}
	if p := Generate(s, usage, window(), opts, []rbac.Subject{sa("demo", "app")})[0]; len(p.Roles) != 2 || p.Roles[0].Namespace != "" || p.Roles[1].Namespace != "demo" {
		t.Errorf("the plan has %+v, want a ClusterRole and a Role in demo", p.Roles)
	}
}

// Following the report shifts the rules after the one it removes. What a
// person excepted there stays excepted: it must not come up for removal next.
func TestExceptionOutlivesARemovedRule(t *testing.T) {
	configMaps := rbacv1.PolicyRule{Verbs: []string{"list"}, APIGroups: []string{""}, Resources: []string{"configmaps"}}
	secrets := rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("app", configMaps, secrets)},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("demo", "app", "app", saSubject("demo", "app"))},
	}
	getSecrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	opts := Options{Exceptions: []rbac.Exception{exceptionFor("monthly", findings(Analyze(s, nil, window(), Options{}), "app")[1], getSecrets)}}
	before := findings(Analyze(s, nil, window(), opts), "app")
	if narrowedTo(before[0]) != "remove" || before[1].Verdict != rbac.Excepted {
		t.Fatalf("rule 0: %s, rule 1: %v, want a rule to remove and an excepted one", narrowedTo(before[0]), before[1].Verdict)
	}
	s.ClusterRoles[0].Rules = s.ClusterRoles[0].Rules[1:]
	res := Analyze(s, nil, window(), opts)
	if f := findings(res, "app")[0]; f.Verdict != rbac.Excepted || f.Permissions[0].Exception != "monthly" || len(res.Removals) != 0 {
		t.Errorf("get secrets reads %v once rule 0 is gone, removals %+v", f.Verdict, res.Removals)
	}
}

// An exception reaches the same permission in the other rules of the role, and
// one of them that is in use still reads Used.
func TestExceptionLeavesAUsedRuleUsed(t *testing.T) {
	named := func(name string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{name}}
	}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("app", named("a"), named("b"))},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("demo", "app", "app", saSubject("demo", "app"))},
	}
	used := use(sa("demo", "app"), "get", "", "secrets", "demo")
	used.Name = "a"
	usage, w := []rbac.Usage{used}, window()
	w.NamedResources = []rbac.NamedResource{{Resource: "secrets"}}
	getSecrets, _ := rbac.PermissionScope(1, "get", "", "secrets", "")
	e := exceptionFor("monthly", findings(Analyze(s, usage, w, Options{}), "app")[1], getSecrets)
	fs := findings(Analyze(s, usage, w, Options{Exceptions: []rbac.Exception{e}}), "app")
	if fs[0].Verdict != rbac.Used || fs[0].Permissions[0].Exception != "" || fs[1].Verdict != rbac.Excepted {
		t.Errorf("rule 0, in use, reads %v (exception %q) and rule 1 %v, want Used and Excepted", fs[0].Verdict, fs[0].Permissions[0].Exception, fs[1].Verdict)
	}
}

// The order of a role's rules grants nothing, so no verdict goes by it, not
// even that of an excepted permission.
func TestExceptedPermissionsIgnoreTheOrderOfRules(t *testing.T) {
	t.Parallel()
	const seed, cases = 20261229, 200
	p := newPipeline(t)
	excepted := 0
	lines := func(res Result) []string {
		var out []string
		for _, f := range res.Findings {
			for _, perm := range f.Permissions {
				out = append(out, fmt.Sprintf("%s %s %s %v: %s %s.%s%s %s", f.Grant.Subject, f.Grant.Binding, f.Grant.Role, f.Grant.Rule,
					perm.Verb, perm.Resource, perm.APIGroup, perm.NonResourceURL, perm.Verdict))
				if perm.Verdict == rbac.Excepted {
					excepted++
				}
			}
		}
		slices.Sort(out)
		return out
	}
	for i := range int64(cases) {
		c := genPlanCluster(rand.New(rand.NewSource(seed + i)))
		usage, w := p.collect(c)
		opts := Options{IncludeSystem: true}
		opts.Exceptions = someExceptions(rand.New(rand.NewSource(i)), Analyze(c.snap, usage, w, opts))
		before := lines(Analyze(c.snap, usage, w, opts))
		// clones: other tests share some of the rules
		for i := range c.snap.ClusterRoles {
			c.snap.ClusterRoles[i].Rules = slices.Clone(c.snap.ClusterRoles[i].Rules)
			slices.Reverse(c.snap.ClusterRoles[i].Rules)
		}
		for i := range c.snap.Roles {
			c.snap.Roles[i].Rules = slices.Clone(c.snap.Roles[i].Rules)
			slices.Reverse(c.snap.Roles[i].Rules)
		}
		after := lines(Analyze(c.snap, usage, w, opts))
		if len(before) != len(after) {
			t.Fatalf("seed %d: %d permissions, and %d with the rules of every role reversed", seed+i, len(before), len(after))
		}
		for j := range before {
			if before[j] != after[j] {
				t.Fatalf("seed %d: with the rules of every role reversed\n  %s\nreads\n  %s", seed+i, before[j], after[j])
			}
		}
	}
	if excepted == 0 {
		t.Error("no permission was excepted")
	}
}
