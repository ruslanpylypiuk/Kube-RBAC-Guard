package analyze

import (
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func rule(verbs, group, resource string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{Verbs: strings.Split(verbs, ","), APIGroups: []string{group}, Resources: strings.Split(resource, ",")}
}

func managed(m metav1.ObjectMeta) metav1.ObjectMeta {
	m.Annotations = map[string]string{autoupdateAnnotation: "true"}
	return m
}

// lists prints the rows of each list, one per line: the list, the binding,
// the level and entries, the permissions, the action and its targets.
func lists(r rbac.Risks) []string {
	var out []string
	for _, l := range []struct {
		name string
		rows []rbac.RiskRow
	}{{"remove", r.Remove}, {"narrow", r.Narrow}, {"review", r.Review}, {"kept", r.Kept}} {
		for _, row := range l.rows {
			var perms []string
			for _, p := range row.Permissions {
				perms = append(perms, p.Verb+" "+p.Resource)
			}
			line := []string{l.name, row.Binding.Name, row.Level.String(), strings.Join(row.IDs, ","), "[" + strings.Join(perms, ", ") + "]"}
			if row.Action != 0 {
				line = append(line, row.Action.String())
			}
			for _, t := range row.Targets {
				line = append(line, t.Role.Name)
			}
			if row.Everyone {
				line = append(line, "everyone")
			}
			out = append(out, strings.Join(line, " "))
		}
	}
	return out
}

func TestRisks(t *testing.T) {
	admin := clusterRole("cluster-admin", rule("*", "*", "*"), rbacv1.PolicyRule{Verbs: []string{"*"}, NonResourceURLs: []string{"*"}})
	admin.ObjectMeta = managed(admin.ObjectMeta)
	getSecrets := clusterRole("reader", rule("get", "", "secrets"))
	app, other := sa("demo", "app"), sa("demo", "other")
	toApp, toOther := saSubject("demo", "app"), saSubject("demo", "other")
	group := func(n string) rbacv1.Subject { return rbacv1.Subject{Kind: rbacv1.GroupKind, Name: n} }
	named := rule("get,bind", "rbac.authorization.k8s.io", "clusterroles")
	named.ResourceNames = []string{"cluster-admin"}
	namedSecret := rule("get", "", "secrets")
	namedSecret.ResourceNames = []string{"tls"}
	namesRecorded := window()
	namesRecorded.NamedResources = []rbac.NamedResource{{Resource: "secrets"}}
	parent := clusterRole("agg", rule("get", "", "secrets"))
	parent.AggregationRule = &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"agg": "true"}}}}
	child := clusterRole("child", rule("get", "", "secrets"), rule("get", "", "pods"))
	child.Labels = map[string]string{"agg": "true"}
	managedChild := *child.DeepCopy()
	managedChild.ObjectMeta = managed(managedChild.ObjectMeta)
	silentGet := eksWindow()
	delete(silentGet.Seen, "verb:get")

	for _, tc := range []struct {
		name     string
		roles    []rbacv1.ClusterRole
		crbs     []rbacv1.ClusterRoleBinding
		rbs      []rbacv1.RoleBinding
		usage    []rbac.Usage
		window   rbac.Window
		opts     Options
		want     []string
		leftOut  [3]int // hidden, managed, excepted
		whyFirst string // of the first review row
		ruleOut  string // what the first narrow row says the log cannot show
	}{
		{
			name: "idle cluster-admin", roles: []rbacv1.ClusterRole{admin}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "cluster-admin", toApp)},
			want: []string{"narrow b Critical full-control [* *] SeparateRole"}, ruleOut: "verb * includes bind",
		},
		{
			name: "cluster-admin that made a single get pods", roles: []rbacv1.ClusterRole{admin}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "cluster-admin", toApp)},
			usage: []rbac.Usage{use(app, "get", "", "pods", "demo")},
			want:  []string{"narrow b Critical full-control [* *] SeparateRole"}, ruleOut: "verb * includes bind",
		},
		{
			name: "the operator's own admin role, for one subject", roles: []rbacv1.ClusterRole{clusterRole("own", rule("*", "*", "*"))},
			rbs:   []rbacv1.RoleBinding{roleBinding("demo", "b", "own", toApp)},
			usage: []rbac.Usage{use(app, "get", "", "pods", "demo")},
			want:  []string{"narrow b High full-control [* *] EditRole own"}, ruleOut: "verb * includes bind",
		},
		{
			name: "a wildcard used only for what is not dangerous", roles: []rbacv1.ClusterRole{clusterRole("r", rule("*", "", "secrets"))},
			crbs:  []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			usage: []rbac.Usage{use(app, "create", "", "secrets", "demo")},
			want:  []string{"narrow b Critical read-secrets [* secrets] EditRole r"},
		},
		{
			name: "a wildcard whose rule another subject needs for another resource", roles: []rbacv1.ClusterRole{clusterRole("r", rule("*", "", "secrets,configmaps"))},
			crbs:  []rbacv1.ClusterRoleBinding{crb("b", "r", toApp), crb("b2", "r", toOther)},
			usage: []rbac.Usage{use(app, "create", "", "secrets", "demo"), use(other, "get", "", "configmaps", "demo")},
			want: []string{
				"remove b2 Critical read-secrets [* secrets] SeparateRole",
				"remove b High cluster-config [* configmaps] SeparateRole",
				"narrow b Critical read-secrets [* secrets] SeparateRole",
				"narrow b2 High cluster-config [* configmaps] SeparateRole",
			},
		},
		{
			name: "a wildcard used for the danger", roles: []rbacv1.ClusterRole{clusterRole("r", rule("*", "", "secrets"))},
			crbs:  []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			usage: []rbac.Usage{use(app, "list", "", "secrets", "demo")},
		},
		{
			name: "one wildcard, some dangers never used and one the log cannot show", roles: []rbacv1.ClusterRole{clusterRole("r", rule("get", "", "*"))},
			crbs:     []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			usage:    []rbac.Usage{use(app, "get", "", "secrets", "demo")},
			want:     []string{"narrow b Critical exec-pods,reach-pods [get *] EditRole r", "review b Critical kubelet-api [get *]"},
			whyFirst: "resource nodes/proxy is only partly observable", ruleOut: "resource * includes nodes/metrics",
		},
		{
			name: "a permission another subject of the binding uses", roles: []rbacv1.ClusterRole{getSecrets},
			rbs: []rbacv1.RoleBinding{roleBinding("demo", "b", "reader", toApp, toOther)}, usage: []rbac.Usage{use(other, "get", "", "secrets", "demo")},
			want: []string{"remove b High read-secrets [get secrets] RemoveSubject"},
		},
		{
			name: "a shared rule the other subject uses, in a binding this one needs", roles: []rbacv1.ClusterRole{clusterRole("r", rule("get", "", "secrets,pods"))},
			rbs:   []rbacv1.RoleBinding{roleBinding("demo", "b", "r", toApp, toOther)},
			usage: []rbac.Usage{use(app, "get", "", "pods", "demo"), use(other, "get", "", "secrets", "demo")},
			want:  []string{"remove b High read-secrets [get secrets] SeparateRole"},
		},
		{
			name: "a shared rule nobody uses the danger of", roles: []rbacv1.ClusterRole{clusterRole("r", rule("get", "", "secrets,pods"))},
			rbs:   []rbacv1.RoleBinding{roleBinding("demo", "b", "r", toApp), roleBinding("web", "b2", "r", toOther)},
			usage: []rbac.Usage{use(app, "get", "", "pods", "demo"), use(other, "get", "", "pods", "web")},
			want:  []string{"remove b High read-secrets [get secrets] EditRole r", "remove b2 High read-secrets [get secrets] EditRole r"},
		},
		{
			name: "a hidden subject's use of a shared rule counts", roles: []rbacv1.ClusterRole{clusterRole("r", rule("get", "", "secrets,pods"))},
			crbs:  []rbacv1.ClusterRoleBinding{crb("b", "r", toApp), crb("sys", "r", saSubject("kube-system", "ctrl"))},
			usage: []rbac.Usage{use(app, "get", "", "pods", "demo"), use(sa("kube-system", "ctrl"), "get", "", "secrets", "demo")},
			want:  []string{"remove b Critical read-secrets [get secrets] SeparateRole"},
		},
		{
			name: "an aggregated role is edited in its child", roles: []rbacv1.ClusterRole{parent, child},
			crbs: []rbacv1.ClusterRoleBinding{crb("b", "agg", toApp), crb("b2", "child", toOther)}, usage: []rbac.Usage{use(other, "get", "", "pods", "demo")},
			want: []string{"remove b Critical read-secrets [get secrets] RemoveSubject", "remove b2 Critical read-secrets [get secrets] EditRole child"},
		},
		{
			name: "use through the aggregated parent keeps the child's rule", roles: []rbacv1.ClusterRole{parent, child},
			crbs:  []rbacv1.ClusterRoleBinding{crb("b", "agg", toApp), crb("b2", "child", toOther)},
			usage: []rbac.Usage{use(app, "get", "", "secrets", "demo"), use(other, "get", "", "pods", "demo")},
			want:  []string{"remove b2 Critical read-secrets [get secrets] SeparateRole"},
		},
		{
			name: "a managed child cannot be edited", roles: []rbacv1.ClusterRole{parent, managedChild},
			crbs: []rbacv1.ClusterRoleBinding{crb("b2", "child", toOther)}, usage: []rbac.Usage{use(other, "get", "", "pods", "demo")},
			want: []string{"remove b2 Critical read-secrets [get secrets] SeparateRole"},
		},
		{
			name: "a rule no child role has cannot be edited", roles: []rbacv1.ClusterRole{func() rbacv1.ClusterRole {
				orphan := *parent.DeepCopy()
				orphan.Rules = append(orphan.Rules, rule("get", "", "pods"))
				return orphan
			}()},
			crbs: []rbacv1.ClusterRoleBinding{crb("b", "agg", toApp)}, usage: []rbac.Usage{use(app, "get", "", "pods", "demo")},
			want: []string{"remove b Critical read-secrets [get secrets] SeparateRole"},
		},
		{
			name: "Kubernetes manages the binding and the role", roles: []rbacv1.ClusterRole{admin},
			crbs: []rbacv1.ClusterRoleBinding{func() rbacv1.ClusterRoleBinding {
				b := crb("b", "cluster-admin", toApp)
				b.ObjectMeta = managed(b.ObjectMeta)
				return b
			}()},
			leftOut: [3]int{0, 1, 0},
		},
		{
			name: "Kubernetes manages the binding alone", roles: []rbacv1.ClusterRole{getSecrets},
			crbs: []rbacv1.ClusterRoleBinding{func() rbacv1.ClusterRoleBinding {
				b := crb("b", "reader", toApp)
				b.ObjectMeta = managed(b.ObjectMeta)
				return b
			}()},
			want: []string{"remove b Critical read-secrets [get secrets] EditRole reader"},
		},
		{
			name: "a hidden subject", roles: []rbacv1.ClusterRole{getSecrets}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "reader", saSubject("kube-system", "ctrl"))},
			leftOut: [3]int{1, 0, 0},
		},
		{
			name: "a hidden subject with IncludeSystem", roles: []rbacv1.ClusterRole{getSecrets}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "reader", saSubject("kube-system", "ctrl"))},
			opts: Options{IncludeSystem: true}, want: []string{"remove b Critical read-secrets [get secrets] RemoveSubject"},
		},
		{
			name: "everyone, never used", roles: []rbacv1.ClusterRole{getSecrets},
			crbs: []rbacv1.ClusterRoleBinding{crb("b", "reader", rbacv1.Subject{Kind: rbacv1.UserKind, Name: "system:anonymous"})},
			want: []string{"remove b Critical read-secrets [get secrets] RemoveSubject everyone", "review b Critical read-secrets [get secrets] everyone"},
		},
		{
			name: "everyone, used", roles: []rbacv1.ClusterRole{getSecrets}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "reader", group("system:serviceaccounts:demo"))},
			usage:    []rbac.Usage{use(app, "get", "", "secrets", "demo", "system:serviceaccounts:demo")},
			want:     []string{"review b Critical read-secrets [get secrets] everyone"},
			whyFirst: "held by every ServiceAccount in demo",
		},
		{
			name: "any other group is not everyone", roles: []rbacv1.ClusterRole{getSecrets}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "reader", group("devs"))},
			usage: []rbac.Usage{use(app, "get", "", "secrets", "demo", "devs")},
		},
		{
			name: "excepted", roles: []rbacv1.ClusterRole{clusterRole("r", rule("get,create", "", "secrets,pods/exec"))}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			opts:    Options{Exceptions: []rbac.Exception{{ID: "x", Target: rbac.Target{Subject: app, Scope: rbac.SubjectScope()}}}},
			want:    []string{"kept b Critical read-secrets,exec-pods [get secrets, get pods/exec, create pods/exec]"},
			leftOut: [3]int{0, 0, 1},
		},
		{
			name: "an unused danger inside a Redundant rule", roles: []rbacv1.ClusterRole{clusterRole("r", rule("get", "", "pods")), clusterRole("wide", rule("get", "", "pods,secrets"))},
			crbs:  []rbacv1.ClusterRoleBinding{crb("a", "r", toApp), crb("a2", "r", toApp)},
			rbs:   []rbacv1.RoleBinding{roleBinding("demo", "b", "wide", toApp)},
			usage: []rbac.Usage{use(app, "get", "", "pods", "demo"), use(app, "get", "", "pods", "web")},
			want:  []string{"remove b High read-secrets [get secrets] EditRole wide"},
		},
		{
			name: "verbs the log never shows", roles: []rbacv1.ClusterRole{clusterRole("r", rule("bind,escalate", "rbac.authorization.k8s.io", "clusterroles"))},
			crbs: []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			want: []string{"review b Critical escalate-roles,bind-roles [bind clusterroles, escalate clusterroles]"}, whyFirst: "verb bind is checked when a binding is written",
		},
		{
			name: "a named bind keeps its level, names not recorded", roles: []rbacv1.ClusterRole{clusterRole("r", named)}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			want: []string{"review b Critical bind-roles [bind clusterroles]"},
		},
		{
			name: "a named Secret, names recorded", roles: []rbacv1.ClusterRole{clusterRole("r", namedSecret)}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			window: namesRecorded, want: []string{"remove b High read-secrets [get secrets] RemoveSubject"},
		},
		{
			name: "a named Secret, names not recorded", roles: []rbacv1.ClusterRole{clusterRole("r", namedSecret)}, crbs: []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			want: []string{"review b High read-secrets [get secrets]"}, whyFirst: "object names for secrets were not recorded",
		},
		{
			name: "a silent class of request", roles: []rbacv1.ClusterRole{clusterRole("r", rule("get,patch", "", "secrets"), rule("*", "", "pods/exec"), rule("*", "", "configmaps"))},
			crbs: []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)}, window: silentGet,
			want: []string{
				// patch is logged; get is not, and neither is one of the two ways to exec.
				"remove b High read-secrets [patch secrets] EditRole r",
				"narrow b High cluster-config [* configmaps] EditRole r",
				"review b Critical read-secrets [get secrets]", "review b Critical exec-pods [* pods/exec]",
			},
			whyFirst: "verb get: no get request was recorded", ruleOut: "verb * includes get",
		},
		{
			name: "a wildcard that reads Unused but hides a constrained impersonation", roles: []rbacv1.ClusterRole{clusterRole("r", rule("*", "authentication.k8s.io", "users"))},
			crbs: []rbacv1.ClusterRoleBinding{crb("b", "r", toApp)},
			want: []string{"review b High impersonate [* users]"}, whyFirst: "verb impersonate:user-info is constrained impersonation check",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.window
			if w.Cluster == "" {
				w = window()
			}
			res := Analyze(rbac.Snapshot{ClusterRoles: tc.roles, ClusterRoleBindings: tc.crbs, RoleBindings: tc.rbs}, tc.usage, w, tc.opts)
			if got := lists(res.Risks); !slices.Equal(got, tc.want) {
				t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(tc.want, "\n  "))
			}
			if got := [3]int{res.Risks.Hidden, res.Risks.Managed, res.Risks.Excepted}; got != tc.leftOut {
				t.Errorf("left out (hidden, managed, excepted) %v, want %v", got, tc.leftOut)
			}
			if tc.whyFirst != "" && (len(res.Risks.Review) == 0 || !strings.HasPrefix(res.Risks.Review[0].Why, tc.whyFirst)) {
				t.Errorf("review %+v, want a why that starts %q", res.Risks.Review, tc.whyFirst)
			}
			if n := res.Risks.Narrow; len(n) > 0 && (!strings.HasPrefix(n[0].Why, tc.ruleOut) || (n[0].Why == "") != (tc.ruleOut == "")) {
				t.Errorf("to rule out %q, want a start of %q", n[0].Why, tc.ruleOut)
			}
			for _, r := range res.Risks.Remove {
				for _, p := range r.Permissions {
					if p.Verdict != rbac.Unused {
						t.Errorf("%s %s reads %v and is listed for removal", p.Verb, p.Resource, p.Verdict)
					}
				}
			}
			for _, r := range res.Risks.Kept {
				for _, p := range r.Permissions {
					if p.Verdict != rbac.Excepted || p.Exception == "" {
						t.Errorf("%s %s is kept but reads %v, exception %q", p.Verb, p.Resource, p.Verdict, p.Exception)
					}
				}
			}
			for _, r := range res.Risks.Review {
				if r.Action != 0 || r.Why == "" {
					t.Errorf("a row to review has action %v and why %q", r.Action, r.Why)
				}
			}
		})
	}
}

// Rows sort by level, then subject, then the catalogue, then the grant.
func TestRisksSort(t *testing.T) {
	role := clusterRole("r", rule("create", "", "pods"), rule("get", "", "secrets"), rule("update", "", "namespaces"))
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{role},
		RoleBindings:        []rbacv1.RoleBinding{roleBinding("demo", "a", "r", saSubject("demo", "a")), roleBinding("demo", "b", "r", saSubject("demo", "b"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("z", "r", saSubject("demo", "z"))},
	}
	var got []string
	res := Analyze(s, nil, window(), Options{})
	for _, r := range res.Risks.Remove {
		got = append(got, r.Binding.Name+" "+r.IDs[0])
	}
	want := []string{"z read-secrets", "z create-workloads", "a read-secrets", "a create-workloads", "b read-secrets", "b create-workloads",
		"a pod-security-labels", "b pod-security-labels", "z pod-security-labels"}
	if !slices.Equal(got, want) {
		t.Errorf("order %v\nwant  %v", got, want)
	}
	for _, id := range []string{"read-secrets", "create-workloads", "pod-security-labels"} {
		if res.Risks.Catalogue[id] == "" {
			t.Errorf("the catalogue says nothing of %s", id)
		}
	}
	if len(res.Risks.Catalogue) != 3 {
		t.Errorf("catalogue %v, want only the three entries named", res.Risks.Catalogue)
	}
}
