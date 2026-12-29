package analyze

import (
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Unused claims that a request for the permission would have shown in the
// subject's own audit records while the grant existed and the log was read.
// Where it would not, the permission reads Unobservable and is never proposed
// for removal.

func TestDelegatedNonResourceURLIsUnobservable(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("metrics-reader", rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics"}})},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("prometheus", "metrics-reader", saSubject("monitoring", "prometheus"))},
	}
	// kube-rbac-proxy checks each scrape with a SubjectAccessReview, logged as its own request
	proxy := []rbac.Usage{use(sa("app", "kube-rbac-proxy"), "create", "authorization.k8s.io", "subjectaccessreviews", "")}
	res := Analyze(s, proxy, window(), Options{})
	if f := findings(res, "prometheus")[0]; f.Verdict != rbac.Unobservable || !strings.Contains(f.Reason, "SubjectAccessReview") {
		t.Errorf("unseen get /metrics reads %s (%q), want Unobservable", f.Verdict, f.Reason)
	}
	if len(res.Removals) != 0 {
		t.Errorf("removals %+v, want none", res.Removals)
	}

	direct := rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "c", Subject: sa("monitoring", "prometheus"), Verb: "get", NonResourceURL: "/metrics"}, Count: 3}
	if f := findings(Analyze(s, []rbac.Usage{direct}, window(), Options{}), "prometheus")[0]; f.Verdict != rbac.Used {
		t.Errorf("get /metrics seen from the subject reads %s, want Used", f.Verdict)
	}
}

func TestVerbsThatAreNotRequestVerbsAreUnobservable(t *testing.T) {
	alice := rbac.Subject{Kind: rbac.KindUser, Name: "alice"}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("fixer",
			rule("unsafe-delete-ignore-read-errors", "", "pods"),
			rule("get,updatepsa", "management.cattle.io", "projects"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("fixer", "fixer", rbacv1.Subject{Kind: rbacv1.UserKind, Name: alice.Name})},
	}
	res := Analyze(s, nil, window(), Options{})
	for _, f := range findings(res, "fixer") {
		if f.Verdict != rbac.Unobservable {
			t.Errorf("rule %d %v reads %s, want Unobservable", f.Grant.RuleIndex, f.Grant.Rule.Verbs, f.Verdict)
		}
	}
	if len(res.Removals) != 0 {
		t.Errorf("removals %+v, want none", res.Removals)
	}

	res = Analyze(s, []rbac.Usage{use(alice, "get", "management.cattle.io", "projects", "")}, window(), Options{})
	f := findings(res, "fixer")[1]
	for _, p := range f.Permissions {
		if p.Verb == "updatepsa" && p.Verdict != rbac.Unobservable {
			t.Errorf("updatepsa reads %s, want Unobservable", p.Verdict)
		}
	}
	if f.Suggestion != nil {
		t.Errorf("suggestion %s %v drops updatepsa", f.Suggestion.Action, f.Suggestion.Rules)
	}
}

func TestGrantCreatedInsideTheWindowIsUnobservable(t *testing.T) {
	w := window()
	before := metav1.NewTime(w.Start.Add(-time.Hour))
	late := metav1.NewTime(w.End.Add(-time.Minute))
	for _, tc := range []struct {
		name          string
		binding, role metav1.Time
		want          rbac.Verdict
		removals      int
	}{
		{"binding created a minute before the end", late, before, rbac.Unobservable, 0},
		{"role created a minute before the end", before, late, rbac.Unobservable, 0},
		{"both created before the window", before, before, rbac.Unused, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := crb("new", "pod-reader", saSubject("app", "new"))
			b.CreationTimestamp = tc.binding
			r := clusterRole("pod-reader", podsRead)
			r.CreationTimestamp = tc.role
			res := Analyze(rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{r}, ClusterRoleBindings: []rbacv1.ClusterRoleBinding{b}}, nil, w, Options{})
			f := findings(res, "new")[0]
			if f.Verdict != tc.want {
				t.Errorf("verdict %s, want %s", f.Verdict, tc.want)
			}
			if tc.want == rbac.Unobservable && !strings.Contains(f.Reason, "existed for only 1m of the 24h window") {
				t.Errorf("reason %q does not say how long the grant existed", f.Reason)
			}
			if len(res.Removals) != tc.removals {
				t.Errorf("removals %+v, want %d", res.Removals, tc.removals)
			}
		})
	}
}

// A rule shared with a binding created at the window's end is not narrowed
// to what an older binding used: the new one had no time to use the rest.
func TestNewBindingKeepsASharedRuleWhole(t *testing.T) {
	w := window()
	fresh := roleBinding("app", "b", "pod-reader", saSubject("app", "b"))
	fresh.CreationTimestamp = metav1.NewTime(w.End.Add(-time.Minute))
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("app", "a", "pod-reader", saSubject("app", "a")), fresh},
	}
	res := Analyze(s, []rbac.Usage{use(sa("app", "a"), "get", "", "pods", "app")}, w, Options{})
	for _, f := range res.Findings {
		if f.Suggestion != nil {
			t.Errorf("%s: suggestion %s %v drops list, which %s had a minute to use", f.Grant.Binding, f.Suggestion.Action, f.Suggestion.Rules, fresh.Name)
		}
	}
}

func TestMostlyUnreadLogIsUnobservable(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "pod-reader", saSubject("app", "x"))},
	}
	at := func(h int) time.Time { return start.Add(time.Duration(h) * time.Hour) }
	for _, tc := range []struct {
		name   string
		gaps   []rbac.Gap
		want   rbac.Verdict
		reason string
	}{
		{"23h of 24h unread", []rbac.Gap{{From: at(1), To: at(24), Msg: "collector was down"}}, rbac.Unobservable, "the log was not read for 23h of the 24h window"},
		{"unknown end", []rbac.Gap{{From: at(2), Msg: "position lost"}}, rbac.Unobservable, "the log was not read for 22h of the 24h window"},
		{"an hour unread stays a confidence line", []rbac.Gap{{From: at(1), To: at(2), Msg: "restart"}}, rbac.Unused, ""},
		{"overlapping gaps count once", []rbac.Gap{{From: at(1), To: at(11), Msg: "a"}, {From: at(2), To: at(12), Msg: "b"}}, rbac.Unused, ""},
		{"a class gap is not the whole log", []rbac.Gap{{From: at(0), To: at(24), Class: "verb:watch", Msg: "no watch"}}, rbac.Unused, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := window()
			w.Gaps = tc.gaps
			res := Analyze(s, nil, w, Options{})
			f := findings(res, "b")[0]
			if f.Verdict != tc.want || !strings.Contains(f.Reason, tc.reason) {
				t.Errorf("verdict %s (%q), want %s (%q)", f.Verdict, f.Reason, tc.want, tc.reason)
			}
			if removed := len(res.Removals) > 0; removed != (tc.want == rbac.Unused) {
				t.Errorf("removals %+v with verdict %s", res.Removals, f.Verdict)
			}
		})
	}
}

func TestWindowShorterThanIdleIsUnobservable(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "pod-reader", saSubject("app", "x"))},
	}
	for _, tc := range []struct {
		name   string
		idle   time.Duration
		want   rbac.Verdict
		reason string
	}{
		{"7d threshold over a 24h log", 7 * 24 * time.Hour, rbac.Unobservable, "the audit log covers 24h, less than the 7d idle threshold"},
		{"threshold equal to the log", 24 * time.Hour, rbac.Unused, ""},
		{"no threshold", 0, rbac.Unused, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(s, nil, window(), Options{Idle: tc.idle})
			f := findings(res, "b")[0]
			if f.Verdict != tc.want || !strings.Contains(f.Reason, tc.reason) {
				t.Errorf("verdict %s (%q), want %s (%q)", f.Verdict, f.Reason, tc.want, tc.reason)
			}
			if removed := len(res.Removals) > 0; removed != (tc.want == rbac.Unused) {
				t.Errorf("removals %+v with verdict %s", res.Removals, f.Verdict)
			}
		})
	}
}

// A permission checked inside another request of the subject, its carrier,
// is never logged as a request of its own. Once the subject made the carrier
// request in the grant's scope the check may have run, so it reads
// Unobservable; with no carrier request the check did not run, and Unused
// stands.
func TestCarriedChecksFollowTheirCarrier(t *testing.T) {
	const certs, dra = "certificates.k8s.io", "resource.k8s.io"
	x, node := sa("a", "x"), rbac.Subject{Kind: rbac.KindUser, Name: "system:node:n1"}
	write := use(x, "create", "", "pods", "a")
	csr := func(verb, group string) rbac.Usage {
		return use(node, verb, certs, "certificatesigningrequests", "", group)
	}
	nodes, bootstrappers := rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:nodes"}, rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:bootstrappers"}
	for _, tc := range []struct {
		name     string
		subject  rbacv1.Subject
		ns       string // bound by a RoleBinding in ns, else by a ClusterRoleBinding
		rule     rbacv1.PolicyRule
		usage    []rbac.Usage
		want     rbac.Verdict
		reason   string
		narrowed string
	}{
		{"finalizers, the subject wrote", saSubject("a", "x"), "", rule("update", "apps", "deployments/finalizers"),
			[]rbac.Usage{write}, rbac.Unobservable, "update is checked by admission (OwnerReferencesPermissionEnforcement)", ""},
		{"finalizers, no write", saSubject("a", "x"), "", rule("update", "apps", "deployments/finalizers"),
			[]rbac.Usage{use(x, "get", "apps", "deployments", "a")}, rbac.Unused, "", ""},
		{"finalizers of a custom resource", saSubject("a", "x"), "", rule("*", "monitoring.coreos.com", "prometheuses/finalizers"),
			[]rbac.Usage{write}, rbac.Unobservable, "blockOwnerDeletion", ""},
		{"finalizers of any resource in any group", saSubject("a", "x"), "", rule("update", "*", "*/finalizers"),
			[]rbac.Usage{write}, rbac.Unobservable, "blockOwnerDeletion", ""},
		{"get and patch of finalizers are requests", saSubject("a", "x"), "", rule("get,patch", "", "pods/finalizers"),
			[]rbac.Usage{write}, rbac.Unused, "", ""},
		{"any resource includes its finalizers", saSubject("a", "x"), "", rule("update", "apps", "*"),
			[]rbac.Usage{write}, rbac.Unobservable, "resource * includes */finalizers: update is checked by admission", ""},
		{"any resource, no write", saSubject("a", "x"), "", rule("update", "apps", "*"),
			[]rbac.Usage{use(x, "get", "apps", "deployments", "a")}, rbac.Unused, "", ""},
		{"any resource narrows to what was seen and the finalizers", saSubject("a", "x"), "", rule("update", "apps", "*"),
			[]rbac.Usage{use(x, "update", "apps", "deployments", "a")}, rbac.Used, "", "update */finalizers,deployments"},
		{"any resource, a verb that carries no check", saSubject("a", "x"), "", rule("get", "apps", "*"),
			[]rbac.Usage{write, use(x, "get", "apps", "deployments", "a")}, rbac.Used, "", "get deployments"},
		{"any resource of the CSR group", nodes, "", rule("create", certs, "*"),
			[]rbac.Usage{csr("create", "system:nodes")}, rbac.Used, "",
			"create certificatesigningrequests,certificatesigningrequests/nodeclient,certificatesigningrequests/selfnodeclient,certificatesigningrequests/selfnodeserver"},
		{"events carry no check", saSubject("a", "x"), "", rule("update", "apps", "deployments/finalizers"),
			[]rbac.Usage{use(x, "create", "", "events", "a"), use(x, "patch", "events.k8s.io", "events", "a")}, rbac.Unused, "", ""},
		{"a write outside the binding", saSubject("a", "x"), "a", rule("update", "apps", "deployments/finalizers"),
			[]rbac.Usage{use(x, "create", "", "pods", "b")}, rbac.Unused, "", ""},
		{"a write inside the binding", saSubject("a", "x"), "a", rule("update", "apps", "deployments/finalizers"),
			[]rbac.Usage{write}, rbac.Unobservable, "blockOwnerDeletion", ""},
		{"restricted endpoints, endpoints written", saSubject("a", "x"), "", rule("create", "", "endpoints/restricted"),
			[]rbac.Usage{use(x, "update", "", "endpoints", "a")}, rbac.Unobservable, "OpenShift's RestrictedEndpointsAdmission", ""},
		{"restricted endpoints, only services written", saSubject("a", "x"), "", rule("create", "", "endpoints/restricted"),
			[]rbac.Usage{use(x, "update", "", "services", "a")}, rbac.Unused, "", ""},
		{"claim binding, the claim's status updated", saSubject("a", "x"), "", rule("update", dra, "resourceclaims/binding"),
			[]rbac.Usage{use(x, "update", dra, "resourceclaims/status", "a")}, rbac.Unobservable, "status.allocation or status.reservedFor", ""},
		{"claim binding, the claim's status patched", saSubject("a", "x"), "", rule("patch", dra, "resourceclaims/binding"),
			[]rbac.Usage{use(x, "patch", dra, "resourceclaims/status", "a")}, rbac.Unobservable, "status.allocation or status.reservedFor", ""},
		{"claim binding, the check has the verb of the request", saSubject("a", "x"), "", rule("patch", dra, "resourceclaims/binding"),
			[]rbac.Usage{use(x, "update", dra, "resourceclaims/status", "a")}, rbac.Unused, "", ""},
		{"claim binding, only a claim updated", saSubject("a", "x"), "", rule("update", dra, "resourceclaims/binding"),
			[]rbac.Usage{use(x, "update", dra, "resourceclaims", "a")}, rbac.Unused, "", ""},
		{"any verb on a claim's drivers", saSubject("a", "x"), "", rule("*", dra, "resourceclaims/driver"),
			[]rbac.Usage{use(x, "patch", dra, "resourceclaims/status", "a")}, rbac.Unobservable, "arbitrary-node:patch is checked by the API server", ""},
		{"any verb on a claim's drivers, no status written", saSubject("a", "x"), "", rule("*", dra, "resourceclaims/driver"),
			[]rbac.Usage{use(x, "get", dra, "resourceclaims", "a")}, rbac.Unused, "", ""},
		{"node client CSR", nodes, "", rule("create", certs, "certificatesigningrequests/nodeclient"),
			[]rbac.Usage{csr("create", "system:nodes")}, rbac.Unobservable, "SubjectAccessReview", ""},
		{"self node client CSR", nodes, "", rule("create", certs, "certificatesigningrequests/selfnodeclient"),
			[]rbac.Usage{csr("create", "system:nodes")}, rbac.Unobservable, "SubjectAccessReview", ""},
		{"self node server CSR", nodes, "", rule("create", certs, "certificatesigningrequests/selfnodeserver"),
			[]rbac.Usage{csr("create", "system:nodes")}, rbac.Unobservable, "SubjectAccessReview", ""},
		{"no CSR created", bootstrappers, "", rule("create", certs, "certificatesigningrequests/selfnodeserver"),
			[]rbac.Usage{csr("get", "system:bootstrappers")}, rbac.Unused, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", tc.rule)}}
			if tc.ns != "" {
				s.RoleBindings = []rbacv1.RoleBinding{roleBinding(tc.ns, "b", "r", tc.subject)}
			} else {
				s.ClusterRoleBindings = []rbacv1.ClusterRoleBinding{crb("b", "r", tc.subject)}
			}
			res := Analyze(s, tc.usage, window(), Options{IncludeSystem: true})
			f := findings(res, "b")[0]
			if f.Verdict != tc.want || !strings.Contains(f.Reason, tc.reason) {
				t.Errorf("verdict %s (%q), want %s (%q)", f.Verdict, f.Reason, tc.want, tc.reason)
			}
			if removed := len(res.Removals) > 0; removed != (tc.want == rbac.Unused) {
				t.Errorf("removals %+v with verdict %s", res.Removals, f.Verdict)
			}
			if tc.narrowed != "" {
				var got string
				if f.Suggestion != nil {
					for _, r := range f.Suggestion.Rules {
						got += strings.Join(r.Verbs, ",") + " " + strings.Join(r.Resources, ",")
					}
				}
				if got != tc.narrowed {
					t.Errorf("narrowed to %q, want %q", got, tc.narrowed)
				}
				if strings.Contains(got, "*/finalizers") && !strings.Contains(f.Suggestion.Note, "update on */finalizers is kept: resource * includes") {
					t.Errorf("note %q does not say why the finalizers are kept", f.Suggestion.Note)
				}
			}
		})
	}
}

// OwnerReferencesPermissionEnforcement also checks delete on an object when
// an update changes its ownerReferences, but delete is a request verb and
// updates are everywhere: delete stays Unused, and narrowing it away says
// what to keep it for.
func TestDeleteIsNotCarriedByUpdate(t *testing.T) {
	s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", rule("delete,get,update", "", "services"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("b", "r", saSubject("a", "x"))}}
	usage := []rbac.Usage{use(sa("a", "x"), "get", "", "services", "a"), use(sa("a", "x"), "update", "", "services", "a")}
	f := findings(Analyze(s, usage, window(), Options{}), "b")[0]
	for _, p := range f.Permissions {
		if p.Verb == "delete" && p.Verdict != rbac.Unused {
			t.Errorf("delete reads %s (%q), want Unused", p.Verdict, p.Reason)
		}
	}
	if f.Suggestion == nil || f.Suggestion.Action != rbac.NarrowRule {
		t.Fatalf("suggestion %+v, want the rule narrowed", f.Suggestion)
	}
	if note := f.Suggestion.Note; !strings.Contains(note, "ownerReferences") || !strings.Contains(note, "delete on services") {
		t.Errorf("note %q does not say that delete on services is checked when ownerReferences change", note)
	}
}

// Usage keys hold text only, so a grant whose subject, namespace or rule
// holds a NUL or bytes that are not UTF-8 cannot be matched to a request and
// reads Unobservable.
func TestGrantThatIsNotTextIsUnobservable(t *testing.T) {
	const why = "usage keys hold text only"
	for _, tc := range []struct {
		name string
		edit func(*rbac.Snapshot)
		want rbac.Verdict
	}{
		{"text", func(*rbac.Snapshot) {}, rbac.Unused},
		{"subject", func(s *rbac.Snapshot) { s.RoleBindings[0].Subjects[0].Name = "x\x00" }, rbac.Unobservable},
		{"group", func(s *rbac.Snapshot) {
			s.RoleBindings[0].Subjects[0] = rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "dev\xff"}
		}, rbac.Unobservable},
		{"namespace", func(s *rbac.Snapshot) { s.RoleBindings[0].Namespace = "ap\x00p" }, rbac.Unobservable},
		{"resource", func(s *rbac.Snapshot) { s.ClusterRoles[0].Rules[0].Resources = []string{"pods\x00"} }, rbac.Unobservable},
		{"object name", func(s *rbac.Snapshot) { s.ClusterRoles[0].Rules[0].ResourceNames = []string{"p\xc3("} }, rbac.Unobservable},
		{"URL", func(s *rbac.Snapshot) {
			s.ClusterRoles[0].Rules[0] = rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/api/\xff"}}
		}, rbac.Unobservable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := rbac.Snapshot{
				ClusterRoles: []rbacv1.ClusterRole{clusterRole("pod-reader", rbacv1.PolicyRule{
					Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods"}})},
				RoleBindings: []rbacv1.RoleBinding{roleBinding("app", "b", "pod-reader", saSubject("app", "x"))},
			}
			tc.edit(&s)
			w := window()
			// every object name was recorded, so resourceNames alone is no reason
			w.NamedResources = []rbac.NamedResource{{Resource: "pods"}}
			res := Analyze(s, nil, w, Options{})
			f := findings(res, "b")[0]
			if f.Verdict != tc.want || (tc.want == rbac.Unobservable) != strings.Contains(f.Reason, why) {
				t.Errorf("verdict %s (%q), want %s", f.Verdict, f.Reason, tc.want)
			}
			if removed := len(res.Removals) > 0; removed != (tc.want == rbac.Unused) {
				t.Errorf("removals %+v with verdict %s", res.Removals, f.Verdict)
			}
		})
	}
}

// Waiting does not make such a grant match a request, so a plan that keeps its
// binding does not say when to generate again.
func TestPlanGivesNoWaitForAGrantNoRequestCanMatch(t *testing.T) {
	bob := rbac.Subject{Kind: rbac.KindUser, Name: "bob"}
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("odd", rbacv1.PolicyRule{Verbs: []string{"get\x00"}, APIGroups: []string{""}, Resources: []string{"pods"}})},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("odd", "odd", rbacv1.Subject{Kind: rbacv1.UserKind, Name: "bob"})},
	}
	usage := []rbac.Usage{use(bob, "list", "", "nodes", "")}
	for _, idle := range []time.Duration{0, 24 * time.Hour} {
		p := Generate(s, usage, window(), Options{Idle: idle}, []rbac.Subject{bob})[0]
		if len(p.Keep) != 1 || !strings.HasSuffix(p.Keep[0].Why, "so no request can match it") {
			t.Errorf("idle %s: kept %+v, want the binding, with no advice to wait", idle, p.Keep)
		}
	}
}
