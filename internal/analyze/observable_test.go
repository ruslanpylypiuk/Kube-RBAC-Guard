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
