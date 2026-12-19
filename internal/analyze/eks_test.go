package analyze

import (
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func eksWindow() rbac.Window {
	w := window()
	w.Sources = []string{"eks:us-west-2//aws/eks/demo/cluster"}
	w.Seen = map[string]rbac.Span{}
	for _, c := range rbac.Classes {
		w.Seen[c] = rbac.Span{First: w.Start, Last: w.End}
	}
	return w
}

// permission returns the verdict and reason of one verb of a grant's
// permissions.
func permission(t *testing.T, res Result, binding, verb, resource string) rbac.Permission {
	t.Helper()
	for _, f := range findings(res, binding) {
		for _, p := range f.Permissions {
			if p.Verb == verb && p.Resource+p.NonResourceURL == resource {
				return p
			}
		}
	}
	t.Fatalf("no permission %s %s in %s", verb, resource, binding)
	return rbac.Permission{}
}

// A class of request silent for part of the analysed window makes that
// verb's unused permissions Unobservable; the same window without the gap,
// or with the gap outside what is analysed, reads them Unused.
func TestClassSilenceMakesUnusedUnobservable(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", rbacv1.PolicyRule{Verbs: []string{"get", "list", "delete"}, APIGroups: []string{""}, Resources: []string{"secrets"}}),
			clusterRole("all", rbacv1.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{""}, Resources: []string{"configmaps"}})},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("demo", "b", "r", saSubject("demo", "app")), roleBinding("demo", "w", "all", saSubject("demo", "app"))},
	}
	gap := rbac.Gap{From: start.Add(6 * time.Hour), To: start.Add(13 * time.Hour), Class: "verb:get", Msg: "no get requests"}
	for _, tc := range []struct {
		name   string
		window func() rbac.Window
		get    rbac.Verdict
	}{
		{"no gap", eksWindow, rbac.Unused},
		{"get silent mid-window", func() rbac.Window { w := eksWindow(); w.Gaps = []rbac.Gap{gap}; return w }, rbac.Unobservable},
		{"the gap is before the analysed window", func() rbac.Window {
			w := eksWindow()
			w.Gaps = []rbac.Gap{gap}
			w.ObservedFrom, w.Start = w.Start, start.Add(14*time.Hour)
			return w
		}, rbac.Unused},
		{"get never seen in the window", func() rbac.Window { w := eksWindow(); delete(w.Seen, "verb:get"); return w }, rbac.Unobservable},
		{"get last seen before the analysed window", func() rbac.Window {
			w := eksWindow()
			w.Seen["verb:get"] = rbac.Span{First: start, Last: start.Add(time.Hour)}
			w.ObservedFrom, w.Start = w.Start, start.Add(2*time.Hour)
			return w
		}, rbac.Unobservable},
		{"a file window never tracks classes", func() rbac.Window { w := window(); w.Sources = []string{"file:/var/log/audit.log"}; return w }, rbac.Unused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(s, nil, tc.window(), Options{})
			get := permission(t, res, "b", "get", "secrets")
			if get.Verdict != tc.get {
				t.Fatalf("get secrets = %v (%s), want %v", get.Verdict, get.Reason, tc.get)
			}
			if tc.get == rbac.Unobservable && !strings.HasPrefix(get.Reason, "verb get: no get request was recorded") {
				t.Errorf("reason %q", get.Reason)
			}
			if d := permission(t, res, "b", "delete", "secrets"); d.Verdict != rbac.Unused {
				t.Errorf("delete secrets = %v (%s): a get silence must not hide other verbs", d.Verdict, d.Reason)
			}
			if star := permission(t, res, "w", "*", "configmaps"); star.Verdict != tc.get {
				t.Errorf("* configmaps = %v (%s), want %v", star.Verdict, star.Reason, tc.get)
			}
		})
	}
}

// The published EKS policy never logs events, health URLs and a few
// control-plane reads; on an EKS window those grants are Unobservable with
// the policy as a reason, on a file window without it.
func TestEKSPolicyRows(t *testing.T) {
	proxy := rbacv1.Subject{Kind: rbacv1.UserKind, Name: "system:kube-proxy"}
	kcm := rbacv1.Subject{Kind: rbacv1.UserKind, Name: "system:kube-controller-manager"}
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{
			clusterRole("events", rbacv1.PolicyRule{Verbs: []string{"create", "list"}, APIGroups: []string{""}, Resources: []string{"events"}}),
			clusterRole("health", rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz/ready", "/version", "/metrics"}},
				rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"*"}}),
			clusterRole("proxier", rbacv1.PolicyRule{Verbs: []string{"watch", "list"}, APIGroups: []string{""}, Resources: []string{"endpoints"}}),
			clusterRole("eps", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"endpoints"}}),
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			crb("events", "events", saSubject("demo", "app")), crb("health", "health", saSubject("demo", "app")),
			crb("proxier", "proxier", proxy), crb("app-proxier", "proxier", saSubject("demo", "app")),
		},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("kube-system", "kcm-eps", "eps", kcm), roleBinding("demo", "kcm-eps-demo", "eps", kcm)},
	}
	for _, tc := range []struct {
		binding, verb, resource string
		eks                     rbac.Verdict
		reason                  string
		file                    rbac.Verdict // non-resource URLs are Unobservable anywhere
	}{
		{"events", "create", "events", rbac.Unobservable, "the EKS audit policy does not log events", rbac.Unused},
		{"health", "get", "/healthz/ready", rbac.Unobservable, "does not log /healthz*", rbac.Unobservable},
		{"health", "get", "/version", rbac.Unobservable, "does not log /version", rbac.Unobservable},
		{"health", "get", "/metrics", rbac.Unobservable, "SubjectAccessReview", rbac.Unobservable},
		{"health", "get", "*", rbac.Unobservable, "does not log /healthz*", rbac.Unobservable},
		{"proxier", "watch", "endpoints", rbac.Unobservable, "does not log endpoints for User:system:kube-proxy", rbac.Unused},
		{"proxier", "list", "endpoints", rbac.Unused, "", rbac.Unused},
		{"app-proxier", "watch", "endpoints", rbac.Unused, "", rbac.Unused},
		{"kcm-eps", "get", "endpoints", rbac.Unobservable, "does not log endpoints for User:system:kube-controller-manager", rbac.Unused},
		{"kcm-eps-demo", "get", "endpoints", rbac.Unused, "", rbac.Unused},
	} {
		eks := Analyze(s, nil, eksWindow(), Options{IncludeSystem: true})
		file := Analyze(s, nil, window(), Options{IncludeSystem: true})
		p := permission(t, eks, tc.binding, tc.verb, tc.resource)
		if p.Verdict != tc.eks || !strings.Contains(p.Reason, tc.reason) {
			t.Errorf("eks %s %s %s = %v (%q), want %v (%q)", tc.binding, tc.verb, tc.resource, p.Verdict, p.Reason, tc.eks, tc.reason)
		}
		if p := permission(t, file, tc.binding, tc.verb, tc.resource); p.Verdict != tc.file || strings.Contains(p.Reason, "EKS") {
			t.Errorf("file %s %s %s = %v (%q), want %v without an EKS reason", tc.binding, tc.verb, tc.resource, p.Verdict, p.Reason, tc.file)
		}
	}
}

func TestEKSIdentitiesAreSystem(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles:        []rbacv1.ClusterRole{clusterRole("r", podsRead)},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("eks", "r", rbacv1.Subject{Kind: rbacv1.UserKind, Name: "eks:node-manager"})},
	}
	if res := Analyze(s, nil, eksWindow(), Options{}); len(res.Findings) != 0 || res.Excluded != 1 {
		t.Fatalf("eks: users must be hidden by default: %+v", res.Findings)
	}
}
