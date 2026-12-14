package rbac

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func res(verb, group, resource, sub string) Request {
	return Request{Verb: verb, APIGroup: group, Resource: resource, Subresource: sub, ResourceRequest: true}
}

func named(r Request, name string) Request { r.Name = name; return r }

func url(verb, path string) Request { return Request{Verb: verb, Path: path} }

// Cases ported from TestRuleMatches in k8s.io/kubernetes v1.37.0
// plugin/pkg/auth/authorizer/rbac/rbac_test.go.
func TestRuleAllowsUpstream(t *testing.T) {
	type check struct {
		req  Request
		want bool
	}
	cross := func(want func(verb, group, resource string) bool) []check {
		var out []check
		for _, v := range []string{"verb1", "verb2"} {
			for _, g := range []string{"group1", "group2"} {
				for _, r := range []string{"resource1", "resource2"} {
					out = append(out, check{res(v, g, r, ""), want(v, g, r)})
				}
			}
		}
		return out
	}
	tests := []struct {
		name   string
		rule   rbacv1.PolicyRule
		checks []check
	}{
		{
			name:   "star verb, exact match other",
			rule:   rbacv1.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{"group1"}, Resources: []string{"resource1"}},
			checks: cross(func(v, g, r string) bool { return g == "group1" && r == "resource1" }),
		},
		{
			name:   "star group, exact match other",
			rule:   rbacv1.PolicyRule{Verbs: []string{"verb1"}, APIGroups: []string{"*"}, Resources: []string{"resource1"}},
			checks: cross(func(v, g, r string) bool { return v == "verb1" && r == "resource1" }),
		},
		{
			name:   "star resource, exact match other",
			rule:   rbacv1.PolicyRule{Verbs: []string{"verb1"}, APIGroups: []string{"group1"}, Resources: []string{"*"}},
			checks: cross(func(v, g, r string) bool { return v == "verb1" && g == "group1" }),
		},
		{
			name:   "tuple expansion",
			rule:   rbacv1.PolicyRule{Verbs: []string{"verb1", "verb2"}, APIGroups: []string{"group1", "group2"}, Resources: []string{"resource1", "resource2"}},
			checks: cross(func(v, g, r string) bool { return true }),
		},
		{
			name: "subresource expansion",
			rule: rbacv1.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"resource1/subresource1"}},
			checks: []check{
				{res("verb1", "group1", "resource1", "subresource1"), true},
				{res("verb1", "group2", "resource1", "subresource2"), false},
				{res("verb1", "group1", "resource2", "subresource1"), false},
				{res("verb1", "group2", "resource2", "subresource1"), false},
				{res("verb2", "group1", "resource1", "subresource1"), true},
				{res("verb2", "group2", "resource1", "subresource2"), false},
				{res("verb2", "group1", "resource2", "subresource1"), false},
				{res("verb2", "group2", "resource2", "subresource1"), false},
			},
		},
		{
			name: "star nonresource, exact match other",
			rule: rbacv1.PolicyRule{Verbs: []string{"verb1"}, NonResourceURLs: []string{"*"}},
			checks: []check{
				{url("verb1", "/foo"), true},
				{url("verb1", "/foo/bar"), true},
				{url("verb1", "/foo/baz"), true},
				{url("verb1", "/foo/bar/one"), true},
				{url("verb1", "/foo/baz/one"), true},
				{url("verb2", "/foo"), false},
				{url("verb2", "/foo/bar"), false},
				{url("verb2", "/foo/baz"), false},
				{url("verb2", "/foo/bar/one"), false},
				{url("verb2", "/foo/baz/one"), false},
			},
		},
		{
			name: "star nonresource subpath",
			rule: rbacv1.PolicyRule{Verbs: []string{"verb1"}, NonResourceURLs: []string{"/foo/*"}},
			checks: []check{
				{url("verb1", "/foo"), false},
				{url("verb1", "/foo/bar"), true},
				{url("verb1", "/foo/baz"), true},
				{url("verb1", "/foo/bar/one"), true},
				{url("verb1", "/foo/baz/one"), true},
				{url("verb1", "/notfoo"), false},
				{url("verb1", "/notfoo/bar"), false},
				{url("verb1", "/notfoo/baz"), false},
				{url("verb1", "/notfoo/bar/one"), false},
				{url("verb1", "/notfoo/baz/one"), false},
			},
		},
		{
			name: "star verb, exact nonresource",
			rule: rbacv1.PolicyRule{Verbs: []string{"*"}, NonResourceURLs: []string{"/foo", "/foo/bar/one"}},
			checks: []check{
				{url("verb1", "/foo"), true},
				{url("verb1", "/foo/bar"), false},
				{url("verb1", "/foo/baz"), false},
				{url("verb1", "/foo/bar/one"), true},
				{url("verb1", "/foo/baz/one"), false},
				{url("verb2", "/foo"), true},
				{url("verb2", "/foo/bar"), false},
				{url("verb2", "/foo/baz"), false},
				{url("verb2", "/foo/bar/one"), true},
				{url("verb2", "/foo/baz/one"), false},
			},
		},
	}
	for _, tc := range tests {
		for _, c := range tc.checks {
			if got := RuleAllows(c.req, &tc.rule); got != c.want {
				t.Errorf("%s: RuleAllows(%+v) = %v, want %v", tc.name, c.req, got, c.want)
			}
		}
	}
}

func TestRuleAllows(t *testing.T) {
	tests := []struct {
		name string
		rule rbacv1.PolicyRule
		req  Request
		want bool
	}{
		{"wildcard everything", rbacv1.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}}, res("delete", "apps", "deployments", "scale"), true},
		{"resource does not cover its subresource", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods"}}, res("get", "", "pods", "log"), false},
		{"explicit subresource", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods/log"}}, res("get", "", "pods", "log"), true},
		{"subresource does not cover parent", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods/log"}}, res("get", "", "pods", ""), false},
		{"star slash subresource", rbacv1.PolicyRule{Verbs: []string{"update"}, APIGroups: []string{"*"}, Resources: []string{"*/scale"}}, res("update", "apps", "deployments", "scale"), true},
		{"star slash subresource wrong sub", rbacv1.PolicyRule{Verbs: []string{"update"}, APIGroups: []string{"*"}, Resources: []string{"*/scale"}}, res("update", "apps", "deployments", "status"), false},
		{"star slash subresource needs a subresource", rbacv1.PolicyRule{Verbs: []string{"update"}, APIGroups: []string{"*"}, Resources: []string{"*/scale"}}, res("update", "apps", "deployments", ""), false},
		{"resourceNames hit", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"a"}}, named(res("get", "", "configmaps", ""), "a"), true},
		{"resourceNames miss", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"a"}}, named(res("get", "", "configmaps", ""), "b"), false},
		{"resourceNames never allow an unnamed request", rbacv1.PolicyRule{Verbs: []string{"list"}, APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"a"}}, res("list", "", "configmaps", ""), false},
		{"no resourceNames allows any name", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"configmaps"}}, named(res("get", "", "configmaps", ""), "z"), true},
		{"core group is the empty string", rbacv1.PolicyRule{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"pods"}}, res("get", "apps", "pods", ""), false},
		{"nonResourceURL star suffix", rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz*"}}, url("get", "/healthz/etcd"), true},
		{"nonResourceURL exact", rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/healthz"}}, url("get", "/healthz/etcd"), false},
		{"nonResource rule never allows a resource request", rbacv1.PolicyRule{Verbs: []string{"*"}, NonResourceURLs: []string{"*"}}, res("get", "", "pods", ""), false},
		{"resource rule never allows a nonResource request", rbacv1.PolicyRule{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}}, url("get", "/healthz"), false},
	}
	for _, tc := range tests {
		if got := RuleAllows(tc.req, &tc.rule); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestKeepName(t *testing.T) {
	patterns := []NamedResource{{APIGroup: "", Resource: "configmaps"}, {APIGroup: "*", Resource: "*/finalizers"}}
	tests := []struct {
		group, resource, sub string
		want                 bool
	}{
		{"", "configmaps", "", true},
		{"", "pods", "", false},
		{"apps", "deployments", "finalizers", true},
		{"apps", "deployments", "", false},
		{"", "configmaps", "status", false},
	}
	for _, tc := range tests {
		if got := KeepName(patterns, tc.group, tc.resource, tc.sub); got != tc.want {
			t.Errorf("KeepName(%q,%q,%q) = %v, want %v", tc.group, tc.resource, tc.sub, got, tc.want)
		}
	}
}

func TestVerdictIsClosed(t *testing.T) {
	var zero Verdict
	if _, err := zero.MarshalText(); err == nil {
		t.Fatal("zero verdict marshalled")
	}
	var v Verdict
	if err := v.UnmarshalText([]byte("Maybe")); err == nil {
		t.Fatal("unknown verdict accepted")
	}
	for _, want := range []Verdict{Used, Unused, Unobservable, Redundant} {
		b, err := want.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var got Verdict
		if err := got.UnmarshalText(b); err != nil || got != want {
			t.Fatalf("round trip %v: got %v, %v", want, got, err)
		}
	}
}
