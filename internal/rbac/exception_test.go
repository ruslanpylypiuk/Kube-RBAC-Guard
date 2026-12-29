package rbac

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
)

func TestScopeJSONAcceptsOnlyItsKindsFields(t *testing.T) {
	for _, ok := range []string{
		`{"kind":"binding"}`,
		`{"kind":"subject"}`,
		`{"kind":"rule","ruleIndex":2}`,
		`{"kind":"permission","ruleIndex":0,"verb":"get","apiGroup":"","resource":"secrets"}`,
		`{"kind":"permission","ruleIndex":1,"verb":"get","nonResourceURL":"/healthz"}`,
	} {
		var s Scope
		if err := json.Unmarshal([]byte(ok), &s); err != nil {
			t.Errorf("%s: %v", ok, err)
			continue
		}
		if out, err := json.Marshal(s); err != nil || string(out) != ok {
			t.Errorf("%s round-trips as %s (%v)", ok, out, err)
		}
	}
	for _, bad := range []string{
		`{}`,
		`{"kind":"role"}`,
		`{"kind":"binding","ruleIndex":0}`,
		`{"kind":"binding","verb":"get"}`,
		`{"kind":"subject","ruleIndex":0}`,
		`{"kind":"subject","resource":"pods"}`,
		`{"kind":"rule"}`,
		`{"kind":"rule","ruleIndex":-1}`,
		`{"kind":"rule","ruleIndex":0,"verb":"get"}`,
		`{"kind":"permission","verb":"get","apiGroup":"","resource":"pods"}`,
		`{"kind":"permission","ruleIndex":0,"apiGroup":"","resource":"pods"}`,
		`{"kind":"permission","ruleIndex":0,"verb":"get","resource":"pods"}`,
		`{"kind":"permission","ruleIndex":0,"verb":"get","apiGroup":"","nonResourceURL":"/x"}`,
		`{"kind":"permission","ruleIndex":0,"verb":"get","apiGroup":"","resource":"pods","nonResourceURL":"/x"}`,
		`{"kind":"rule","ruleIndex":0,"extra":1}`,
		`{"kind":"permission","ruleIndex":0,"verb":"get","apiGroup":""}`,
		`{"kind":"permission","ruleIndex":-1,"verb":"get","apiGroup":"","resource":"pods"}`,
	} {
		var s Scope
		if err := json.Unmarshal([]byte(bad), &s); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	if _, err := json.Marshal(Scope{}); err == nil {
		t.Error("the zero scope marshals")
	}
	if _, err := PermissionScope(0, "get", "apps", "", "/healthz"); err == nil {
		t.Error("a nonResourceURL scope with an apiGroup was accepted")
	}
}

func TestTargetValidate(t *testing.T) {
	sa := Subject{Kind: KindServiceAccount, Namespace: "demo", Name: "excess"}
	rb := ObjectRef{Kind: KindRoleBinding, Namespace: "demo", Name: "excess"}
	role := ObjectRef{Kind: KindRole, Namespace: "demo", Name: "excess"}
	good := Target{Subject: sa, Binding: rb, Role: role, Scope: BindingScope()}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Target){
		"no scope":                 func(t *Target) { t.Scope = Scope{} },
		"SA without namespace":     func(t *Target) { t.Subject.Namespace = "" },
		"user with namespace":      func(t *Target) { t.Subject.Kind = KindUser },
		"unknown subject kind":     func(t *Target) { t.Subject.Kind = "Pod" },
		"cluster binding with ns":  func(t *Target) { t.Binding.Kind = KindClusterRoleBinding },
		"role from another ns":     func(t *Target) { t.Role.Namespace = "other" },
		"role via cluster binding": func(t *Target) { t.Binding = ObjectRef{Kind: KindClusterRoleBinding, Name: "x"} },
		"cluster role with ns":     func(t *Target) { t.Role.Kind = KindClusterRole },
		"unknown binding kind":     func(t *Target) { t.Binding.Kind = "Binding" },
		"RoleBinding without ns":   func(t *Target) { t.Binding.Namespace, t.Role = "", ObjectRef{Kind: KindClusterRole, Name: "view"} },
		"unknown role kind":        func(t *Target) { t.Role.Kind = "Policy" },
		"line break in subject":    func(t *Target) { t.Subject.Name = "excess\nexception X added" },
		"control in subject ns":    func(t *Target) { t.Subject.Namespace = "demo\r" },
		"line break in binding":    func(t *Target) { t.Binding.Name = "excess\n" },
		"tab in role":              func(t *Target) { t.Role.Name = "excess\t" },
		"DEL in binding namespace": func(t *Target) { t.Binding.Namespace, t.Role.Namespace = "demo\x7f", "demo\x7f" },
		"NUL in a scope's verb":    func(t *Target) { t.Scope, _ = PermissionScope(0, "get\x00", "", "secrets", "") },
		"NUL in a scope's URL":     func(t *Target) { t.Scope, _ = PermissionScope(0, "get", "", "", "/api/\x00") },
		"byte not UTF-8 in scope":  func(t *Target) { t.Scope, _ = PermissionScope(0, "get", "", "secrets\xff", "") },
		"byte not UTF-8 in a name": func(t *Target) { t.Subject.Name = "excess\xff" },
	} {
		target := good
		edit(&target)
		if err := target.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A subject scope covers every binding, so it names none.
	all := Target{Subject: sa, Scope: SubjectScope()}
	if err := all.Validate(); err != nil {
		t.Errorf("subject scope: %v", err)
	}
	for name, bad := range map[string]Target{
		"subject scope with a binding": {Subject: sa, Binding: rb, Scope: SubjectScope()},
		"subject scope with a role":    {Subject: sa, Role: role, Scope: SubjectScope()},
		"binding scope without one":    {Subject: sa, Scope: BindingScope()},
		"subject scope, no subject":    {Subject: Subject{Kind: KindServiceAccount, Namespace: "demo"}, Scope: SubjectScope()},
		"subject scope, line break":    {Subject: Subject{Kind: KindGroup, Name: "ops\n"}, Scope: SubjectScope()},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if out, _ := json.Marshal(all); string(out) != `{"subject":{"kind":"ServiceAccount","name":"excess","namespace":"demo"},"scope":{"kind":"subject"}}` {
		t.Errorf("subject target marshals as %s", out)
	}
}

func TestScopeCovers(t *testing.T) {
	g := Grant{Subject: Subject{Kind: KindUser, Name: "u"}, Binding: ObjectRef{Kind: KindClusterRoleBinding, Name: "b"},
		Role: ObjectRef{Kind: KindClusterRole, Name: "r"}, RuleIndex: 1}
	secrets := Permission{Verb: "get", Resource: "secrets"}
	pods := Permission{Verb: "get", Resource: "pods"}
	rule1, _ := RuleScope(1)
	rule0, _ := RuleScope(0)
	getSecrets, _ := PermissionScope(1, "get", "", "secrets", "")
	movedSecrets, _ := PermissionScope(2, "get", "", "secrets", "")
	target := func(s Scope) Target { return Target{Subject: g.Subject, Binding: g.Binding, Role: g.Role, Scope: s} }
	for _, c := range []struct {
		target Target
		p      Permission
		want   bool
	}{
		{target(BindingScope()), pods, true},
		{target(rule1), pods, true},
		{target(rule0), pods, false},
		{target(getSecrets), secrets, true},
		{target(getSecrets), pods, false},
		{target(movedSecrets), secrets, true},
		{target(movedSecrets), pods, false},
		{target(Scope{}), pods, false},
		{func() Target { x := target(BindingScope()); x.Binding.Name = "other"; return x }(), pods, false},
		{func() Target { x := target(BindingScope()); x.Subject.Name = "other"; return x }(), pods, false},
		{Target{Subject: g.Subject, Scope: SubjectScope()}, pods, true},
		{Target{Subject: Subject{Kind: KindUser, Name: "other"}, Scope: SubjectScope()}, pods, false},
	} {
		if got := c.target.Covers(g, c.p); got != c.want {
			t.Errorf("%s covers %v: %v, want %v", c.target.Scope, c.p, got, c.want)
		}
	}
}

func TestTargetGranted(t *testing.T) {
	g := Grant{Subject: Subject{Kind: KindUser, Name: "u"}, Binding: ObjectRef{Kind: KindClusterRoleBinding, Name: "b"},
		Role: ObjectRef{Kind: KindClusterRole, Name: "r"}, RuleIndex: 1,
		Rule: rbacv1.PolicyRule{Verbs: []string{"get", "*"}, APIGroups: []string{"", "apps"}, Resources: []string{"pods", "*/scale"}}}
	urls := g
	urls.Rule = rbacv1.PolicyRule{Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics"}}
	scope := func(s Scope, err error) Scope {
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, c := range []struct {
		scope Scope
		g     Grant
		want  bool
	}{
		{BindingScope(), g, true},
		{scope(RuleScope(1)), g, true},
		{scope(RuleScope(2)), g, false},
		{scope(PermissionScope(0, "get", "apps", "pods", "")), g, true},
		{scope(PermissionScope(1, "*", "", "*/scale", "")), g, true},
		{scope(PermissionScope(1, "list", "", "pods", "")), g, false}, // * grants it, but no report line reads so
		{scope(PermissionScope(1, "get", "batch", "pods", "")), g, false},
		{scope(PermissionScope(1, "get", "", "secrets", "")), g, false},
		{scope(PermissionScope(1, "get", "", "", "/metrics")), g, false},
		{scope(PermissionScope(1, "get", "", "", "/metrics")), urls, true},
		{scope(PermissionScope(1, "get", "", "", "/healthz")), urls, false},
	} {
		target := Target{Subject: g.Subject, Binding: g.Binding, Role: g.Role, Scope: c.scope}
		if got := target.Granted(c.g); got != c.want {
			t.Errorf("%s granted by %v: %v, want %v", c.scope, c.g.Rule, got, c.want)
		}
		target.Binding.Name = "other"
		if target.Granted(c.g) {
			t.Errorf("%s granted through another binding", c.scope)
		}
	}
	if !(Target{Subject: g.Subject, Scope: SubjectScope()}).Granted(g) || (Target{Subject: Subject{Kind: KindUser, Name: "other"}, Scope: SubjectScope()}).Granted(g) {
		t.Error("a subject scope is granted by any grant of the subject, and by no other")
	}
}

func TestExceptionActive(t *testing.T) {
	now := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	never := Exception{ID: "a"}
	week := Exception{ID: "b", Until: now.Add(7 * 24 * time.Hour)}
	if got := ActiveExceptions([]Exception{never, week}, now.Add(6*24*time.Hour)); len(got) != 2 {
		t.Errorf("day 6: %d active", len(got))
	}
	if got := ActiveExceptions([]Exception{never, week}, now.Add(7*24*time.Hour)); len(got) != 1 || got[0].ID != "a" {
		t.Errorf("day 7: %+v", got)
	}
	if ValidReason(strings.Repeat("é", MaxReasonLen)) != nil || ValidReason(strings.Repeat("a", MaxReasonLen+1)) == nil ||
		ValidReason("two\nlines") == nil {
		t.Error("reason limits")
	}
}

// A scope reads as what it covers, with a resource's group after its name.
func TestScopeString(t *testing.T) {
	rule, _ := RuleScope(1)
	deploys, _ := PermissionScope(2, "get", "apps", "deployments", "")
	secrets, _ := PermissionScope(0, "get", "", "secrets", "")
	healthz, _ := PermissionScope(0, "get", "", "", "/healthz")
	for s, want := range map[Scope]string{
		SubjectScope(): "all findings of the subject", BindingScope(): "the whole binding", rule: "rule 1",
		deploys: "get deployments.apps", secrets: "get secrets", healthz: "get /healthz",
	} {
		if got := s.String(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
