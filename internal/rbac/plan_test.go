package rbac

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/validate/content"
	"k8s.io/apimachinery/pkg/util/validation"
)

func TestPlanNameIsAValidUniqueName(t *testing.T) {
	sa := func(ns, name string) Subject { return Subject{Kind: KindServiceAccount, Namespace: ns, Name: name} }
	user := func(name string) Subject { return Subject{Kind: KindUser, Name: name} }
	cases := []struct {
		s    Subject
		want string // "" when the name is folded and so ends in a hash
	}{
		{sa("demo", "excess"), "kbg-sa-demo.excess"},
		{sa("team-a", "bot"), "kbg-sa-team-a.bot"},
		{sa("team", "a-bot"), "kbg-sa-team.a-bot"},
		{sa("ns", "web.v2"), "kbg-sa-ns.web.v2"},
		{user("alice"), "kbg-user-alice"},
		{user("Alice"), ""},
		{user("alice@example.com"), ""},
		{user("alice-example.com"), "kbg-user-alice-example.com"},
		{user("x$(id);rm -rf ~'q\n"), ""},
		{user("system:serviceaccount:demo:excess"), ""},
		{user("https://issuer.example/#" + strings.Repeat("sub", 40)), ""},
		{user(strings.Repeat("a", 60)), ""},
		{user("..-..--"), ""},
		{user("\u2028"), ""},
	}
	seen := map[string]Subject{}
	for _, c := range cases {
		got := PlanName(c.s)
		if c.want != "" && got != c.want {
			t.Errorf("PlanName(%v) = %q, want %q", c.s, got, c.want)
		}
		if c.want == "" && (len(got) < 9 || got[len(got)-9] != '-') {
			t.Errorf("PlanName(%v) = %q, which does not end in a hash", c.s, got)
		}
		for _, msg := range append(validation.IsDNS1123Subdomain(got), content.IsLabelValue(got)...) {
			t.Errorf("PlanName(%v) = %q: %s", c.s, got, msg)
		}
		if other, ok := seen[got]; ok {
			t.Errorf("%v and %v share the name %q", c.s, other, got)
		}
		seen[got] = c.s
	}
}

func TestParseSubjectReadsWhatStringWrites(t *testing.T) {
	for _, s := range []Subject{
		{Kind: KindServiceAccount, Namespace: "demo", Name: "excess"},
		{Kind: KindUser, Name: "alice"},
		{Kind: KindUser, Name: "system:node:ip-10-0-0-1/x"},
	} {
		got, err := ParseSubject(s.String())
		if err != nil || got != s {
			t.Errorf("ParseSubject(%q) = %v, %v", s.String(), got, err)
		}
	}
	for _, bad := range []string{"", "alice", "User:", "ServiceAccount:demo", "ServiceAccount:/x", "Group:devs", "Robot:r2"} {
		if _, err := ParseSubject(bad); err == nil {
			t.Errorf("ParseSubject(%q) accepted", bad)
		}
	}
}
