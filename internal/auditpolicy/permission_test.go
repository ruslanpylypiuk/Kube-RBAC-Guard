package auditpolicy_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy/policytest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// few words, and with each list one that no policy names, so that every kind
// of request can be asked about in turn.
var few = policytest.Words{
	Users:        []string{"alice", "system:serviceaccount:a:web", "system:serviceaccount:b:web", "system:anonymous", "system:kube-proxy"},
	Groups:       []string{"devs", "ops", "system:authenticated", "system:unauthenticated", "system:serviceaccounts", "system:serviceaccounts:a"},
	Verbs:        []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"},
	Methods:      []string{"get", "post"},
	Namespaces:   []string{"", "a", "b"},
	APIGroups:    []string{"", "apps"},
	Resources:    []string{"pods", "secrets", "deployments"},
	Subresources: []string{"", "", "status", "log"},
	Names:        []string{"x", "y"},
	Paths:        []string{"/healthz", "/healthz/etcd", "/metrics"},
}

func with(list []string, more ...string) []string {
	out := slices.Concat(list, more)
	slices.Sort(out)
	return slices.Compact(out)
}

// logins are the users that who can be, each with every list of groups the
// API server may give it.
func logins(who auditpolicy.Who) []auditpolicy.Request {
	var out []auditpolicy.Request
	for _, user := range with(few.Users, "eve", "system:serviceaccount:c:web") {
		var fixed [][]string
		switch {
		case user == "system:anonymous":
			fixed = [][]string{{"system:unauthenticated"}}
		case user == "system:kube-proxy":
			fixed = [][]string{{"system:authenticated"}}
		case strings.HasPrefix(user, "system:serviceaccount:"):
			fixed = [][]string{{"system:serviceaccounts", "system:serviceaccounts:" + strings.Split(user, ":")[2], "system:authenticated"}}
		default:
			fixed = [][]string{{"system:authenticated"}, {"system:authenticated", "devs"}, {"system:authenticated", "ops"}, {"system:authenticated", "devs", "ops"}}
		}
		for _, groups := range fixed {
			if user == who.User || slices.Contains(groups, who.Group) {
				out = append(out, auditpolicy.Request{User: user, Groups: groups})
			}
		}
	}
	return out
}

// allowed calls f with every request of few and of the words no policy names
// that perm allows in s.
func allowed(perm auditpolicy.Permission, s auditpolicy.Scope, f func(auditpolicy.Request)) {
	if perm.URL != "" {
		rule := rbacv1.PolicyRule{Verbs: []string{perm.Verb}, NonResourceURLs: []string{perm.URL}}
		paths := with(few.Paths, "/", "/version")
		for _, path := range few.Paths { // one that only each prefix of it matches
			for i := range path {
				paths = append(paths, path[:i+1]+"~")
			}
		}
		for _, path := range paths {
			for _, verb := range []string{"get", "head", "post", "put", "patch", "delete", "options"} {
				if rbac.RuleAllows(rbac.Request{Verb: verb, Path: path}, &rule) {
					f(auditpolicy.Request{Verb: verb, Path: path})
				}
			}
		}
		return
	}
	rule := rbacv1.PolicyRule{Verbs: []string{perm.Verb}, APIGroups: []string{perm.APIGroup}, Resources: []string{perm.Resource}, ResourceNames: s.Names}
	for _, group := range with(few.APIGroups, "batch") {
		for _, resource := range with(few.Resources, "jobs") {
			for _, sub := range with(few.Subresources, "scale") {
				for _, verb := range few.Verbs {
					for _, name := range with(few.Names, "z", "") {
						req := rbac.Request{Verb: verb, APIGroup: group, Resource: resource, Subresource: sub, Name: name, ResourceRequest: true}
						if verb == "create" && sub == "" && name != "" || !rbac.RuleAllows(req, &rule) {
							continue
						}
						for _, ns := range with(few.Namespaces, "c") {
							if s.Namespace == "" || s.Namespace == ns {
								f(auditpolicy.Request{Verb: verb, APIGroup: group, Resource: resource, Subresource: sub, Name: name, Namespace: ns})
							}
						}
					}
				}
			}
		}
	}
}

// Every request of a permission that the policy leaves out of the log must be
// in what Hides returns, under its rule. And where it is known whom each rule
// means, Hides must name no rule that leaves out none of them.
func TestHidesIsWhatEvaluateLeavesOut(t *testing.T) {
	t.Parallel()
	const seed, cases = 20270104, 1500
	pick := func(r *rand.Rand, list []string) string { return list[r.IntN(len(list))] }
	hiding, exact := 0, 0
	for i := range uint64(cases) {
		r := rand.New(rand.NewPCG(seed, i))
		v1 := few.Policy(r)
		p := &auditpolicy.Policy{OmitStages: v1.OmitStages, Rules: v1.Rules}
		who := auditpolicy.Who{User: pick(r, with(few.Users, "eve"))}
		if r.IntN(3) == 0 {
			who = auditpolicy.Who{Group: pick(r, few.Groups)}
		}
		perm := auditpolicy.Permission{Verb: pick(r, with(few.Verbs, "*", "*")), APIGroup: pick(r, with(few.APIGroups, "batch", "*")),
			Resource: pick(r, with(few.Resources, "jobs", "pods/log", "*/status", "*"))}
		if r.IntN(6) == 0 {
			perm = auditpolicy.Permission{Verb: pick(r, []string{"get", "post", "*"}), URL: pick(r, []string{"*", "/healthz", "/healthz*", "/healthz/*", "/m*", "/version"})}
		}
		var s auditpolicy.Scope
		if r.IntN(2) == 0 {
			s.Namespace = pick(r, []string{"a", "b", "c"})
		}
		if r.IntN(4) == 0 {
			s.Names = []string{pick(r, []string{"x", "y", "z"})}
		}

		hidden := p.For(who).Hides(perm, s)
		drops := map[int]string{}
		allowed(perm, s, func(q auditpolicy.Request) {
			for _, login := range logins(who) {
				q.User, q.Groups = login.User, login.Groups
				d := p.Evaluate(q)
				if d.Keeps(q.Verb == "watch" || q.Subresource == "log") {
					continue
				}
				drops[d.Rule] = fmt.Sprintf("%+v", q)
				if !slices.ContainsFunc(hidden, func(h auditpolicy.Hidden) bool {
					return h.Rule == d.Rule && slices.ContainsFunc(h.Parts, func(part auditpolicy.Permission) bool { return allows(part, q) })
				}) {
					t.Fatalf("case %d: %+v of %+v in %+v: rule %d leaves out %+v, and Hides has %+v\npolicy: %+v", i, perm, who, s, d.Rule, q, hidden, v1)
				}
			}
		})
		if len(drops) > 0 {
			hiding++
		}
		if slices.ContainsFunc(hidden, func(h auditpolicy.Hidden) bool { return h.Maybe }) || unsure(p, who) {
			continue
		}
		exact++
		for _, h := range hidden {
			if drops[h.Rule] == "" {
				t.Fatalf("case %d: %+v of %+v in %+v: Hides says rule %d leaves out %+v, and it leaves out nothing\npolicy: %+v", i, perm, who, s, h.Rule, h.Parts, v1)
			}
		}
	}
	if hiding < cases/4 || exact < cases/4 {
		t.Errorf("of %d cases %d leave a request out, and %d are exact: the test shows little", cases, hiding, exact)
	}
}

// unsure reports whether a rule may or may not mean who.
func unsure(p *auditpolicy.Policy, who auditpolicy.Who) bool {
	return strings.Contains(p.For(who).Key(), "1")
}

func allows(part auditpolicy.Permission, q auditpolicy.Request) bool {
	rule := rbacv1.PolicyRule{Verbs: []string{part.Verb}, APIGroups: []string{part.APIGroup}, Resources: []string{part.Resource}}
	req := rbac.Request{Verb: q.Verb, APIGroup: q.APIGroup, Resource: q.Resource, Subresource: q.Subresource, Name: q.Name, ResourceRequest: true}
	if q.Resource == "" {
		rule = rbacv1.PolicyRule{Verbs: []string{part.Verb}, NonResourceURLs: []string{part.URL}}
		req = rbac.Request{Verb: q.Verb, Path: q.Path}
	}
	return rbac.RuleAllows(req, &rule)
}
