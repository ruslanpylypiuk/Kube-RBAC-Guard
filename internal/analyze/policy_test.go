package analyze

import (
	"encoding/json"
	"fmt"
	"math/rand"
	randv2 "math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy/policytest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

// words are those of genCluster, and more for remap.
var words = policytest.Words{
	Users:        []string{"alice", "bob", "system:serviceaccount:a:bot", "system:serviceaccount:b:bot"},
	Groups:       []string{"devs", "ops", "system:serviceaccounts", "system:serviceaccounts:a", "system:authenticated"},
	Verbs:        []string{"get", "get", "list", "watch", "create", "update", "patch", "patch", "delete"},
	Methods:      []string{"get"},
	Namespaces:   []string{"", "a", "b"},
	APIGroups:    []string{"", "", "apps", rbacGroup},
	Resources:    []string{"pods", "configmaps", "secrets", "deployments", "rolebindings", "roles"},
	Subresources: []string{"", "", "", "log", "exec", "finalizers"},
	Names:        []string{"x", "y"},
	Paths:        []string{"/healthz"},
}

// remap turns some resources of a generated cluster into ones that the log
// says more of than their own use: exec, which is checked twice, roles, whose
// writers need what they grant, and finalizers, which are checked with a write.
// Some writes create their object.
func remap(rng *rand.Rand, c *cluster) {
	type kind struct{ group, resource, sub string }
	to := map[kind]kind{}
	if rng.Intn(3) == 0 {
		to[kind{"", "pods", "log"}] = kind{"", "pods", "exec"}
	}
	if rng.Intn(3) == 0 {
		to[kind{"apps", "deployments", ""}] = kind{rbacGroup, []string{"roles", "rolebindings"}[rng.Intn(2)], ""}
	}
	finalizers := rng.Intn(3) == 0
	for _, rules := range c.ruleLists() {
		for i := range *rules {
			r := &(*rules)[i]
			for from, k := range to {
				for j, resource := range r.Resources {
					if resource == strings.TrimSuffix(from.resource+"/"+from.sub, "/") {
						r.Resources[j] = strings.TrimSuffix(k.resource+"/"+k.sub, "/")
						if k.group == rbacGroup && !slices.Contains(r.APIGroups, "*") {
							r.APIGroups = append(r.APIGroups, k.group)
						}
					}
				}
			}
			if finalizers {
				for j, resource := range r.Resources {
					if resource == "secrets" {
						r.Resources[j] = "secrets/finalizers"
					}
				}
			}
		}
	}
	for i := range c.requests {
		r := &c.requests[i]
		if k, ok := to[kind{r.key.APIGroup, r.key.Resource, r.key.Subresource}]; ok {
			r.key.APIGroup, r.key.Resource, r.key.Subresource = k.group, k.resource, k.sub
		}
		if r.key.Subject.Kind == rbac.KindServiceAccount {
			r.groups = everGroups(r.key.Subject)
		}
	}
	for _, r := range slices.Clone(c.requests) { // who updates an object gets it first
		if other := map[string]string{"get": "update", "update": "get"}[r.key.Verb]; other != "" && r.key.Subresource == "" {
			r.key.Verb = other
			c.requests = append(c.requests, r)
		}
	}
	grants := rbac.ExpandGrants(c.snap)
	c.requests = slices.DeleteFunc(c.requests, func(r request) bool { return !allowed(grants, r) })
	for i := range c.requests {
		r := &c.requests[i]
		create := *r
		create.key.Verb = "create"
		r.created = (r.key.Verb == "patch" || r.key.Verb == "update") && r.key.Subresource == "" && rng.Intn(2) == 0 && allowed(grants, create)
	}
}

// logged are the requests of c that p logs with their outcome.
func logged(c cluster, p *auditpolicy.Policy) []request {
	var out []request
	for i, ev := range auditEvents(c.requests) {
		q, _ := auditpolicy.RequestOf(ev)
		if p.Evaluate(q).Keeps(q.Verb == "watch" || q.Subresource == "log" || q.Subresource == "exec") {
			out = append(out, c.requests[i])
		}
	}
	return out
}

func stored(p *auditv1.Policy) []rbac.AuditPolicy {
	b, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	return []rbac.AuditPolicy{{Policy: string(b)}}
}

// verdictOf is each permission's verdict, by its grant and its place in the
// rule.
func verdictOf(res Result) map[string]rbac.Permission {
	out := map[string]rbac.Permission{}
	for _, f := range res.Findings {
		for i, p := range f.Permissions {
			out[fmt.Sprintf("%s via %s, %s rule %d: %s %s/%s (%d)", f.Grant.Subject, f.Grant.Binding, f.Grant.Role, f.Grant.RuleIndex, p.Verb, p.APIGroup, p.Resource, i)] = p
		}
	}
	return out
}

// A policy keeps requests out of the log. With the policy at hand,
// nothing may read Unused that would not with the whole log, whatever was
// kept out. Following what is proposed then takes no access that was used,
// logged or not. And the policy itself only turns Unused into Unobservable.
//
// What a group holds is needed only for requests made in it. The whole log can
// doubt more than that, as one row has all of a user's requests of a kind, and
// says only which groups they had in common: with another request made outside
// the group, it no longer tells that those in it had escalate. So a group's
// permission may also read Unused as it does with all requests made in the
// group.
func TestAPolicyNeverMakesAnythingUnused(t *testing.T) {
	t.Parallel()
	const seed, cases = 20270105, 1000
	p := newPipeline(t)
	lacking, doubted, unused, byGroup := 0, 0, 0, 0
	for i := range int64(cases) {
		rng := rand.New(rand.NewSource(seed + i))
		whole := genCluster(rng)
		remap(rng, &whole)
		if len(whole.requests) == 0 {
			continue
		}
		v1 := words.Policy(randv2.New(randv2.NewPCG(seed, uint64(i))))
		policy := &auditpolicy.Policy{OmitStages: v1.OmitStages, Rules: v1.Rules}
		short := whole
		short.requests = logged(whole, policy)
		if len(short.requests) < len(whole.requests) {
			lacking++
		}

		opts := Options{IncludeSystem: true}
		usage, w := p.collect(whole)
		seen, _ := p.collect(short)
		told := w
		told.AuditPolicies = stored(v1)
		all, without, with := Analyze(whole.snap, usage, w, opts), Analyze(whole.snap, seen, w, opts), Analyze(whole.snap, seen, told, opts)

		fail := func(format string, args ...any) {
			t.Fatalf("case %d: %s\ncluster:\n%spolicy: %s\nlogged:\n%swith the policy:\n%s", i, fmt.Sprintf(format, args...), whole, told.AuditPolicies[0].Policy, showRequests(short.requests), showResult(with))
		}
		complete, blind := verdictOf(all), verdictOf(without)
		unusedIn := func(id string) bool {
			rest, ok := strings.CutPrefix(id, "Group:")
			if !ok {
				return false
			}
			group, _, _ := strings.Cut(rest, " via ")
			inside := whole
			inside.requests = slices.DeleteFunc(slices.Clone(whole.requests), func(r request) bool { return !slices.Contains(r.groups, group) })
			usage, _ := p.collect(inside)
			byGroup++
			return verdictOf(Analyze(whole.snap, usage, w, opts))[id].Verdict == rbac.Unused
		}
		for id, perm := range verdictOf(with) {
			was := blind[id]
			switch {
			case perm.Verdict == rbac.Unused:
				unused++
				if complete[id].Verdict != rbac.Unused && !unusedIn(id) {
					fail("%s reads Unused, and %s with the whole log: %s", id, complete[id].Verdict, complete[id].Reason)
				}
				if was.Verdict != rbac.Unused {
					fail("%s reads Unused with the policy, and %s without: %s", id, was.Verdict, was.Reason)
				}
			case perm.Verdict != was.Verdict:
				doubted++
				if was.Verdict != rbac.Unused || perm.Verdict != rbac.Unobservable || !strings.Contains(perm.Reason, "the audit policy may keep ") {
					fail("%s reads %s with the policy, and %s without: %s", id, perm.Verdict, was.Verdict, perm.Reason)
				}
			}
		}
		if lost := denied(whole, with); len(lost) > 0 {
			fail("following it denies\n%s", showRequests(lost))
		}
	}
	if lacking < cases/4 || doubted < cases/4 || unused < cases/4 {
		t.Errorf("in %d cases %d logs lack a request, %d permissions are doubted and %d read Unused: the test shows little", cases, lacking, doubted, unused)
	}
	t.Logf("%d logs lack a request, %d permissions are doubted, %d read Unused, %d of them compared by group", lacking, doubted, unused, byGroup)
}

// The audit policy and the workloads doubt side by side: with both, a
// permission reads Unused only where each of them alone leaves it so, and
// following what is proposed takes no access that was used, logged or not.
func TestPolicyAndWorkloadsDoubtTogether(t *testing.T) {
	t.Parallel()
	const seed, cases = 20270106, 400
	p := newPipeline(t)
	byPolicy, byWorkload, unused := 0, 0, 0
	for i := range int64(cases) {
		rng := rand.New(rand.NewSource(seed + i))
		c := genCluster(rng)
		remap(rng, &c)
		if len(c.requests) == 0 {
			continue
		}
		v1 := words.Policy(randv2.New(randv2.NewPCG(seed, uint64(i))))
		// More rules leave the workloads little to doubt.
		v1.Rules = append(v1.Rules[:min(len(v1.Rules), 1)], auditv1.PolicyRule{Level: auditv1.LevelMetadata})
		short := c
		short.requests = logged(c, &auditpolicy.Policy{OmitStages: v1.OmitStages, Rules: v1.Rules})
		usage, _ := p.collect(short)
		_, w := p.collect(c)
		w.End = w.Start.Add(time.Duration(1+rng.Intn(12)) * day)
		w = rbactest.Heard(w)
		told, opts, plain := w, Options{IncludeSystem: true, Workloads: genWorkloads(rng, w)}, Options{IncludeSystem: true}
		told.AuditPolicies = stored(v1)
		both := Analyze(c.snap, usage, told, opts)
		policy, workloads := verdictOf(Analyze(c.snap, usage, told, plain)), verdictOf(Analyze(c.snap, usage, w, opts))
		for id, perm := range verdictOf(both) {
			want := policy[id].Verdict
			if want == rbac.Unused {
				want = workloads[id].Verdict
			}
			if perm.Verdict != want {
				t.Fatalf("case %d: %s reads %s (%s), with the policy alone %s and with the workloads alone %s\nworkloads %+v\npolicy %s\ncluster:\n%s",
					i, id, perm.Verdict, perm.Reason, policy[id].Verdict, workloads[id].Verdict, opts.Workloads, told.AuditPolicies[0].Policy, c)
			}
			switch {
			case perm.Verdict == rbac.Unused:
				unused++
			case perm.Verdict == rbac.Unobservable && workloads[id].Verdict == rbac.Unused:
				byPolicy++
			case perm.Verdict == rbac.Unobservable && policy[id].Verdict == rbac.Unused:
				byWorkload++
			}
		}
		if lost := denied(c, both); len(lost) > 0 {
			t.Fatalf("case %d: following it denies\n%s\ncluster:\n%s", i, showRequests(lost), c)
		}
	}
	if min(byPolicy, byWorkload, unused) < 100 {
		t.Errorf("%d permissions are doubted by the policy alone, %d by the workloads alone, %d read Unused: the test shows little", byPolicy, byWorkload, unused)
	}
	t.Logf("%d permissions are doubted by the policy alone, %d by the workloads alone, %d read Unused", byPolicy, byWorkload, unused)
}

// A policy that logs everything, in whatever way, changes nothing.
func TestAPolicyThatLogsEverythingChangesNothing(t *testing.T) {
	t.Parallel()
	const seed = 20270106
	p := newPipeline(t)
	for i := range int64(150) {
		rng := rand.New(rand.NewSource(seed + i))
		c := genCluster(rng)
		remap(rng, &c)
		if len(c.requests) == 0 {
			continue
		}
		v1 := words.Policy(randv2.New(randv2.NewPCG(seed, uint64(i))))
		v1.OmitStages = []auditv1.Stage{auditv1.StageRequestReceived}
		for j := range v1.Rules {
			v1.Rules[j].OmitStages = nil
			if v1.Rules[j].Level == auditv1.LevelNone {
				v1.Rules[j].Level = auditv1.LevelMetadata
			}
		}
		v1.Rules = append(v1.Rules, auditv1.PolicyRule{Level: auditv1.LevelMetadata})
		usage, w := p.collect(c)
		told := w
		told.AuditPolicies = stored(v1)
		before, after := Analyze(c.snap, usage, w, Options{}), Analyze(c.snap, usage, told, Options{})
		if a, b := showResult(before), showResult(after); a != b || len(after.Masks) > 0 {
			t.Fatalf("case %d: with the policy %s\n%sand without\n%s", i, told.AuditPolicies[0].Policy, b, a)
		}
	}
}

func policyText(rules string) []rbac.AuditPolicy {
	return []rbac.AuditPolicy{{Policy: "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules: " + rules}}
}

const elseLogged = ", {level: Metadata}]"

// What a policy hides matters for more than the permission of the request:
// each of these reads as it would if the log had shown the request.
func TestWhatAPolicyHides(t *testing.T) {
	bot, other := sa("a", "bot"), sa("a", "other")
	for _, tc := range []struct {
		name  string
		rules []rbacv1.PolicyRule // of bot, in namespace a
		usage []rbac.Usage
		more  func(*rbac.Snapshot)
		// policy has the rules before one that logs the rest
		policy string
		// want has the permissions that read Unobservable, as "verb resource",
		// and a part of the reason. Every other one reads Unused, or Used.
		want map[string]string
	}{
		{name: "its own request", rules: []rbacv1.PolicyRule{rule("get,list", "", "secrets,pods")},
			policy: "[{level: None, users: ['system:serviceaccount:a:bot'], verbs: [get], resources: [{resources: [secrets]}]}",
			want:   map[string]string{"get secrets": "the audit policy may keep get on secrets out of the log: rules[0] has level None"}},
		{name: "another's request", rules: []rbacv1.PolicyRule{rule("get,list", "", "secrets,pods")},
			policy: "[{level: None, users: ['system:serviceaccount:a:other'], verbs: [get], resources: [{resources: [secrets]}]}"},
		{name: "a group it is in", rules: []rbacv1.PolicyRule{rule("get", "", "secrets")},
			policy: "[{level: None, userGroups: ['system:serviceaccounts:a']}", want: map[string]string{"get secrets": "rules[0] has level None"}},
		{name: "groups no ServiceAccount is in", rules: []rbacv1.PolicyRule{rule("get", "", "secrets")},
			policy: "[{level: None, userGroups: ['system:serviceaccounts:b', 'system:nodes', devs]}"},
		{name: "a rule before it logs the request", rules: []rbacv1.PolicyRule{rule("get", "", "secrets,pods")},
			policy: "[{level: Metadata, resources: [{resources: [secrets]}]}, {level: None, verbs: [get]}", want: map[string]string{"get pods": "rules[1] has level None"}},
		{name: "its namespace", rules: []rbacv1.PolicyRule{rule("get", "", "secrets")},
			policy: "[{level: None, namespaces: [a]}", want: map[string]string{"get secrets": "rules[0] has level None"}},
		{name: "another namespace", rules: []rbacv1.PolicyRule{rule("get", "", "secrets")}, policy: "[{level: None, namespaces: [b]}"},
		{name: "the stage with the outcome", rules: []rbacv1.PolicyRule{rule("get,watch", "", "secrets")},
			policy: "[{level: Metadata, omitStages: [ResponseComplete]}", want: map[string]string{"get secrets": "rules[0] logs them without the stage ResponseComplete"}},
		{name: "a stage without it", rules: []rbacv1.PolicyRule{rule("get,watch", "", "secrets")}, policy: "[{level: Metadata, omitStages: [RequestReceived, ResponseStarted]}"},

		{name: "a watch keeps list", rules: []rbacv1.PolicyRule{rule("list,watch", "", "pods"), rule("list", "", "secrets")},
			policy: "[{level: None, verbs: [watch]}", want: map[string]string{"watch pods": "watch on pods", "list pods": "clients list before they watch"}},
		{name: "a watch by a rule for the whole cluster", rules: []rbacv1.PolicyRule{rule("list", "", "pods")},
			more: func(s *rbac.Snapshot) {
				s.ClusterRoles = append(s.ClusterRoles, clusterRole("watcher", rule("watch", "", "*")))
				s.ClusterRoleBindings = append(s.ClusterRoleBindings, crb("watcher", "watcher", saSubject("a", "bot")))
			},
			policy: "[{level: None, verbs: [watch]}", want: map[string]string{"list pods": "clients list before they watch"}},
		{name: "a watch elsewhere", rules: []rbacv1.PolicyRule{rule("list", "", "pods")},
			more: func(s *rbac.Snapshot) {
				s.ClusterRoles = append(s.ClusterRoles, clusterRole("watcher", rule("watch", "", "pods")))
				s.RoleBindings = append(s.RoleBindings, roleBinding("b", "watcher", "watcher", saSubject("a", "bot")))
			},
			policy: "[{level: None, verbs: [watch]}"},
		{name: "a patch keeps create", rules: []rbacv1.PolicyRule{rule("create,patch", "", "pods"), rule("create", "", "secrets")},
			policy: "[{level: None, verbs: [patch]}", want: map[string]string{"patch pods": "patch on pods", "create pods": "creates the object when it is missing"}},
		{name: "an update keeps create", rules: []rbacv1.PolicyRule{rule("create,update", "", "pods")},
			policy: "[{level: None, verbs: [update]}", want: map[string]string{"update pods": "update on pods", "create pods": "creates the object when it is missing"}},
		{name: "a get keeps create of what is updated", rules: []rbacv1.PolicyRule{rule("create,get,update", "", "pods,secrets")},
			usage: []rbac.Usage{use(bot, "update", "", "pods", "a")}, policy: "[{level: None, verbs: [get]}",
			want: map[string]string{"get pods": "get on pods", "get secrets": "get on secrets", "create pods": "which the log shows it update"}},
		{name: "exec by GET is checked for create", rules: []rbacv1.PolicyRule{rule("create,get", "", "pods/exec")},
			policy: "[{level: None, verbs: [get]}", want: map[string]string{"get pods/exec": "get on pods/exec", "create pods/exec": "create is checked with them"}},
		{name: "a write carries a check", rules: []rbacv1.PolicyRule{rule("create", "", "pods"), rule("update", "apps", "deployments/finalizers,deployments/scale")},
			policy: "[{level: None, verbs: [create]}", want: map[string]string{"create pods": "create on pods", "update deployments/finalizers": "never logged as a request, and the audit policy may keep create on pods"}},
		{name: "a patch may create, and so carry the check of a create", rules: []rbacv1.PolicyRule{rule("patch", certsGroup, "certificatesigningrequests"), rule("create", certsGroup, "certificatesigningrequests/nodeclient")},
			policy: "[{level: None, verbs: [patch]}", want: map[string]string{"patch certificatesigningrequests": "patch on certificatesigningrequests", "create certificatesigningrequests/nodeclient": "never logged as a request, and the audit policy may keep patch on certificatesigningrequests"}},
		{name: "exec by GET is counted as a write, which carries a check", rules: []rbacv1.PolicyRule{rule("get", "", "pods/exec"), rule("update", "apps", "deployments/finalizers")},
			policy: "[{level: None, verbs: [get]}", want: map[string]string{"get pods/exec": "get on pods/exec", "update deployments/finalizers": "never logged as a request, and the audit policy may keep get on pods/exec"}},
		{name: "a write of a role by one who may not escalate", rules: []rbacv1.PolicyRule{rule("create", rbacGroup, "roles"), rule("get", "", "pods")},
			policy: "[{level: None, resources: [{group: rbac.authorization.k8s.io}]}", want: map[string]string{"create roles": "create on roles", "get pods": "may be needed to grant it to others"}},
		{name: "a write of a role by one who may", rules: []rbacv1.PolicyRule{rule("create,escalate", rbacGroup, "roles"), rule("get", "", "pods")},
			policy: "[{level: None, resources: [{group: rbac.authorization.k8s.io}]}", want: map[string]string{"create roles": "create on roles", "escalate roles": "never logged"}},

		{name: "one who may act as it", rules: []rbacv1.PolicyRule{rule("get", "", "secrets,pods")},
			more: func(s *rbac.Snapshot) {
				s.ClusterRoles = append(s.ClusterRoles, clusterRole("proxy", rule("impersonate", "", "serviceaccounts")))
				s.RoleBindings = append(s.RoleBindings, roleBinding("a", "proxy", "proxy", saSubject("a", "other")))
			},
			policy: "[{level: None, users: ['system:serviceaccount:a:other'], resources: [{resources: [secrets]}]}",
			want:   map[string]string{"get secrets": "get on secrets of ServiceAccount:a/other, which may act as this subject, out of the log"}},
		{name: "one who may act as others", rules: []rbacv1.PolicyRule{rule("get", "", "secrets,pods")},
			more: func(s *rbac.Snapshot) {
				s.ClusterRoles = append(s.ClusterRoles, clusterRole("proxy", rule("impersonate", "", "serviceaccounts,users")))
				s.RoleBindings = append(s.RoleBindings, roleBinding("b", "proxy", "proxy", saSubject("a", "other")))
			},
			policy: "[{level: None, users: ['system:serviceaccount:a:other'], resources: [{resources: [secrets]}]}"},
		{name: "what it does as another", rules: []rbacv1.PolicyRule{rule("impersonate", "", "users"), rule("get", "", "pods")},
			policy: "[{level: None, users: ['system:serviceaccount:a:bot'], resources: [{resources: [secrets]}]}", want: map[string]string{"impersonate users": "impersonate is checked for"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("bot", tc.rules...)}, RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "bot", "bot", saSubject("a", "bot"))}}
			if tc.more != nil {
				tc.more(&s)
			}
			usage := append(slices.Clone(tc.usage), use(other, "get", "", "nodes", ""))
			w := window()
			w.AuditPolicies = policyText(tc.policy + elseLogged)
			for _, f := range findings(Analyze(s, usage, w, Options{}), "bot") {
				for _, p := range f.Permissions {
					name := p.Verb + " " + p.Resource
					reason, doubted := tc.want[name]
					if doubted != (p.Verdict == rbac.Unobservable) || !strings.Contains(p.Reason, reason) {
						t.Errorf("%s reads %s (%q), want %q", name, p.Verdict, p.Reason, reason)
					}
				}
			}
		})
	}
}

// A policy counts for the part of the window it was read with, and the last
// one until there is another.
func TestWhichPoliciesCount(t *testing.T) {
	bot := sa("a", "bot")
	s := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("bot", rule("get", "", "secrets"))}, RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "bot", "bot", saSubject("a", "bot"))}}
	w := window()
	blind := policyText("[{level: None, verbs: [get]}" + elseLogged)[0]
	open := policyText("[{level: Metadata}]")[0]
	at := func(p rbac.AuditPolicy, first, last time.Duration) rbac.AuditPolicy {
		p.First, p.Last = w.Start.Add(first), w.Start.Add(last)
		return p
	}
	for _, tc := range []struct {
		name string
		in   []rbac.AuditPolicy
		want string
	}{
		{"none", nil, ""},
		{"one that logs everything", []rbac.AuditPolicy{open}, ""},
		{"given to the reader", []rbac.AuditPolicy{blind, at(open, 0, time.Hour)}, "the audit policy may keep"},
		{"replaced inside the window", []rbac.AuditPolicy{at(blind, 0, time.Minute), at(open, time.Minute, time.Hour)}, "the audit policy in force until " + w.Start.Add(time.Minute).Format(time.RFC3339) + " may keep"},
		{"replaced before the window", []rbac.AuditPolicy{at(blind, -time.Hour, -time.Minute), at(open, 0, time.Hour)}, ""},
		{"the last one, before the window", []rbac.AuditPolicy{at(open, -2*time.Hour, -time.Hour), at(blind, -time.Hour, -time.Minute)}, "the audit policy may keep"},
		{"one that this version cannot read", []rbac.AuditPolicy{at(rbac.AuditPolicy{Policy: "apiVersion: audit.k8s.io/v2"}, 0, time.Hour)}, "cannot be read by this version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := w
			w.AuditPolicies = tc.in
			f := findings(Analyze(s, []rbac.Usage{use(bot, "list", "", "pods", "a")}, w, Options{}), "bot")[0]
			if want := map[bool]rbac.Verdict{true: rbac.Unused, false: rbac.Unobservable}[tc.want == ""]; f.Verdict != want || !strings.Contains(f.Reason, tc.want) {
				t.Errorf("reads %s (%q), want %s with %q", f.Verdict, f.Reason, want, tc.want)
			}
		})
	}
	w.AuditPolicies = []rbac.AuditPolicy{{Policy: "{"}}
	if c := Check(s, rbac.Snapshot{}, []rbac.Usage{use(bot, "list", "", "pods", "a")}, w, Options{}); len(c.Held) == 0 {
		t.Error("check answers with a policy it cannot read")
	}
}

// A plan and a narrower rule keep what the policy may hide, and a grant whose
// requests may be hidden is never covered by another.
func TestWhatAPolicyHidesIsKept(t *testing.T) {
	bot := sa("a", "bot")
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("bot", rule("get,list,delete", "", "secrets,pods")), clusterRole("wide", rule("list", "", "secrets,pods"))},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "bot", "bot", saSubject("a", "bot")), roleBinding("a", "wide", "wide", saSubject("a", "bot"))},
	}
	usage := []rbac.Usage{use(bot, "list", "", "pods", "a")}
	w := window()
	w.AuditPolicies = policyText("[{level: None, verbs: [get, list], resources: [{resources: [secrets]}]}" + elseLogged)
	res := Analyze(s, usage, w, Options{})
	for _, f := range res.Findings {
		if f.Verdict != rbac.Used {
			t.Errorf("%s reads %s, want Used", f.Grant.Binding, f.Verdict)
		}
	}
	sug := findings(res, "bot")[0].Suggestion
	plan := Generate(s, usage, w, Options{}, []rbac.Subject{bot})[0]
	for _, tc := range []struct {
		verb, resource string
		kept           bool
	}{{"get", "secrets", true}, {"list", "secrets", true}, {"list", "pods", true}, {"get", "pods", false}, {"delete", "secrets", false}} {
		req := rbac.Request{Verb: tc.verb, Resource: tc.resource, ResourceRequest: true}
		if sug == nil || slices.ContainsFunc(sug.Rules, func(r rbacv1.PolicyRule) bool { return rbac.RuleAllows(req, &r) }) != tc.kept {
			t.Errorf("the suggestion %+v keeps %s %s: want %t", sug, tc.verb, tc.resource, tc.kept)
		}
		if slices.ContainsFunc(plan.Roles, func(r rbac.PlannedRole) bool {
			return slices.ContainsFunc(r.Rules, func(r rbac.PlannedRule) bool { return rbac.RuleAllows(req, &r.Rule) })
		}) != tc.kept {
			t.Errorf("the plan %+v keeps %s %s: want %t", plan.Roles, tc.verb, tc.resource, tc.kept)
		}
	}
}

// Someone with every permission may act as anyone. If only their own requests
// are kept out of the log, the report says so and doubts no one else.
func TestWildcardImpersonatorsAreNamed(t *testing.T) {
	s := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("bot", rule("get", "", "secrets")), clusterRole("all", rule("*", "*", "*"))},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "bot", "bot", saSubject("a", "bot"))},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("argocd", "all", saSubject("argocd", "controller")), crb("velero", "all", saSubject("velero", "velero")),
			crb("admins", "all", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "admins"})},
	}
	w := window()
	w.AuditPolicies = policyText("[{level: None, users: ['system:serviceaccount:argocd:controller', carol]}, {level: None, resources: [{resources: [events]}]}" + elseLogged)
	res := Analyze(s, []rbac.Usage{use(sa("a", "bot"), "list", "", "pods", "a")}, w, Options{})
	if want := []rbac.Subject{sa("argocd", "controller")}; !slices.Equal(res.Masks, want) {
		t.Errorf("masks %v, want %v", res.Masks, want)
	}
	if f := findings(res, "bot")[0]; f.Verdict != rbac.Unused {
		t.Errorf("another subject reads %s (%q), want Unused", f.Verdict, f.Reason)
	}
}
