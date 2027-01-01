package analyze

import (
	"cmp"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// extraRules are what phase 1's generator leaves out: a cluster-admin, verbs
// the log never shows, non-resource URLs, kubelet resources and values with a
// comma.
var extraRules = [][]rbacv1.PolicyRule{
	{{Verbs: []string{"*"}, APIGroups: []string{"*"}, Resources: []string{"*"}}, {Verbs: []string{"*"}, NonResourceURLs: []string{"*"}}},
	{{Verbs: []string{"bind", "escalate", "get"}, APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"clusterroles"}}},
	{{Verbs: []string{"get"}, NonResourceURLs: []string{"/metrics", "/healthz*"}}},
	{{Verbs: []string{"*"}, APIGroups: []string{""}, Resources: []string{"nodes/proxy", "nodes/metrics", "pods"}}},
	{{Verbs: []string{"watch"}, APIGroups: []string{"*"}, Resources: []string{"*"}}, {Verbs: []string{"list"}, APIGroups: []string{"", "apps"}, Resources: []string{"*"}}},
	{{Verbs: []string{"get,list", "delete"}, APIGroups: []string{""}, Resources: []string{"secrets"}}, {Verbs: []string{"list"}, APIGroups: []string{""}, Resources: []string{"*"}}},
}

// extraRequests are requests extraRules may allow.
var extraRequests = []rbac.AccessKey{
	{Verb: "get", NonResourceURL: "/metrics"},
	{Verb: "get", NonResourceURL: "/healthz/ready"},
	{Verb: "list", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterroles"},
	{Verb: "get", Resource: "nodes", Subresource: "proxy", Name: "n1"},
	{Verb: "list", Resource: "pods"},
	{Verb: "watch", APIGroup: "apps", Resource: "deployments", Namespace: "a"},
	{Verb: "list", Resource: "pods,secrets", Namespace: "a"},
}

// genPlanCluster is genCluster with, half the time, one of extraRules bound
// to some subjects and a few requests it allows.
func genPlanCluster(rng *rand.Rand) cluster {
	c := genCluster(rng)
	if rng.Intn(2) == 0 {
		return c
	}
	c.snap.ClusterRoles = append(c.snap.ClusterRoles, clusterRole("extra", extraRules[rng.Intn(len(extraRules))]...))
	if rng.Intn(2) == 0 {
		c.snap.ClusterRoleBindings = append(c.snap.ClusterRoleBindings, crb("crb-extra", "extra", genSubjects(rng)...))
	} else {
		c.snap.RoleBindings = append(c.snap.RoleBindings, roleBinding([]string{"a", "b"}[rng.Intn(2)], "rb-extra", "extra", genSubjects(rng)...))
	}
	grants := rbac.ExpandGrants(c.snap)
	for range 4 {
		k := extraRequests[rng.Intn(len(extraRequests))]
		k.Subject = requesters[rng.Intn(len(requesters))]
		r := request{groups: []string{"system:authenticated"}, key: k, logged: k.Name}
		if rng.Intn(2) == 0 {
			r.groups = append(r.groups, groupNames[rng.Intn(len(groupNames))])
		}
		if allowed(grants, r) {
			c.requests = append(c.requests, r)
		}
	}
	return c
}

// someExceptions excepts the first Unused permission of about a third of the
// findings of Users and ServiceAccounts.
func someExceptions(rng *rand.Rand, res Result) []rbac.Exception {
	var out []rbac.Exception
	for _, f := range res.Findings {
		if f.Grant.Subject.Kind == rbac.KindGroup || rng.Intn(3) != 0 {
			continue
		}
		i := slices.IndexFunc(f.Permissions, func(p rbac.Permission) bool { return p.Verdict == rbac.Unused })
		if i < 0 {
			continue
		}
		p := f.Permissions[i]
		scope, err := rbac.PermissionScope(f.Grant.RuleIndex, p.Verb, p.APIGroup, p.Resource, p.NonResourceURL)
		if err != nil {
			panic(err)
		}
		out = append(out, rbac.Exception{ID: fmt.Sprint("e", len(out)),
			Target: rbac.Target{Subject: f.Grant.Subject, Binding: f.Grant.Binding, Role: f.Grant.Role, Scope: scope}})
	}
	return out
}

// generated is a plan for every requester, each asked for alone, one for
// every identity that bindings name, and the analysis with the same
// exceptions.
type generated struct {
	plans, all []rbac.Plan
	res        Result
}

// plans collects c's requests and generates the plans, with some Unused
// permissions excepted.
func (p *pipeline) plans(c cluster) generated {
	p.t.Helper()
	usage, w := p.collect(c)
	opts := Options{IncludeSystem: true, Dates: c.dates()}
	opts.Exceptions = someExceptions(rand.New(rand.NewSource(1)), Analyze(c.snap, usage, w, opts))
	var plans []rbac.Plan
	for _, id := range requesters {
		plans = append(plans, Generate(c.snap, usage, w, opts, []rbac.Subject{id})...)
	}
	return generated{plans, Generate(c.snap, usage, w, opts, nil), Analyze(c.snap, usage, w, opts)}
}

func wildcard(p rbac.Permission) bool {
	return p.Verb == "*" || p.APIGroup == "*" || strings.HasPrefix(p.Resource, "*") || strings.HasSuffix(p.NonResourceURL, "*")
}

// findBinding finds the subjects of a binding of s by reference.
func findBinding(s *rbac.Snapshot, ref rbac.ObjectRef) (*[]rbacv1.Subject, error) {
	switch ref.Kind {
	case rbac.KindRoleBinding:
		i := slices.IndexFunc(s.RoleBindings, func(b rbacv1.RoleBinding) bool { return b.Namespace == ref.Namespace && b.Name == ref.Name })
		if i >= 0 {
			return &s.RoleBindings[i].Subjects, nil
		}
	case rbac.KindClusterRoleBinding:
		i := slices.IndexFunc(s.ClusterRoleBindings, func(b rbacv1.ClusterRoleBinding) bool { return b.Name == ref.Name })
		if i >= 0 {
			return &s.ClusterRoleBindings[i].Subjects, nil
		}
	}
	return nil, fmt.Errorf("leaves %s, which does not exist", ref)
}

// replace puts each object in place of the one of the same namespace and
// name, as kubectl apply does, or adds it.
func replace[T any](list *[]T, key func(T) [2]string, objects ...T) {
	for _, o := range objects {
		if i := slices.IndexFunc(*list, func(x T) bool { return key(x) == key(o) }); i >= 0 {
			(*list)[i] = o
		} else {
			*list = append(*list, o)
		}
	}
}

// operate follows a plan as an operator would: apply its objects, take the
// identity's entries out of each binding it leaves, after checking each is
// where the plan says, then delete the bindings it marks.
func operate(s rbac.Snapshot, plan rbac.Plan) (rbac.Snapshot, error) {
	out := cluster{snap: s}.clone().snap
	add := plan.Objects()
	replace(&out.Roles, func(r rbacv1.Role) [2]string { return [2]string{r.Namespace, r.Name} }, add.Roles...)
	replace(&out.ClusterRoles, func(r rbacv1.ClusterRole) [2]string { return [2]string{"", r.Name} }, add.ClusterRoles...)
	replace(&out.RoleBindings, func(b rbacv1.RoleBinding) [2]string { return [2]string{b.Namespace, b.Name} }, add.RoleBindings...)
	replace(&out.ClusterRoleBindings, func(b rbacv1.ClusterRoleBinding) [2]string { return [2]string{"", b.Name} }, add.ClusterRoleBindings...)
	gone := map[rbac.ObjectRef]bool{}
	for _, l := range plan.Leave {
		subjects, err := findBinding(&out, l.Binding)
		if err != nil {
			return out, err
		}
		entries := slices.SortedFunc(slices.Values(l.Entries), func(a, b rbac.Entry) int { return cmp.Compare(b.Index, a.Index) })
		for _, e := range entries {
			if e.Index >= len(*subjects) || (*subjects)[e.Index] != e.Subject {
				return out, fmt.Errorf("leaves %v at index %d of %s, which holds %v", e.Subject, e.Index, l.Binding, *subjects)
			}
			cut(subjects, e.Index)
		}
		if l.Delete {
			if len(*subjects) > 0 {
				return out, fmt.Errorf("deletes %s, which still binds %v", l.Binding, *subjects)
			}
			gone[l.Binding] = true
		}
	}
	out.RoleBindings = slices.DeleteFunc(out.RoleBindings, func(b rbacv1.RoleBinding) bool {
		return gone[rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: b.Namespace, Name: b.Name}]
	})
	out.ClusterRoleBindings = slices.DeleteFunc(out.ClusterRoleBindings, func(b rbacv1.ClusterRoleBinding) bool {
		return gone[rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: b.Name}]
	})
	return out, nil
}

// universe is every value a cluster's rules and requests name, with one more
// in each dimension that none names, which only a wildcard reaches.
type universe struct{ verbs, groups, resources, names, namespaces, urls []string }

func universeOf(c cluster, created rbac.Snapshot) universe {
	var u universe
	add := func(list *[]string, values ...string) {
		for _, v := range values {
			if !slices.Contains(*list, v) {
				*list = append(*list, v)
			}
		}
	}
	addRules := func(rules []rbacv1.PolicyRule) {
		for _, r := range rules {
			add(&u.verbs, r.Verbs...)
			add(&u.groups, r.APIGroups...)
			add(&u.resources, r.Resources...)
			add(&u.names, r.ResourceNames...)
			add(&u.urls, r.NonResourceURLs...)
		}
	}
	for _, s := range []rbac.Snapshot{c.snap, created} {
		for _, r := range s.Roles {
			addRules(r.Rules)
		}
		for _, r := range s.ClusterRoles {
			addRules(r.Rules)
		}
	}
	for _, r := range c.requests {
		if k := r.key; k.NonResourceURL != "" {
			add(&u.urls, k.NonResourceURL)
		} else {
			add(&u.verbs, k.Verb)
			add(&u.groups, k.APIGroup)
			add(&u.resources, k.CombinedResource())
			add(&u.names, k.Name)
		}
	}
	// stand puts a value no rule names in place of each wildcard, and adds one.
	stand := func(list []string, other string, wild func(string) string) []string {
		out := []string{other}
		for _, v := range list {
			add(&out, wild(v))
		}
		return out
	}
	star := func(other string) func(string) string {
		return func(v string) string { return cmp.Or(strings.TrimPrefix(v, "*"), other) }
	}
	u.verbs = stand(u.verbs, "zz", star("zz"))
	u.groups = stand(u.groups, "zz.io", func(v string) string {
		if v == "*" {
			return "zz.io"
		}
		return v
	})
	u.resources = stand(u.resources, "zz", func(v string) string {
		if sub, ok := strings.CutPrefix(v, "*/"); ok {
			return "zz/" + sub
		}
		return star("zz")(v)
	})
	u.urls = stand(u.urls, "/zz", func(v string) string {
		if prefix, ok := strings.CutSuffix(v, "*"); ok {
			return prefix + "zz"
		}
		return v
	})
	u.names = stand(u.names, "zz", func(v string) string { return v })
	add(&u.names, "")
	u.namespaces = []string{"", "a", "b", "zz"}
	return u
}

// allowedKeys are the requests of u by id that g allows.
func allowedKeys(g rbac.Grant, u universe, id rbac.Subject) []rbac.AccessKey {
	var out []rbac.AccessKey
	namespaces := u.namespaces
	if g.Binding.Kind == rbac.KindRoleBinding {
		namespaces = []string{g.Binding.Namespace}
	}
	for _, verb := range u.verbs {
		if !rbac.VerbMatches(&g.Rule, verb) {
			continue
		}
		for _, url := range u.urls {
			if k := (rbac.AccessKey{Subject: id, Verb: verb, NonResourceURL: url}); g.InScope(k) && rbac.RuleAllows(k.Request(), &g.Rule) {
				out = append(out, k)
			}
		}
		for _, group := range u.groups {
			if !rbac.APIGroupMatches(&g.Rule, group) {
				continue
			}
			for _, combined := range u.resources {
				resource, sub, _ := strings.Cut(combined, "/")
				if !rbac.ResourceMatches(&g.Rule, combined, sub) {
					continue
				}
				for _, name := range u.names {
					for _, ns := range namespaces {
						k := rbac.AccessKey{Subject: id, Verb: verb, APIGroup: group, Resource: resource, Subresource: sub, Namespace: ns, Name: name}
						if g.InScope(k) && rbac.RuleAllows(k.Request(), &g.Rule) {
							out = append(out, k)
						}
					}
				}
			}
		}
	}
	return out
}

func observedGroups(c cluster, id rbac.Subject) []string {
	var out []string
	for _, r := range c.requests {
		if r.key.Subject == id {
			for _, g := range r.groups {
				if !slices.Contains(out, g) {
					out = append(out, g)
				}
			}
		}
	}
	return out
}

func showKey(k rbac.AccessKey) string { return showRequest(request{key: k, logged: k.Name}) }

// needed reports whether id needs request k by the analysis' own account:
// it made a request of that kind, the log could not show one, a write it made
// may carry the check, a watch it made implies the list, a get and an update
// it made imply the create, an exception keeps it, or it is too new to judge.
func needed(c cluster, current []rbac.Grant, res Result, id rbac.Subject, k rbac.AccessKey) bool {
	same := func(r request) bool {
		o := r.key
		return o.Subject == id && o.Verb == k.Verb && o.NonResourceURL == k.NonResourceURL && o.APIGroup == k.APIGroup && o.CombinedResource() == k.CombinedResource()
	}
	watched := func(r request) bool {
		o := r.key
		return o.Subject == id && o.Verb == "watch" && k.Verb == "list" && o.APIGroup == k.APIGroup && o.CombinedResource() == k.CombinedResource()
	}
	upkept := func(verb string) func(request) bool {
		return func(r request) bool {
			o := r.key
			return o.Subject == id && o.Verb == verb && k.Verb == "create" && o.Subresource == "" && o.APIGroup == k.APIGroup && o.CombinedResource() == k.CombinedResource()
		}
	}
	var wrote []concrete
	for _, r := range c.requests {
		if r.key.Subject == id && r.key.NonResourceURL == "" && slices.Contains(writeVerbs, r.key.Verb) {
			wrote = append(wrote, concrete{verb: r.key.Verb, apiGroup: r.key.APIGroup, resource: r.key.CombinedResource()})
		}
	}
	if len(carriedSpots(tuple{verb: k.Verb, apiGroup: k.APIGroup, resource: k.CombinedResource()}, wrote)) > 0 {
		return true
	}
	if k.NonResourceURL != "" || slices.ContainsFunc(c.requests, same) || slices.ContainsFunc(c.requests, watched) ||
		slices.ContainsFunc(c.requests, upkept("get")) && slices.ContainsFunc(c.requests, upkept("update")) || slices.ContainsFunc(c.requests, upkept("patch")) ||
		len(tupleSpots(tuple{verb: k.Verb, apiGroup: k.APIGroup, resource: k.CombinedResource()})) > 0 {
		return true
	}
	dates := c.dates()
	for _, h := range current {
		for _, t := range expand(h.Rule) {
			rule := t.rule(h.Rule.ResourceNames)
			p := rbac.Permission{Verb: t.verb, APIGroup: t.apiGroup, Resource: t.resource, NonResourceURL: t.url}
			if h.Subject.Requester() == id && h.InScope(k) && rbac.RuleAllows(k.Request(), &rule) &&
				(slices.ContainsFunc(res.Exceptions, func(e rbac.Exception) bool { return e.Covers(h, p) }) ||
					dates != nil && tooNew(newest(c, dates, h, p), res.Window)) {
				return true
			}
		}
	}
	return false
}

// planProblems follows each plan from c's RBAC and says how it breaks a
// property: a recorded request it denies, a permission the analysis keeps
// (Excepted, too new, or Unobservable without a wildcard) that it takes away, a
// created permission the identity does not hold now or does not need, or an
// old binding of the identity it neither leaves nor keeps. However a binding
// spells an identity, it has one plan, that of its requests.
func planProblems(c cluster, gen generated) []string {
	var out []string
	current := rbac.ExpandGrants(c.snap)
	seen := map[string]bool{}
	for _, plan := range gen.all {
		i := slices.IndexFunc(gen.plans, func(p rbac.Plan) bool { return p.Subject.Username() == plan.Subject.Username() })
		if seen[plan.Subject.Username()] || !reflect.DeepEqual(plan, gen.plans[i]) {
			out = append(out, fmt.Sprintf("%s: a plan for every identity has another one for it", plan.Subject))
		}
		seen[plan.Subject.Username()] = true
	}
	for _, plan := range gen.plans {
		id := plan.Subject
		end, err := operate(c.snap, plan)
		if err != nil {
			out = append(out, fmt.Sprintf("%s: the plan %v", id, err))
			continue
		}
		after := rbac.ExpandGrants(end)
		for _, r := range c.requests {
			if !allowed(after, r) {
				out = append(out, fmt.Sprintf("%s: following the plan denies %s", id, showRequest(r)))
			}
		}
		created := plan.Objects()
		groups := observedGroups(c, id)
		u := universeOf(c, created)
		for _, f := range gen.res.Findings {
			if !f.Grant.Subject.Covers(id, groups) {
				continue
			}
			for _, perm := range f.Permissions {
				if perm.Verdict != rbac.Excepted && (perm.Verdict != rbac.Unobservable || wildcard(perm) && perm.HeldSince == (rbac.Date{})) {
					continue
				}
				g := f.Grant
				g.Rule = tuple{verb: perm.Verb, apiGroup: perm.APIGroup, resource: perm.Resource, url: perm.NonResourceURL}.rule(g.Rule.ResourceNames)
				for _, k := range allowedKeys(g, u, id) {
					if !allowed(after, request{key: k, groups: groups}) {
						out = append(out, fmt.Sprintf("%s: following the plan takes away %s, which %s through %s keeps as %s", id, showKey(k), g.Role, g.Binding, perm.Verdict))
						break
					}
				}
			}
		}
		for _, g := range rbac.ExpandGrants(created) {
			for _, k := range allowedKeys(g, u, id) {
				if !slices.ContainsFunc(current, func(h rbac.Grant) bool { return h.Allows(k, groups) }) {
					out = append(out, fmt.Sprintf("%s: created %s rule %d allows %s, which it does not hold now", id, g.Role, g.RuleIndex, showKey(k)))
					break
				}
				if !needed(c, current, gen.res, id, k) {
					out = append(out, fmt.Sprintf("%s: created %s rule %d allows %s, which it never made, the log would show, and no exception keeps", id, g.Role, g.RuleIndex, showKey(k)))
					break
				}
			}
		}
		createdBindings := rbac.ExpandGrants(created)
		for _, g := range after {
			if g.Subject.Kind == rbac.KindGroup || !g.Subject.Covers(id, nil) {
				continue
			}
			ours := slices.ContainsFunc(createdBindings, func(h rbac.Grant) bool { return h.Binding == g.Binding })
			kept := slices.ContainsFunc(plan.Keep, func(k rbac.Kept) bool { return k.Binding == g.Binding })
			if !ours && !kept {
				out = append(out, fmt.Sprintf("%s: still holds %s rule %d through %s, which the plan neither leaves nor keeps", id, g.Role, g.RuleIndex, g.Binding))
			}
		}
	}
	return out
}

func showPlans(plans []rbac.Plan) string {
	var b strings.Builder
	for _, p := range plans {
		fmt.Fprintf(&b, "  plan %s", p.Subject)
		if p.Skipped != "" {
			fmt.Fprintf(&b, ": skipped, %s\n", p.Skipped)
			continue
		}
		b.WriteString("\n")
		for _, r := range p.Roles {
			fmt.Fprintf(&b, "    role in %q:\n", r.Namespace)
			for _, pr := range r.Rules {
				fmt.Fprintf(&b, "      %s [%q %q %q %q %q]\n", pr.Verdict, pr.Rule.Verbs, pr.Rule.APIGroups, pr.Rule.Resources, pr.Rule.ResourceNames, pr.Rule.NonResourceURLs)
			}
		}
		for _, l := range p.Leave {
			fmt.Fprintf(&b, "    leave %s delete=%v entries %v\n", l.Binding, l.Delete, l.Entries)
		}
		for _, k := range p.Keep {
			fmt.Fprintf(&b, "    keep %s for %s: %s\n", k.Binding, k.Subject, k.Why)
		}
	}
	return b.String()
}

// For generated clusters, and every requester: following its plan keeps
// every recorded request allowed, the roles it creates allow nothing the
// requester does not hold now, and the requester keeps no old binding the
// plan does not name. So does a plan by a random history, which keeps besides
// what is too new to judge as it is.
func TestFollowingAPlanKeepsUseAndGrantsNothingNew(t *testing.T) {
	t.Parallel()
	const seed, cases, pasts = 20261220, 500, 150
	p := newPipeline(t)
	failed, moved, first, firstSeed := 0, 0, cluster{}, int64(0)
	stats := map[string]int{}
	defer func() { t.Logf("moved %d, %v", moved, stats) }()
	for i := range int64(cases + pasts) {
		c := genPlanCluster(rand.New(rand.NewSource(seed + i%cases)))
		if i >= cases {
			c = genPast(rand.New(rand.NewSource(seed+i)), c)
		}
		gen := p.plans(c)
		for _, plan := range gen.plans {
			if len(plan.Leave) > 0 {
				moved++
			}
			stats["dropped"] += len(plan.Dropped)
			stats["narrowed"] += len(plan.Narrowed)
			stats["keep"] += len(plan.Keep)
			stats["skipped"] += len(plan.Skipped) / max(len(plan.Skipped), 1)
			for _, r := range plan.Roles {
				for _, pr := range r.Rules {
					stats[pr.Verdict.String()]++
					if strings.Contains(pr.Reason, "first read in") {
						stats["too new"]++
					}
				}
			}
		}
		if len(planProblems(c, gen)) == 0 {
			continue
		}
		if failed == 0 {
			first, firstSeed = c, seed+i%cases
		}
		failed++
	}
	if moved < cases/2 || stats["too new"] == 0 {
		t.Errorf("%d plans for %d clusters leave a binding, %d permissions are too new; the properties are barely exercised", moved, cases, stats["too new"])
	}
	if failed == 0 {
		return
	}
	smallest := shrink(first, func(c cluster) bool { return len(planProblems(c, p.plans(c))) > 0 })
	gen := p.plans(smallest)
	t.Errorf("%d of %d generated clusters break a plan property; first at seed %d, shrunk:\ncluster:\n%splans:\n%sproblems:\n  %s",
		failed, cases, firstSeed, smallest, showPlans(gen.plans), strings.Join(planProblems(smallest, gen), "\n  "))
}

// RBAC takes a ServiceAccount by its username, as a User. Its requests are the
// ServiceAccount's, and so is its plan, whichever way it is asked for.
func TestPlansForAServiceAccountBoundByUsername(t *testing.T) {
	bound := func(username string) (rbac.Snapshot, []rbac.Usage, rbac.Window) {
		s := rbac.Snapshot{
			ClusterRoles: []rbacv1.ClusterRole{clusterRole("pods", rbacv1.PolicyRule{Verbs: []string{"get", "delete"}, APIGroups: []string{""}, Resources: []string{"pods"}})},
			ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("readers", "pods", rbacv1.Subject{Kind: rbacv1.UserKind, Name: username}),
				crb("again", "pods", saSubject("a", "bot"))},
		}
		return s, []rbac.Usage{use(sa("a", "bot"), "get", "", "pods", "a")}, window()
	}
	s, usage, w := bound("system:serviceaccount:a:bot")
	asked, err := rbac.ParseSubject("User:system:serviceaccount:a:bot")
	if err != nil {
		t.Fatal(err)
	}
	for name, subjects := range map[string][]rbac.Subject{"all": nil, "by username": {asked}} {
		plans := Generate(s, usage, w, Options{}, subjects)
		if len(plans) != 1 || plans[0].Subject != sa("a", "bot") || len(plans[0].Leave) != 2 || len(plans[0].Roles) != 1 ||
			len(plans[0].Roles[0].Rules) != 1 || !slices.Equal(plans[0].Roles[0].Rules[0].Rule.Verbs, []string{"get"}) {
			t.Errorf("%s: want one plan for ServiceAccount:a/bot that keeps get pods, got\n%s", name, showPlans(plans))
		}
	}
	s, usage, w = bound("system:serviceaccount:kube-system:coredns")
	for _, p := range Generate(s, usage, w, Options{}, nil) {
		if p.Subject != sa("a", "bot") {
			t.Errorf("a plan for a control-plane identity bound by username: %s", p.Subject)
		}
	}
	if res := Analyze(s, usage, w, Options{}); len(res.Findings) != 1 || res.Excluded != 1 {
		t.Errorf("a control-plane identity bound by username is not hidden: %s", showResult(res))
	}
}

// A binding that lists one identity both as a ServiceAccount and by its
// username is left or kept as a whole: taking the identity out of it takes both
// entries, and one of them is too new to judge.
func TestPlanKeepsABindingWithANewEntryOfTheIdentity(t *testing.T) {
	byName := userSubject("system:serviceaccount:demo:app")
	for name, added := range map[string][2]rbacv1.Subject{
		"the username is new":       {saSubject("demo", "app"), byName},
		"the ServiceAccount is new": {byName, saSubject("demo", "app")},
	} {
		was := demo{rules: []rbacv1.PolicyRule{podsRead}, subjects: added[:1]}
		now := demo{rules: was.rules, subjects: added[:]}.snapshot()
		stored := collected(map[time.Duration]demo{22 * time.Hour: was})
		dates := stored.ReadBy(now, stored.CheckedAt.Add(time.Minute), time.Minute)
		p := Generate(now, nil, window(), Options{Dates: &dates}, []rbac.Subject{sa("demo", "app")})[0]
		if len(p.Keep) != 1 || p.Keep[0].Subject != sa("demo", "app") || !strings.Contains(p.Keep[0].Why, "too new to judge") || len(p.Leave)+len(p.Roles) > 0 {
			t.Errorf("%s: want a plan that keeps the binding, got\n%s", name, showPlans([]rbac.Plan{p}))
		}
	}
}

// A lookup finds the binding subjects that Subject.Covers says cover an
// identity, in order, however the binding spells it.
func TestCoveringFindsWhatCovers(t *testing.T) {
	user := func(name string) rbac.Subject { return rbac.Subject{Kind: rbac.KindUser, Name: name} }
	group := func(name string) rbac.Subject { return rbac.Subject{Kind: rbac.KindGroup, Name: name} }
	named := []rbac.Subject{group("devs"), user("devs"), sa("a", "bot"), user("system:serviceaccount:a:bot"), sa("b", "bot"), group("system:serviceaccounts"),
		group("system:serviceaccounts:a"), group("system:serviceaccounts:b"), sa("a", "b:c"), user("system:serviceaccount:a:b:c"), user("alice"), group("alice"),
		user("a/bot"), group("system:authenticated"), sa("a", "bot"), user("bot")}
	index := map[rbac.Subject][]int{}
	for i, s := range named {
		index[s] = append(index[s], i)
	}
	for _, id := range []rbac.Subject{sa("a", "bot"), sa("b", "bot"), sa("a", "b:c"), user("system:serviceaccount:a:b:c"), user("alice"), user("devs"), user("a/bot"), user("nobody")} {
		for _, groups := range [][]string{nil, {"devs"}, everGroups(id), append(everGroups(id), "alice", "devs")} {
			var want []int
			for i, s := range named {
				if s.Covers(id, groups) {
					want = append(want, i)
				}
			}
			if got := covering(index, id, groups); !slices.Equal(got, want) {
				t.Errorf("%s in %v: %v, want %v", id, groups, got, want)
			}
		}
	}
}
