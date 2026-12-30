package analyze

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

// genChange returns s after one to three random edits: a part taken away, a
// rule, a subject or a binding added, or a rule limited to object names.
func genChange(rng *rand.Rand, s rbac.Snapshot) rbac.Snapshot {
	c := cluster{snap: s}.clone()
	for range 1 + rng.Intn(3) {
		rules, subjects := c.ruleLists(), c.subjectLists()
		switch rng.Intn(8) {
		case 0:
			list := rules[rng.Intn(len(rules))]
			*list = append(*list, genRules(rng)...)
		case 1:
			if list := *rules[rng.Intn(len(rules))]; len(list) > 0 {
				list[rng.Intn(len(list))].ResourceNames = some(rng, objectNames, "")
			}
		case 2:
			if len(subjects) > 0 {
				list := subjects[rng.Intn(len(subjects))]
				*list = append(*list, genSubjects(rng)...)
			}
		case 3:
			c.snap.ClusterRoleBindings = append(c.snap.ClusterRoleBindings, crb(fmt.Sprint("new", rng.Int()), fmt.Sprint("cr", rng.Intn(3)), genSubjects(rng)...))
		default:
			if cuts := reductions(c); len(cuts) > 0 {
				cuts[rng.Intn(len(cuts))](&c)
			}
		}
		if len(c.ruleLists()) == 0 {
			break
		}
	}
	return c.snap
}

// without returns s without every rule that allows r.
func without(s rbac.Snapshot, r request) rbac.Snapshot {
	c := cluster{snap: s}.clone()
	for _, g := range rbac.ExpandGrants(s) {
		if !g.Allows(r.key, r.groups) {
			continue
		}
		for i := range c.snap.Roles {
			if o := &c.snap.Roles[i]; g.Role.Kind == rbac.KindRole && o.Namespace == g.Role.Namespace && o.Name == g.Role.Name {
				o.Rules[g.RuleIndex] = rbacv1.PolicyRule{}
			}
		}
		for i := range c.snap.ClusterRoles {
			if o := &c.snap.ClusterRoles[i]; g.Role.Kind == rbac.KindClusterRole && o.Name == g.Role.Name {
				o.Rules[g.RuleIndex] = rbacv1.PolicyRule{}
			}
		}
	}
	return c.snap
}

func accessOf(k rbac.AccessKey) Access {
	if k.NonResourceURL != "" {
		return Access{Verb: k.Verb, NonResourceURL: k.NonResourceURL}
	}
	return Access{Verb: k.Verb, APIGroup: k.APIGroup, Resource: k.CombinedResource()}
}

func (r Refusal) holds(req request) bool {
	return r.Subject == req.key.Subject && r.Access == accessOf(req.key) && slices.Contains(r.Namespaces, req.key.Namespace)
}

// checkProblems compares what Check says of the change to after with what
// becomes of every single request of c.
func checkProblems(c cluster, after rbac.Snapshot, got Change) []string {
	var out []string
	var refused []request
	grants := rbac.ExpandGrants(after)
	for _, r := range c.requests {
		if allowed(grants, r) {
			continue
		}
		refused = append(refused, r)
		if !slices.ContainsFunc(got.Refused, func(f Refusal) bool { return f.holds(r) }) {
			out = append(out, "no finding for refused "+showRequest(r))
		}
	}
	for _, f := range got.Refused {
		n := int64(0)
		for _, r := range refused {
			if f.holds(r) {
				n++
			}
		}
		if f.Unsure == "" && f.Count > n {
			out = append(out, fmt.Sprintf("%s %+v: %d requests are said to be refused, and %d are", f.Subject, f.Access, f.Count, n))
		}
	}
	return out
}

// quiet says what Check finds in a change that should show nothing.
func quiet(c Change) []string {
	var out []string
	for _, r := range c.Refused {
		out = append(out, fmt.Sprintf("refuses %+v", r))
	}
	for _, g := range c.Grants {
		out = append(out, fmt.Sprintf("a new grant %+v", g))
	}
	for _, l := range c.Losses {
		out = append(out, fmt.Sprintf("a loss %+v", l))
	}
	return append(out, c.Held...)
}

// For generated clusters, whose requests went through the collector and a
// store: RBAC that does not change shows nothing, and neither does following
// a plan of Generate. After any other change every request that the
// authorizer's matching refuses is in a finding, and every finding that has no
// doubt counts refused requests only. Without the rules that allow one
// request, that request is in a finding.
func TestCheckFindsWhatTheChangeRefuses(t *testing.T) {
	t.Parallel()
	const seed, cases, changes = 20261230, 400, 8
	p := newPipeline(t)
	stats := map[string]int{}
	for i := range int64(cases) {
		rng := rand.New(rand.NewSource(seed + i))
		c := genPlanCluster(rng)
		if len(c.requests) == 0 {
			continue
		}
		usage, w := p.collect(c)
		opts := Options{IncludeSystem: true}
		opts.Exceptions = someExceptions(rng, Analyze(c.snap, usage, w, opts))
		fail := func(what string, after rbac.Snapshot, problems []string) {
			if len(problems) > 0 && stats["failed"] < 3 {
				t.Errorf("seed %d, %s:\ncluster:\n%safter:\n%s  %s", seed+i, what, c, cluster{snap: after}, strings.Join(problems, "\n  "))
			}
			stats["failed"] += min(len(problems), 1)
		}

		same := Check(c.snap, cluster{snap: c.snap}.clone().snap, usage, w, opts)
		fail("no change", c.snap, append(quiet(same), checkProblems(c, c.snap, same)...))
		for _, plan := range Generate(c.snap, usage, w, opts, nil) {
			after, err := operate(c.snap, plan)
			if err != nil {
				t.Fatal(err)
			}
			got := Check(c.snap, after, usage, w, opts)
			fail("the plan of "+plan.Subject.String(), after, append(quiet(got), checkProblems(c, after, got)...))
			stats["plans"]++
			stats["objects"] += len(got.Objects)
		}
		for range changes {
			after := genChange(rng, c.snap)
			got := Check(c.snap, after, usage, w, opts)
			fail("a random change", after, checkProblems(c, after, got))
			stats["refused"] += len(got.Refused)
			stats["grants"] += len(got.Grants)
			stats["losses"] += len(got.Losses)
			for _, r := range got.Refused {
				stats["unsure"] += min(len(r.Unsure), 1)
			}
		}
		r := c.requests[rng.Intn(len(c.requests))]
		after := without(c.snap, r)
		got := Check(c.snap, after, usage, w, opts)
		fail("without the rules for one request", after, checkProblems(c, after, got))
		if !slices.ContainsFunc(got.Refused, func(f Refusal) bool { return f.holds(r) }) {
			fail("without the rules for one request", after, []string{"no finding for " + showRequest(r)})
		}
	}
	t.Log(stats)
	if stats["failed"] > 0 {
		t.Errorf("%d checks failed", stats["failed"])
	}
	for _, what := range []string{"plans", "objects", "refused", "unsure", "grants", "losses"} {
		if stats[what] < 100 {
			t.Errorf("%d %s: the properties are barely exercised", stats[what], what)
		}
	}
}

func check(t *testing.T, before, after rbac.Snapshot, usage []rbac.Usage, w rbac.Window) Change {
	t.Helper()
	c := Check(rbactest.Dated(before), after, usage, w, Options{})
	if len(c.Held) > 0 {
		t.Fatalf("held: %q", c.Held)
	}
	return c
}

func bound(rule rbacv1.PolicyRule, subjects ...rbacv1.Subject) rbac.Snapshot {
	return rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", rule)}, RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "b", "r", subjects...)}}
}

// The names of objects are recorded only where a rule lists some. What the
// row lacks makes a refusal unsure, except for a create, which is authorized
// without a name.
func TestCheckOfNamesThatWereNotRecorded(t *testing.T) {
	bot := saSubject("a", "bot")
	cm := func(verb string, names ...string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{Verbs: []string{verb}, APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: names}
	}
	recorded := window()
	recorded.NamedResources = []rbac.NamedResource{{Resource: "configmaps"}}
	late := window()
	late.NamedResources = []rbac.NamedResource{{Resource: "configmaps", Since: start.Add(time.Hour)}}
	named := func(name string) rbac.Usage {
		u := use(sa("a", "bot"), "get", "", "configmaps", "a")
		u.Name = name
		return u
	}
	const unsure = "the log did not record which object"
	for name, tc := range map[string]struct {
		before, after rbacv1.PolicyRule
		w             rbac.Window
		u             rbac.Usage
		want          string // "" keeps it, "refused", or the doubt
	}{
		"any name to one":                {cm("get"), cm("get", "x"), window(), named(""), unsure},
		"any name to one, recorded late": {cm("get"), cm("get", "x"), late, named(""), unsure},
		"more names":                     {cm("get", "x"), cm("get", "x", "y"), window(), named(""), ""},
		"fewer names":                    {cm("get", "x", "y"), cm("get", "x"), window(), named(""), unsure},
		"other names":                    {cm("get", "x"), cm("get", "y"), window(), named(""), "refused"},
		"names to none":                  {cm("get", "x"), cm("list"), window(), named(""), "refused"},
		"names to any":                   {cm("get", "x"), cm("get"), window(), named(""), ""},
		"a recorded name stays":          {cm("get", "x", "y"), cm("get", "x"), recorded, named("x"), ""},
		"a recorded name goes":           {cm("get", "x", "y"), cm("get", "x"), recorded, named("y"), "refused"},
		"create with a name": {cm("create"), cm("create", "x"), window(),
			use(sa("a", "bot"), "create", "", "configmaps", "a"), "refused"},
		"a list that named no object": {cm("list"), cm("list", "x"), recorded, use(sa("a", "bot"), "list", "", "configmaps", "a"), "refused"},
	} {
		c := check(t, bound(tc.before, bot), bound(tc.after, bot), []rbac.Usage{tc.u}, tc.w)
		switch {
		case tc.want == "" && len(c.Refused) > 0, tc.want != "" && len(c.Refused) != 1:
			t.Errorf("%s: refused %+v", name, c.Refused)
		case tc.want == "refused" && c.Refused[0].Unsure != "", tc.want == unsure && !strings.Contains(c.Refused[0].Unsure, unsure):
			t.Errorf("%s: doubt %q, want %q", name, c.Refused[0].Unsure, tc.want)
		}
	}
}

// A group the subject was in on some requests alone does not stand in for
// its own binding. One the API server puts it in does, and so does any group
// it had on every request.
func TestCheckOfGroups(t *testing.T) {
	group := func(name string) rbacv1.Subject { return rbacv1.Subject{Kind: rbacv1.GroupKind, Name: name} }
	row := func(common ...string) rbac.Usage {
		u := use(sa("a", "bot"), "get", "", "pods", "a", "devs", "system:serviceaccounts:a")
		u.CommonGroups = common
		return u
	}
	for name, tc := range map[string]struct {
		u    rbac.Usage
		to   rbacv1.Subject
		want string
	}{
		"in it at times":   {row(), group("devs"), "still allowed through Group:devs"},
		"always in it":     {row("devs"), group("devs"), ""},
		"a built-in group": {row(), group("system:serviceaccounts:a"), ""},
		"by its username":  {row(), userSubject("system:serviceaccount:a:bot"), ""},
	} {
		c := check(t, bound(podsRead, saSubject("a", "bot")), bound(podsRead, tc.to), []rbac.Usage{tc.u}, window())
		if tc.want == "" && len(c.Refused) > 0 || tc.want != "" && (len(c.Refused) != 1 || !strings.Contains(c.Refused[0].Unsure, tc.want)) {
			t.Errorf("%s: refused %+v, want %q", name, c.Refused, tc.want)
		}
	}

	// The API server asks no RBAC for system:masters, and a request no grant
	// allows today is not the change's doing.
	admin, other := row("system:masters"), use(alice, "delete", "", "nodes", "")
	c := check(t, bound(podsRead, saSubject("a", "bot")), bound(podsRead), []rbac.Usage{admin, other, row()}, window())
	if want := (Replayed{Kinds: 1, Requests: 1, Subjects: 1, Unmatched: 1, Unchecked: 1}); c.Replayed != want || len(c.Refused) != 1 || c.Refused[0].Count != 1 {
		t.Errorf("replayed %+v, want %+v; refused %+v", c.Replayed, want, c.Refused)
	}
}

// Only what a subject does not hold today is a new danger, wherever it came
// from, and a danger in one namespace becomes another one for the cluster.
func TestCheckOfNewDangers(t *testing.T) {
	bot, secrets := saSubject("a", "bot"), rule("get", "", "secrets")
	wide := func(r rbacv1.PolicyRule, s rbacv1.Subject) rbac.Snapshot {
		return rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{clusterRole("r", r)}, ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("wide", "r", s)}}
	}
	named := secrets
	named.ResourceNames = []string{"x"}
	for name, tc := range map[string]struct {
		before, after rbac.Snapshot
		want          string
	}{
		"the same":                       {bound(secrets, bot), bound(secrets, bot), ""},
		"one verb more":                  {bound(secrets, bot), bound(rule("get,list", "", "secrets"), bot), "High read-secrets [list secrets]"},
		"every namespace":                {bound(secrets, bot), wide(secrets, bot), "Critical read-secrets [get secrets]"},
		"from the cluster to one":        {wide(secrets, bot), bound(secrets, bot), ""},
		"any name":                       {bound(named, bot), bound(secrets, bot), "High read-secrets [get secrets]"},
		"held through its group":         {bound(secrets, rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "system:serviceaccounts:a"}), bound(secrets, bot), ""},
		"everything":                     {bound(secrets, bot), wide(rule("*", "*", "*"), bot), "Critical full-control [* *.*]"},
		"a wildcard that adds no danger": {bound(rule("create,get,update,patch,delete", "", "services/proxy"), bot), bound(rule("*", "", "services/proxy"), bot), ""},
		"not dangerous":                  {bound(podsRead, bot), bound(rule("get,list,watch", "", "pods"), bot), ""},
	} {
		c := Change{}
		c.gain(rbac.ExpandGrants(tc.after), holdersOf(rbac.ExpandGrants(tc.before)))
		var got []string
		for _, g := range c.Grants {
			var perms []string
			for _, p := range g.Permissions {
				perms = append(perms, strings.TrimSuffix(p.Verb+" "+p.Resource+"."+p.APIGroup, "."))
			}
			got = append(got, fmt.Sprint(g.Level, " ", strings.Join(g.IDs, ","), " ", perms))
		}
		if strings.Join(got, "; ") != tc.want {
			t.Errorf("%s: new dangers %q, want %q", name, got, tc.want)
		}
	}
}

// What the log cannot show, what seen requests imply and what an exception
// keeps is a loss. What it would have shown is only counted.
func TestCheckOfLosses(t *testing.T) {
	bot := saSubject("a", "bot")
	before := rbactest.Dated(bound(rule("list,watch,delete,use", "", "pods"), bot))
	usage := []rbac.Usage{use(sa("a", "bot"), "watch", "", "pods", "a")}
	scope, err := rbac.PermissionScope(0, "delete", "", "pods", "")
	if err != nil {
		t.Fatal(err)
	}
	keep := rbac.Exception{ID: "e1", Reason: "monthly", Target: rbac.Target{Subject: sa("a", "bot"),
		Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "a", Name: "b"}, Role: rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: "r"}, Scope: scope}}
	losses := func(opts Options) string {
		c := Check(before, bound(rule("watch", "", "pods"), bot), usage, window(), opts)
		out := []string{fmt.Sprint(c.Unused, " unused")}
		for _, l := range c.Losses {
			out = append(out, l.Permissions[0].Verb+": "+l.Reason)
		}
		if len(c.Refused) > 0 {
			t.Errorf("refused %+v", c.Refused)
		}
		return strings.Join(out, "\n")
	}
	want := "1 unused\nlist: watch on pods was seen, and clients list before they watch, at startup and when a watch expires, so list is needed at the next restart\n" +
		"use: verb use is checked by admission, never logged as a request verb"
	if got := losses(Options{}); got != want {
		t.Errorf("losses\n%s\nwant\n%s", got, want)
	}
	if got := losses(Options{Exceptions: []rbac.Exception{keep}}); !strings.Contains(got, "0 unused\n") || !strings.Contains(got, "delete: kept by exception e1: monthly") {
		t.Errorf("with an exception, losses\n%s", got)
	}
}

// A rule taken out of a child is taken out of every ClusterRole that
// aggregates it, also through another aggregated one.
func TestCheckOfAnAggregatedClusterRole(t *testing.T) {
	aggregates := func(name, label string, labels map[string]string) rbacv1.ClusterRole {
		r := clusterRole(name, podsRead)
		r.Labels = labels
		r.AggregationRule = &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{label: "true"}}}}
		return r
	}
	child := clusterRole("child", podsRead)
	child.Labels = map[string]string{"to-edit": "true"}
	before := rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{child, aggregates("edit", "to-edit", map[string]string{"to-admin": "true"}), aggregates("admin", "to-admin", nil)},
		RoleBindings: []rbacv1.RoleBinding{roleBinding("a", "b", "admin", saSubject("a", "bot"))},
	}
	narrowed := clusterRole("child", rule("list", "", "pods"))
	narrowed.Labels = child.Labels
	c := check(t, before, before.With(rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{narrowed}}, nil),
		[]rbac.Usage{use(sa("a", "bot"), "get", "", "pods", "a")}, window())
	if len(c.Refused) != 1 || c.Refused[0].Through[0].Role.Name != "admin" || len(c.Objects) != 3 {
		t.Errorf("refused %+v, objects %+v; want get pods through admin, and three changed roles", c.Refused, c.Objects)
	}
	if got := before.ClusterRoles[2].Rules[0].Verbs; len(got) != 2 {
		t.Errorf("With changed the snapshot it was called on: %q", got)
	}
}

// Whatever keeps Analyze from proposing anything keeps Check from an answer.
func TestCheckIsHeld(t *testing.T) {
	s, usage := bound(podsRead, saSubject("a", "bot")), []rbac.Usage{use(sa("a", "bot"), "get", "", "pods", "a")}
	for want, tc := range map[string]struct {
		w     rbac.Window
		usage []rbac.Usage
		opts  Options
	}{
		"the log ends too early":                            {window(), usage, Options{Hold: []string{"the log ends too early"}}},
		"the log was not read for 13h":                      {coverageWindow(24, lostGap(1, 14)), usage, Options{}},
		"less than the 2d idle threshold":                   {window(), usage, Options{Idle: 48 * time.Hour}},
		"no recorded request went through a grant of today": {window(), []rbac.Usage{use(alice, "get", "", "pods", "a")}, Options{}},
	} {
		c := Check(s, rbac.Snapshot{}, tc.usage, tc.w, tc.opts)
		if len(c.Held) != 1 || !strings.Contains(c.Held[0], want) || len(c.Refused)+len(c.Losses)+len(c.Objects) > 0 {
			t.Errorf("held %q, want %q alone; %+v", c.Held, want, c)
		}
	}
}
