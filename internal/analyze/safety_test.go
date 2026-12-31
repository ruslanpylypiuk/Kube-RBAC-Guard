package analyze

import (
	"context"
	"fmt"
	"math/rand"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/collect"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// request is one allowed API request: key is what the authorizer saw, and
// logged is the objectRef.name its audit event shows. On create the API
// server takes that name from the object in the body; the authorizer saw none.
type request struct {
	groups []string
	key    rbac.AccessKey
	logged string
	// created is set for an update or a patch that created its object.
	created bool
}

type cluster struct {
	snap     rbac.Snapshot
	requests []request
	// past is what a collector stored of the RBAC before, if anything.
	past *past
}

// pipeline runs requests through the collector into a store and analyses
// what the store holds, as kuberbacguard does.
type pipeline struct {
	t    *testing.T
	path string
	db   store.Writer
	n    int
}

func newPipeline(t *testing.T) *pipeline {
	path := filepath.Join(t.TempDir(), "kbg.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &pipeline{t: t, path: path, db: db}
}

type replay []*auditv1.Event

func (r replay) Run(_ context.Context, _ rbac.Cursor, emit func(*auditv1.Event, rbac.Cursor) error) error {
	for _, ev := range r {
		if err := emit(ev, rbac.Cursor{}); err != nil {
			return err
		}
	}
	return nil
}

func auditEvents(reqs []request) []*auditv1.Event {
	out := make([]*auditv1.Event, len(reqs))
	for i, r := range reqs {
		at := metav1.NewMicroTime(start.Add(time.Duration(i) * time.Second))
		code := int32(200)
		if r.key.Verb == "create" || r.created {
			code = 201
		}
		k := r.key
		out[i] = &auditv1.Event{
			AuditID:    types.UID(fmt.Sprint("req-", i)),
			Stage:      auditv1.StageResponseComplete,
			Verb:       k.Verb,
			RequestURI: fmt.Sprint("/req/", i),
			User:       authnv1.UserInfo{Username: k.Subject.Username(), Groups: r.groups},
			ObjectRef: &auditv1.ObjectReference{APIGroup: k.APIGroup, Resource: k.Resource, Subresource: k.Subresource,
				Namespace: k.Namespace, Name: r.logged},
			RequestReceivedTimestamp: at,
			StageTimestamp:           at,
			ResponseStatus:           &metav1.Status{Code: code},
			Annotations:              map[string]string{"authorization.k8s.io/decision": "allow"},
		}
		if k.NonResourceURL != "" {
			out[i].ObjectRef, out[i].RequestURI = nil, k.NonResourceURL
		}
	}
	return out
}

// analyze collects c's requests in two runs, so the store merges the counts
// of one key, and analyses the result.
func (p *pipeline) analyze(c cluster) Result {
	p.t.Helper()
	usage, w := p.collect(c)
	return Analyze(c.snap, usage, w, Options{IncludeSystem: true})
}

// collect runs c's requests through the collector in two runs, so the store
// merges the counts of one key, and returns what the store holds.
func (p *pipeline) collect(c cluster) ([]rbac.Usage, rbac.Window) {
	p.t.Helper()
	p.n++
	name := fmt.Sprint("c", p.n)
	evs := auditEvents(c.requests)
	half := len(evs) / 2
	for _, part := range [][]*auditv1.Event{evs[:half], evs[half:]} {
		col := collect.New(collect.Config{Cluster: name, SourceID: "file:" + name, FlushInterval: time.Hour,
			Snapshot: func(context.Context) (rbac.Snapshot, error) { return c.snap, nil }}, p.db)
		if err := col.Run(context.Background(), replay(part)); err != nil {
			p.t.Fatal(err)
		}
	}
	r, err := store.OpenReadOnly(p.path)
	if err != nil {
		p.t.Fatal(err)
	}
	defer r.Close()
	usage, w, err := r.Usage(context.Background(), name)
	if err != nil {
		p.t.Fatal(err)
	}
	return usage, rbactest.Heard(w) // the rest of the cluster makes requests too
}

// denied returns the requests that the RBAC left after following res no
// longer allows.
func denied(c cluster, res Result) []request {
	left := follow(c.snap, res)
	var out []request
	for _, r := range c.requests {
		if !allowed(left, r) {
			out = append(out, r)
		}
	}
	return out
}

func allowed(grants []rbac.Grant, r request) bool {
	return slices.ContainsFunc(grants, func(g rbac.Grant) bool { return g.Allows(r.key, r.groups) })
}

type grantID struct {
	subject rbac.Subject
	ref     rbac.GrantRef
}

// follow applies everything res proposes and returns the grants left: the
// bindings and subjects in Removals go, each rule with a Suggestion is
// removed or replaced by its narrowed rules, and every Redundant grant goes.
func follow(s rbac.Snapshot, res Result) []rbac.Grant {
	type member struct {
		binding rbac.ObjectRef
		subject rbac.Subject
	}
	gone := map[rbac.ObjectRef]bool{}
	removed := map[member]bool{}
	for _, rm := range res.Removals {
		gone[rm.Binding] = gone[rm.Binding] || rm.WholeBinding
		for _, sub := range rm.Subjects {
			removed[member{rm.Binding, sub}] = true
		}
	}
	edits := map[rbac.RuleRef]*rbac.Suggestion{}
	redundant := map[grantID]bool{}
	for _, f := range res.Findings {
		if f.Suggestion != nil {
			for _, target := range f.Suggestion.Targets {
				edits[target] = f.Suggestion
			}
		}
		if f.Verdict == rbac.Redundant {
			redundant[grantID{f.Grant.Subject, f.Grant.Ref()}] = true
		}
	}
	var out []rbac.Grant
	for _, g := range rbac.ExpandGrants(s) {
		if gone[g.Binding] || removed[member{g.Binding, g.Subject}] || redundant[grantID{g.Subject, g.Ref()}] {
			continue
		}
		switch sug := edits[g.RuleRef()]; {
		case sug == nil:
			out = append(out, g)
		case sug.Action == rbac.NarrowRule:
			for _, rule := range sug.Rules {
				n := g
				n.Rule = rule
				out = append(out, n)
			}
		}
	}
	return out
}

var (
	requesters  = []rbac.Subject{{Kind: rbac.KindUser, Name: "alice"}, {Kind: rbac.KindUser, Name: "bob"}, sa("a", "bot"), sa("b", "bot")}
	groupNames  = []string{"devs", "ops"}
	objectNames = []string{"x", "y"}
	verbs       = []string{"get", "list", "watch", "create", "update", "patch", "delete"}
	resources   = []struct{ group, resource, sub string }{
		{"", "pods", ""}, {"", "pods", "log"}, {"", "configmaps", ""}, {"", "secrets", ""}, {"apps", "deployments", ""},
	}
	bindingSubjects = []rbacv1.Subject{
		{Kind: rbacv1.UserKind, Name: "alice"}, {Kind: rbacv1.UserKind, Name: "bob"},
		{Kind: rbacv1.GroupKind, Name: "devs"}, {Kind: rbacv1.GroupKind, Name: "ops"},
		saSubject("a", "bot"), saSubject("b", "bot"), saSubject("", "bot"),
		{Kind: rbacv1.UserKind, Name: "system:serviceaccount:a:bot"},
	}
)

// some returns one or two distinct items of list, or wildcard one time in
// five when it is not empty.
func some(rng *rand.Rand, list []string, wildcard string) []string {
	if wildcard != "" && rng.Intn(5) == 0 {
		return []string{wildcard}
	}
	out := []string{list[rng.Intn(len(list))]}
	if other := list[rng.Intn(len(list))]; rng.Intn(2) == 0 && other != out[0] {
		out = append(out, other)
	}
	return out
}

func genRules(rng *rand.Rand) []rbacv1.PolicyRule {
	out := make([]rbacv1.PolicyRule, 1+rng.Intn(3))
	for i := range out {
		out[i] = rbacv1.PolicyRule{
			Verbs:     some(rng, verbs, "*"),
			APIGroups: some(rng, []string{"", "apps"}, "*"),
			Resources: some(rng, []string{"pods", "pods/log", "configmaps", "secrets", "deployments"}, "*"),
		}
		if rng.Intn(3) == 0 {
			out[i].ResourceNames = some(rng, objectNames, "")
		}
	}
	return out
}

func genSubjects(rng *rand.Rand) []rbacv1.Subject {
	out := make([]rbacv1.Subject, 1+rng.Intn(3))
	for i := range out {
		out[i] = bindingSubjects[rng.Intn(len(bindingSubjects))]
	}
	return out
}

func genRequest(rng *rand.Rand) request {
	kind := resources[rng.Intn(len(resources))]
	k := rbac.AccessKey{Subject: requesters[rng.Intn(len(requesters))], Verb: verbs[rng.Intn(len(verbs))],
		APIGroup: kind.group, Resource: kind.resource, Subresource: kind.sub, Namespace: []string{"a", "b"}[rng.Intn(2)]}
	if kind.sub == "log" {
		k.Verb = "get"
	}
	r := request{groups: []string{"system:authenticated"}}
	for _, g := range groupNames {
		if rng.Intn(2) == 0 {
			r.groups = append(r.groups, g)
		}
	}
	switch k.Verb {
	case "list", "watch":
		if kind.sub == "" && rng.Intn(4) == 0 {
			k.Namespace = ""
		}
	case "create":
		r.logged = objectNames[rng.Intn(len(objectNames))]
	default:
		k.Name = objectNames[rng.Intn(len(objectNames))]
		r.logged = k.Name
	}
	r.key = k
	return r
}

// genCluster makes a few roles and bindings and up to a dozen requests they
// allow, some of them repeated with other groups.
func genCluster(rng *rand.Rand) cluster {
	var s rbac.Snapshot
	for i := range 1 + rng.Intn(3) {
		s.ClusterRoles = append(s.ClusterRoles, clusterRole(fmt.Sprint("cr", i), genRules(rng)...))
	}
	for i := range rng.Intn(3) {
		s.Roles = append(s.Roles, rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: []string{"a", "b"}[rng.Intn(2)], Name: fmt.Sprint("r", i)},
			Rules: genRules(rng)})
	}
	for i := range 1 + rng.Intn(3) {
		ns := []string{"a", "b"}[rng.Intn(2)]
		b := roleBinding(ns, fmt.Sprint("rb", i), fmt.Sprint("cr", rng.Intn(3)), genSubjects(rng)...)
		if rng.Intn(2) == 0 {
			b.RoleRef = rbacv1.RoleRef{Kind: rbac.KindRole, Name: fmt.Sprint("r", rng.Intn(2))}
		}
		s.RoleBindings = append(s.RoleBindings, b)
	}
	for i := range rng.Intn(3) {
		s.ClusterRoleBindings = append(s.ClusterRoleBindings, crb(fmt.Sprint("crb", i), fmt.Sprint("cr", rng.Intn(3)), genSubjects(rng)...))
	}

	c := cluster{snap: rbactest.Dated(s)}
	grants := rbac.ExpandGrants(s)
	for range 100 {
		r := genRequest(rng)
		if !allowed(grants, r) {
			continue
		}
		c.requests = append(c.requests, r)
		for range rng.Intn(3) {
			again := genRequest(rng)
			again.key, again.logged = r.key, r.logged
			if allowed(grants, again) {
				c.requests = append(c.requests, again)
			}
		}
		if len(c.requests) >= 12 {
			break
		}
	}
	return c
}

func (c cluster) clone() cluster {
	out := cluster{requests: slices.Clone(c.requests), past: c.past}
	for i := range out.requests {
		out.requests[i].groups = slices.Clone(out.requests[i].groups)
	}
	for _, r := range c.snap.Roles {
		out.snap.Roles = append(out.snap.Roles, *r.DeepCopy())
	}
	for _, r := range c.snap.ClusterRoles {
		out.snap.ClusterRoles = append(out.snap.ClusterRoles, *r.DeepCopy())
	}
	for _, b := range c.snap.RoleBindings {
		out.snap.RoleBindings = append(out.snap.RoleBindings, *b.DeepCopy())
	}
	for _, b := range c.snap.ClusterRoleBindings {
		out.snap.ClusterRoleBindings = append(out.snap.ClusterRoleBindings, *b.DeepCopy())
	}
	return out
}

func (c *cluster) ruleLists() []*[]rbacv1.PolicyRule {
	var out []*[]rbacv1.PolicyRule
	for i := range c.snap.Roles {
		out = append(out, &c.snap.Roles[i].Rules)
	}
	for i := range c.snap.ClusterRoles {
		out = append(out, &c.snap.ClusterRoles[i].Rules)
	}
	return out
}

func (c *cluster) subjectLists() []*[]rbacv1.Subject {
	var out []*[]rbacv1.Subject
	for i := range c.snap.RoleBindings {
		out = append(out, &c.snap.RoleBindings[i].Subjects)
	}
	for i := range c.snap.ClusterRoleBindings {
		out = append(out, &c.snap.ClusterRoleBindings[i].Subjects)
	}
	return out
}

func ruleFields(r *rbacv1.PolicyRule) []*[]string {
	return []*[]string{&r.Verbs, &r.APIGroups, &r.Resources, &r.ResourceNames}
}

func cut[T any](s *[]T, i int) { *s = slices.Delete(slices.Clone(*s), i, i+1) }

// reductions are every way to make c one part smaller.
func reductions(c cluster) []func(*cluster) {
	var out []func(*cluster)
	for i, r := range c.requests {
		out = append(out, func(c *cluster) { cut(&c.requests, i) })
		for j := range r.groups {
			out = append(out, func(c *cluster) { cut(&c.requests[i].groups, j) })
		}
	}
	for i := range c.snap.Roles {
		out = append(out, func(c *cluster) { cut(&c.snap.Roles, i) })
	}
	for i := range c.snap.ClusterRoles {
		out = append(out, func(c *cluster) { cut(&c.snap.ClusterRoles, i) })
	}
	for i := range c.snap.RoleBindings {
		out = append(out, func(c *cluster) { cut(&c.snap.RoleBindings, i) })
	}
	for i := range c.snap.ClusterRoleBindings {
		out = append(out, func(c *cluster) { cut(&c.snap.ClusterRoleBindings, i) })
	}
	for k, subjects := range c.subjectLists() {
		for i := range *subjects {
			out = append(out, func(c *cluster) { cut(c.subjectLists()[k], i) })
		}
	}
	for k, rules := range c.ruleLists() {
		for i := range *rules {
			out = append(out, func(c *cluster) { cut(c.ruleLists()[k], i) })
			for f, list := range ruleFields(&(*rules)[i]) {
				for j := range *list {
					if len(*list) > 1 || f == 3 {
						out = append(out, func(c *cluster) { cut(ruleFields(&(*c.ruleLists()[k])[i])[f], j) })
					}
				}
			}
		}
	}
	return out
}

// shrink takes parts out of a failing c one at a time, keeping each cut
// after which it still fails, until no single cut does. Requests the
// smaller RBAC no longer allows are dropped with the cut.
func shrink(c cluster, fails func(cluster) bool) cluster {
	for {
		smaller := false
		for _, reduce := range reductions(c) {
			next := c.clone()
			reduce(&next)
			grants := rbac.ExpandGrants(next.snap)
			next.requests = slices.DeleteFunc(next.requests, func(r request) bool { return !allowed(grants, r) })
			if len(next.requests) > 0 && fails(next) {
				c, smaller = next, true
				break
			}
		}
		if !smaller {
			return c
		}
	}
}

func showRules(b *strings.Builder, rules []rbacv1.PolicyRule) {
	for i, r := range rules {
		fmt.Fprintf(b, "    rule %d: verbs %q groups %q resources %q", i, r.Verbs, r.APIGroups, r.Resources)
		if len(r.ResourceNames) > 0 {
			fmt.Fprintf(b, " names %q", r.ResourceNames)
		}
		if len(r.NonResourceURLs) > 0 {
			fmt.Fprintf(b, " urls %q", r.NonResourceURLs)
		}
		b.WriteString("\n")
	}
}

func showSubjects(subjects []rbacv1.Subject) string {
	var out []string
	for _, s := range subjects {
		out = append(out, s.Kind+":"+strings.TrimPrefix(s.Namespace+"/", "/")+s.Name)
	}
	return strings.Join(out, ", ")
}

func showRequest(r request) string {
	k := r.key
	s := fmt.Sprintf("%s %s %s/%s", k.Subject.Username(), k.Verb, k.APIGroup, k.CombinedResource())
	if k.Namespace != "" {
		s += " ns=" + k.Namespace
	}
	if k.NonResourceURL != "" {
		s = fmt.Sprintf("%s %s %s", k.Subject.Username(), k.Verb, k.NonResourceURL)
	}
	if k.Name != "" {
		s += " name=" + k.Name
	}
	if r.logged != k.Name {
		s += " (event shows name=" + r.logged + ")"
	}
	return s + fmt.Sprintf(" groups %q", r.groups)
}

func (c cluster) String() string {
	var b strings.Builder
	for _, r := range c.snap.ClusterRoles {
		fmt.Fprintf(&b, "  ClusterRole %s\n", r.Name)
		showRules(&b, r.Rules)
	}
	for _, r := range c.snap.Roles {
		fmt.Fprintf(&b, "  Role %s/%s\n", r.Namespace, r.Name)
		showRules(&b, r.Rules)
	}
	for _, rb := range c.snap.RoleBindings {
		fmt.Fprintf(&b, "  RoleBinding %s/%s -> %s %s: %s\n", rb.Namespace, rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name, showSubjects(rb.Subjects))
	}
	for _, cb := range c.snap.ClusterRoleBindings {
		fmt.Fprintf(&b, "  ClusterRoleBinding %s -> %s: %s\n", cb.Name, cb.RoleRef.Name, showSubjects(cb.Subjects))
	}
	b.WriteString(showRequests(c.requests))
	return b.String()
}

// showRequests writes one line per run of equal requests.
func showRequests(reqs []request) string {
	var b strings.Builder
	for i := 0; i < len(reqs); {
		line, n := showRequest(reqs[i]), 1
		for i+n < len(reqs) && showRequest(reqs[i+n]) == line {
			n++
		}
		fmt.Fprintf(&b, "  request %s", line)
		if n > 1 {
			fmt.Fprintf(&b, " x%d", n)
		}
		b.WriteString("\n")
		i += n
	}
	return b.String()
}

func showResult(res Result) string {
	var b strings.Builder
	for _, f := range res.Findings {
		g := f.Grant
		fmt.Fprintf(&b, "  %s via %s, %s rule %d: %s", g.Subject, g.Binding, g.Role, g.RuleIndex, f.Verdict)
		if len(f.CoveredBy) > 0 {
			fmt.Fprintf(&b, " covered by %v", f.CoveredBy)
		}
		if s := f.Suggestion; s != nil {
			fmt.Fprintf(&b, "; %s", s.Action)
			for _, r := range s.Rules {
				fmt.Fprintf(&b, " [%q %q %q %q]", r.Verbs, r.APIGroups, r.Resources, r.ResourceNames)
			}
		}
		b.WriteString("\n")
	}
	for _, rm := range res.Removals {
		fmt.Fprintf(&b, "  removal %s whole=%v subjects %v\n", rm.Binding, rm.WholeBinding, rm.Subjects)
	}
	return b.String()
}

// assertKept fails when following res denies a request of c.
func assertKept(t *testing.T, c cluster, res Result) {
	t.Helper()
	if lost := denied(c, res); len(lost) > 0 {
		t.Errorf("following the analysis denies recorded requests\ncluster:\n%sanalysis:\n%sdenied:\n%s", c, showResult(res), showRequests(lost))
	}
}

// No suggestion may take away access that a recorded request needed. For
// generated clusters and requests they allow, following every suggestion,
// removal and Redundant verdict at once must leave every request allowed.
func TestFollowingSuggestionsKeepsEveryRecordedRequest(t *testing.T) {
	t.Parallel()
	const seed, cases = 20261219, 1000
	p := newPipeline(t)
	fails := func(c cluster) bool { return len(denied(c, p.analyze(c))) > 0 }
	failed, first, firstSeed := 0, cluster{}, int64(0)
	for i := range int64(cases) {
		c := genCluster(rand.New(rand.NewSource(seed + i)))
		if len(c.requests) == 0 || !fails(c) {
			continue
		}
		if failed == 0 {
			first, firstSeed = c, seed+i
		}
		failed++
	}
	if failed == 0 {
		return
	}
	smallest := shrink(first, fails)
	t.Errorf("%d of %d generated clusters lose a recorded request; first at seed %d, shrunk:", failed, cases, firstSeed)
	assertKept(t, smallest, p.analyze(smallest))
}

// The audit event of a create names the object from the body; the
// authorizer saw no name, so a resourceNames rule never allowed the create.
func TestCreateIsNotCoveredByAResourceNamesRule(t *testing.T) {
	leader := rbacv1.PolicyRule{Verbs: []string{"create", "get", "update"}, APIGroups: []string{""}, Resources: []string{"configmaps"},
		ResourceNames: []string{"leader"}}
	op := sa("app", "op")
	c := cluster{
		snap: rbac.Snapshot{
			ClusterRoles: []rbacv1.ClusterRole{clusterRole("cm-create", rbacv1.PolicyRule{Verbs: []string{"create"}, APIGroups: []string{""},
				Resources: []string{"configmaps"}}), clusterRole("cm-leader", leader)},
			RoleBindings: []rbacv1.RoleBinding{
				roleBinding("app", "create", "cm-create", saSubject("app", "op")),
				roleBinding("app", "leader", "cm-leader", saSubject("app", "op")),
			},
		},
		requests: []request{
			{key: rbac.AccessKey{Subject: op, Verb: "create", Resource: "configmaps", Namespace: "app"}, logged: "leader"},
			{key: rbac.AccessKey{Subject: op, Verb: "get", Resource: "configmaps", Namespace: "app", Name: "leader"}, logged: "leader"},
			{key: rbac.AccessKey{Subject: op, Verb: "update", Resource: "configmaps", Namespace: "app", Name: "leader"}, logged: "leader"},
		},
	}
	res := newPipeline(t).analyze(c)
	assertKept(t, c, res)
	if f := findings(res, "create")[0]; f.Verdict != rbac.Used {
		t.Errorf("the only grant that allows the create reads %s, covered by %v", f.Verdict, f.CoveredBy)
	}
}

// alice was in devs for her first request only. The devs binding did not
// allow the other 50, so it cannot stand in for her own binding.
func TestGroupLeftMidWindowDoesNotCover(t *testing.T) {
	alice := rbac.Subject{Kind: rbac.KindUser, Name: "alice"}
	c := cluster{snap: rbac.Snapshot{
		ClusterRoles: []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
		RoleBindings: []rbacv1.RoleBinding{
			roleBinding("app", "alice", "pod-reader", rbacv1.Subject{Kind: rbacv1.UserKind, Name: "alice"}),
			roleBinding("app", "devs", "pod-reader", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "devs"}),
		},
	}}
	get := func(s rbac.Subject, groups ...string) request {
		return request{groups: groups, key: rbac.AccessKey{Subject: s, Verb: "get", Resource: "pods", Namespace: "app", Name: "p"}, logged: "p"}
	}
	c.requests = append(c.requests, get(alice, "devs", "system:authenticated"))
	for range 50 {
		c.requests = append(c.requests, get(alice, "system:authenticated"))
	}
	for range 60 {
		c.requests = append(c.requests, get(rbac.Subject{Kind: rbac.KindUser, Name: "bob"}, "devs", "system:authenticated"))
	}
	res := newPipeline(t).analyze(c)
	assertKept(t, c, res)
	if f := findings(res, "alice")[0]; f.Verdict != rbac.Used {
		t.Errorf("alice's own binding reads %s, covered by %v", f.Verdict, f.CoveredBy)
	}
}

// A subject listed twice in one binding is one grant, not two that cover
// each other.
func TestDuplicateSubjectDoesNotCoverItself(t *testing.T) {
	c := cluster{
		snap: rbac.Snapshot{
			ClusterRoles:        []rbacv1.ClusterRole{clusterRole("pod-reader", podsRead)},
			ClusterRoleBindings: []rbacv1.ClusterRoleBinding{crb("dup", "pod-reader", saSubject("app", "x"), saSubject("app", "x"))},
		},
		requests: []request{{key: rbac.AccessKey{Subject: sa("app", "x"), Verb: "list", Resource: "pods", Namespace: "app"}}},
	}
	res := newPipeline(t).analyze(c)
	assertKept(t, c, res)
	for _, f := range findings(res, "dup") {
		if f.Verdict != rbac.Used {
			t.Errorf("the only binding of a used rule reads %s, covered by %v", f.Verdict, f.CoveredBy)
		}
	}
}
