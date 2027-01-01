package analyze

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

const (
	hiddenIdentity = "a control-plane identity, hidden by default: Kubernetes or its provider manages its RBAC, so no replacement is generated"
	managedBinding = "Kubernetes manages this binding (label " + bootstrapLabel + "=rbac-defaults or annotation " +
		autoupdateAnnotation + "=true) and restores it, so it is never replaced"
)

// Generate plans, for each of subjects, roles of its own that grant what it
// needs and nothing it does not hold now, from the same inputs as Analyze.
// With no subjects it plans for every User and ServiceAccount a binding
// names, hidden ones left out unless opts.IncludeSystem.
func Generate(s rbac.Snapshot, usage []rbac.Usage, w rbac.Window, opts Options, subjects []rbac.Subject) []rbac.Plan {
	ps := newPlanning(s, newPass(s, usage, w, opts, subjects...))
	if len(subjects) == 0 {
		subjects = ps.identities(opts)
	}
	out := make([]rbac.Plan, len(subjects))
	for i, id := range subjects {
		p := ps.plan(id)
		p.Roles, p.Leave, p.Keep = nonNil(p.Roles), nonNil(p.Leave), nonNil(p.Keep)
		p.Dropped, p.Narrowed = nonNil(p.Dropped), nonNil(p.Narrowed)
		out[i] = p
	}
	return out
}

// nonNil keeps an empty list a list in JSON.
func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// reaching returns the grants of each binding that reaches one of subjects,
// by a name of its own or through a group it was seen in. A plan reads no
// other, and no grant is analysed by what was found of another.
func reaching(subjects []rbac.Subject, grants []rbac.Grant, groupsOf map[string][]string) []rbac.Grant {
	users, groups := map[string]bool{}, map[string]bool{}
	for _, s := range subjects {
		name := s.Username()
		users[name] = true
		for _, g := range groupsOf[name] {
			groups[g] = true
		}
	}
	bindings := map[rbac.ObjectRef]bool{}
	for _, g := range grants {
		if g.Subject.Kind == rbac.KindGroup && groups[g.Subject.Name] || g.Subject.Kind != rbac.KindGroup && users[g.Subject.Username()] {
			bindings[g.Binding] = true
		}
	}
	var out []rbac.Grant
	for _, g := range grants {
		if bindings[g.Binding] {
			out = append(out, g)
		}
	}
	return out
}

// planning is a pass with the cluster's bindings by whom and what they name,
// so that the plan of an identity costs what the identity holds, not what
// the cluster does.
type planning struct {
	*pass
	// held are the states, and dangling the bindings of missing, by the
	// subject that a binding names.
	held, dangling map[rbac.Subject][]int
	missing        []rbac.DanglingBinding
	// roles are those of the bindings that grant something.
	roles map[rbac.ObjectRef]rbac.ObjectRef
	// subjects are those a binding lists, as it spells them.
	subjects map[rbac.ObjectRef][]rbacv1.Subject
	// named are the bindings of a name, or to a role of it, in the order of
	// the snapshot, RoleBindings first.
	named map[string][]binding
}

type binding struct {
	ref      rbac.ObjectRef
	subjects []rbacv1.Subject
	role     rbacv1.RoleRef
}

func newPlanning(s rbac.Snapshot, ps *pass) *planning {
	pn := &planning{pass: ps, held: map[rbac.Subject][]int{}, dangling: map[rbac.Subject][]int{}, missing: rbac.DanglingBindings(s),
		roles: map[rbac.ObjectRef]rbac.ObjectRef{}, subjects: map[rbac.ObjectRef][]rbacv1.Subject{}, named: map[string][]binding{}}
	for gi, st := range ps.states {
		g := st.grant
		pn.held[g.Subject] = append(pn.held[g.Subject], gi)
		if _, ok := pn.roles[g.Binding]; !ok {
			pn.roles[g.Binding] = g.Role
		}
	}
	for i, d := range pn.missing {
		for _, sub := range d.Subjects {
			pn.dangling[sub] = append(pn.dangling[sub], i)
		}
	}
	add := func(b binding) {
		if _, ok := pn.subjects[b.ref]; !ok {
			pn.subjects[b.ref] = b.subjects
		}
		pn.named[b.ref.Name] = append(pn.named[b.ref.Name], b)
		if b.role.Name != b.ref.Name {
			pn.named[b.role.Name] = append(pn.named[b.role.Name], b)
		}
	}
	for _, b := range s.RoleBindings {
		add(binding{rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: b.Namespace, Name: b.Name}, b.Subjects, b.RoleRef})
	}
	for _, b := range s.ClusterRoleBindings {
		add(binding{rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: b.Name}, b.Subjects, b.RoleRef})
	}
	return pn
}

// covering returns, in order, what index holds for the subjects of bindings
// that cover id when it is in groups: those for which Subject.Covers holds.
func covering(index map[rbac.Subject][]int, id rbac.Subject, groups []string) []int {
	out := slices.Clone(index[rbac.Subject{Kind: rbac.KindUser, Name: id.Username()}])
	if id.Kind == rbac.KindServiceAccount {
		out = append(out, index[id]...)
	}
	for _, g := range groups {
		out = append(out, index[rbac.Subject{Kind: rbac.KindGroup, Name: g}]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// identities are the Users and ServiceAccounts that bindings name.
func (ps *planning) identities(opts Options) []rbac.Subject {
	var out []rbac.Subject
	seen := map[rbac.Subject]bool{}
	for sub := range ps.held {
		s := sub.Requester()
		if s.Kind == rbac.KindGroup || seen[s] {
			continue
		}
		seen[s] = true
		if opts.IncludeSystem || !excluded(s, ps.groupsOf[s.Username()]) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, rbac.CompareSubjects)
	return out
}

// need is a request shape a created role keeps, in a namespace or, with
// none, cluster-wide, with the resourceNames of the rule it comes from.
type need struct {
	namespace string
	shape     concrete
	names     int // index into planner.names
}

// kept is why a need is kept: the strongest verdict, Used, then Excepted,
// then Unobservable, and its reasons.
type kept struct {
	verdict rbac.Verdict
	reasons []string
}

var keepOrder = []rbac.Verdict{rbac.Used, rbac.Excepted, rbac.Unobservable}

type planner struct {
	ps    *planning
	names [][]string
	needs map[need]*kept
	// left are the identity's grants through bindings it leaves; stay are
	// its other grants. Both are in order.
	left, stay []int
	roles      []rbac.PlannedRole
	// wide are the requests in one namespace that a binding it leaves allowed
	// in every one.
	wide []wideUse
}

type wideUse struct {
	binding rbac.ObjectRef
	need    need
}

func (pl *planner) add(ns string, shape concrete, names []string, v rbac.Verdict, why string) need {
	i := slices.IndexFunc(pl.names, func(n []string) bool { return slices.Equal(n, names) })
	if i < 0 {
		i = len(pl.names)
		pl.names = append(pl.names, names)
	}
	k := need{namespace: ns, shape: shape, names: i}
	n, ok := pl.needs[k]
	if !ok || slices.Index(keepOrder, v) < slices.Index(keepOrder, n.verdict) {
		n = &kept{verdict: v}
		pl.needs[k] = n
	}
	if v == n.verdict && why != "" && !slices.Contains(n.reasons, why) {
		n.reasons = append(n.reasons, why)
	}
	return k
}

// scope is where a grant applies: its RoleBinding's namespace, or "" for
// the whole cluster.
func scope(g rbac.Grant) string {
	if g.Binding.Kind == rbac.KindRoleBinding {
		return g.Binding.Namespace
	}
	return ""
}

func (ps *planning) plan(id rbac.Subject) rbac.Plan {
	id = id.Requester()
	skip := func(why string) rbac.Plan { return rbac.Plan{Subject: id, Skipped: why} }
	groups := ps.groupsOf[id.Username()]
	mine := covering(ps.held, id, groups)
	requested := slices.ContainsFunc(ps.byUser[id.Username()], func(ui int) bool { return ps.usage[ui].Subject == id })
	name := rbac.PlanName(id)
	switch {
	case len(ps.hold) > 0:
		return skip(strings.Join(ps.hold, "; "))
	case id.Kind != rbac.KindUser && id.Kind != rbac.KindServiceAccount:
		return skip("only a User or a ServiceAccount makes requests of its own")
	case excluded(id, groups):
		return skip(hiddenIdentity)
	case len(ps.unread) > 0:
		return skip(ps.unread[0] + ", so the window cannot vouch for what it needs")
	case len(mine) == 0 && !requested:
		return skip("no binding names it, and no request of it was recorded")
	}
	if why := ps.conflict(name, id); why != "" {
		return skip(why)
	}

	// A binding stays when it reaches the identity through a group, when
	// Kubernetes manages it, or when the window cannot vouch for it. One
	// of the plan's own name is replaced in place whatever its age: its
	// rules are carried over as they are. A binding may list the identity as
	// a ServiceAccount and by its username, and it leaves both or neither.
	why := map[holding]string{}
	held := func(g rbac.Grant) holding { return holding{g.Binding, g.Subject.Requester()} }
	for _, gi := range mine {
		st := ps.states[gi]
		h := held(st.grant)
		switch {
		case h.subject.Kind == rbac.KindGroup:
			why[h] = "group membership is the identity provider's, not RBAC's"
		case ps.bootstrap[h.binding]:
			why[h] = managedBinding
		case len(st.whole) > 0 && h.binding.Name != name && why[h] == "":
			why[h] = strings.Join(st.whole, "; ")
			if !st.lasting {
				why[h] += "; " + ps.again()
			}
		}
	}
	pl := &planner{ps: ps, needs: map[need]*kept{}}
	for _, gi := range mine {
		if why[held(ps.states[gi].grant)] == "" {
			pl.left = append(pl.left, gi)
		} else {
			pl.stay = append(pl.stay, gi)
		}
	}

	p := rbac.Plan{Subject: id, Name: name}
	if n := pl.used(id); n == 1 {
		p.Notes = append(p.Notes, "1 recorded kind of request matches no grant it holds now, so the new roles do not copy it: RBAC changed since, another authorizer such as the cloud provider's IAM allowed it, or its object name was not recorded")
	} else if n > 1 {
		p.Notes = append(p.Notes, fmt.Sprintf("%d recorded kinds of request match no grant it holds now, so the new roles do not copy them: RBAC changed since, another authorizer such as the cloud provider's IAM allowed them, or their object names were not recorded", n))
	}
	if !requested {
		p.Notes = append(p.Notes, "no request of it was recorded in the window, so its roles hold only what the log cannot show and what exceptions keep")
	}
	pl.blind()
	p.Notes = append(p.Notes, pl.unseen()...)
	pl.build()
	p.Roles = pl.roles
	p.Leave = pl.leave(id, name)
	for h, w := range why {
		p.Keep = append(p.Keep, rbac.Kept{Binding: h.binding, Role: ps.roles[h.binding], Subject: h.subject, Why: w})
	}
	slices.SortFunc(p.Keep, func(a, b rbac.Kept) int {
		return cmp.Or(rbac.CompareRefs(a.Binding, b.Binding), rbac.CompareSubjects(a.Subject, b.Subject))
	})
	p.Dropped, p.Narrowed = pl.diff()
	if id.Kind == rbac.KindServiceAccount && len(p.Dropped)+len(p.Narrowed) > 0 {
		for _, n := range []string{ps.doubts.note(id), ps.doubts.unlisted} {
			if n != "" {
				p.Notes = append(p.Notes, n)
			}
		}
	}
	if len(p.Roles) == 0 && len(p.Leave) == 0 {
		p.Notes = append(p.Notes, "nothing to change")
	}
	return p
}

// again says how a binding the window cannot vouch for comes to be judged.
// Only an idle threshold moves the window's start past a change.
func (ps *pass) again() string {
	if ps.idle > 0 {
		return "generate again once a whole window has passed"
	}
	return "a plan without --idle reads the whole window, where that never ends: once the log covers 7 days since, pass --idle 168h to judge the last 7 days alone"
}

// used keeps each request of the identity that a binding it leaves allowed
// and no binding that stays allowed on every request of its kind. It
// returns how many kinds of request no grant allows now.
func (pl *planner) used(id rbac.Subject) int {
	ps, unallowed := pl.ps, 0
	in := func(list []int, gi int) bool { _, ok := slices.BinarySearch(list, gi); return ok }
	for _, ui := range ps.byUser[id.Username()] {
		u := ps.usage[ui]
		if u.Subject != id {
			continue
		}
		if len(ps.applying[ui]) == 0 {
			if !ps.onlyImplied(u) {
				unallowed++
			}
			continue
		}
		from, covered := -1, false
		var wide rbac.ObjectRef
		for _, gi := range ps.applying[ui] {
			g := ps.states[gi].grant
			if in(pl.left, gi) && scope(g) == "" {
				wide = g.Binding
			}
			if in(pl.stay, gi) && (g.Subject.Kind != rbac.KindGroup || slices.Contains(u.CommonGroups, g.Subject.Name)) {
				covered = true
			}
			// Of the rules that allowed it, one with resourceNames is narrower.
			if in(pl.left, gi) && (from < 0 || len(ps.states[from].grant.Rule.ResourceNames) == 0 && len(g.Rule.ResourceNames) > 0) {
				from = gi
			}
		}
		if covered || from < 0 {
			continue
		}
		shape := concrete{verb: u.Verb, url: u.NonResourceURL}
		ns := ""
		if u.NonResourceURL == "" {
			shape.apiGroup, shape.resource, ns = u.APIGroup, u.CombinedResource(), u.Namespace
		}
		k := pl.add(ns, shape, ps.states[from].grant.Rule.ResourceNames, rbac.Used, "")
		if ns != "" && wide != (rbac.ObjectRef{}) {
			pl.wide = append(pl.wide, wideUse{wide, k})
		}
	}
	return unallowed
}

// unseen notes, for each cluster-wide binding whose requests go into Roles,
// that they are refused in a namespace the window did not show.
func (pl *planner) unseen() []string {
	in := map[rbac.ObjectRef][]string{}
	for _, w := range pl.wide {
		_, cluster := pl.needs[need{shape: w.need.shape, names: w.need.names}]
		if !cluster && !slices.Contains(in[w.binding], w.need.namespace) {
			in[w.binding] = append(in[w.binding], w.need.namespace)
		}
	}
	var notes []string
	for _, b := range slices.SortedFunc(maps.Keys(in), rbac.CompareRefs) {
		slices.Sort(in[b])
		notes = append(notes, fmt.Sprintf("what %s allows in every namespace, the new Roles allow only in the %d where it was used, %s: in any other, such as one created later, it is refused. If the identity works in every namespace, put their rules in a ClusterRole", b, len(in[b]), listed(in[b])))
	}
	return notes
}

// onlyImplied reports whether each request of u was counted with another one
// that it is the second check of. An older API server makes no such check.
func (ps *pass) onlyImplied(u rbac.Usage) bool {
	first, ok := audit.ImpliedBy(u.AccessKey)
	return ok && slices.ContainsFunc(ps.byUser[first.Subject.Username()], func(ui int) bool {
		o := &ps.usage[ui]
		return o.AccessKey == first && o.Count >= u.Count
	})
}

// blind keeps, in the scope of each grant the identity leaves, what the
// log cannot show of it, what exceptions keep, and the requests its seen
// requests imply.
func (pl *planner) blind() {
	for _, gi := range pl.left {
		st := pl.ps.states[gi]
		ns, names := scope(st.grant), st.grant.Rule.ResourceNames
		for ti, t := range st.tuples {
			if t.url != "" && ns != "" {
				continue // a RoleBinding grants no non-resource URL
			}
			if e := st.excepted[ti]; e != nil {
				pl.add(ns, t.shape(), names, rbac.Excepted, "kept by exception "+e.ID)
			}
			for _, sp := range t.spots {
				for _, part := range sp.parts {
					pl.add(ns, part, names, rbac.Unobservable, sp.why)
				}
			}
			for c, k := range st.implies(t) {
				pl.add(ns, c, names, rbac.Unobservable, impliedText(k, []concrete{c}))
			}
		}
	}
}

// build turns the needs into roles: the ClusterRole first, then a Role per
// namespace, each with its used, excepted and unobservable rules in turn.
// A need the ClusterRole already holds is left out of the Roles.
func (pl *planner) build() {
	keys := make([]need, 0, len(pl.needs))
	for k := range pl.needs {
		if k.namespace != "" {
			if _, cluster := pl.needs[need{shape: k.shape, names: k.names}]; cluster {
				continue
			}
		}
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b need) int {
		return cmp.Or(cmp.Compare(a.namespace, b.namespace),
			cmp.Compare(slices.Index(keepOrder, pl.needs[a].verdict), slices.Index(keepOrder, pl.needs[b].verdict)),
			cmp.Compare(a.names, b.names), compareShapes(a.shape, b.shape))
	})
	for start := 0; start < len(keys); {
		first := keys[start]
		end := start + 1
		for end < len(keys) && keys[end].namespace == first.namespace && keys[end].names == first.names &&
			pl.needs[keys[end]].verdict == pl.needs[first].verdict {
			end++
		}
		group := keys[start:end]
		shapes := map[concrete]bool{}
		for _, k := range group {
			shapes[k.shape] = true
		}
		if len(pl.roles) == 0 || pl.roles[len(pl.roles)-1].Namespace != first.namespace {
			pl.roles = append(pl.roles, rbac.PlannedRole{Namespace: first.namespace})
		}
		role := &pl.roles[len(pl.roles)-1]
		for _, rule := range compress(shapes, pl.names[first.names]) {
			var reasons []string
			for _, k := range group {
				if ruleHas(rule, k.shape) {
					for _, r := range pl.needs[k].reasons {
						if !slices.Contains(reasons, r) {
							reasons = append(reasons, r)
						}
					}
				}
			}
			role.Rules = append(role.Rules, rbac.PlannedRule{Rule: rule, Verdict: pl.needs[first].verdict, Reason: strings.Join(reasons, "; ")})
		}
		start = end
	}
}

func compareShapes(a, b concrete) int {
	return cmp.Or(cmp.Compare(a.url, b.url), cmp.Compare(a.apiGroup, b.apiGroup), cmp.Compare(a.resource, b.resource), cmp.Compare(a.verb, b.verb))
}

// ruleHas reports whether compress put shape c into rule.
func ruleHas(rule rbacv1.PolicyRule, c concrete) bool {
	if !slices.Contains(rule.Verbs, c.verb) {
		return false
	}
	if c.url != "" {
		return slices.Contains(rule.NonResourceURLs, c.url)
	}
	return slices.Contains(rule.APIGroups, c.apiGroup) && slices.Contains(rule.Resources, c.resource)
}

// leave lists the bindings the identity is taken out of: those of the grants
// it leaves, and those to roles that do not exist, which whoever creates the
// role would grant it at once. A binding of the plan's own name in a scope
// the plan creates a role in is replaced, not left.
func (pl *planner) leave(id rbac.Subject, name string) []rbac.Leave {
	ps, roles := pl.ps, map[rbac.ObjectRef]rbac.ObjectRef{}
	for _, gi := range pl.left {
		g := ps.states[gi].grant
		roles[g.Binding] = g.Role
	}
	for _, i := range covering(ps.dangling, id, nil) {
		if d := ps.missing[i]; !ps.bootstrap[d.Binding] {
			roles[d.Binding] = d.Role
		}
	}
	var out []rbac.Leave
	for binding, role := range roles {
		if binding.Name == name && slices.ContainsFunc(pl.roles, func(r rbac.PlannedRole) bool {
			return r.Namespace == binding.Namespace
		}) {
			continue
		}
		entries, others := rbac.Entries(ps.subjects[binding], binding, id)
		if len(entries) > 0 {
			out = append(out, rbac.Leave{Binding: binding, Role: role, Entries: entries, Delete: !others})
		}
	}
	slices.SortFunc(out, func(a, b rbac.Leave) int { return rbac.CompareRefs(a.Binding, b.Binding) })
	return out
}

// conflict names an existing binding that applying the plan would change
// for someone else, or that applying cannot change, if there is one: one of
// the plan's name that binds others or another role, or one that binds
// others to the plan's role.
func (ps *planning) conflict(name string, id rbac.Subject) string {
	for _, b := range ps.named[name] {
		own := rbac.KindRole
		if b.ref.Kind == rbac.KindClusterRoleBinding {
			own = rbac.KindClusterRole
		}
		_, others := rbac.Entries(b.subjects, b.ref, id)
		var what string
		switch {
		case b.ref.Name == name && (b.role.Kind != own || b.role.Name != name):
			what = "binds " + b.role.Kind + " " + b.role.Name
		case others:
			what = "binds others to " + b.role.Kind + " " + b.role.Name
		default:
			continue
		}
		return b.ref.String() + " " + what + ", so the plan's objects, named " + name + ", cannot be applied; rename or remove it first"
	}
	return ""
}

// standIn is a value no request or rule holds: a wildcard in a tuple
// becomes it, so that only a rule with the same wildcard allows the request.
const standIn = "\x00"

// probes are requests that a rule allows only if it allows everything tuple
// t of a rule with resourceNames names allows.
func probes(t tuple, names []string) []rbac.Request {
	verb := t.verb
	if verb == rbacv1.VerbAll {
		verb = standIn
	}
	if t.url != "" {
		url := t.url
		if prefix, ok := strings.CutSuffix(url, "*"); ok {
			url = prefix + standIn
		}
		return []rbac.Request{{Verb: verb, Path: url}}
	}
	group := t.apiGroup
	if group == rbacv1.APIGroupAll {
		group = standIn
	}
	resource, sub, _ := strings.Cut(t.resource, "/")
	if resource == rbacv1.ResourceAll {
		resource = standIn
	}
	if len(names) == 0 {
		names = []string{standIn}
	}
	out := make([]rbac.Request, len(names))
	for i, n := range names {
		out[i] = rbac.Request{Verb: verb, APIGroup: group, Resource: resource, Subresource: sub, Name: n, ResourceRequest: true}
	}
	return out
}

// diff lists the permissions of the grants the identity leaves that neither
// a created role nor a grant that stays allows in full in the same scope:
// dropped when never used, narrowed otherwise.
func (pl *planner) diff() (dropped, narrowed []rbac.Change) {
	for _, gi := range pl.left {
		st := pl.ps.states[gi]
		ns := scope(st.grant)
		for ti, t := range st.tuples {
			if t.url != "" && ns != "" {
				continue
			}
			if pl.holds(ns, probes(t, st.grant.Rule.ResourceNames)) {
				continue
			}
			c := rbac.Change{GrantRef: st.grant.Ref(), Permission: st.permissions[ti]}
			if c.Permission.Verdict == rbac.Unused {
				dropped = append(dropped, c)
			} else {
				narrowed = append(narrowed, c)
			}
		}
	}
	return dropped, narrowed
}

// holds reports whether every probe is allowed in namespace ns, or across
// the cluster when ns is empty, by a created role or a grant that stays.
func (pl *planner) holds(ns string, reqs []rbac.Request) bool {
	reaches := func(where string) bool { return where == "" || where == ns }
	for _, req := range reqs {
		ok := false
		for _, r := range pl.roles {
			for i := 0; !ok && i < len(r.Rules) && reaches(r.Namespace); i++ {
				ok = rbac.RuleAllows(req, &r.Rules[i].Rule)
			}
		}
		for i := 0; !ok && i < len(pl.stay); i++ {
			g := pl.ps.states[pl.stay[i]].grant
			ok = reaches(scope(g)) && rbac.RuleAllows(req, &g.Rule)
		}
		if !ok {
			return false
		}
	}
	return true
}
