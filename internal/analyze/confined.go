package analyze

import (
	"cmp"
	"slices"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Confined is a subject's ClusterRoleBinding that it used in only some
// namespaces, so that a plan narrows it although nothing of it may be Unused:
// what the new Roles allow in Namespaces, they refuse in every other.
type Confined struct {
	Subject    rbac.Subject   `json:"subject"`
	Binding    rbac.ObjectRef `json:"binding"`
	Namespaces []string       `json:"namespaces"`
	// Partly is set when the plan keeps some of the binding's grants
	// cluster-wide.
	Partly bool `json:"partly,omitempty"`
}

// confined finds them among states, those of ps under the exceptions in force,
// by what planner.used and planner.blind do with the requests of a binding the
// identity leaves. A request kind that any of its bindings needs in every
// namespace stays cluster-wide.
func (ps *pass) confined(states []*grantState) []Confined {
	if len(ps.hold)+len(ps.unread) > 0 {
		return nil
	}
	held := func(g rbac.Grant) holding { return holding{g.Binding, g.Subject.Requester()} }
	stays := map[holding]bool{}
	for _, st := range states {
		if ps.bootstrap[st.grant.Binding] || len(st.whole) > 0 {
			stays[held(st.grant)] = true
		}
	}
	stillAllowed := func(ui int) bool {
		return slices.ContainsFunc(ps.applying[ui], func(gi int) bool {
			g := states[gi].grant
			if g.Subject.Kind == rbac.KindGroup {
				return slices.Contains(ps.usage[ui].CommonGroups, g.Subject.Name)
			}
			return stays[held(g)]
		})
	}
	shape := func(u rbac.Usage) concrete {
		if u.NonResourceURL != "" {
			return concrete{verb: u.Verb, url: u.NonResourceURL}
		}
		return concrete{verb: u.Verb, apiGroup: u.APIGroup, resource: u.CombinedResource()}
	}

	type kind struct {
		subject rbac.Subject
		shape   concrete
	}
	everywhere := map[kind]bool{}
	partly := map[holding]bool{}
	var left []*grantState
	for _, st := range states {
		g := st.grant
		if g.Binding.Kind != rbac.KindClusterRoleBinding || g.Subject.Requester().Kind == rbac.KindGroup || stays[held(g)] || excluded(g.Subject, ps.groupsOf[g.Subject.Username()]) {
			continue
		}
		left = append(left, st)
		keep := func(c concrete) { everywhere[kind{g.Subject.Requester(), c}], partly[held(g)] = true, true }
		for ti, t := range st.tuples {
			if st.excepted[ti] != nil {
				keep(t.shape())
			}
			for _, sp := range t.spots {
				for _, part := range sp.parts {
					keep(part)
				}
			}
			if len(st.implied) > 0 {
				for c := range st.implies(t) {
					keep(c)
				}
			}
		}
		for _, ui := range st.matched {
			if u := ps.usage[ui]; u.Namespace == "" && !stillAllowed(ui) {
				keep(shape(u))
			}
		}
	}

	type bound struct {
		subject rbac.Subject
		binding rbac.ObjectRef
	}
	in := map[bound][]string{}
	for _, st := range left {
		g := st.grant
		for _, ui := range st.matched {
			if u := ps.usage[ui]; u.Namespace != "" && !everywhere[kind{g.Subject.Requester(), shape(u)}] && !stillAllowed(ui) {
				k := bound{g.Subject, g.Binding}
				in[k] = append(in[k], u.Namespace)
			}
		}
	}
	var out []Confined
	for k, namespaces := range in {
		slices.Sort(namespaces)
		out = append(out, Confined{Subject: k.subject, Binding: k.binding, Namespaces: slices.Compact(namespaces), Partly: partly[holding{k.binding, k.subject.Requester()}]})
	}
	slices.SortFunc(out, func(a, b Confined) int {
		return cmp.Or(rbac.CompareSubjects(a.Subject, b.Subject), rbac.CompareRefs(a.Binding, b.Binding))
	})
	return out
}
