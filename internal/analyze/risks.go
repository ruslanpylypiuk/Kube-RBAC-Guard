package analyze

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/risk"
)

// danger is what one tuple reaches in the risk catalogue.
type danger struct {
	reached []rbac.Risk // most dangerous first
	never   []rbac.Risk // of those, never exercised, and the log would have shown it
	unknown []rbac.Risk // of those, not seen, and the log might not show it
	blind   []string    // why not, for unknown
}

// dangers looks up each tuple of st. Whether the log would have shown an
// entry is asked of the entry's own requests, each with the index of the tuple
// that reaches it: a wildcard is unobservable as a whole although it reaches
// requests that are always logged.
func dangers(st *grantState, memo risk.Memo, blind func(ti int, t tuple) []string) []danger {
	out := make([]danger, len(st.tuples))
	for ti, t := range st.tuples {
		d := &out[ti]
		p := rbac.Permission{Verb: t.verb, APIGroup: t.apiGroup, Resource: t.resource, NonResourceURL: t.url}
		for _, m := range memo.Reached(p, st.grant.Binding, len(st.grant.Rule.ResourceNames) > 0) {
			d.reached = append(d.reached, m.Risk)
			never, unknown := false, false
			var why []string
			for _, part := range m.Parts {
				if exercised(part, st.uses[ti].seen) {
					continue
				}
				spots := blindPart(part, func(t tuple) []string { return blind(ti, t) })
				never = never || len(spots) == 0
				unknown = unknown || len(spots) > 0
				why = append(why, spots...)
			}
			switch {
			case never:
				d.never = append(d.never, m.Risk)
			case unknown:
				d.unknown = append(d.unknown, m.Risk)
				d.blind = append(d.blind, why...)
			}
		}
	}
	return out
}

func exercised(part []risk.Request, seen map[concrete]bool) bool {
	for c := range seen {
		if c.url == "" && risk.Exercised(part, c.verb, c.apiGroup, c.resource) {
			return true
		}
	}
	return false
}

// blindPart explains why the log may not show some request of part.
func blindPart(part []risk.Request, blind func(tuple) []string) []string {
	var out []string
	for _, r := range part {
		out = append(out, blind(tuple{verb: r.Verb, apiGroup: r.APIGroup, resource: r.Resource})...)
	}
	return out
}

type holding struct {
	binding rbac.ObjectRef
	subject rbac.Subject
}

// sharedRule is a location with, per tuple, how many of its grants use it,
// except it or cannot vouch for it.
type sharedRule struct {
	location
	needed []int
}

func shareRule(states []*grantState, l location) *sharedRule {
	r := &sharedRule{l, make([]int, len(states[l.grants[0]].permissions))}
	for _, gi := range l.grants {
		for ti, p := range states[gi].permissions {
			if p.Verdict != rbac.Unused {
				r.needed[ti]++
			}
		}
	}
	return r
}

// risks builds at most one row per grant and list.
func risks(states []*grantState, locations []location, groupsOf map[string][]string, bootstrap map[rbac.ObjectRef]bool, opts Options) rbac.Risks {
	// kept holds the subjects that need something of a binding.
	kept := map[holding]bool{}
	for _, st := range states {
		if st.verdict != rbac.Unused {
			kept[holding{st.grant.Binding, st.grant.Subject}] = true
		}
	}
	shared := make([]*sharedRule, len(states))
	for _, l := range locations {
		r := shareRule(states, l)
		for _, gi := range l.grants {
			shared[gi] = r
		}
	}

	var out rbac.Risks
	for gi, st := range states {
		g, who := st.grant, everyone(st.grant.Subject)
		blank := rbac.RiskRow{Subject: g.Subject, GrantRef: g.Ref(), Everyone: who != ""}
		remove, narrow, review, excepted := rowOf(blank), rowOf(blank), rowOf(blank), rowOf(blank)
		for ti, d := range st.dangers {
			p := st.permissions[ti]
			switch p.Verdict {
			case rbac.Excepted:
				excepted.add(ti, p, d.reached, nil)
				continue
			case rbac.Unused:
				remove.add(ti, p, d.never, nil)
			default:
				narrow.add(ti, p, d.never, st.reasons(ti))
			}
			if who != "" {
				review.add(ti, p, d.reached, append([]string{"held by " + who}, d.blind...))
			} else {
				review.add(ti, p, d.unknown, d.blind)
			}
		}

		n := 0
		for _, r := range []*row{remove, narrow, review, excepted} {
			if len(r.risks) > 0 {
				n++
			}
		}
		switch system := excluded(g.Subject, groupsOf[g.Subject.Username()]); {
		case system && who == "" && !opts.IncludeSystem:
			out.Hidden += n
			continue
		case bootstrap[g.Binding] && bootstrap[g.Role]:
			out.Managed += n
			continue
		}
		if len(excepted.risks) > 0 {
			out.Excepted++
		}
		if len(remove.risks) > 0 {
			remove.Action, remove.Targets = safeAction(states, gi, remove.tuples, shared[gi], kept, bootstrap)
		}
		if len(narrow.risks) > 0 {
			// Replacing a wildcard rewrites the rule, so its other
			// permissions count too.
			whole := make([]int, len(st.permissions))
			for ti := range whole {
				whole[ti] = ti
			}
			narrow.Action, narrow.Targets = safeAction(states, gi, whole, shared[gi], kept, bootstrap)
		}
		out.Remove = remove.appendTo(out.Remove)
		out.Narrow = narrow.appendTo(out.Narrow)
		out.Review = review.appendTo(out.Review)
		out.Kept = excepted.appendTo(out.Kept)
	}
	for _, list := range [][]rbac.RiskRow{out.Remove, out.Narrow, out.Review, out.Kept} {
		slices.SortFunc(list, func(a, b rbac.RiskRow) int {
			return cmp.Or(
				cmp.Compare(b.Level, a.Level),
				rbac.CompareSubjects(a.Subject, b.Subject),
				risk.Compare(rbac.Risk{Level: a.Level, ID: a.IDs[0]}, rbac.Risk{Level: b.Level, ID: b.IDs[0]}),
				compareGrantRefs(a.GrantRef, b.GrantRef),
			)
		})
	}
	return out
}

// safeAction is what can be done about tuples of grant gi without breaking
// any other grant of the rule r. A grant that uses a permission, excepts it or
// cannot vouch for it keeps it in the shared role.
func safeAction(states []*grantState, gi int, tuples []int, r *sharedRule, kept map[holding]bool, bootstrap map[rbac.ObjectRef]bool) (rbac.Action, []rbac.RuleRef) {
	g := states[gi].grant
	if !kept[holding{g.Binding, g.Subject}] && !bootstrap[g.Binding] {
		return rbac.RemoveSubject, nil
	}
	needed := slices.ContainsFunc(tuples, func(ti int) bool {
		others := r.needed[ti]
		if states[gi].permissions[ti].Verdict != rbac.Unused {
			others--
		}
		return others > 0
	})
	managed := slices.ContainsFunc(r.targets, func(t rbac.RuleRef) bool { return bootstrap[t.Role] })
	if needed || managed || len(r.targets) == 0 {
		return rbac.SeparateRole, nil
	}
	return rbac.EditRole, r.targets
}

// row collects one grant's permissions for one list.
type row struct {
	rbac.RiskRow
	tuples []int
	risks  []rbac.Risk
	why    []string
}

func rowOf(blank rbac.RiskRow) *row { return &row{RiskRow: blank} }

func (r *row) add(ti int, p rbac.Permission, risks []rbac.Risk, why []string) {
	if len(risks) == 0 {
		return
	}
	// The row says why, once for all its permissions.
	p.Reason = ""
	r.Permissions = append(r.Permissions, p)
	r.tuples = append(r.tuples, ti)
	r.risks = append(r.risks, risks...)
	for _, w := range why {
		if !slices.Contains(r.why, w) {
			r.why = append(r.why, w)
		}
	}
}

func (r *row) appendTo(list []rbac.RiskRow) []rbac.RiskRow {
	if len(r.risks) == 0 {
		return list
	}
	slices.SortFunc(r.risks, risk.Compare)
	r.Level = r.risks[0].Level
	for _, k := range r.risks {
		if !slices.Contains(r.IDs, k.ID) {
			r.IDs = append(r.IDs, k.ID)
		}
	}
	r.Why = strings.Join(r.why, "; ")
	return append(list, r.RiskRow)
}

// describe returns the catalogue sentences of the entries res names.
func describe(res Result) map[string]string {
	out := map[string]string{}
	for _, f := range res.Findings {
		for _, p := range f.Permissions {
			if p.Risk.ID != "" {
				out[p.Risk.ID] = risk.Why(p.Risk.ID)
			}
		}
	}
	for _, list := range [][]rbac.RiskRow{res.Risks.Remove, res.Risks.Narrow, res.Risks.Review, res.Risks.Kept} {
		for _, r := range list {
			for _, id := range r.IDs {
				out[id] = risk.Why(id)
			}
		}
	}
	return out
}
