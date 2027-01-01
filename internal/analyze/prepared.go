package analyze

import (
	"slices"
	"strings"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Prepared is an analysis but for its exceptions. They move a permission from
// Unused to Excepted and change no other verdict, so what it rests on, which
// is most of the work, is done once for every list of them.
//
// It is safe for concurrent use. It holds the verdict of every permission, and
// so is much larger than the snapshot it was made from.
type Prepared struct {
	// pass is the analysis without an exception, its grants marked Redundant.
	pass *pass
	opts Options
	// result holds the fields that no exception changes, all but Findings.
	result    Result
	coveredBy map[int][]rbac.GrantRef
	locations []location
	// loss is unreadNotes of the window.
	loss func(rbac.Subject) string
}

// Prepare does the part of Analyze that does not depend on opts.Exceptions,
// which it leaves out.
func Prepare(s rbac.Snapshot, usage []rbac.Usage, w rbac.Window, opts Options) *Prepared {
	opts.Exceptions = nil
	ps := newPass(s, usage, w, opts)
	p := &Prepared{pass: ps, opts: opts, loss: unreadNotes(w, usage)}
	// A grant that is Used stays so under any exception, so the same are Redundant.
	if len(opts.Hold) == 0 {
		p.coveredBy = markRedundant(ps.states, ps.applying, usage)
	}
	p.locations = locate(ps.states, ps.aggregated)
	p.result = Result{Window: w, Managed: ps.bootstrap, Dangling: rbac.DanglingBindings(s), Untracked: ps.untracked, Dating: ps.rests,
		Workloads: opts.Workloads, Idle: opts.Idle, Held: opts.Hold, Unbound: unbound(ps.states, usage, ps.groupsOf)}
	for _, m := range ps.masks {
		if opts.IncludeSystem || !p.system(m) {
			p.result.Masks = append(p.result.Masks, m)
		}
	}
	return p
}

func (p *Prepared) system(s rbac.Subject) bool { return excluded(s, p.pass.groupsOf[s.Username()]) }

// With is Analyze with the exceptions.
func (p *Prepared) With(exceptions []rbac.Exception) Result {
	ps, res := p.pass, p.result
	res.Exceptions = exceptions
	states := excepting(ps.states, exceptions)
	suggestions, notes := suggest(states, p.locations, ps.bootstrap, p.coveredBy, len(p.opts.Hold) == 0)
	for gi, st := range states {
		system := p.system(st.grant.Subject)
		if system && !p.opts.IncludeSystem {
			continue
		}
		res.Young += st.young
		f := rbac.Finding{
			Grant:         st.grant,
			Verdict:       st.verdict,
			MatchedCount:  st.count,
			ObservedVerbs: observedVerbs(ps.usage, st.matched),
			Observed:      observed(ps.usage, st.matched),
			Permissions:   st.permissions,
			Reason:        st.reason,
			CoveredBy:     p.coveredBy[gi],
			Note:          notes[gi].text,
			StaysInRole:   notes[gi].staysInRole,
			Suggestion:    suggestions[gi],
			System:        system,
		}
		if slices.ContainsFunc(f.Permissions, func(p rbac.Permission) bool { return p.Verdict == rbac.Unused }) {
			for _, n := range []string{p.loss(st.grant.Subject), ps.doubts.note(st.grant.Subject)} {
				if n != "" {
					f.Note = strings.TrimPrefix(f.Note+". "+n, ". ")
				}
			}
		}
		if res.Findings == nil { // stays nil without a finding
			res.Findings = make([]rbac.Finding, 0, len(states)-gi)
		}
		res.Findings = append(res.Findings, f)
	}
	res.Confined = ps.confined(states)
	res.Removals, res.Excluded, res.ManagedBindings = removals(states, ps.groupsOf, ps.bootstrap, p.opts)
	res.Risks = risks(states, p.locations, ps.groupsOf, ps.bootstrap, p.opts)
	res.Risks.Catalogue = describe(res)
	return res
}

// excepting returns states with the exceptions applied. Those that no exception
// is about are shared, and none is changed.
func excepting(states []*grantState, exceptions []rbac.Exception) []*grantState {
	if len(exceptions) == 0 {
		return states
	}
	about := map[exceptionKey][]*rbac.Exception{}
	for i := range exceptions {
		e := &exceptions[i]
		k := exceptionKey{e.Subject, e.Binding, e.Role}
		about[k] = append(about[k], e)
	}
	out := slices.Clone(states)
	for gi, st := range states {
		g := st.grant
		// a subject's exceptions are stored under its key with no binding or role
		keepers := slices.Concat(about[exceptionKey{g.Subject, g.Binding, g.Role}], about[exceptionKey{subject: g.Subject}])
		if len(keepers) > 0 {
			out[gi] = st.keptBy(keepers)
		}
	}
	return out
}

// keptBy is st, which has no exception, with keepers.
func (st *grantState) keptBy(keepers []*rbac.Exception) *grantState {
	out := *st
	out.excepted = except(&out, keepers)
	for ti := range out.tuples {
		// a tuple that only its date keeps from Unused, as newPass counts them
		if out.young > 0 && out.since[ti].By != rbac.ByNone && out.uses[ti].count == 0 && len(out.reasons(ti)) == 1 && out.keeper(ti, keepers) != nil {
			out.young--
		}
	}
	if out.verdict != rbac.Used && out.verdict != rbac.Redundant {
		out.verdict, out.reason = classify(&out)
	}
	out.permissions = permissions(&out)
	return &out
}

// Use is what one grant allowed.
type Use struct {
	Grant    rbac.Grant
	Observed []rbac.Observed
}

// Uses lists the grants that allowed any of usage, in the order of
// Result.Findings, each with the Observed of its finding. It judges nothing, so
// it costs little beside Analyze.
func Uses(s rbac.Snapshot, usage []rbac.Usage) []Use {
	byUser, byGroup := map[string][]int{}, map[string][]int{}
	for i, u := range usage {
		byUser[u.Subject.Username()] = append(byUser[u.Subject.Username()], i)
		for _, g := range u.Groups {
			byGroup[g] = append(byGroup[g], i)
		}
	}
	candidates := func(s rbac.Subject) []int {
		if s.Kind == rbac.KindGroup {
			return byGroup[s.Name]
		}
		return byUser[s.Username()]
	}
	var out []Use
	for _, g := range rbac.GrantsTo(s, func(s rbac.Subject) bool { return len(candidates(s)) > 0 }) {
		var matched []int
		for _, ui := range candidates(g.Subject) {
			if u := usage[ui]; g.InScope(u.AccessKey) && rbac.RuleAllows(u.Request(), &g.Rule) {
				matched = append(matched, ui)
			}
		}
		if len(matched) > 0 {
			out = append(out, Use{g, observed(usage, matched)})
		}
	}
	return out
}
