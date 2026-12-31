package analyze

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/risk"
)

// Change is what a change of the RBAC does to the requests that were
// recorded, and to what the log cannot show.
type Change struct {
	Window rbac.Window
	Idle   time.Duration
	// Held says why the window cannot vouch for the change. The rest is then
	// empty.
	Held []string
	// Objects are the objects that grant something else after the change.
	Objects  []rbac.ObjectChange
	Replayed Replayed
	Refused  []Refusal
	// Grants are the dangerous permissions that someone did not hold before.
	Grants []NewGrant
	// Losses are the permissions taken away of which the log cannot say that
	// nobody needs them, and those an exception keeps.
	Losses []Loss
	// Unused counts the other permissions taken away, which no request used.
	Unused int
	// Notes say, for each subject that loses one of those, what the window
	// lacks of its workloads.
	Notes []SubjectNote
	// Dangling are the bindings that name a missing role only after the
	// change.
	Dangling []rbac.DanglingBinding
	// Workloads are Options.Workloads.
	Workloads rbac.Workloads
}

// Replayed counts the recorded usage by what became of it. A kind of request
// is one row of usage: a subject, verb, resource, namespace and name.
type Replayed struct {
	Kinds    int   `json:"kinds"`
	Requests int64 `json:"requests"`
	Subjects int   `json:"subjects"`
	// Unmatched are kinds of request that no grant allows today, so the
	// change takes nothing from them.
	Unmatched int `json:"unmatched"`
	// Unchecked are kinds of request of system:masters, for which the API
	// server asks no RBAC.
	Unchecked int `json:"unchecked"`
}

// Access is one verb on one resource, or on one non-resource URL, as a rule
// writes them.
type Access struct {
	Verb           string `json:"verb"`
	APIGroup       string `json:"apiGroup"`
	Resource       string `json:"resource,omitempty"`
	NonResourceURL string `json:"nonResourceURL,omitempty"`
}

func (c concrete) access() Access { return Access{c.verb, c.apiGroup, c.resource, c.url} }

// Refusal is one kind of access of one subject that was recorded, that
// today's RBAC allows, and that nothing allows after the change.
type Refusal struct {
	Subject rbac.Subject `json:"subject"`
	Access
	// Namespaces are those of the requests, "" for one across all of them or
	// for a resource without one. Names are the objects, where recorded.
	Namespaces []string  `json:"namespaces"`
	Names      []string  `json:"names,omitempty"`
	Count      int64     `json:"count"`
	LastSeen   time.Time `json:"lastSeen"`
	// Through are the grants that allow it today.
	Through []rbac.GrantRef `json:"through"`
	// Unsure says why some of the requests, or all, may still be allowed. It
	// is empty when none would be.
	Unsure string `json:"unsure,omitempty"`
}

// NewGrant is a rule that gives a subject dangerous permissions it does not
// hold today.
type NewGrant struct {
	Subject rbac.Subject `json:"subject"`
	rbac.GrantRef
	// Level is the highest of IDs, the catalogue entries that Permissions
	// reach, most dangerous first.
	Level       rbac.RiskLevel `json:"level"`
	IDs         []string       `json:"ids"`
	Permissions []Access       `json:"permissions"`
	// Everyone is set when the subject stands for everyone.
	Everyone bool `json:"everyone,omitempty"`
}

// Loss is what a subject loses of one grant for one reason to doubt that it
// is unused.
type Loss struct {
	Subject rbac.Subject `json:"subject"`
	rbac.GrantRef
	Permissions []Access `json:"permissions"`
	Reason      string   `json:"reason"`
}

// SubjectNote is what to know of a subject before a change takes away what no
// request of it used.
type SubjectNote struct {
	Subject rbac.Subject `json:"subject"`
	Note    string       `json:"note"`
}

// Unvouched says why the whole window cannot vouch for a permission that no
// request used, if it cannot.
func Unvouched(w rbac.Window, idle time.Duration) []string {
	_, _, unreadable := readPolicies(w)
	return slices.Concat(unreadReason(w), shortReason(w, idle), unreadable)
}

// Check replays usage against after, the RBAC once a change of before is
// made. RBAC that does not change refuses nothing. The verdicts on what the
// change takes away are those Analyze gives before.
func Check(before, after rbac.Snapshot, usage []rbac.Usage, w rbac.Window, opts Options) Change {
	c := Change{Window: w, Idle: opts.Idle, Workloads: opts.Workloads, Held: slices.Concat(opts.Hold, Unvouched(w, opts.Idle))}
	if len(c.Held) > 0 {
		return c
	}
	ps := newPass(before, usage, w, opts)
	was := make([]rbac.Grant, len(ps.states))
	for i, st := range ps.states {
		was[i] = st.grant
	}
	is := rbac.ExpandGrants(after)
	old, now := holdersOf(was), holdersOf(is)

	c.replay(ps, old, now)
	if c.Replayed.Kinds == 0 {
		return Change{Window: w, Idle: opts.Idle, Workloads: opts.Workloads, Held: []string{"no recorded request went through a grant of today's RBAC, so there is nothing to replay: check that the RBAC is of the cluster the audit log came from"}}
	}
	c.Objects = rbac.Diff(before, after)
	c.gain(is, old)
	c.lose(ps, now)
	known := rbac.DanglingBindings(before)
	c.Dangling = slices.DeleteFunc(rbac.DanglingBindings(after), func(d rbac.DanglingBinding) bool {
		return slices.ContainsFunc(known, func(k rbac.DanglingBinding) bool {
			return k.Binding == d.Binding && k.Role == d.Role && slices.Equal(k.Subjects, d.Subjects)
		})
	})
	return c
}

// holders are grants by who holds them, in either spelling of a
// ServiceAccount, and where. An operator bound in every namespace holds
// thousands.
type holders map[holder][]rbac.Grant

type holder struct {
	subject rbac.Subject
	scope   string
}

func holdersOf(grants []rbac.Grant) holders {
	out := holders{}
	for _, g := range grants {
		k := holder{g.Subject.Requester(), scope(g)}
		out[k] = append(out[k], g)
	}
	return out
}

// of returns the grants of s itself and of the groups that reach namespace
// ns, or the whole cluster when ns is empty.
func (h holders) of(s rbac.Subject, groups []string, ns string) []rbac.Grant {
	var out []rbac.Grant
	add := func(s rbac.Subject) {
		out = append(out, h[holder{s, ""}]...)
		if ns != "" {
			out = append(out, h[holder{s, ns}]...)
		}
	}
	add(s.Requester())
	for _, g := range groups {
		add(rbac.Subject{Kind: rbac.KindGroup, Name: g})
	}
	return out
}

// hold reports whether s may make every one of reqs in namespace ns, or
// across the cluster when ns is empty.
func (h holders) hold(s rbac.Subject, ns string, reqs []rbac.Request) bool {
	grants := h.of(s, everGroups(s), ns)
	return !slices.ContainsFunc(reqs, func(req rbac.Request) bool {
		return !slices.ContainsFunc(grants, func(g rbac.Grant) bool { return rbac.RuleAllows(req, &g.Rule) })
	})
}

// everGroups are the groups the API server puts s in on every request.
func everGroups(s rbac.Subject) []string {
	switch s = s.Requester(); s.Kind {
	case rbac.KindServiceAccount:
		return []string{"system:serviceaccounts:" + s.Namespace, "system:serviceaccounts", "system:authenticated"}
	case rbac.KindUser:
		if s.Name != "system:anonymous" {
			return []string{"system:authenticated"}
		}
	}
	return nil
}

// replayed is one row of usage, with what the log does not tell of it.
type replayed struct {
	rbac.Usage
	// always are the groups the subject was in on every request.
	always []string
	// nameless is set when the requests may have named an object that was
	// not recorded.
	nameless bool
}

// mayAllow reports whether g allows a request of u, for some name when none
// was recorded and for the groups the subject had at some time.
func (u replayed) mayAllow(g rbac.Grant) bool {
	if u.nameless {
		g.Rule.ResourceNames = nil
	}
	return g.Allows(u.AccessKey, u.Groups)
}

// keeps reports whether h allows every request of u that g allowed.
func (u replayed) keeps(h, g rbac.Grant) bool {
	return u.mayAllow(h) && u.keepsSubject(h, g) && u.keepsName(h, g)
}

func (u replayed) keepsSubject(h, g rbac.Grant) bool {
	return h.Subject.Kind != rbac.KindGroup || h.Subject == g.Subject || slices.Contains(u.always, h.Subject.Name)
}

func (u replayed) keepsName(h, g rbac.Grant) bool {
	names := h.Rule.ResourceNames
	return !u.nameless || len(names) == 0 || len(g.Rule.ResourceNames) > 0 &&
		!slices.ContainsFunc(g.Rule.ResourceNames, func(n string) bool { return !slices.Contains(names, n) })
}

// nameless reports whether requests of u may have named an object that the
// row lacks, because names of its resource were not recorded when the first
// of them was made.
func nameless(u rbac.Usage, w rbac.Window) bool {
	if u.NonResourceURL != "" || u.Name != "" {
		return false
	}
	return !slices.ContainsFunc(w.NamedResources, func(n rbac.NamedResource) bool {
		return (n.Since.IsZero() || n.Since.Before(u.FirstSeen)) && rbac.KeepName([]rbac.NamedResource{n}, u.APIGroup, u.Resource, u.Subresource)
	})
}

// doubt says why some requests of u may still be allowed, given the grants
// that lost them and those left that match some. It is empty when none is.
func (u replayed) doubt(lost, left []rbac.Grant) string {
	// The object is one that a lost grant names, unless one of them asks for
	// no name.
	var names []string
	for _, g := range lost {
		if len(g.Rule.ResourceNames) == 0 {
			names = nil
			break
		}
		names = append(names, g.Rule.ResourceNames...)
	}
	for _, h := range left {
		switch {
		case !u.nameless || len(h.Rule.ResourceNames) == 0:
			return "still allowed through " + h.Subject.String() + ", which the subject was not in on every request"
		// A create is authorized with no name, so no rule with names allows it.
		case u.Verb == "create" && u.Subresource == "":
		case len(names) == 0 || slices.ContainsFunc(h.Rule.ResourceNames, func(n string) bool { return slices.Contains(names, n) }):
			return "still allowed for the objects that " + h.RuleRef().String() + " names, and the log did not record which object was requested"
		}
	}
	return ""
}

// replay finds the recorded requests that a grant of old allows and none of
// now does.
func (c *Change) replay(ps *pass, old, now holders) {
	type kind struct {
		subject rbac.Subject
		access  Access
		doubt   string
	}
	subjects := map[rbac.Subject]bool{}
	refused := map[kind]*Refusal{}
	for _, row := range ps.usage {
		if slices.Contains(row.CommonGroups, "system:masters") {
			c.Replayed.Unchecked++
			continue
		}
		u := replayed{Usage: row, always: slices.Concat(row.CommonGroups, everGroups(row.Subject)), nameless: nameless(row, c.Window)}
		refuses := func(g rbac.Grant) bool { return !u.mayAllow(g) }
		allowed := slices.DeleteFunc(old.of(u.Subject, u.Groups, u.Namespace), refuses)
		if len(allowed) == 0 {
			if !ps.onlyImplied(row) {
				c.Replayed.Unmatched++
			}
			continue
		}
		c.Replayed.Kinds++
		c.Replayed.Requests += u.Count
		subjects[u.Subject] = true

		left := slices.DeleteFunc(now.of(u.Subject, u.Groups, u.Namespace), refuses)
		lost := slices.DeleteFunc(allowed, func(g rbac.Grant) bool {
			return slices.ContainsFunc(left, func(h rbac.Grant) bool { return u.keeps(h, g) })
		})
		if len(lost) == 0 {
			continue
		}
		k := kind{u.Subject, Access{Verb: u.Verb, NonResourceURL: u.NonResourceURL}, u.doubt(lost, left)}
		if u.NonResourceURL == "" {
			k.access.APIGroup, k.access.Resource = u.APIGroup, u.CombinedResource()
		}
		r, ok := refused[k]
		if !ok {
			r = &Refusal{Subject: k.subject, Access: k.access, Unsure: k.doubt}
			refused[k] = r
		}
		r.add(u.Usage, lost)
	}
	c.Replayed.Subjects = len(subjects)
	for _, r := range refused {
		slices.Sort(r.Namespaces)
		slices.Sort(r.Names)
		slices.SortFunc(r.Through, compareGrantRefs)
		c.Refused = append(c.Refused, *r)
	}
	slices.SortFunc(c.Refused, func(a, b Refusal) int {
		return cmp.Or(rbac.CompareSubjects(a.Subject, b.Subject), compareAccess(a.Access, b.Access), cmp.Compare(a.Unsure, b.Unsure))
	})
}

func (r *Refusal) add(u rbac.Usage, lost []rbac.Grant) {
	r.Count += u.Count
	if u.LastSeen.After(r.LastSeen) {
		r.LastSeen = u.LastSeen
	}
	if !slices.Contains(r.Namespaces, u.Namespace) {
		r.Namespaces = append(r.Namespaces, u.Namespace)
	}
	if u.Name != "" && !slices.Contains(r.Names, u.Name) {
		r.Names = append(r.Names, u.Name)
	}
	for _, g := range lost {
		if !slices.Contains(r.Through, g.Ref()) {
			r.Through = append(r.Through, g.Ref())
		}
	}
}

func compareAccess(a, b Access) int {
	return cmp.Or(cmp.Compare(a.APIGroup, b.APIGroup), cmp.Compare(a.Resource, b.Resource),
		cmp.Compare(a.NonResourceURL, b.NonResourceURL), cmp.Compare(a.Verb, b.Verb))
}

// gain finds the dangerous permissions of grants that their subjects do not
// hold today, by any grant that reaches as far.
func (c *Change) gain(grants []rbac.Grant, old holders) {
	for _, g := range grants {
		names := g.Rule.ResourceNames
		held := func(t tuple) bool { return old.hold(g.Subject, scope(g), probes(t, names)) }
		n := NewGrant{Subject: g.Subject, GrantRef: g.Ref(), Everyone: everyone(g.Subject) != ""}
		var risks []rbac.Risk
		for _, t := range expand(g.Rule) {
			if held(t) {
				continue
			}
			p := rbac.Permission{Verb: t.verb, APIGroup: t.apiGroup, Resource: t.resource, NonResourceURL: t.url}
			before := len(risks)
			for _, m := range risk.Reached(p, g.Binding, len(names) > 0) {
				// A wildcard may add only what is not dangerous. One for
				// everything is a danger of its own.
				all := t.verb == rbacv1.VerbAll && t.apiGroup == rbacv1.APIGroupAll && t.resource == rbacv1.ResourceAll
				if all || slices.ContainsFunc(slices.Concat(m.Parts...), func(r risk.Request) bool {
					return !held(tuple{verb: r.Verb, apiGroup: r.APIGroup, resource: r.Resource})
				}) {
					risks = append(risks, m.Risk)
				}
			}
			if len(risks) > before {
				n.Permissions = append(n.Permissions, t.shape().access())
			}
		}
		if len(risks) == 0 {
			continue
		}
		slices.SortFunc(risks, risk.Compare)
		n.Level = risks[0].Level
		for _, r := range risks {
			if !slices.Contains(n.IDs, r.ID) {
				n.IDs = append(n.IDs, r.ID)
			}
		}
		c.Grants = append(c.Grants, n)
	}
	slices.SortStableFunc(c.Grants, func(a, b NewGrant) int { return cmp.Compare(b.Level, a.Level) })
}

// lose finds the permissions of today's grants that their subjects no longer
// hold, and why the log may not show that they are needed.
func (c *Change) lose(ps *pass, now holders) {
	type held struct {
		grant  rbac.GrantRef
		access Access
	}
	refused := map[held]bool{}
	for _, r := range c.Refused {
		for _, g := range r.Through {
			refused[held{g, r.Access}] = true
		}
	}
	noted := map[rbac.Subject]bool{}
	for _, st := range ps.states {
		g := st.grant
		losses := map[string][]Access{}
		var reasons []string // in the order of the rule
		lose := func(shape concrete, why string) {
			if refused[held{g.Ref(), shape.access()}] || now.hold(g.Subject, scope(g), probes(tuple{verb: shape.verb, apiGroup: shape.apiGroup, resource: shape.resource, url: shape.url}, g.Rule.ResourceNames)) {
				return
			}
			if _, ok := losses[why]; !ok {
				reasons = append(reasons, why)
			}
			if a := shape.access(); !slices.Contains(losses[why], a) {
				losses[why] = append(losses[why], a)
			}
		}
		for ti, t := range st.tuples {
			// A RoleBinding grants no non-resource URL, and the replay answers
			// for a permission that was used as it is written.
			if t.url != "" && scope(g) != "" || st.uses[ti].seen[t.shape()] {
				continue
			}
			for _, sp := range t.spots {
				for _, part := range sp.parts {
					lose(part, sp.why)
				}
			}
			implied := st.implies(t)
			for _, shape := range slices.SortedFunc(maps.Keys(implied), compareShapes) {
				lose(shape, impliedText(implied[shape], []concrete{shape}))
			}
			if e := st.excepted[ti]; e != nil {
				lose(t.shape(), strings.TrimSuffix("kept by exception "+e.ID+": "+e.Reason, ": "))
			}
			if st.permissions[ti].Verdict == rbac.Unused && !now.hold(g.Subject, scope(g), probes(t, g.Rule.ResourceNames)) {
				c.Unused++
				if n, sa := ps.doubts.note(g.Subject), g.Subject.Requester(); n != "" && !noted[sa] {
					noted[sa] = true
					c.Notes = append(c.Notes, SubjectNote{sa, n})
				}
			}
		}
		for _, why := range reasons {
			c.Losses = append(c.Losses, Loss{Subject: g.Subject, GrantRef: g.Ref(), Permissions: losses[why], Reason: why})
		}
	}
}
