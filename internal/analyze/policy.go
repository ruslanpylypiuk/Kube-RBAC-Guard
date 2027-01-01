package analyze

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// unlogged is what a rule of an audit policy may keep out of the log: which
// requests, and the rule.
type unlogged struct {
	// policy and rule are the parts of a sentence before and after the
	// requests.
	policy, rule string
	parts        []concrete
	// maybe is set when it is not known whether the rule means the subject.
	maybe bool
}

// why is the sentence. by names who else makes the requests, if someone does.
func (u unlogged) why(by string) string {
	return u.policy + " may keep " + requestsText(u.parts) + by + " out of the log: " + u.rule
}

// possible is a request that a subject may have made without the log showing
// it, as narrow as the policy tells.
type possible struct {
	concrete
	why string
}

// policies answer what the audit policies of a window may keep out of the log.
// A nil *policies keeps nothing out.
type policies struct {
	list   []*auditpolicy.Policy
	names  []string
	grants []rbac.Grant
	// by lists the grants of a subject, and subjects each subject once.
	by       map[rbac.Subject][]int
	subjects []rbac.Subject
	// impersonate are the grants with a verb for impersonation.
	impersonate []int
	// lifting are the grants that lift the check of boundByItsGrants.
	lifting []rbac.Grant

	views   map[auditpolicy.Who][]auditpolicy.View
	answers map[question][]unlogged
	hidden  map[holder][]possible
}

type question struct {
	policy          int
	view            string
	permission      auditpolicy.Permission
	namespace, name string
	group           bool
}

// readPolicies reads the policies of w, each with its name in a sentence, or
// says why the window cannot vouch for anything.
func readPolicies(w rbac.Window) (list []*auditpolicy.Policy, names, unreadable []string) {
	in := w.PoliciesInForce()
	var last time.Time
	for _, p := range in {
		if p.Last.After(last) {
			last = p.Last
		}
	}
	for _, stored := range in {
		p, err := auditpolicy.Parse([]byte(stored.Policy))
		if err != nil {
			return nil, nil, []string{"the audit policy that the collector stored cannot be read by this version, so nothing tells what the log lacks: " + strings.ReplaceAll(err.Error(), "; ", ", ")}
		}
		name := "the audit policy"
		if !stored.Last.IsZero() && stored.Last.Before(last) {
			name = "the audit policy in force until " + stored.Last.UTC().Format(time.RFC3339)
		}
		list, names = append(list, p), append(names, name)
	}
	return list, names, nil
}

func newPolicies(w rbac.Window, grants, lifting []rbac.Grant) *policies {
	list, names, _ := readPolicies(w)
	if len(list) == 0 {
		return nil
	}
	ps := &policies{list: list, names: names, grants: grants, lifting: lifting, by: map[rbac.Subject][]int{}, views: map[auditpolicy.Who][]auditpolicy.View{},
		answers: map[question][]unlogged{}, hidden: map[holder][]possible{}}
	for gi, g := range grants {
		if _, ok := ps.by[g.Subject]; !ok {
			ps.subjects = append(ps.subjects, g.Subject)
		}
		ps.by[g.Subject] = append(ps.by[g.Subject], gi)
		if slices.ContainsFunc(g.Rule.Verbs, impersonates) {
			ps.impersonate = append(ps.impersonate, gi)
		}
	}
	return ps
}

// impersonates reports whether a verb of a rule lets its holder act as
// another. The wildcard does as well, and is left to masks.
func impersonates(verb string) bool {
	return verb == "impersonate" || strings.HasPrefix(verb, "impersonate:")
}

func requester(s rbac.Subject) auditpolicy.Who {
	if s.Kind == rbac.KindGroup {
		return auditpolicy.Who{Group: s.Name}
	}
	return auditpolicy.Who{User: s.Username()}
}

// ask returns which requests for c that s makes in namespace ns, or anywhere
// when it is empty, may be missing from the log. names are the resourceNames
// of the rule that allows them.
func (ps *policies) ask(s rbac.Subject, ns string, names []string, c concrete) []unlogged {
	who := requester(s)
	views, ok := ps.views[who]
	if !ok {
		for _, p := range ps.list {
			views = append(views, p.For(who))
		}
		ps.views[who] = views
	}
	var out []unlogged
	for i, view := range views {
		q := question{i, view.Key(), auditpolicy.Permission{Verb: c.verb, APIGroup: c.apiGroup, Resource: c.resource, URL: c.url}, ns, strings.Join(names, "\x00"), who.Group != ""}
		answer, ok := ps.answers[q]
		if !ok {
			for _, h := range view.Hides(q.permission, auditpolicy.Scope{Namespace: ns, Names: names}) {
				u := unlogged{policy: ps.names[i], rule: ruleText(ps.list[i], h, ns == "", q.group), maybe: h.Maybe}
				for _, p := range h.Parts {
					u.parts = append(u.parts, concrete{verb: p.Verb, apiGroup: p.APIGroup, resource: p.Resource, url: p.URL})
				}
				answer = append(answer, u)
			}
			ps.answers[q] = answer
		}
		out = append(out, answer...)
	}
	return out
}

// ruleText says which rule of p keeps the requests of h out, and what it
// depends on.
func ruleText(p *auditpolicy.Policy, h auditpolicy.Hidden, everywhere, group bool) string {
	if h.Rule < 0 {
		return "no rule matches them"
	}
	rule := &p.Rules[h.Rule]
	text := fmt.Sprintf("rules[%d] has level None", h.Rule)
	if rule.Level != auditv1.LevelNone {
		text = fmt.Sprintf("rules[%d] logs them without the stage ResponseComplete, which has the outcome", h.Rule)
	}
	if everywhere && len(rule.Namespaces) > 0 {
		text += " in the namespaces it names"
	}
	switch {
	case h.Maybe && group:
		text += ", if a member is one of the users or groups it names"
	case h.Maybe:
		text += ", if the subject is in a group it names"
	}
	return text
}

// requestsText names requests as rules do: get,list on secrets.
func requestsText(parts []concrete) string {
	type object struct{ apiGroup, resource, url string }
	var objects []object
	verbs := map[object][]string{}
	for _, p := range parts {
		o := object{p.apiGroup, p.resource, p.url}
		if verbs[o] == nil {
			objects = append(objects, o)
		}
		verbs[o] = append(verbs[o], p.verb)
	}
	const shown = 3
	var out []string
	for _, o := range objects[:min(len(objects), shown)] {
		name := o.url + o.resource
		if o.apiGroup != "" {
			name += "." + o.apiGroup
		}
		list := strings.Join(verbs[o], ",")
		if len(verbs[o]) == len(auditpolicy.Verbs) {
			list = "every request"
		}
		out = append(out, list+" on "+name)
	}
	if n := len(objects) - shown; n > 0 {
		out = append(out, strconv.Itoa(n)+" more")
	}
	return strings.Join(out, " and ")
}

// of returns, for tuples of g, why the policies may keep requests of them out
// of the log. seen holds the requests of a tuple that the log shows, and wrote
// the writes it shows of g's subject in g's scope.
func (ps *policies) of(g rbac.Grant, wrote []concrete) func(t tuple, seen map[concrete]bool) []spot {
	if ps == nil {
		return func(tuple, map[concrete]bool) []spot { return nil }
	}
	ns, names := scope(g), g.Rule.ResourceNames
	others := ps.impersonators(g)
	return func(t tuple, seen map[concrete]bool) []spot {
		if t.url != "" && ns != "" {
			return nil // a RoleBinding grants no non-resource URL
		}
		var out []spot
		own := ps.ask(g.Subject, ns, names, t.shape())
		for _, u := range own {
			out = append(out, spot{u.why(""), u.parts})
		}
		for _, o := range others {
			for _, u := range ps.ask(o, ns, names, t.shape()) {
				if !slices.ContainsFunc(own, func(v unlogged) bool {
					return v.rule == u.rule && v.policy == u.policy && slices.Equal(v.parts, u.parts)
				}) {
					out = append(out, spot{u.why(" of " + o.String() + ", which may act as this subject,"), u.parts})
				}
			}
		}
		if t.url != "" {
			return out
		}
		out = append(out, ps.secondChecks(g, t)...)
		out = append(out, ps.impersonation(g, t)...)
		if seen[t.shape()] {
			return out // what follows is only about requests that nothing shows
		}
		return append(out, impliedSpots(t, ps.unseen(g.Subject, ns), wrote)...)
	}
}

// secondChecks are of requests that are counted for another verb too.
func (ps *policies) secondChecks(g rbac.Grant, t tuple) []spot {
	var out []spot
	for _, c := range audit.ImpliedChecks {
		first := concrete{verb: c.Verb, apiGroup: c.APIGroup, resource: c.Resource + "/" + c.Subresource}
		part, ok := meet(concrete{verb: c.Implies, apiGroup: first.apiGroup, resource: first.resource}, t.shape())
		if !ok || t.verb != c.Implies && t.verb != rbacv1.VerbAll {
			continue
		}
		for _, u := range ps.ask(g.Subject, scope(g), g.Rule.ResourceNames, first) {
			out = append(out, spot{u.why("") + ", and " + c.Implies + " is checked with them", []concrete{part}})
		}
	}
	return out
}

// impersonated are the resources that impersonation is checked on.
var impersonated = []groupResource{{"", "users"}, {"", "groups"}, {"", "serviceaccounts"}, {authnGroup, "uids"}, {authnGroup, "userextras"}}

// impersonation is of the verb impersonate, which every request that the
// subject makes as another is counted for.
func (ps *policies) impersonation(g rbac.Grant, t tuple) []spot {
	if t.verb != "impersonate" && t.verb != rbacv1.VerbAll {
		return nil
	}
	var parts []concrete
	for _, gr := range impersonated {
		resource, _, _ := strings.Cut(t.resource, "/")
		if (t.apiGroup == gr.APIGroup || t.apiGroup == rbacv1.APIGroupAll) && (resource == gr.Resource || t.resource == rbacv1.ResourceAll) {
			part := concrete{verb: "impersonate", apiGroup: gr.APIGroup, resource: gr.Resource}
			switch {
			case resource == gr.Resource:
				part.resource = t.resource
			case gr.Resource == "userextras": // checked with the key as the subresource
				part.resource = rbacv1.ResourceAll
			}
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	var out []spot
	for _, any := range []concrete{{verb: rbacv1.VerbAll, apiGroup: rbacv1.APIGroupAll, resource: rbacv1.ResourceAll}, {verb: rbacv1.VerbAll, url: "*"}} {
		for _, u := range ps.ask(g.Subject, "", nil, any) {
			out = append(out, spot{u.why("") + ", and the subject may make them as another, which impersonate is checked for", parts})
		}
	}
	return out
}

// impersonators are the subjects that a rule lets act as g's subject.
func (ps *policies) impersonators(g rbac.Grant) []rbac.Subject {
	var out []rbac.Subject
	for _, gi := range ps.impersonate {
		h := ps.grants[gi]
		if h.Subject != g.Subject && !slices.Contains(out, h.Subject) && mayActAs(h, g.Subject) {
			out = append(out, h.Subject)
		}
	}
	return out
}

// mayActAs reports whether a rule of impersonation reaches s, or for a group
// someone in it.
func mayActAs(h rbac.Grant, s rbac.Subject) bool {
	rule := h.Rule
	rule.Verbs = []string{rbacv1.VerbAll}
	reaches := func(resource, ns, name string) bool {
		if h.Binding.Kind == rbac.KindRoleBinding && (resource != "serviceaccounts" || ns != "" && ns != h.Binding.Namespace) {
			return false
		}
		r := rule
		if name == "" {
			r.ResourceNames = nil
		}
		return slices.ContainsFunc([]string{"", authnGroup}, func(group string) bool {
			return rbac.RuleAllows(rbac.Request{Verb: "impersonate", APIGroup: group, Resource: resource, Name: name, ResourceRequest: true}, &r)
		})
	}
	s = s.Requester()
	switch s.Kind {
	case rbac.KindServiceAccount:
		return reaches("serviceaccounts", s.Namespace, s.Name)
	case rbac.KindUser:
		return reaches("users", "", s.Name)
	}
	if ns, ok := strings.CutPrefix(s.Name, "system:serviceaccounts"); ok {
		return reaches("groups", "", s.Name) || reaches("serviceaccounts", strings.TrimPrefix(ns, ":"), "")
	}
	return reaches("groups", "", s.Name) || s.Name == "system:authenticated" && (reaches("users", "", "") || reaches("serviceaccounts", "", ""))
}

// masks are the subjects that a wildcard lets act as anyone, while a policy
// keeps requests out of the log for being theirs. What others are used for
// through them then does not show.
func (ps *policies) masks() []rbac.Subject {
	if ps == nil {
		return nil
	}
	everything := concrete{verb: rbacv1.VerbAll, apiGroup: rbacv1.APIGroupAll, resource: rbacv1.ResourceAll}
	var out []rbac.Subject
	for _, s := range ps.subjects {
		if !slices.ContainsFunc(ps.by[s], func(gi int) bool {
			g := ps.grants[gi]
			return slices.Contains(g.Rule.Verbs, rbacv1.VerbAll) && slices.ContainsFunc([]string{"users", "serviceaccounts"}, func(resource string) bool {
				return rbac.RuleAllows(rbac.Request{Verb: "impersonate", Resource: resource, ResourceRequest: true}, &g.Rule)
			})
		}) {
			continue
		}
		anyone := ps.ask(rbac.Subject{Kind: rbac.KindUser, Name: standIn}, "", nil, everything)
		if slices.ContainsFunc(ps.ask(s, "", nil, everything), func(u unlogged) bool {
			return !u.maybe && !slices.ContainsFunc(anyone, func(v unlogged) bool { return v.rule == u.rule && slices.Equal(v.parts, u.parts) })
		}) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, rbac.CompareSubjects)
	return out
}

// evidence are the verbs that show, where the log has them, that another
// permission may be needed.
var evidence = []string{"get", "watch", "create", "update", "patch"}

// unseen are the requests that s may have made in namespace ns, or anywhere,
// without the log showing them: what some grant allows it and a policy may
// keep out.
func (ps *policies) unseen(s rbac.Subject, ns string) []possible {
	key := holder{s, ns}
	out, ok := ps.hidden[key]
	if ok {
		return out
	}
	for _, o := range ps.subjects {
		if !requester(o).MayBe(requester(s)) {
			continue
		}
		for _, gi := range ps.by[o] {
			h := ps.grants[gi]
			in := scope(h)
			if in != "" && ns != "" && in != ns {
				continue
			}
			if in == "" {
				in = ns
			}
			for _, t := range expand(h.Rule) {
				if t.url != "" {
					continue
				}
				for _, verb := range evidence {
					if t.verb != verb && t.verb != rbacv1.VerbAll {
						continue
					}
					for _, u := range ps.ask(s, in, h.Rule.ResourceNames, concrete{verb: verb, apiGroup: t.apiGroup, resource: t.resource}) {
						why := u.why("")
						if ps.bounded(s, in, u) {
							out = appendPossible(out, possible{concrete{verb: grantsWhatItHolds}, why})
						}
						for _, part := range u.parts {
							for _, c := range countedAs(part) {
								out = appendPossible(out, possible{c, why})
							}
						}
					}
				}
			}
		}
	}
	ps.hidden[key] = out
	return out
}

// countedAs are the requests that audit counts for one of c: itself, and what
// was checked with it.
func countedAs(c concrete) []concrete {
	out := []concrete{c}
	for _, ic := range audit.ImpliedChecks {
		if part, ok := meet(c, concrete{apiGroup: ic.APIGroup, resource: ic.Resource + "/" + ic.Subresource}); ok && c.verb == ic.Verb {
			part.verb = ic.Implies
			out = append(out, part)
		}
	}
	if (c.verb == "patch" || c.verb == "update") && !strings.Contains(c.resource, "/") {
		out = append(out, concrete{verb: "create", apiGroup: c.apiGroup, resource: c.resource})
	}
	return out
}

func appendPossible(list []possible, p possible) []possible {
	if slices.Contains(list, p) {
		return list
	}
	return append(list, p)
}

// grantsWhatItHolds stands for a write of a role or a binding by someone who
// may put into it only what they hold.
const grantsWhatItHolds = "\x00grant"

// bounded reports whether u has such a write.
func (ps *policies) bounded(s rbac.Subject, ns string, u unlogged) bool {
	groups := everGroups(s)
	if s.Kind == rbac.KindGroup {
		groups = []string{s.Name}
	}
	for _, resource := range []string{"roles", "clusterroles", "rolebindings", "clusterrolebindings"} {
		if ns != "" && strings.HasPrefix(resource, "cluster") {
			continue
		}
		for _, part := range u.parts {
			if _, ok := meet(part, concrete{verb: part.verb, apiGroup: rbacGroup, resource: resource}); ok &&
				boundByItsGrants(rbac.Usage{AccessKey: rbac.AccessKey{Subject: s.Requester(), Verb: part.verb, APIGroup: rbacGroup, Resource: resource, Namespace: ns}, CommonGroups: groups}, ps.lifting) {
				return true
			}
		}
	}
	return false
}

// impliedSpots explain why t may be needed for what the subject may have done
// unseen, each as the log would show it: the counterparts of noteWatch,
// noteUpkeep, noteApply, carriedSpots and mayGrant.
func impliedSpots(t tuple, unseen []possible, wrote []concrete) []spot {
	var out []spot
	add := func(verb string, p possible, then string) {
		if t.verb != verb && t.verb != rbacv1.VerbAll {
			return
		}
		if part, ok := meet(p.concrete, t.shape()); ok {
			part.verb = verb
			out = append(out, spot{p.why + ", and " + then, []concrete{part}})
		}
	}
	for _, p := range unseen {
		whole := !strings.Contains(p.resource, "/") // no subresource
		switch {
		case p.verb == grantsWhatItHolds:
			out = append(out, spot{"may be needed to grant it to others: " + p.why +
				", and without escalate or bind the API server lets the subject grant only what it holds, a check that is never logged", []concrete{t.shape()}})
		case p.verb == "watch":
			add("list", p, "clients list before they watch, at startup and when a watch expires, so list may be needed at the next restart")
		case (p.verb == "patch" || p.verb == "update") && whole:
			add("create", p, "such a write creates the object when it is missing, so create may be used or needed")
		case p.verb == "get" && whole && slices.ContainsFunc(wrote, func(w concrete) bool {
			_, ok := meet(p.concrete, w)
			return ok && w.verb == "update" && !strings.Contains(w.resource, "/")
		}):
			add("create", p, "a client that gets and updates an object, which the log shows it update, creates it only when it is missing, so create may be needed")
		}
	}
	return append(out, carriedBy(t, func(row carriedCheck) string {
		for _, p := range unseen {
			if _, ok := meet(p.concrete, concrete{verb: p.verb, apiGroup: row.Carrier.APIGroup, resource: row.Carrier.Resource}); ok &&
				slices.Contains(row.CarrierVerbs, p.verb) && p.resource != "events" {
				return ", and " + p.why
			}
		}
		return ""
	})...)
}

// meet is what two permissions of RBAC on resources both allow, whatever
// their verbs. It has the verb of a.
func meet(a, b concrete) (concrete, bool) {
	out := a
	switch {
	case a.url != "" || b.url != "":
		return out, false
	case a.apiGroup == rbacv1.APIGroupAll:
		out.apiGroup = b.apiGroup
	case b.apiGroup != rbacv1.APIGroupAll && a.apiGroup != b.apiGroup:
		return out, false
	}
	within := func(resource, pattern string) bool {
		sub, wild := strings.CutPrefix(pattern, "*/")
		return pattern == rbacv1.ResourceAll || pattern == resource || wild && strings.HasSuffix(resource, "/"+sub)
	}
	switch {
	case within(b.resource, a.resource):
		out.resource = b.resource
	case !within(a.resource, b.resource):
		return out, false
	}
	return out, true
}
