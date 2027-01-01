// Package analyze compares recorded usage with an RBAC snapshot. Analyze is a
// pure function of (Snapshot, []Usage, Window, Options).
package analyze

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/risk"
)

const (
	autoupdateAnnotation = "rbac.authorization.kubernetes.io/autoupdate"
	bootstrapLabel       = "kubernetes.io/bootstrapping"
	// managedRole explains why a built-in role gets no suggestion.
	managedRole = "built-in role that Kubernetes manages (label " + bootstrapLabel + "=rbac-defaults or annotation " +
		autoupdateAnnotation + "=true), so it is never proposed for removal or narrowing"
)

type Options struct {
	// IncludeSystem reports control-plane subjects that are excluded by default.
	IncludeSystem bool
	// Exceptions are the exceptions in force; the caller drops lapsed ones,
	// so Analyze needs no clock. A permission one covers reads Excepted
	// where it would read Unused.
	Exceptions []rbac.Exception
	// Idle is how long a permission must go unused to read Unused. A
	// window shorter than it cannot show that, so nothing reads Unused.
	Idle time.Duration
	// Hold says why nothing may be proposed now, such as RBAC read too long
	// ago. A permission that would read Unused reads Unobservable with
	// these reasons, after Used, its own reasons and an exception: so no
	// grant is Unused or Redundant, and nothing is removed, narrowed or
	// planned. The caller has the clock and sets it.
	Hold []string
	// Dates are since when the snapshot grants what it grants: the cluster's
	// history with the read that gave the snapshot folded in. Without them the
	// objects date themselves.
	Dates *rbac.History
	// Workloads run as the ServiceAccounts. They only add doubt: one that did
	// not run in the window leaves its ServiceAccount's permissions
	// Unobservable where they would read Unused. Those not read, the zero
	// value, change no verdict.
	Workloads rbac.Workloads
}

// Recent keeps the usage last seen within idle of covered time before the
// window's end and starts the window there; older is the rest. Stretches the
// log was not read or held nothing do not count toward idle. The end, not
// the clock, anchors it, so a stopped collector still gives a meaningful report.
// Pass idle on as Options.Idle, so that a window shorter than it shows
// nothing Unused.
func Recent(usage []rbac.Usage, w rbac.Window, idle time.Duration) (kept, older []rbac.Usage, _ rbac.Window) {
	from := w.CoveredSince(idle)
	if idle <= 0 || !from.After(w.Start) {
		return usage, nil, w
	}
	for _, u := range usage {
		if u.LastSeen.Before(from) {
			older = append(older, u)
		} else {
			kept = append(kept, u)
		}
	}
	w.ObservedFrom, w.Start = w.Start, from
	return kept, older, w
}

type Result struct {
	Window   rbac.Window
	Findings []rbac.Finding
	// Removals are bindings, or subjects of bindings, whose every grant is Unused.
	Removals []Removal
	// Excluded counts binding subjects hidden by the default exclusion list.
	Excluded int
	// ManagedBindings counts the bindings left out of Removals because
	// Kubernetes manages them.
	ManagedBindings int
	// Managed holds Kubernetes' built-in roles and bindings: those labelled
	// kubernetes.io/bootstrapping=rbac-defaults, or annotated
	// rbac.authorization.kubernetes.io/autoupdate=true, which the API
	// server restores on restart. Kubernetes relies on them, so none is
	// proposed for removal or narrowing.
	Managed map[rbac.ObjectRef]bool
	// Exceptions are Options.Exceptions, whether or not they covered anything.
	Exceptions []rbac.Exception
	// Risks lists the dangerous permissions. They follow from the verdicts
	// and change none.
	Risks rbac.Risks
	// Confined are the cluster-wide bindings that a plan narrows to some
	// namespaces.
	Confined []Confined
	// Unbound are the subjects with recorded usage that no binding names,
	// directly or by a group they were seen in: a sign that the snapshot
	// and the usage come from different clusters.
	Unbound []rbac.Subject
	// Dangling are the bindings to roles that do not exist. They grant
	// nothing yet, so no finding shows them.
	Dangling []rbac.DanglingBinding
	// Untracked is set when no object of the snapshot has managedFields, as
	// in a file kubectl wrote without them, and no collector dates them.
	// Nothing reads Unused then.
	Untracked bool
	// Dating is what the dates of the grants rest on.
	Dating Dating
	// Workloads are Options.Workloads.
	Workloads rbac.Workloads
	// Idle is Options.Idle.
	Idle time.Duration
	// Young counts the permissions of Findings that would read Unused if
	// they had been held for the whole window, and that a later window can
	// judge. One that nothing dates is not among them.
	Young int
	// Held is Options.Hold: why nothing is proposed.
	Held []string
	// Masks are the subjects of Findings that a wildcard lets act as anyone,
	// and whose requests an audit policy keeps out of the log. What others are
	// used for through them does not show, and changes no verdict.
	Masks []rbac.Subject
}

type Removal struct {
	Binding rbac.ObjectRef `json:"binding"`
	Role    rbac.ObjectRef `json:"role"`
	// WholeBinding is true when every subject of the binding is unused, and
	// none is hidden, so the binding itself can be deleted. Otherwise remove
	// only Subjects from it.
	WholeBinding bool           `json:"wholeBinding"`
	Subjects     []rbac.Subject `json:"subjects"`
}

// tuple is one element of a rule's cross product. Its spots say why the
// log may not show some of its requests, and which.
type tuple struct {
	verb, apiGroup, resource, url string
	spots                         []spot
}

func (t tuple) shape() concrete {
	return concrete{verb: t.verb, apiGroup: t.apiGroup, resource: t.resource, url: t.url}
}

func (t tuple) rule(names []string) rbacv1.PolicyRule { return t.shape().rule(names) }

// concrete is a seen request shape, or a tuple kept verbatim.
type concrete struct{ verb, apiGroup, resource, url string }

func (c concrete) rule(names []string) rbacv1.PolicyRule {
	if c.url != "" {
		return rbacv1.PolicyRule{Verbs: []string{c.verb}, NonResourceURLs: []string{c.url}}
	}
	return rbacv1.PolicyRule{Verbs: []string{c.verb}, APIGroups: []string{c.apiGroup}, Resources: []string{c.resource}, ResourceNames: names}
}

type tupleUse struct {
	count int64
	seen  map[concrete]bool
}

type grantState struct {
	grant  rbac.Grant
	tuples []tuple
	// whole are the reasons the log cannot vouch for any tuple of the grant.
	whole []string
	// since holds, per tuple, the date for which the log cannot vouch for it,
	// or the zero Date.
	since []rbac.Date
	// lasting is set when waiting does not cure one of whole: Kubernetes does
	// not date the grant, no request can match it, or a workload has to run.
	lasting bool
	uses    []tupleUse
	// implied holds the requests the rule allows and seen requests imply,
	// but the window never showed, and how each is implied.
	implied map[concrete]impliedKind
	// excepted holds, per tuple, the exception that keeps it, or nil.
	excepted []*rbac.Exception
	// young counts the tuples that only their date keeps from Unused.
	young int
	// dangers holds, per tuple, the catalogue entries it reaches.
	dangers []danger
	// hold is why a tuple that would read Unused does not, or "".
	hold string
	// permissions are the tuples as reported.
	permissions []rbac.Permission
	matched     []int // usage indices
	count       int64
	verdict     rbac.Verdict
	reason      string
}

func expand(rule rbacv1.PolicyRule) []tuple {
	var out []tuple
	if len(rule.NonResourceURLs) > 0 {
		for _, v := range rule.Verbs {
			for _, u := range rule.NonResourceURLs {
				out = append(out, tuple{verb: v, url: u})
			}
		}
	}
	for _, v := range rule.Verbs {
		for _, g := range rule.APIGroups {
			for _, r := range rule.Resources {
				out = append(out, tuple{verb: v, apiGroup: g, resource: r})
			}
		}
	}
	return out
}

// blindSpots explains why t, a tuple of g's rule or one request it allows,
// can be exercised through g without the log showing it. whole holds the
// reasons that apply to every tuple of g, and wrote the writes of g's
// subject in g's scope. granting is set when one of them could grant only
// what the subject holds (boundByItsGrants).
func blindSpots(g rbac.Grant, t tuple, whole []string, platforms []string, silent []silence, wrote []concrete, granting bool) []spot {
	var out []spot
	if t.url != "" {
		out = []spot{{"non-resource URL " + t.url + " " + delegatedURL, []concrete{t.shape()}}}
	} else {
		out = append(tupleSpots(t), carriedSpots(t, wrote)...)
	}
	// one reason about all of t is enough
	if granting && !slices.ContainsFunc(out, func(s spot) bool { return slices.Contains(s.parts, t.shape()) }) {
		out = append(out, spot{mayGrant(g.Subject), []concrete{t.shape()}})
	}
	for _, w := range whole {
		out = append(out, spot{w, []concrete{t.shape()}})
	}
	out = append(out, platformSpots(g, t, platforms)...)
	return append(out, silenceSpots(t, silent)...)
}

// impliedKind is how seen requests imply a request the window did not show.
type impliedKind int

const (
	relist   impliedKind = iota // a watch implies list
	recreate                    // a get and an update of one object imply create
	apply                       // a patch implies create, if it is a server-side apply
	impliedKinds
)

func (st *grantState) imply(c concrete, k impliedKind) {
	if st.implied == nil {
		st.implied = map[concrete]impliedKind{}
	}
	if old, ok := st.implied[c]; !ok || k < old {
		st.implied[c] = k
	}
}

// noteWatch records the list request that a watch of u implies. Clients such
// as client-go informers list before they watch, at startup and when a watch
// expires, so a window without a restart shows the watch alone. The list may
// be granted by another rule than the watch.
func (st *grantState) noteWatch(u rbac.Usage) {
	req := u.Request()
	if req.Verb != "watch" || !req.ResourceRequest {
		return
	}
	req.Verb = "list"
	if rbac.RuleAllows(req, &st.grant.Rule) {
		st.imply(concrete{verb: "list", apiGroup: u.APIGroup, resource: u.CombinedResource()}, relist)
	}
}

// noteUpkeep records the create request that a get and an update of one
// object by one requester imply. Leader election and CreateOrUpdate get an
// object, update it, and create it only when it is missing, so a window in
// which it existed shows the get and the update alone. upkeep holds the verbs
// seen per object, keyed by the request without its verb, and is returned with
// those of u. The create may be granted by another rule than the get and update.
func (st *grantState) noteUpkeep(u rbac.Usage, upkeep map[rbac.AccessKey]uint8) map[rbac.AccessKey]uint8 {
	const got, updated = 1, 2
	seen := uint8(0)
	switch {
	case u.NonResourceURL != "" || u.Subresource != "":
	case u.Verb == "get":
		seen = got
	case u.Verb == "update":
		seen = updated
	}
	// The authorizer sees no name on a create, so a resourceNames rule never allows it.
	create := rbac.Request{Verb: "create", APIGroup: u.APIGroup, Resource: u.Resource, ResourceRequest: true}
	if seen == 0 || !rbac.RuleAllows(create, &st.grant.Rule) {
		return upkeep
	}
	if upkeep == nil {
		upkeep = map[rbac.AccessKey]uint8{}
	}
	k := u.AccessKey
	k.Verb = ""
	upkeep[k] |= seen
	if upkeep[k] == got|updated {
		st.imply(concrete{verb: "create", apiGroup: u.APIGroup, resource: u.Resource}, recreate)
	}
	return upkeep
}

// noteApply records the create request that a patch may be. A server-side
// apply creates the object when it is missing, after a second check for
// create that has the object's name. A usage row does not tell an apply from
// another patch, and the 201 of one that created shows only in a window in
// which the object was missing (createdObject in package audit).
func (st *grantState) noteApply(u rbac.Usage) {
	req := u.Request()
	if req.Verb != "patch" || !req.ResourceRequest || req.Subresource != "" {
		return
	}
	req.Verb = "create"
	if rbac.RuleAllows(req, &st.grant.Rule) {
		st.imply(concrete{verb: "create", apiGroup: u.APIGroup, resource: u.Resource}, apply)
	}
}

// implies returns the requests of st.implied that t allows.
func (st *grantState) implies(t tuple) map[concrete]impliedKind {
	if len(st.implied) == 0 {
		return nil
	}
	out := map[concrete]impliedKind{}
	rule := t.rule(nil)
	for c, k := range st.implied {
		resource, sub, _ := strings.Cut(c.resource, "/")
		if rbac.RuleAllows(rbac.Request{Verb: c.verb, APIGroup: c.apiGroup, Resource: resource, Subresource: sub, ResourceRequest: true}, &rule) {
			out[c] = k
		}
	}
	return out
}

// impliedReasons explains why t may be needed although the requests of it
// that seen requests imply were not seen.
func (st *grantState) impliedReasons(t tuple) []string {
	var out []string
	for k, list := range byKind(st.implies(t)) {
		if len(list) > 0 {
			out = append(out, impliedText(impliedKind(k), list))
		}
	}
	return out
}

// byKind splits implied requests by how they are implied.
func byKind(implied map[concrete]impliedKind) [impliedKinds][]concrete {
	var out [impliedKinds][]concrete
	for c, k := range implied {
		out[k] = append(out[k], c)
	}
	return out
}

// impliedText explains why list, requests implied the same way, may be
// needed although none was seen.
func impliedText(k impliedKind, list []concrete) string {
	var names []string
	for _, c := range list {
		name := c.resource
		if c.apiGroup != "" {
			name += "." + c.apiGroup
		}
		names = append(names, name)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	const shown = 3
	if n := len(names) - shown; n > 0 {
		names = append(names[:shown], strconv.Itoa(n)+" more")
	}
	if k == apply {
		return "patch of " + strings.Join(names, ", ") + " was seen, and a server-side apply is a patch that creates the object when it is missing, so create may be needed when the object is next deleted or the cluster is rebuilt"
	}
	if k == recreate {
		return "get and update of " + strings.Join(names, ", ") + " were seen, and a client that gets and updates an object creates it only when it is missing, so create is needed when the object is next deleted or the cluster is rebuilt"
	}
	return "watch on " + strings.Join(names, ", ") + " was seen, and clients list before they watch, at startup and when a watch expires, so list is needed at the next restart"
}

// reasons explains why tuple ti, if unused, may be needed all the same.
func (st *grantState) reasons(ti int) []string {
	return slices.Concat(whys(st.tuples[ti].spots), st.impliedReasons(st.tuples[ti]))
}

// nameReason explains why a resourceNames rule is unobservable: its object
// names were not recorded for the whole window.
func nameReason(rule rbacv1.PolicyRule, w rbac.Window) []string {
	if len(rule.ResourceNames) == 0 {
		return nil
	}
	full := map[[2]string]bool{}
	for _, n := range w.NamedResources {
		if n.Since.IsZero() || n.Since.Before(w.Start) {
			full[[2]string{n.APIGroup, n.Resource}] = true
		}
	}
	for _, g := range rule.APIGroups {
		for _, r := range rule.Resources {
			if !full[[2]string{g, r}] {
				if g != "" {
					r += "." + g
				}
				return []string{"object names for " + r + " were not recorded for the whole window, so resourceNames cannot be checked"}
			}
		}
	}
	return nil
}

// textReason explains why a grant whose subject, namespace or rule holds a
// NUL or bytes that are not UTF-8 proves nothing by its absence from the log:
// the normalizer escapes such bytes in every key (audit.Text), so no key can
// match the grant.
func textReason(g rbac.Grant) []string {
	for _, list := range [][]string{{g.Subject.Name, g.Subject.Namespace, g.Binding.Namespace},
		g.Rule.Verbs, g.Rule.APIGroups, g.Rule.Resources, g.Rule.ResourceNames, g.Rule.NonResourceURLs} {
		for _, s := range list {
			if audit.Text(s) != s {
				return []string{"its subject, namespace or rule holds " + strconv.Quote(s) +
					", a NUL or bytes that are not UTF-8, and usage keys hold text only, so no request can match it"}
			}
		}
	}
	return nil
}

// pass is one analysis up to the verdicts, before any grant is marked
// Redundant. Analyze and Generate both fold it.
type pass struct {
	usage  []rbac.Usage
	states []*grantState
	// applying holds, per usage, the grants that allowed it.
	applying [][]int
	// byUser are the indices of usage by username.
	byUser     map[string][]int
	groupsOf   map[string][]string
	aggregated map[string]bool
	bootstrap  map[rbac.ObjectRef]bool
	// untracked is Result.Untracked, and rests Result.Dating.
	untracked bool
	rests     Dating
	// doubts are what the workloads tell of the window.
	doubts doubts
	// unread is why the whole window cannot vouch for anything, if it cannot.
	unread []string
	// masks is Result.Masks.
	masks []rbac.Subject
	// idle and hold are those of Options.
	idle time.Duration
	hold []string
}

// newPass analyses every grant, or with subjects those that reach one of them.
func newPass(s rbac.Snapshot, usage []rbac.Usage, w rbac.Window, opts Options, subjects ...rbac.Subject) *pass {
	grants := rbac.ExpandGrants(s)
	aggregated := map[string]bool{}
	bootstrap := map[rbac.ObjectRef]bool{}
	dates := newDating(s, w, opts.Dates)
	untracked := !dates.kept() && len(dates.objects) > 0
	object := func(ref rbac.ObjectRef, m *metav1.ObjectMeta, part string) {
		dates.object(ref, m, part)
		untracked = untracked && len(m.ManagedFields) == 0
		if m.Annotations[autoupdateAnnotation] == "true" || m.Labels[bootstrapLabel] == "rbac-defaults" {
			bootstrap[ref] = true
		}
	}
	for _, cr := range s.ClusterRoles {
		if cr.AggregationRule != nil {
			aggregated[cr.Name] = true
		}
		object(rbac.ObjectRef{Kind: rbac.KindClusterRole, Name: cr.Name}, &cr.ObjectMeta, "rules")
	}
	for _, r := range s.Roles {
		object(rbac.ObjectRef{Kind: rbac.KindRole, Namespace: r.Namespace, Name: r.Name}, &r.ObjectMeta, "rules")
	}
	for _, b := range s.ClusterRoleBindings {
		object(rbac.ObjectRef{Kind: rbac.KindClusterRoleBinding, Name: b.Name}, &b.ObjectMeta, "subjects")
	}
	for _, b := range s.RoleBindings {
		object(rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: b.Namespace, Name: b.Name}, &b.ObjectMeta, "subjects")
	}

	exceptions := map[exceptionKey][]*rbac.Exception{}
	for i := range opts.Exceptions {
		e := &opts.Exceptions[i]
		k := exceptionKey{e.Subject, e.Binding, e.Role}
		exceptions[k] = append(exceptions[k], e)
	}

	byUser := map[string][]int{}
	byGroup := map[string][]int{}
	groupsOf := map[string][]string{}
	for i, u := range usage {
		name := u.Subject.Username()
		byUser[name] = append(byUser[name], i)
		for _, g := range u.Groups {
			byGroup[g] = append(byGroup[g], i)
			if !contains(groupsOf[name], g) {
				groupsOf[name] = append(groupsOf[name], g)
			}
		}
	}

	srcPlatforms := platforms(w)
	silent := silences(w)
	lifting := liftingOf(grants)
	policy := newPolicies(w, grants, lifting)
	unread := Unvouched(w, opts.Idle)
	doubts := newDoubts(opts.Workloads, w)
	applying := make([][]int, len(usage))
	bounded := make([]bool, len(usage))
	for i, u := range usage {
		bounded[i] = boundByItsGrants(u, lifting)
	}
	if len(subjects) > 0 {
		grants = reaching(subjects, grants, groupsOf)
	}
	states := make([]*grantState, len(grants))
	reached := risk.Memo{}
	for gi, g := range grants {
		st := &grantState{grant: g, tuples: expand(g.Rule), hold: strings.Join(opts.Hold, "; ")}
		unmatched := textReason(g)
		unrun := doubts.of(g.Subject)
		always := slices.Concat(nameReason(g.Rule, w), unmatched, unrun)
		reasons := func(c claim) []string {
			if c.why == "" {
				return slices.Concat(unread, always)
			}
			return slices.Concat(unread, []string{c.why}, always)
		}
		held := dates.subject(g)
		whole := held.and(dates.role(g))
		st.whole, st.lasting = reasons(whole), whole.undated || len(unmatched)+len(unrun) > 0
		// A tuple has the reasons of the grant, and in place of the grant's date
		// its own when that is later.
		why, age := make([][]string, len(st.tuples)), make([]string, len(st.tuples))
		st.since = make([]rbac.Date, len(st.tuples))
		rule := dates.rule(g, st.tuples)
		for ti := range st.tuples {
			c := held
			if rule != nil {
				c = held.and(rule[ti])
			}
			why[ti], age[ti], st.since[ti] = st.whole, c.why, c.since
			if c.why != whole.why {
				why[ti] = reasons(c)
			}
		}
		st.uses = make([]tupleUse, len(st.tuples))
		candidates := byUser[g.Subject.Username()]
		if g.Subject.Kind == rbac.KindGroup {
			candidates = byGroup[g.Subject.Name]
		}
		var upkeep map[rbac.AccessKey]uint8
		var wrote []concrete
		granting := false
		for _, ui := range candidates {
			u := usage[ui]
			if !g.InScope(u.AccessKey) {
				continue
			}
			granting = granting || bounded[ui]
			st.noteWatch(u)
			upkeep = st.noteUpkeep(u, upkeep)
			st.noteApply(u)
			// a write may carry a check of carriedResources; events carry none
			if u.NonResourceURL == "" && u.Resource != "events" && slices.Contains(writeVerbs, u.Verb) {
				wrote = append(wrote, concrete{verb: u.Verb, apiGroup: u.APIGroup, resource: u.CombinedResource()})
			}
			if !rbac.RuleAllows(u.Request(), &g.Rule) {
				continue
			}
			st.matched = append(st.matched, ui)
			st.count += u.Count
			applying[ui] = append(applying[ui], gi)
			for ti, t := range st.tuples {
				tr := t.rule(g.Rule.ResourceNames)
				if !rbac.RuleAllows(u.Request(), &tr) {
					continue
				}
				use := &st.uses[ti]
				use.count += u.Count
				if use.seen == nil {
					use.seen = map[concrete]bool{}
				}
				if u.NonResourceURL != "" {
					use.seen[concrete{verb: u.Verb, url: u.NonResourceURL}] = true
				} else {
					use.seen[concrete{verb: u.Verb, apiGroup: u.APIGroup, resource: u.CombinedResource()}] = true
				}
			}
		}
		for _, use := range st.uses {
			for c := range use.seen {
				delete(st.implied, c)
			}
		}
		hidden := policy.of(g, wrote)
		// A request that t reaches is as old as tuple ti, which grants it.
		blind := func(ti int, t tuple) []spot {
			return append(blindSpots(g, t, why[ti], srcPlatforms, silent, wrote, granting), hidden(t, st.uses[ti].seen)...)
		}
		for ti := range st.tuples {
			st.tuples[ti].spots = blind(ti, st.tuples[ti])
		}
		// a subject's exceptions are stored under its key with no binding or role
		keepers := slices.Concat(exceptions[exceptionKey{g.Subject, g.Binding, g.Role}], exceptions[exceptionKey{subject: g.Subject}])
		st.excepted = except(st, keepers)
		for ti := range st.tuples {
			if age[ti] != "" && st.since[ti].By != rbac.ByNone && st.hold == "" && st.uses[ti].count == 0 &&
				slices.Equal(st.reasons(ti), age[ti:ti+1]) && st.keeper(ti, keepers) == nil {
				st.young++
			}
		}
		st.verdict, st.reason = classify(st)
		st.dangers = dangers(st, reached, func(ti int, t tuple) []string {
			why := append(whys(blind(ti, t)), st.impliedReasons(t)...)
			if len(why) == 0 && st.hold != "" {
				why = []string{st.hold}
			}
			return why
		})
		st.permissions = permissions(st)
		states[gi] = st
	}
	return &pass{usage: usage, states: states, masks: policy.masks(), applying: applying, byUser: byUser, groupsOf: groupsOf, aggregated: aggregated, bootstrap: bootstrap,
		untracked: untracked, rests: dates.rests(), doubts: doubts, unread: unread, idle: opts.Idle, hold: opts.Hold}
}

func Analyze(s rbac.Snapshot, usage []rbac.Usage, w rbac.Window, opts Options) Result {
	ps := newPass(s, usage, w, opts)
	states, groupsOf, bootstrap := ps.states, ps.groupsOf, ps.bootstrap
	held := len(opts.Hold) > 0
	coveredBy := map[int][]rbac.GrantRef{}
	if !held {
		coveredBy = markRedundant(states, ps.applying, usage)
	}
	locations := locate(states, ps.aggregated)
	suggestions, notes := suggest(states, locations, bootstrap, coveredBy, !held)

	res := Result{Window: w, Managed: bootstrap, Exceptions: opts.Exceptions, Dangling: rbac.DanglingBindings(s), Untracked: ps.untracked, Dating: ps.rests, Workloads: opts.Workloads, Idle: opts.Idle, Held: opts.Hold}
	unreadNote := unreadNotes(w, usage)
	for gi, st := range states {
		system := excluded(st.grant.Subject, groupsOf[st.grant.Subject.Username()])
		if system && !opts.IncludeSystem {
			continue
		}
		res.Young += st.young
		f := rbac.Finding{
			Grant:         st.grant,
			Verdict:       st.verdict,
			MatchedCount:  st.count,
			ObservedVerbs: observedVerbs(usage, st.matched),
			Observed:      observed(usage, st.matched),
			Permissions:   st.permissions,
			Reason:        st.reason,
			CoveredBy:     coveredBy[gi],
			Note:          notes[gi].text,
			StaysInRole:   notes[gi].staysInRole,
			Suggestion:    suggestions[gi],
			System:        system,
		}
		if slices.ContainsFunc(f.Permissions, func(p rbac.Permission) bool { return p.Verdict == rbac.Unused }) {
			for _, n := range []string{unreadNote(st.grant.Subject), ps.doubts.note(st.grant.Subject)} {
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
	for _, s := range ps.masks {
		if opts.IncludeSystem || !excluded(s, groupsOf[s.Username()]) {
			res.Masks = append(res.Masks, s)
		}
	}
	res.Unbound = unbound(states, usage, groupsOf)
	res.Confined = ps.confined(states)
	res.Removals, res.Excluded, res.ManagedBindings = removals(states, groupsOf, bootstrap, opts)
	res.Risks = risks(states, locations, groupsOf, bootstrap, opts)
	res.Risks.Catalogue = describe(res)
	return res
}

// unbound returns the subjects of usage that no grant's subject covers.
func unbound(states []*grantState, usage []rbac.Usage, groupsOf map[string][]string) []rbac.Subject {
	holders := map[rbac.Subject]bool{}
	for _, st := range states {
		holders[st.grant.Subject] = true
	}
	seen := map[rbac.Subject]bool{}
	var out []rbac.Subject
	for _, u := range usage {
		s := u.Subject
		if seen[s] {
			continue
		}
		seen[s] = true
		if !slices.ContainsFunc(s.BoundAs(groupsOf[s.Username()]), func(h rbac.Subject) bool { return holders[h] }) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, rbac.CompareSubjects)
	return out
}

type exceptionKey struct {
	subject       rbac.Subject
	binding, role rbac.ObjectRef
}

// except finds, for each tuple that is neither used nor unobservable, the
// exception that keeps it.
func except(st *grantState, candidates []*rbac.Exception) []*rbac.Exception {
	out := make([]*rbac.Exception, len(st.tuples))
	for ti := range st.tuples {
		if st.uses[ti].count == 0 && len(st.reasons(ti)) == 0 {
			out[ti] = st.keeper(ti, candidates)
		}
	}
	return out
}

// keeper is the exception among candidates that covers tuple ti, or nil. Of
// several, the one that lasts longest wins, so the permission shows when it
// next becomes a removal candidate.
func (st *grantState) keeper(ti int, candidates []*rbac.Exception) (out *rbac.Exception) {
	t := st.tuples[ti]
	p := rbac.Permission{Verb: t.verb, APIGroup: t.apiGroup, Resource: t.resource, NonResourceURL: t.url}
	for _, e := range candidates {
		if e.Covers(st.grant, p) && (out == nil || lasts(e, out)) {
			out = e
		}
	}
	return out
}

func lasts(a, b *rbac.Exception) bool {
	return !b.Until.IsZero() && (a.Until.IsZero() || a.Until.After(b.Until))
}

// classify gives a grant the verdict of its most significant permission:
// any used makes it Used, then any unobservable Unobservable, held ones
// included, then any excepted Excepted, which keeps the rule like a partly
// used one.
func classify(st *grantState) (rbac.Verdict, string) {
	var reasons []string
	used, excepted, unused := false, false, false
	for ti := range st.tuples {
		r := st.reasons(ti)
		switch {
		case st.uses[ti].count > 0:
			used = true
		case st.excepted[ti] != nil:
			excepted = true
		case len(r) == 0:
			unused = true
		}
		for _, r := range r {
			if !slices.Contains(reasons, r) {
				reasons = append(reasons, r)
			}
		}
	}
	switch {
	case used:
		return rbac.Used, ""
	case len(reasons) > 0:
		return rbac.Unobservable, strings.Join(reasons, "; ")
	case unused && st.hold != "":
		return rbac.Unobservable, st.hold
	case excepted:
		return rbac.Excepted, ""
	}
	return rbac.Unused, ""
}

func hasReasons(st *grantState) bool {
	return len(st.implied) > 0 || slices.ContainsFunc(st.tuples, func(t tuple) bool { return len(t.spots) > 0 })
}

// markRedundant marks a Used, fully observable grant Redundant when every
// request it allowed was also allowed by another grant still standing. A
// Group grant stands in only where the requester was in the group on every
// request of the key. Grants are visited least-used first, and a grant is
// only marked while its covering grants remain unmarked, so every request
// keeps at least one grant that is not Redundant.
func markRedundant(states []*grantState, applying [][]int, usage []rbac.Usage) map[int][]rbac.GrantRef {
	order := make([]int, 0, len(states))
	for gi, st := range states {
		if st.verdict == rbac.Used && !hasReasons(st) {
			order = append(order, gi)
		}
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Or(cmp.Compare(states[a].count, states[b].count), rbac.CompareGrants(states[a].grant, states[b].grant))
	})
	out := map[int][]rbac.GrantRef{}
	for _, gi := range order {
		var cover []rbac.GrantRef
		covered := true
		for _, ui := range states[gi].matched {
			other := slices.IndexFunc(applying[ui], func(o int) bool {
				s := states[o].grant.Subject
				return o != gi && states[o].verdict != rbac.Redundant &&
					(s.Kind != rbac.KindGroup || slices.Contains(usage[ui].CommonGroups, s.Name))
			})
			if other < 0 {
				covered = false
				break
			}
			ref := states[applying[ui][other]].grant.Ref()
			if !slices.Contains(cover, ref) {
				cover = append(cover, ref)
			}
		}
		if covered {
			states[gi].verdict = rbac.Redundant
			slices.SortFunc(cover, compareGrantRefs)
			out[gi] = cover
		}
	}
	return out
}

func compareGrantRefs(a, b rbac.GrantRef) int {
	return cmp.Or(rbac.CompareRefs(a.Binding, b.Binding), rbac.CompareRefs(a.Role, b.Role), cmp.Compare(a.RuleIndex, b.RuleIndex))
}

// ruleNote explains a grant's rule; staysInRole marks an unused rule that
// other bindings of its role still use or except.
type ruleNote struct {
	text        string
	staysInRole bool
}

// location is one physical rule: every grant that reaches it, directly or
// through aggregation, and so shares the same tuples.
type location struct {
	grants []int
	// targets are the rules an edit must change. They are empty when the
	// rule of an aggregated role matches no child role.
	targets []rbac.RuleRef
	// parents names the aggregated roles that copy the rule.
	parents []string
}

// locate groups the grants by the physical rule they reach.
func locate(states []*grantState, aggregated map[string]bool) []location {
	parent := map[rbac.RuleRef]rbac.RuleRef{}
	var find func(r rbac.RuleRef) rbac.RuleRef
	find = func(r rbac.RuleRef) rbac.RuleRef {
		p, ok := parent[r]
		if !ok || p == r {
			parent[r] = r
			return r
		}
		root := find(p)
		parent[r] = root
		return root
	}
	union := func(a, b rbac.RuleRef) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[ra] = rb
		}
	}
	for _, st := range states {
		find(st.grant.RuleRef())
		for _, from := range st.grant.AggregatedFrom {
			union(st.grant.RuleRef(), from)
		}
	}
	members := map[rbac.RuleRef][]int{}
	for gi, st := range states {
		root := find(st.grant.RuleRef())
		members[root] = append(members[root], gi)
	}
	isAggregated := func(r rbac.RuleRef) bool {
		return r.Role.Kind == rbac.KindClusterRole && aggregated[r.Role.Name]
	}

	out := make([]location, 0, len(members))
	for _, gis := range members {
		l := location{grants: gis}
		for _, gi := range gis {
			g := states[gi].grant
			for _, r := range append([]rbac.RuleRef{g.RuleRef()}, g.AggregatedFrom...) {
				if isAggregated(r) {
					if !slices.Contains(l.parents, r.Role.Name) {
						l.parents = append(l.parents, r.Role.Name)
					}
				} else if !slices.Contains(l.targets, r) {
					l.targets = append(l.targets, r)
				}
			}
		}
		slices.SortFunc(l.targets, rbac.CompareRuleRefs)
		slices.Sort(l.parents)
		out = append(out, l)
	}
	return out
}

// suggest computes role edits per rule location, unless propose is false. An
// edit is derived from the usage of every grant at the location, so it cannot
// break another binding of the same role.
func suggest(states []*grantState, locations []location, bootstrap map[rbac.ObjectRef]bool, coveredBy map[int][]rbac.GrantRef, propose bool) (map[int]*rbac.Suggestion, map[int]ruleNote) {
	suggestions := map[int]*rbac.Suggestion{}
	notes := map[int]ruleNote{}
	for _, l := range locations {
		gis, targets, parents := l.grants, l.targets, l.parents
		allUnused, anyOtherUse, anyExcepted := true, false, false
		for _, gi := range gis {
			st := states[gi]
			if st.verdict != rbac.Unused {
				allUnused = false
			}
			if st.verdict == rbac.Used || st.verdict == rbac.Redundant {
				anyOtherUse = true
			}
			if st.verdict == rbac.Excepted {
				anyExcepted = true
			}
		}

		var note string
		if len(parents) > 0 {
			if len(targets) == 0 {
				note = "rule of aggregated ClusterRole " + strings.Join(parents, ", ") + " matches no child role; the aggregation controller overwrites manual edits"
			} else {
				note = "aggregated ClusterRole " + strings.Join(parents, ", ") + " copies this rule from the target roles; edit those, not the aggregated role"
			}
		}

		managed := slices.ContainsFunc(targets, func(t rbac.RuleRef) bool { return bootstrap[t.Role] })
		if managed {
			note = strings.TrimPrefix(note+"; ", "; ") + managedRole
		}

		var sug *rbac.Suggestion
		if len(targets) > 0 && !managed && propose {
			if allUnused {
				sug = &rbac.Suggestion{Action: rbac.RemoveRule, Targets: targets, Note: note}
			} else if rules, implied, carried, changed := narrow(states, gis); changed {
				note := note
				for _, why := range carried {
					note = strings.TrimPrefix(note+"; ", "; ") + why
				}
				for k, list := range byKind(implied) {
					if len(list) > 0 {
						note = strings.TrimPrefix(note+"; ", "; ") + list[0].verb + " is kept: " + impliedText(impliedKind(k), list)
					}
				}
				if owner := ownerRefNote(states[gis[0]].grant.Rule, rules); owner != "" {
					note = strings.TrimPrefix(note+"; ", "; ") + owner
				}
				sug = &rbac.Suggestion{Action: rbac.NarrowRule, Targets: targets, Rules: rules, Note: note}
			}
		}
		for _, gi := range gis {
			if sug != nil {
				suggestions[gi] = sug
			}
			var parts []string
			// A subject leaves a built-in binding only to be put back, or to
			// break what Kubernetes relies on.
			own := !bootstrap[states[gi].grant.Binding]
			unused := own && states[gi].verdict == rbac.Unused
			stays := unused && (anyOtherUse || anyExcepted)
			switch {
			case unused && anyOtherUse:
				parts = append(parts, "this rule is used through other bindings of the same role, so it stays in the role; remove this subject from the binding instead")
			case unused && anyExcepted:
				parts = append(parts, "this rule is excepted through another binding of the same role, so it stays in the role; remove this subject from the binding instead")
			case own && states[gi].verdict == rbac.Redundant:
				parts = append(parts, coverText(coveredBy[gi]))
			}
			if sug == nil && note != "" {
				parts = append(parts, note)
			}
			notes[gi] = ruleNote{text: strings.Join(parts, ". "), staysInRole: stays}
		}
	}
	return suggestions, notes
}

// ownerRefNote warns where narrowing keeps update or patch of a resource but
// drops its delete: OwnerReferencesPermissionEnforcement checks delete on an
// object inside an update that changes its ownerReferences. Updates are too
// common to keep every delete for, so it is a note, not a verdict.
func ownerRefNote(was rbacv1.PolicyRule, rules []rbacv1.PolicyRule) string {
	var names []string
	for _, r := range rules {
		if !slices.Contains(r.Verbs, "update") && !slices.Contains(r.Verbs, "patch") {
			continue
		}
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				del := rbac.Request{Verb: "delete", APIGroup: g, Resource: res, ResourceRequest: true}
				if res == rbacv1.ResourceAll || strings.Contains(res, "/") || !rbac.RuleAllows(del, &was) ||
					slices.ContainsFunc(rules, func(kept rbacv1.PolicyRule) bool { return rbac.RuleAllows(del, &kept) }) {
					continue
				}
				name := res
				if g != "" {
					name += "." + g
				}
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	return "clusters that enable OwnerReferencesPermissionEnforcement (OpenShift) check delete on " + strings.Join(slices.Compact(names), ", ") +
		" when an update changes an object's ownerReferences; keep delete if this subject adopts or orphans them"
}

// coverText names the grants that allowed every request a Redundant grant did.
func coverText(covers []rbac.GrantRef) string {
	var names []string
	for _, c := range covers {
		names = append(names, c.Binding.String()+" → "+c.Role.String()+" rule "+strconv.Itoa(c.RuleIndex))
	}
	stays := "that stays"
	if len(names) > 1 {
		stays = "those stay"
	}
	return "every request this grant allowed was also allowed by " + strings.Join(names, " and ") + "; it can go only while " + stays
}

// includesCarried reports whether sp, a spot of t, is about a check of
// carriedResources that t includes among all resources. Such a spot does not
// keep a used wildcard as it is: the rule is narrowed to what was seen and
// the spot's parts.
func includesCarried(t tuple, sp spot) bool {
	return t.resource == rbacv1.ResourceAll && slices.ContainsFunc(carriedResources, func(row carriedCheck) bool {
		return slices.ContainsFunc(sp.parts, func(c concrete) bool { return c.resource == row.Resource })
	})
}

// verbatim reports whether narrow keeps tuple ti as it is written: it is
// unobservable or excepted, or was used and hides more than includesCarried
// can name.
func (st *grantState) verbatim(ti int) bool {
	t := st.tuples[ti]
	return st.excepted[ti] != nil || len(t.spots) > 0 && st.uses[ti].count == 0 ||
		slices.ContainsFunc(t.spots, func(sp spot) bool { return !includesCarried(t, sp) })
}

// narrow keeps every tuple that is verbatim for any grant at the location,
// replaces each other used tuple by the request shapes actually seen
// (dropping its wildcards), keeps the requests that seen requests imply and
// the carried checks it includes, which it returns too, the latter as notes,
// and drops the rest.
func narrow(states []*grantState, gis []int) ([]rbacv1.PolicyRule, map[concrete]impliedKind, []string, bool) {
	first := states[gis[0]]
	original := map[concrete]bool{}
	keep := map[concrete]bool{}
	implied := map[concrete]impliedKind{}
	var carried []string
	for ti, t := range first.tuples {
		literal := concrete{verb: t.verb, apiGroup: t.apiGroup, resource: t.resource, url: t.url}
		original[literal] = true
		if slices.ContainsFunc(gis, func(gi int) bool { return states[gi].verbatim(ti) }) {
			keep[literal] = true
			continue
		}
		for _, gi := range gis {
			for _, sp := range states[gi].tuples[ti].spots {
				for _, part := range sp.parts {
					keep[part] = true
					if note := part.verb + " on " + part.resource + " is kept: " + sp.why; !slices.Contains(carried, note) {
						carried = append(carried, note)
					}
				}
			}
			for c := range states[gi].uses[ti].seen {
				keep[c] = true
			}
			for c, k := range states[gi].implies(t) {
				keep[c] = true
				implied[c] = k
			}
		}
	}
	if len(keep) == len(original) {
		same := true
		for c := range keep {
			if !original[c] {
				same = false
				break
			}
		}
		if same {
			return nil, nil, nil, false
		}
	}
	return compress(keep, first.grant.Rule.ResourceNames), implied, carried, true
}

// compress writes request shapes as few rules, each with resourceNames names,
// that together allow what the shapes do and nothing else.
func compress(keep map[concrete]bool, names []string) []rbacv1.PolicyRule {
	rules := make([]rbacv1.PolicyRule, 0, len(keep))
	for c := range keep {
		rules = append(rules, c.rule(nil))
	}
	rules = rbac.MergeRules(rules)
	for i := range rules {
		if len(rules[i].NonResourceURLs) == 0 {
			rules[i].ResourceNames = slices.Clone(names)
		}
	}
	slices.SortFunc(rules, func(a, b rbacv1.PolicyRule) int {
		return cmp.Or(slices.Compare(a.APIGroups, b.APIGroups), slices.Compare(a.Resources, b.Resources),
			slices.Compare(a.NonResourceURLs, b.NonResourceURLs), slices.Compare(a.Verbs, b.Verbs))
	})
	return rules
}

func observedVerbs(usage []rbac.Usage, matched []int) []string {
	var out []string
	for _, ui := range matched {
		if !slices.Contains(out, usage[ui].Verb) {
			out = append(out, usage[ui].Verb)
		}
	}
	slices.Sort(out)
	return out
}

// observed folds the matched usage into one entry per verb and resource or
// URL, in a stable order.
func observed(usage []rbac.Usage, matched []int) []rbac.Observed {
	var out []rbac.Observed
	at := map[rbac.Observed]int{}
	for _, ui := range matched {
		u := usage[ui]
		key := rbac.Observed{Verb: u.Verb, APIGroup: u.APIGroup, NonResourceURL: u.NonResourceURL}
		if u.NonResourceURL == "" {
			key.Resource = u.CombinedResource()
		}
		i, ok := at[key]
		if !ok {
			i, at[key] = len(out), len(out)
			out = append(out, key)
		}
		out[i].Count += u.Count
		if u.LastSeen.After(out[i].LastSeen) {
			out[i].LastSeen = u.LastSeen
		}
	}
	slices.SortFunc(out, func(a, b rbac.Observed) int {
		return cmp.Or(cmp.Compare(a.APIGroup, b.APIGroup), cmp.Compare(a.Resource, b.Resource),
			cmp.Compare(a.NonResourceURL, b.NonResourceURL), cmp.Compare(a.Verb, b.Verb))
	})
	return out
}

func permissions(st *grantState) []rbac.Permission {
	out := make([]rbac.Permission, len(st.tuples))
	for ti, t := range st.tuples {
		p := rbac.Permission{Verb: t.verb, APIGroup: t.apiGroup, Resource: t.resource, NonResourceURL: t.url, Count: st.uses[ti].count}
		if d := st.dangers[ti]; len(d.reached) > 0 {
			p.Risk = d.reached[0]
		}
		switch {
		case p.Count > 0:
			p.Verdict = rbac.Used
		case len(st.reasons(ti)) > 0:
			p.Verdict, p.Reason, p.HeldSince = rbac.Unobservable, strings.Join(st.reasons(ti), "; "), st.since[ti]
		case st.excepted[ti] != nil:
			p.Verdict, p.Exception = rbac.Excepted, st.excepted[ti].ID
		case st.hold != "":
			p.Verdict, p.Reason = rbac.Unobservable, st.hold
		default:
			p.Verdict = rbac.Unused
		}
		out[ti] = p
	}
	return out
}

// removals returns the bindings, or their subjects, whose every grant is
// Unused, with the number of hidden subjects and of built-in bindings left out.
func removals(states []*grantState, groupsOf map[string][]string, bootstrap map[rbac.ObjectRef]bool, opts Options) ([]Removal, int, int) {
	type bindingInfo struct {
		role     rbac.ObjectRef
		subjects []rbac.Subject
		unused   map[rbac.Subject]bool
	}
	bindings := map[rbac.ObjectRef]*bindingInfo{}
	for _, st := range states {
		g := st.grant
		b, ok := bindings[g.Binding]
		if !ok {
			b = &bindingInfo{role: g.Role, unused: map[rbac.Subject]bool{}}
			bindings[g.Binding] = b
		}
		if _, seen := b.unused[g.Subject]; !seen {
			b.subjects = append(b.subjects, g.Subject)
			b.unused[g.Subject] = true
		}
		if st.verdict != rbac.Unused {
			b.unused[g.Subject] = false
		}
	}

	var out []Removal
	managed := 0
	excludedSubjects := map[rbac.Subject]bool{}
	for ref, b := range bindings {
		whole := true
		var subjects []rbac.Subject
		for _, s := range b.subjects {
			hidden := !opts.IncludeSystem && excluded(s, groupsOf[s.Username()])
			if hidden {
				excludedSubjects[s] = true
				whole = false
			}
			if !b.unused[s] {
				whole = false
			} else if !hidden {
				subjects = append(subjects, s)
			}
		}
		if len(subjects) == 0 {
			continue
		}
		if bootstrap[ref] {
			managed++
			continue
		}
		slices.SortFunc(subjects, rbac.CompareSubjects)
		out = append(out, Removal{Binding: ref, Role: b.role, WholeBinding: whole, Subjects: subjects})
	}
	slices.SortFunc(out, func(a, b Removal) int { return rbac.CompareRefs(a.Binding, b.Binding) })
	return out, len(excludedSubjects), managed
}
