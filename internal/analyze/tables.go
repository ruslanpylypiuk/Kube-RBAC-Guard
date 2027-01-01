package analyze

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

const (
	authnGroup = "authentication.k8s.io"
	certsGroup = "certificates.k8s.io"
	draGroup   = "resource.k8s.io"
)

type groupResource struct{ APIGroup, Resource string }

// unobservableVerbs are checked inside another request and never logged as a
// request verb. A verb ending in ':' is a prefix. Scope lists where a `*`
// verb can reach the check; "*" as a resource means any resource name. A
// literal verb in a rule is unobservable wherever it appears.
var unobservableVerbs = []struct {
	Verb  string
	Scope []groupResource
	Why   string
}{
	{"bind", []groupResource{{"rbac.authorization.k8s.io", "roles"}, {"rbac.authorization.k8s.io", "clusterroles"}}, "checked when a binding is written, never logged as a request verb"},
	{"escalate", []groupResource{{"rbac.authorization.k8s.io", "roles"}, {"rbac.authorization.k8s.io", "clusterroles"}}, "checked when a role is written, never logged as a request verb"},
	{"use", []groupResource{{"policy", "podsecuritypolicies"}, {"security.openshift.io", "securitycontextconstraints"}}, "checked by admission, never logged as a request verb"},
	{"approve", []groupResource{{"certificates.k8s.io", "signers"}}, "checked when a CertificateSigningRequest is approved, never logged as a request verb"},
	{"sign", []groupResource{{"certificates.k8s.io", "signers"}}, "checked when a certificate is signed, never logged as a request verb"},
	{"attest", []groupResource{{"certificates.k8s.io", "signers"}, {"authentication.k8s.io", "*"}}, "checked by admission and token requests, never logged as a request verb"},
	{"request-serviceaccounts-token-audience", []groupResource{{"", "*"}}, "checked by node admission for token audiences, never logged as a request verb"},
	// Constrained impersonation is credited from the event's impersonationConstraint
	// when it happens, so a `*` verb does not hide it; a literal verb stays unobservable.
	{"impersonate-on:", nil, "checked inside an impersonated request, never logged as a request verb"},
	{"impersonate:", []groupResource{{"", "users"}, {"", "groups"}, {"", "serviceaccounts"}, {"", "nodes"}, {authnGroup, "users"}, {authnGroup, "groups"}, {authnGroup, "serviceaccounts"}, {authnGroup, "nodes"}, {authnGroup, "uids"}, {authnGroup, "userextras"}}, "constrained impersonation check, never logged as a request verb"},
}

// requestVerbs are the verbs an audit record credits to its subject: the
// request verbs, and impersonate, which the normalizer credits from the
// impersonated user. Any other literal verb in a rule is checked inside
// another request or by another server, so it is unobservable; the rows of
// unobservableVerbs explain the known ones and where `*` reaches them.
var requestVerbs = []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "impersonate"}

const otherVerb = "checked inside another request or by another server, never logged as a request verb"

// delegatedURL is why an unseen non-resource URL proves nothing: a server
// that delegates authorization to the API server checks its own paths with a
// SubjectAccessReview, which the log credits to that server without the path.
const delegatedURL = "may be checked by a server that delegates authorization (kube-rbac-proxy, controller-runtime metrics, kube-scheduler, kube-controller-manager) through a SubjectAccessReview, which the subject's audit records never show"

// unobservableResources are checked by the kubelet with a SubjectAccessReview
// that has no body at Metadata level, so the subject is never credited.
var unobservableResources = []struct {
	Resource string
	Why      string
}{
	{"nodes/metrics", "checked by the kubelet through a SubjectAccessReview"},
	{"nodes/stats", "checked by the kubelet through a SubjectAccessReview"},
	{"nodes/log", "checked by the kubelet through a SubjectAccessReview"},
	{"nodes/spec", "checked by the kubelet through a SubjectAccessReview"},
	{"nodes/checkpoint", "checked by the kubelet through a SubjectAccessReview"},
	{"nodes/pods", "checked by the kubelet through a SubjectAccessReview"},
	{"nodes/configz", "checked by the kubelet through a SubjectAccessReview"},
	{"nodes/healthz", "checked by the kubelet through a SubjectAccessReview"},
	{"nodes/proxy", "only partly observable: access through the API server is logged, direct kubelet access is not"},
}

// writeVerbs are the requests that can carry a check of carriedResources.
var writeVerbs = []string{"create", "update", "patch"}

type carriedCheck struct {
	Verb, APIGroup, Resource string
	CarrierVerbs             []string
	Carrier                  groupResource
	Why                      string
	Carried                  string // what the subject did, in the past tense
}

// carriedResources are checked inside another request of the subject, the
// carrier, by admission or by a controller's SubjectAccessReview, and never
// logged as a request of their own. The check runs only inside the carrier,
// which is logged, so a tuple reads Unobservable only once the subject made a
// carrier request in the grant's scope: with none, the check did not run and
// Unused stands. APIGroup "*" is any group and Resource "*/finalizers" that
// subresource of any resource. A rule resource of "*" includes them all
// (includesCarried). A Carrier of "*" is any group or resource; events carry
// no check.
var carriedResources = []carriedCheck{
	// gc_admission.go checks only update, only on the owner's finalizers.
	{"update", "*", "*/finalizers", writeVerbs, groupResource{"*", "*"},
		"checked by admission (OwnerReferencesPermissionEnforcement) when an object the subject writes sets blockOwnerDeletion on its owner", "wrote objects"},
	// Upstream grants endpoints/restricted but never checks it. endpointslices/restricted is left out until verified.
	{"create", "", "endpoints/restricted", writeVerbs, groupResource{"", "endpoints"},
		"checked by OpenShift's RestrictedEndpointsAdmission when the subject writes endpoints with restricted addresses", "wrote endpoints"},
	// sarapprove.go checks nodeclient and selfnodeclient; selfnodeserver is checked by the EKS approver.
	{"create", certsGroup, "certificatesigningrequests/nodeclient", []string{"create"}, groupResource{certsGroup, "certificatesigningrequests"},
		"checked by the CSR approver through a SubjectAccessReview after the subject creates a CertificateSigningRequest", "created one"},
	{"create", certsGroup, "certificatesigningrequests/selfnodeclient", []string{"create"}, groupResource{certsGroup, "certificatesigningrequests"},
		"checked by the CSR approver through a SubjectAccessReview after the subject creates a CertificateSigningRequest", "created one"},
	{"create", certsGroup, "certificatesigningrequests/selfnodeserver", []string{"create"}, groupResource{certsGroup, "certificatesigningrequests"},
		"checked by the EKS CSR approver through a SubjectAccessReview after the subject creates a CertificateSigningRequest", "created one"},
	// pkg/registry/resource/utils.go, since Kubernetes 1.36 by default (DRAResourceClaimGranularStatusAuthorization)
	{"update", draGroup, "resourceclaims/binding", []string{"update"}, claimStatus, claimBinding, wroteClaim},
	{"patch", draGroup, "resourceclaims/binding", []string{"patch"}, claimStatus, claimBinding, wroteClaim},
	{"associated-node:update", draGroup, "resourceclaims/driver", []string{"update"}, claimStatus, claimDriver, wroteClaim},
	{"arbitrary-node:update", draGroup, "resourceclaims/driver", []string{"update"}, claimStatus, claimDriver, wroteClaim},
	{"associated-node:patch", draGroup, "resourceclaims/driver", []string{"patch"}, claimStatus, claimDriver, wroteClaim},
	{"arbitrary-node:patch", draGroup, "resourceclaims/driver", []string{"patch"}, claimStatus, claimDriver, wroteClaim},
}

var claimStatus = groupResource{draGroup, "resourceclaims/status"}

const (
	claimBinding = "checked by the API server when the subject changes status.allocation or status.reservedFor of a ResourceClaim"
	claimDriver  = "checked by the API server when the subject changes status.devices of a ResourceClaim"
	wroteClaim   = "wrote the status of one"
)

// carriedSpots explains why t can be exercised unlogged inside wrote, the
// writes the grant's subject made in its scope.
func carriedSpots(t tuple, wrote []concrete) []spot {
	return carriedBy(t, func(row carriedCheck) string {
		if !slices.ContainsFunc(wrote, func(w concrete) bool {
			return slices.Contains(row.CarrierVerbs, w.verb) && (row.Carrier.APIGroup == "*" || row.Carrier.APIGroup == w.apiGroup) &&
				(row.Carrier.Resource == "*" || row.Carrier.Resource == w.resource)
		}) {
			return ""
		}
		return "; the subject " + row.Carried + " in the window"
	})
}

// carriedBy explains why t can be exercised unlogged inside another request.
// carrier says that the subject made it, or may have, in the end of a sentence,
// and is empty when it did not.
func carriedBy(t tuple, carrier func(carriedCheck) string) []spot {
	var out []spot
	wildcard := t.resource == rbacv1.ResourceAll
	for _, row := range carriedResources {
		suffix, anyResource := strings.CutPrefix(row.Resource, "*")
		if t.verb != row.Verb && t.verb != rbacv1.VerbAll ||
			row.APIGroup != "*" && t.apiGroup != row.APIGroup && t.apiGroup != rbacv1.APIGroupAll ||
			!wildcard && (anyResource && !strings.HasSuffix(t.resource, suffix) || !anyResource && t.resource != row.Resource) {
			continue
		}
		made := carrier(row)
		if made == "" {
			continue
		}
		group := row.APIGroup
		if group == "*" {
			group = t.apiGroup
		}
		name, resource := t.resource, t.resource
		if wildcard {
			name, resource = "* includes "+row.Resource, row.Resource
		}
		out = append(out, spot{"resource " + name + ": " + row.Verb + " is " + row.Why + ", never logged as a request" + made,
			[]concrete{{verb: row.Verb, apiGroup: group, resource: resource}}})
	}
	return out
}

// mayGrant is why s may need any permission it has where it wrote a role or a
// binding as boundByItsGrants says.
func mayGrant(s rbac.Subject) string {
	who := "the subject"
	if s.Kind == rbac.KindGroup {
		who = "a member"
	}
	return "may be needed to grant it to others: " + who + " wrote a role or binding in the window without escalate or bind on it, so the API server let it grant only what it holds, a check that is never logged"
}

const rbacGroup = "rbac.authorization.k8s.io"

// boundByItsGrants reports whether u writes a role or a binding as a
// requester that may put into it only what it holds itself
// (pkg/registry/rbac/escalation_check.go). escalate lifts that for a role,
// bind for a binding, on the kinds of role it can refer to. The log does not
// tell which role was meant, so a rule with resourceNames counts as neither.
// lifting are the grants that liftingOf keeps.
func boundByItsGrants(u rbac.Usage, lifting []rbac.Grant) bool {
	if u.APIGroup != rbacGroup || u.Subresource != "" || !slices.Contains(writeVerbs, u.Verb) || slices.Contains(u.CommonGroups, "system:masters") {
		return false
	}
	verb, resources := "bind", []string{"roles", "clusterroles"}
	switch u.Resource {
	case "roles", "clusterroles":
		verb, resources = "escalate", []string{u.Resource}
	case "clusterrolebindings":
		resources = []string{"clusterroles"}
	case "rolebindings":
	default:
		return false
	}
	for _, resource := range resources {
		if !slices.ContainsFunc(lifting, func(g rbac.Grant) bool {
			return g.Subject.Covers(u.Subject, u.CommonGroups) && g.InScope(u.AccessKey) && lifts(&g, verb, resource)
		}) {
			return true
		}
	}
	return false
}

// liftingOf keeps the grants of escalate or bind on a kind of role, the only
// ones boundByItsGrants looks for, so that each write does not search them all.
func liftingOf(grants []rbac.Grant) []rbac.Grant {
	var out []rbac.Grant
	for i := range grants {
		g := &grants[i]
		if slices.ContainsFunc([]string{"roles", "clusterroles"}, func(resource string) bool {
			return lifts(g, "escalate", resource) || lifts(g, "bind", resource)
		}) {
			out = append(out, *g)
		}
	}
	return out
}

func lifts(g *rbac.Grant, verb, resource string) bool {
	return rbac.RuleAllows(rbac.Request{Verb: verb, APIGroup: rbacGroup, Resource: resource, ResourceRequest: true}, &g.Rule)
}

// platformRows are requests a managed provider's audit policy never logs
// (level None), so their absence proves nothing. A row applies to a window
// with a source of its platform, the source ID's prefix. The EKS rows are the
// None rules of the published policy, in its order. A row naming users or
// groups applies only to grants of those subjects; a trailing * in a user or
// URL is a prefix.
var platformRows = []struct {
	Platform  string
	Users     []string
	Groups    []string
	Verbs     []string // empty: every verb
	Namespace string   // only grants that reach this namespace
	APIGroup  string
	Resources []string // empty: every resource of APIGroup
	URLs      []string // non-resource URLs instead of resources
}{
	{Platform: "eks:", Users: []string{"system:kube-proxy"}, Verbs: []string{"watch"}, Resources: []string{"endpoints", "services", "services/status"}},
	{Platform: "eks:", Users: []string{"kubelet"}, Verbs: []string{"get"}, Resources: []string{"nodes", "nodes/status"}},
	{Platform: "eks:", Users: []string{"system:node:*"}, Groups: []string{"system:nodes"}, Verbs: []string{"get"}, Resources: []string{"nodes", "nodes/status"}},
	{Platform: "eks:", Users: []string{"system:kube-controller-manager", "system:kube-scheduler", "system:serviceaccount:kube-system:endpoint-controller"},
		Verbs: []string{"get", "update"}, Namespace: "kube-system", Resources: []string{"endpoints"}},
	{Platform: "eks:", Users: []string{"system:apiserver"}, Verbs: []string{"get"}, Resources: []string{"namespaces", "namespaces/status", "namespaces/finalize"}},
	{Platform: "eks:", Users: []string{"system:kube-controller-manager"}, Verbs: []string{"get", "list"}, APIGroup: "metrics.k8s.io"},
	{Platform: "eks:", URLs: []string{"/healthz*", "/version", "/swagger*"}},
	{Platform: "eks:", Resources: []string{"events"}},
}

var platformNames = map[string]string{"eks:": "EKS"}

// platformSpots explains why the window's platforms never log some requests
// of t, a tuple of g, and which.
func platformSpots(g rbac.Grant, t tuple, platforms []string) []spot {
	var out []spot
	for _, row := range platformRows {
		if !slices.Contains(platforms, row.Platform) || !rowSubject(row.Users, row.Groups, g.Subject) ||
			(row.Namespace != "" && g.Binding.Kind != rbac.KindClusterRoleBinding && g.Binding.Namespace != row.Namespace) ||
			(len(row.Verbs) > 0 && t.verb != rbacv1.VerbAll && !slices.Contains(row.Verbs, t.verb)) {
			continue
		}
		verbs := []string{t.verb}
		if t.verb == rbacv1.VerbAll && len(row.Verbs) > 0 {
			verbs = row.Verbs
		}
		var parts []concrete
		var what string
		if t.url != "" {
			for _, u := range row.URLs {
				if urlsMeet(t.url, u) {
					what = cmp.Or(what, u)
					for _, v := range verbs {
						parts = append(parts, concrete{verb: v, url: narrowerURL(t.url, u)})
					}
				}
			}
			if what == "" {
				continue
			}
		} else {
			if len(row.URLs) > 0 {
				continue
			}
			pattern := rbacv1.PolicyRule{APIGroups: []string{t.apiGroup}, Resources: []string{t.resource}}
			if !rbac.APIGroupMatches(&pattern, row.APIGroup) {
				continue
			}
			resources := []string{t.resource}
			what = "every resource of " + row.APIGroup
			if len(row.Resources) > 0 {
				resources = slices.DeleteFunc(slices.Clone(row.Resources), func(r string) bool { return !resourceCovers(&pattern, r) })
				if len(resources) == 0 {
					continue
				}
				what = resources[0]
			}
			for _, v := range verbs {
				for _, r := range resources {
					parts = append(parts, concrete{verb: v, apiGroup: row.APIGroup, resource: r})
				}
			}
		}
		who := ""
		if len(row.Users)+len(row.Groups) > 0 {
			who = " for " + g.Subject.String()
		}
		out = append(out, spot{"the " + platformNames[row.Platform] + " audit policy does not log " + what + who, parts})
	}
	return out
}

// narrowerURL is the one of two meeting non-resource URLs that allows less:
// a path over a prefix, and the longer of two prefixes.
func narrowerURL(a, b string) string {
	_, aPrefix := strings.CutSuffix(a, "*")
	_, bPrefix := strings.CutSuffix(b, "*")
	switch {
	case !aPrefix:
		return a
	case !bPrefix || len(b) > len(a):
		return b
	}
	return a
}

func rowSubject(users, groups []string, s rbac.Subject) bool {
	if len(users)+len(groups) == 0 {
		return true
	}
	if s.Kind == rbac.KindGroup {
		return slices.Contains(groups, s.Name)
	}
	name := s.Username()
	return slices.ContainsFunc(users, func(u string) bool {
		if prefix, ok := strings.CutSuffix(u, "*"); ok {
			return strings.HasPrefix(name, prefix)
		}
		return u == name
	})
}

// urlsMeet reports whether a rule's non-resource URL can reach a URL of a
// policy row; either may end in * for a prefix.
func urlsMeet(rule, row string) bool {
	rp, ruleAll := strings.CutSuffix(rule, "*")
	wp, rowAll := strings.CutSuffix(row, "*")
	switch {
	case ruleAll && rowAll:
		return strings.HasPrefix(rp, wp) || strings.HasPrefix(wp, rp)
	case ruleAll:
		return strings.HasPrefix(row, rp)
	case rowAll:
		return strings.HasPrefix(rule, wp)
	}
	return rule == row
}

// silence is a verb whose class of request was not recorded for part of the
// analysed window.
type silence struct{ verb, why string }

// silences lists the classes the window cannot vouch for: a class gap a
// source recorded inside the window, and a class with no event inside it. A
// running cluster reads all the time, so a log that shows none of a class
// more likely leaves it out, by its audit policy or on the way.
func silences(w rbac.Window) []silence {
	var out []silence
	for _, g := range w.Gaps {
		if g.Class != "" && g.Overlaps(w.Start, w.End) {
			verb := strings.TrimPrefix(g.Class, "verb:")
			out = append(out, silence{verb, "no " + verb + " request was recorded from " + g.From.UTC().Format(time.RFC3339) +
				" to " + g.To.UTC().Format(time.RFC3339) + " while other requests were"})
		}
	}
	for _, verb := range w.Unseen() {
		out = append(out, silence{verb, "no " + verb + " request was recorded in the window from anyone, so the audit policy or the log's delivery may leave them out"})
	}
	return out
}

// unreadReason is the rule for gaps in the whole log: nothing reads Unused
// once the log went unread for more than half of the time it should hold,
// because Unused would then rest more on what was not read than on what was.
// Time in which nothing was written is left out: no request was logged then,
// so it neither supports nor weakens Unused. A smaller gap stays a
// Confidence line: every restart leaves one, and turning every unused grant
// Unobservable for it would make the report useless.
func unreadReason(w rbac.Window) []string {
	span := w.End.Sub(w.Start)
	_, unread, quiet := w.Coverage()
	if held := span - quiet; held <= 0 || 2*unread <= held {
		return nil
	}
	if quiet == 0 {
		return []string{"the log was not read for " + Short(unread) + " of the " + Short(span) + " window"}
	}
	return []string{"the log was not read for " + Short(unread) + " of the " + Short(span-quiet) + " it should hold; the " +
		Short(quiet) + " in which nothing was written are not counted"}
}

// shortReason is the rule for a log that covers less than the idle
// threshold: Unused claims no use for the whole threshold, which the log
// cannot show. Only the time the log covered counts, not its span.
func shortReason(w rbac.Window, idle time.Duration) []string {
	covered, _, _ := w.Coverage()
	if idle <= 0 || covered >= idle {
		return nil
	}
	if span := w.End.Sub(w.Start); covered < span {
		return []string{"the audit log covers " + Short(covered) + " of a " + Short(span) + " span, less than the " + Short(idle) + " idle threshold"}
	}
	return []string{"the audit log covers " + Short(covered) + ", less than the " + Short(idle) + " idle threshold"}
}

// unreadNotes returns, for a subject, a note on the stretches the log was
// not read while the subject made requests before and after: a use of its
// unused permissions inside one would not show. It leaves the verdicts
// alone, since one restart would otherwise turn every active subject
// Unobservable.
func unreadNotes(w rbac.Window, usage []rbac.Usage) func(rbac.Subject) string {
	var lost []rbac.Gap
	for _, g := range w.Gaps {
		if g.Class == "" && !g.Quiet && !g.From.IsZero() && !g.To.IsZero() && g.Overlaps(w.Start, w.End) {
			lost = append(lost, g)
		}
	}
	if len(lost) == 0 {
		return func(rbac.Subject) string { return "" }
	}
	// keyed by username, or by group name for a group
	users, groups := map[string]rbac.Span{}, map[string]rbac.Span{}
	widen := func(m map[string]rbac.Span, name string, u rbac.Usage) {
		a, ok := m[name]
		if !ok || u.FirstSeen.Before(a.First) {
			a.First = u.FirstSeen
		}
		if u.LastSeen.After(a.Last) {
			a.Last = u.LastSeen
		}
		m[name] = a
	}
	for _, u := range usage {
		widen(users, u.Subject.Username(), u)
		for _, g := range u.Groups {
			widen(groups, g, u)
		}
	}
	return func(s rbac.Subject) string {
		a, ok := users[s.Username()]
		if s.Kind == rbac.KindGroup {
			a, ok = groups[s.Name]
		}
		if !ok {
			return ""
		}
		var parts []string
		for _, g := range lost {
			if !a.First.After(g.From) && !a.Last.Before(g.To) {
				parts = append(parts, Short(g.To.Sub(g.From))+" from "+g.From.UTC().Format(time.RFC3339)+" to "+g.To.UTC().Format(time.RFC3339))
			}
		}
		if len(parts) == 0 {
			return ""
		}
		return "this subject made requests before and after the log went unread for " + strings.Join(parts, " and for ") + "; a use then would not show"
	}
}

// Short formats a duration as reports do: 7d, 23h, 1h30m, 1m, 40s.
func Short(d time.Duration) string {
	const day = 24 * time.Hour
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	if d > day && d%day == 0 {
		return strconv.FormatInt(int64(d/day), 10) + "d"
	}
	s := strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
	if h, ok := strings.CutSuffix(s, "h0m"); ok {
		return h + "h"
	}
	return s
}

// AtLeast formats a duration as Short does, rounded down: 17m for 17m30s.
func AtLeast(d time.Duration) string {
	if d < time.Minute {
		return Short(d.Truncate(time.Second))
	}
	return Short(d.Truncate(time.Minute))
}

// silenceSpots explains why the requests of t with a verb whose class went
// unrecorded may be missing.
func silenceSpots(t tuple, sil []silence) []spot {
	var out []spot
	for _, s := range sil {
		part := t.shape()
		part.verb = s.verb
		switch t.verb {
		case s.verb:
			out = append(out, spot{"verb " + s.verb + ": " + s.why, []concrete{part}})
		case rbacv1.VerbAll:
			out = append(out, spot{"verb * includes " + s.verb + ": " + s.why, []concrete{part}})
		}
	}
	return out
}

// platforms are the window's source platforms: each source ID up to and
// including its first colon.
func platforms(w rbac.Window) []string {
	var out []string
	for _, src := range w.Sources {
		if i := strings.IndexByte(src, ':'); i > 0 && !slices.Contains(out, src[:i+1]) {
			out = append(out, src[:i+1])
		}
	}
	return out
}

func verbMatchesRow(verb, row string) bool {
	if strings.HasSuffix(row, ":") {
		return strings.HasPrefix(verb, row)
	}
	return verb == row
}

// spot is one reason the log may not show some requests of a tuple, and
// those requests as parts of the tuple, as narrow as the reason allows: a
// part holds a wildcard only where the reason is about all it reaches.
type spot struct {
	why   string
	parts []concrete
}

func whys(spots []spot) []string {
	out := make([]string, len(spots))
	for i, s := range spots {
		out[i] = s.why
	}
	return out
}

// constrainedVerbs are the constrained impersonation verbs that `*` stands
// for, by the resource the API server checks each on.
var constrainedVerbs = map[string][]string{
	"users": {"impersonate:user-info"}, "groups": {"impersonate:user-info"}, "uids": {"impersonate:user-info"},
	"userextras": {"impersonate:user-info"}, "serviceaccounts": {"impersonate:serviceaccount"},
	"nodes": {"impersonate:arbitrary-node", "impersonate:associated-node"},
}

// kubeletVerbs are the verbs the kubelet checks, one per HTTP method.
var kubeletVerbs = []string{"get", "create", "update", "patch", "delete"}

// tupleSpots explains why one (verb, apiGroup, resource) tuple of a rule can
// be exercised without leaving an event credited to the subject.
func tupleSpots(t tuple) []spot {
	verb, apiGroup, resource := t.verb, t.apiGroup, t.resource
	var out []spot
	pattern := rbacv1.PolicyRule{APIGroups: []string{apiGroup}, Resources: []string{resource}}
	reaches := func(gr groupResource) bool {
		if !rbac.APIGroupMatches(&pattern, gr.APIGroup) {
			return false
		}
		if gr.Resource == "*" {
			return resource == rbacv1.ResourceAll
		}
		return resourceCovers(&pattern, gr.Resource)
	}
	known := verb == rbacv1.VerbAll || slices.Contains(requestVerbs, verb)
	for _, row := range unobservableVerbs {
		switch {
		case verbMatchesRow(verb, row.Verb):
			known = true
			out = append(out, spot{"verb " + verb + " is " + row.Why, []concrete{t.shape()}})
		case verb == rbacv1.VerbAll:
			var parts []concrete
			for _, gr := range row.Scope {
				if !reaches(gr) {
					continue
				}
				verbs := []string{row.Verb}
				if strings.HasSuffix(row.Verb, ":") {
					verbs = constrainedVerbs[gr.Resource]
				}
				for _, v := range verbs {
					parts = append(parts, concrete{verb: v, apiGroup: gr.APIGroup, resource: gr.Resource})
				}
			}
			if len(parts) > 0 {
				out = append(out, spot{"verb * includes " + strings.TrimSuffix(row.Verb, ":") + ", " + row.Why, parts})
			}
		}
	}
	if !known {
		out = append(out, spot{"verb " + verb + " is " + otherVerb, []concrete{t.shape()}})
	}
	if rbac.APIGroupMatches(&pattern, "") {
		for _, row := range unobservableResources {
			if resourceCovers(&pattern, row.Resource) {
				r := row.Resource
				if resource != r {
					r = resource + " includes " + row.Resource
				}
				verbs := []string{verb}
				if verb == rbacv1.VerbAll {
					verbs = kubeletVerbs
				}
				var parts []concrete
				for _, v := range verbs {
					parts = append(parts, concrete{verb: v, resource: row.Resource})
				}
				out = append(out, spot{"resource " + r + " is " + row.Why, parts})
			}
		}
	}
	return out
}

func resourceCovers(pattern *rbacv1.PolicyRule, combined string) bool {
	_, sub, _ := strings.Cut(combined, "/")
	return rbac.ResourceMatches(pattern, combined, sub)
}

// exclusions hide control-plane subjects by list, not by the system: prefix,
// because every ServiceAccount is system:serviceaccount:...
var exclusions = []struct {
	Kind      rbac.SubjectKind
	Name      string // a trailing * matches any suffix
	Namespace string
	MemberOf  string // excludes any subject observed in this group
}{
	{Kind: rbac.KindUser, Name: "system:kube-*"},
	{Kind: rbac.KindUser, Name: "system:node:*"},
	{Kind: rbac.KindUser, Name: "system:apiserver"},
	{Kind: rbac.KindUser, Name: "system:anonymous"},
	// k3s control plane
	{Kind: rbac.KindUser, Name: "system:k3s-*"},
	{Kind: rbac.KindUser, Name: "k3s-cloud-controller-manager"},
	{Kind: rbac.KindUser, Name: "kube-apiserver"},
	// EKS reserves the eks: prefix for its own control-plane identities.
	{Kind: rbac.KindUser, Name: "eks:*"},
	{Kind: rbac.KindGroup, Name: "system:masters"},
	{Kind: rbac.KindGroup, Name: "system:nodes"},
	{Kind: rbac.KindServiceAccount, Name: "*", Namespace: "kube-system"},
	{MemberOf: "system:masters"},
}

func excluded(s rbac.Subject, observedGroups []string) bool {
	s = s.Requester()
	for _, e := range exclusions {
		if e.MemberOf != "" {
			if s.Kind != rbac.KindGroup && contains(observedGroups, e.MemberOf) {
				return true
			}
			continue
		}
		if e.Kind != s.Kind || (e.Namespace != "" && e.Namespace != s.Namespace) {
			continue
		}
		if prefix, ok := strings.CutSuffix(e.Name, "*"); ok {
			if strings.HasPrefix(s.Name, prefix) {
				return true
			}
		} else if e.Name == s.Name {
			return true
		}
	}
	return false
}

// everyone says whom a subject stands for when that is everyone, or everyone
// of a kind, and is empty for any other subject.
func everyone(s rbac.Subject) string {
	if s == (rbac.Subject{Kind: rbac.KindUser, Name: "system:anonymous"}) {
		return "anyone who reaches the API server, without signing in"
	}
	if s.Kind != rbac.KindGroup {
		return ""
	}
	switch s.Name {
	case "system:unauthenticated":
		return "anyone who reaches the API server, without signing in"
	case "system:authenticated":
		return "every signed-in identity and every ServiceAccount"
	case "system:serviceaccounts":
		return "every ServiceAccount"
	}
	if ns, ok := strings.CutPrefix(s.Name, "system:serviceaccounts:"); ok {
		return "every ServiceAccount in " + ns
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
