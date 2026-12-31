package auditpolicy

import (
	"cmp"
	"slices"
	"strings"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
)

// Who makes requests: the user of a name, or any member of a group.
type Who struct{ User, Group string }

// Permission is what a rule of RBAC allows with one verb, on one resource of
// one API group or on one URL. Each may be a wildcard, as RBAC reads it.
type Permission struct{ Verb, APIGroup, Resource, URL string }

// Scope is where a grant applies.
type Scope struct {
	// Namespace is that of the RoleBinding, empty for the whole cluster.
	Namespace string
	// Names are the rule's resourceNames.
	Names []string
}

// Hidden are the requests of a permission that one rule may keep out of the
// log.
type Hidden struct {
	// Rule is the rule's index, -1 for requests that no rule matches.
	Rule int
	// Maybe is set when the rule names users or groups, and it is not known
	// whether it means who asks.
	Maybe bool
	// Parts are the requests, as permissions inside the one asked about.
	Parts []Permission
}

// match is whether a rule's users and userGroups mean someone.
type match uint8

const (
	no match = iota
	maybe
	yes
)

const (
	anonymous       = "system:anonymous"
	unauthenticated = "system:unauthenticated"
	authenticated   = "system:authenticated"
	serviceAccounts = "system:serviceaccounts"
	accountPrefix   = "system:serviceaccount:"
)

// groups are those that who is in on every request. closed says that there
// can be no other.
func (w Who) groups() (known []string, closed bool) {
	account, isAccount := strings.CutPrefix(w.User, accountPrefix)
	switch {
	case w.User == anonymous, w.Group == unauthenticated:
		return []string{unauthenticated}, true
	case isAccount:
		ns, _, _ := strings.Cut(account, ":")
		return []string{serviceAccounts + ":" + ns, serviceAccounts, authenticated}, true
	case strings.HasPrefix(w.Group, serviceAccounts+":"):
		return []string{w.Group, serviceAccounts, authenticated}, true
	case w.Group != "":
		return []string{w.Group, authenticated}, false
	}
	return []string{authenticated}, false
}

// in says whether who is in a group. The API server puts every ServiceAccount
// in the same groups, and anonymous requests in one. Of anyone else only the
// identity provider knows, so any other group is a maybe. The log is no help:
// what is asked is which requests it lacks. Users named system: are those of
// Kubernetes, which reserves the prefix, and are in no other groups than its
// own.
func (w Who) in(group string) match {
	known, closed := w.groups()
	ofAccounts := group == serviceAccounts || strings.HasPrefix(group, serviceAccounts+":")
	switch {
	case slices.Contains(known, group):
		return yes
	case closed, group == unauthenticated,
		strings.HasPrefix(w.User, "system:") && !strings.HasPrefix(group, "system:"),
		ofAccounts && w.Group != serviceAccounts && w.Group != authenticated,
		!ofAccounts && w.Group == serviceAccounts:
		return no
	}
	return maybe
}

// MayBe reports whether one requester can be both w and o.
func (w Who) MayBe(o Who) bool {
	switch {
	case w.User != "" && o.User != "":
		return w.User == o.User
	case o.User != "":
		return o.in(w.Group) != no
	}
	return w.in(o.Group) != no
}

// meant says whether the rule's users and userGroups mean who.
func (w Who) meant(rule *auditv1.PolicyRule) match {
	out := yes
	if len(rule.Users) > 0 {
		switch {
		case w.User != "" && !slices.Contains(rule.Users, w.User),
			w.User == "" && !slices.ContainsFunc(rule.Users, func(u string) bool { return w.MayBe(Who{User: u}) }):
			return no
		case w.User == "":
			out = maybe
		}
	}
	if len(rule.UserGroups) > 0 {
		in := no
		for _, g := range rule.UserGroups {
			in = max(in, w.in(g))
		}
		out = min(out, in)
	}
	return out
}

// View is a policy as it applies to someone.
type View struct {
	policy *Policy
	// rules has a match for each rule.
	rules []match
}

// For is the policy as it applies to who.
func (p *Policy) For(who Who) View {
	v := View{p, make([]match, len(p.Rules))}
	for i := range p.Rules {
		v.rules[i] = who.meant(&p.Rules[i])
	}
	return v
}

// Key is the same for everyone to whom the policy applies the same way.
func (v View) Key() string {
	b := make([]byte, len(v.rules))
	for i, m := range v.rules {
		b[i] = '0' + byte(m)
	}
	return string(b)
}

// Hides returns which requests that perm allows in s the policy may keep out
// of the log, or log without their outcome, by the rule that does. It asks the
// policy about one request of each kind that its rules tell apart.
func (v View) Hides(perm Permission, s Scope) []Hidden {
	var out []Hidden
	note := func(rule int, m match, q Request) {
		i := slices.IndexFunc(out, func(h Hidden) bool { return h.Rule == rule })
		if i < 0 {
			i, out = len(out), append(out, Hidden{Rule: rule, Maybe: m == maybe})
		}
		part := q.permission()
		if slices.ContainsFunc(out[i].Parts, func(p Permission) bool { return p.covers(part) }) {
			return
		}
		out[i].Parts = append(slices.DeleteFunc(out[i].Parts, part.covers), part)
	}
	for _, q := range v.requests(perm, s) {
		decided := false
		for i, m := range v.rules {
			if m == no || !hasShape(&v.policy.Rules[i], q) {
				continue
			}
			if !v.policy.decision(i).Keeps(longRunning(q)) {
				note(i, m, q)
			}
			if m == yes {
				decided = true
				break
			}
		}
		if !decided {
			note(-1, yes, q)
		}
	}
	slices.SortFunc(out, func(a, b Hidden) int { return cmp.Compare(uint(a.Rule), uint(b.Rule)) }) // -1 is last
	for _, h := range out {
		slices.SortFunc(h.Parts, func(a, b Permission) int {
			return cmp.Or(cmp.Compare(a.APIGroup, b.APIGroup), cmp.Compare(a.Resource, b.Resource), cmp.Compare(a.URL, b.URL), cmp.Compare(a.Verb, b.Verb))
		})
	}
	return out
}

// longRunning is the API server's own test (BasicLongRunningRequestCheck).
func longRunning(q Request) bool {
	return q.Resource != "" && (q.Verb == "watch" || q.Verb == "proxy" ||
		slices.Contains([]string{"attach", "exec", "proxy", "log", "portforward"}, q.Subresource))
}

// other stands for any value that no rule names.
const other = "\x00"

// Verbs are the verbs of requests for resources.
var Verbs = []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}

var methods = []string{"get", "head", "post", "put", "patch", "delete", "options"}

// requests returns a request of each kind that perm allows in s and that the
// rules tell apart. A verb that is no verb of a request gives none.
func (v View) requests(perm Permission, s Scope) []Request {
	var rules []*auditv1.PolicyRule
	for i, m := range v.rules {
		if m != no {
			rules = append(rules, &v.policy.Rules[i])
		}
	}
	verbs := []string{perm.Verb}
	var out []Request
	if perm.URL != "" {
		if perm.Verb == "*" {
			verbs = methods
		}
		for _, path := range paths(rules, perm.URL) {
			for _, verb := range verbs {
				out = append(out, Request{Verb: verb, Path: path})
			}
		}
		return out
	}

	switch {
	case perm.Verb == "*":
		verbs = Verbs
	case !slices.Contains(Verbs, perm.Verb):
		return nil
	}
	namespaces, names := []string{s.Namespace}, s.Names
	if s.Namespace == "" {
		namespaces = []string{other, ""}
		for _, rule := range rules {
			namespaces = appendNew(namespaces, rule.Namespaces...)
		}
	}
	if len(names) == 0 {
		names = []string{other, ""}
		for _, rule := range rules {
			for _, gr := range rule.Resources {
				names = appendNew(names, gr.ResourceNames...)
			}
		}
	}
	for _, k := range kinds(rules, perm) {
		in := namespaces
		if s.Namespace == "" && clusterScoped[k.group+"/"+k.resource] {
			in = []string{""}
		}
		for _, verb := range verbs {
			of := names
			if verb == "create" && k.sub == "" {
				if len(s.Names) > 0 {
					continue // it is authorized without a name, and so refused
				}
				of = []string{""}
			}
			for _, ns := range in {
				for _, name := range of {
					out = append(out, Request{Verb: verb, Namespace: ns, APIGroup: k.group, Resource: k.resource, Subresource: k.sub, Name: name})
				}
			}
		}
	}
	return out
}

type kind struct{ group, resource, sub string }

// kinds returns the resources that perm allows and the rules tell apart, with
// other for those that no rule names. A resource that two patterns match, but
// none by its name, is not among them: the rule that hides it hides one that
// only its own pattern matches as well.
func kinds(rules []*auditv1.PolicyRule, perm Permission) []kind {
	var out []kind
	groups := []string{perm.APIGroup}
	if perm.APIGroup == "*" {
		groups = []string{other}
		for _, rule := range rules {
			for _, gr := range rule.Resources {
				if gr.Group != "*" {
					groups = appendNew(groups, gr.Group)
				}
			}
		}
	}
	resource, sub, _ := strings.Cut(perm.Resource, "/")
	every := perm.Resource == "*" // with every subresource
	for _, group := range groups {
		add := func(resource, sub string) {
			out = appendNew(out, kind{group, resource, sub})
		}
		if resource != "*" {
			add(resource, sub)
			continue
		}
		add(other, sub)
		if every {
			add(other, other)
		}
		for _, rule := range rules {
			for _, gr := range rule.Resources {
				if !hasGroup(gr, group) {
					continue
				}
				for _, pattern := range gr.Resources {
					r, s, _ := strings.Cut(pattern, "/")
					switch {
					case pattern == "*", pattern == "*/*": // the second matches no request
					case r == "*" && every:
						add(other, s)
					case r == "*":
					case s == "*" && every:
						add(r, "")
						add(r, other)
					case every:
						add(r, s)
					case s == "*" || s == sub:
						add(r, sub)
					}
				}
			}
		}
	}
	return out
}

// paths returns the paths that a URL of RBAC allows and the rules tell apart.
func paths(rules []*auditv1.PolicyRule, url string) []string {
	prefix, open := strings.CutSuffix(url, "*")
	if !open {
		return []string{url}
	}
	prefix = cmp.Or(prefix, "/") // as every path starts
	out := []string{prefix + other, prefix}
	for _, rule := range rules {
		for _, u := range rule.NonResourceURLs {
			path, open := u, strings.HasSuffix(u, "*")
			if open {
				path = strings.TrimRight(u, "*")
			}
			if !strings.HasPrefix(path, prefix) {
				continue
			}
			out = appendNew(out, path)
			if open {
				out = appendNew(out, path+other)
			}
		}
	}
	return out
}

// clusterScoped are resources of Kubernetes without a namespace, which a rule
// for namespaces matches only when it names "". Others are taken to be in any.
// A request for a Namespace carries its name as the namespace.
var clusterScoped = map[string]bool{
	"/nodes": true, "/persistentvolumes": true, "/componentstatuses": true,
	"rbac.authorization.k8s.io/clusterroles": true, "rbac.authorization.k8s.io/clusterrolebindings": true,
	"storage.k8s.io/storageclasses": true, "storage.k8s.io/csidrivers": true, "storage.k8s.io/csinodes": true, "storage.k8s.io/volumeattachments": true,
	"apiextensions.k8s.io/customresourcedefinitions": true, "apiregistration.k8s.io/apiservices": true,
	"certificates.k8s.io/certificatesigningrequests": true, "scheduling.k8s.io/priorityclasses": true,
	"networking.k8s.io/ingressclasses": true, "node.k8s.io/runtimeclasses": true,
	"admissionregistration.k8s.io/mutatingwebhookconfigurations": true, "admissionregistration.k8s.io/validatingwebhookconfigurations": true,
	"admissionregistration.k8s.io/validatingadmissionpolicies": true, "admissionregistration.k8s.io/validatingadmissionpolicybindings": true,
	"flowcontrol.apiserver.k8s.io/flowschemas": true, "flowcontrol.apiserver.k8s.io/prioritylevelconfigurations": true,
}

// permission is the narrowest permission of RBAC that allows every request q
// stands for. RBAC has no pattern for the subresources of one resource.
func (q Request) permission() Permission {
	if q.Resource == "" {
		return Permission{Verb: q.Verb, URL: strings.Replace(q.Path, other, "*", 1)}
	}
	p := Permission{Verb: q.Verb, APIGroup: q.APIGroup, Resource: q.Resource}
	if q.APIGroup == other {
		p.APIGroup = "*"
	}
	switch {
	case q.Subresource == other, q.Resource == other && q.Subresource == "":
		p.Resource = "*"
	case q.Resource == other:
		p.Resource = "*/" + q.Subresource
	case q.Subresource != "":
		p.Resource += "/" + q.Subresource
	}
	return p
}

// covers reports whether p allows all that o does.
func (p Permission) covers(o Permission) bool {
	if p.Verb != o.Verb || (p.URL == "") != (o.URL == "") {
		return false
	}
	if p.URL != "" {
		prefix, open := strings.CutSuffix(p.URL, "*")
		return p.URL == o.URL || open && strings.HasPrefix(o.URL, prefix)
	}
	sub, wild := strings.CutPrefix(p.Resource, "*/")
	return (p.APIGroup == "*" || p.APIGroup == o.APIGroup) &&
		(p.Resource == "*" || p.Resource == o.Resource || wild && strings.HasSuffix(o.Resource, "/"+sub))
}

func appendNew[T comparable](list []T, more ...T) []T {
	for _, v := range more {
		if !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}
