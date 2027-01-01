// Package risk holds the catalogue of dangerous permissions, those that let
// a compromised subject become another identity, read credentials, run code
// or reach the host, and decides which entries a granted permission reaches.
package risk

import (
	"cmp"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Request is one request of an entry. Resource is "resource" or
// "resource/subresource"; a subresource * stands for any name, as in the
// userextras/<key> of an impersonation.
type Request struct{ Verb, APIGroup, Resource string }

func (r Request) is(verb, apiGroup, resource string) bool {
	if r.Verb != verb || r.APIGroup != apiGroup {
		return false
	}
	base, anySub := strings.CutSuffix(r.Resource, "*")
	return r.Resource == resource || anySub && strings.HasPrefix(resource, base)
}

// Match is an entry that a permission reaches.
type Match struct {
	rbac.Risk
	// Parts are the requests the permission allows, grouped by the entry
	// they belong to: one group, except that full-control has one for every
	// other entry.
	Parts [][]Request
}

// Exercised reports whether a logged request is one of part's.
func Exercised(part []Request, verb, apiGroup, resource string) bool {
	return slices.ContainsFunc(part, func(r Request) bool { return r.is(verb, apiGroup, resource) })
}

// Reached returns the entries a permission granted through binding reaches,
// most dangerous first. named tells whether its rule lists resourceNames. A
// permission that reaches full-control reaches that alone.
func Reached(p rbac.Permission, binding rbac.ObjectRef, named bool) []Match {
	return questionOf(p, binding, named).reached()
}

// Memo answers as Reached does and keeps the answers, which callers share and
// must not change.
type Memo map[question][]Match

func (m Memo) Reached(p rbac.Permission, binding rbac.ObjectRef, named bool) []Match {
	q := questionOf(p, binding, named)
	out, ok := m[q]
	if !ok {
		out = q.reached()
		m[q] = out
	}
	return out
}

// question is all that an answer of Reached depends on.
type question struct {
	verb, apiGroup, resource, url string
	scope                         scope
	named                         bool
}

func questionOf(p rbac.Permission, binding rbac.ObjectRef, named bool) question {
	return question{p.Verb, p.APIGroup, p.Resource, p.NonResourceURL, scopeOf(binding), named}
}

func (q question) reached() []Match {
	if q.url != "" {
		return nil
	}
	// Without the rule's names: a request built here has none to match them.
	rule := rbacv1.PolicyRule{Verbs: []string{q.verb}, APIGroups: []string{q.apiGroup}, Resources: []string{q.resource}}
	var out []Match
	for _, e := range catalogue {
		reached := Match{Risk: rbac.Risk{ID: e.id}}
		var requests []Request
		for _, r := range e.rows {
			level := r.at(q.scope)
			if q.named && !e.keepNamed && level > 0 {
				level--
			}
			if level == 0 {
				continue
			}
			if allowed := r.allowedBy(&rule); len(allowed) > 0 {
				reached.Level = max(reached.Level, level)
				requests = append(requests, allowed...)
			}
		}
		if len(requests) > 0 {
			reached.Parts = [][]Request{requests}
			out = append(out, reached)
		}
	}
	if len(out) > 0 && out[0].ID == fullControl {
		all := Match{Risk: out[0].Risk}
		for _, m := range out[1:] {
			all.Parts = append(all.Parts, m.Parts...)
		}
		return []Match{all}
	}
	slices.SortStableFunc(out, func(a, b Match) int { return cmp.Compare(b.Level, a.Level) })
	return out
}

// allowedBy returns the requests of r that rule, one permission, allows.
func (r row) allowedBy(rule *rbacv1.PolicyRule) []Request {
	if !rbac.APIGroupMatches(rule, r.apiGroup) {
		return nil
	}
	var out []Request
	for _, resource := range r.resources {
		base, sub, _ := strings.Cut(resource, "/")
		if sub == rbacv1.ResourceAll {
			// The rule's own subresource is the one to ask for. A rule on
			// "<resource>/*" names no subresource: to RBAC that is no wildcard.
			if _, named, ok := strings.Cut(rule.Resources[0], "/"); ok {
				if named == rbacv1.ResourceAll {
					continue
				}
				resource, sub = base+"/"+named, named
			}
		}
		for _, verb := range r.verbs {
			if rbac.RuleAllows(rbac.Request{Verb: verb, APIGroup: r.apiGroup, Resource: base, Subresource: sub, ResourceRequest: true}, rule) {
				out = append(out, Request{verb, r.apiGroup, resource})
			}
		}
	}
	return out
}

// Compare orders risks by level, most dangerous first, then as the catalogue
// lists them.
func Compare(a, b rbac.Risk) int {
	return cmp.Or(cmp.Compare(b.Level, a.Level), cmp.Compare(index(a.ID), index(b.ID)))
}

// Why says what the entry gives an attacker.
func Why(id string) string { return catalogue[index(id)].why }

func index(id string) int {
	return slices.IndexFunc(catalogue, func(e entry) bool { return e.id == id })
}
