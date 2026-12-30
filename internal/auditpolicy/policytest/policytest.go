// Package policytest makes random audit policies and requests for tests. Both
// draw from the same few words, so that most rules match some request.
package policytest

import (
	"math/rand/v2"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
)

// Words are what a policy and the requests it is asked about are made of.
type Words struct {
	Users, Groups, Verbs, Methods, Namespaces, APIGroups, Resources, Subresources, Names, Paths []string
}

// Default has every form a selector can take, and look-alikes of the
// wildcards that match nothing.
var Default = Words{
	Users:        []string{"alice", "system:serviceaccount:a:web", "system:serviceaccount:b:web", "system:node:n1", "system:anonymous", "*"},
	Groups:       []string{"devs", "system:authenticated", "system:unauthenticated", "system:serviceaccounts", "system:serviceaccounts:a", "system:nodes", "*"},
	Verbs:        []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"},
	Methods:      []string{"get", "post", "put", "head"},
	Namespaces:   []string{"", "a", "b", "kube-system"},
	APIGroups:    []string{"", "apps", "metrics.k8s.io"},
	Resources:    []string{"pods", "secrets", "deployments", "namespaces"},
	Subresources: []string{"", "", "status", "log", "exec"},
	Names:        []string{"", "x", "y"},
	Paths:        []string{"/", "/healthz", "/healthz/etcd", "/metrics", "/version"},
}

// Policy returns a policy of one to seven rules.
func (w Words) Policy(r *rand.Rand) *auditv1.Policy {
	p := &auditv1.Policy{TypeMeta: metav1.TypeMeta{APIVersion: "audit.k8s.io/v1", Kind: "Policy"}, OmitStages: stages(r), OmitManagedFields: r.IntN(2) == 0}
	for range 1 + r.IntN(7) {
		p.Rules = append(p.Rules, w.rule(r))
	}
	return p
}

func (w Words) rule(r *rand.Rand) auditv1.PolicyRule {
	rule := auditv1.PolicyRule{Level: auditv1.LevelNone, OmitStages: stages(r)}
	if r.IntN(2) == 0 {
		rule.Level = pick(r, []auditv1.Level{auditv1.LevelMetadata, auditv1.LevelRequest, auditv1.LevelRequestResponse})
	}
	if r.IntN(4) == 0 {
		rule.OmitManagedFields = new(bool)
	}
	if r.IntN(3) == 0 {
		rule.Users = some(r, w.Users)
	}
	if r.IntN(3) == 0 {
		rule.UserGroups = some(r, w.Groups)
	}
	if r.IntN(2) == 0 {
		rule.Verbs = some(r, append(w.Methods, w.Verbs...))
	}
	if r.IntN(4) == 0 {
		for _, path := range some(r, w.Paths) {
			rule.NonResourceURLs = append(rule.NonResourceURLs, pick(r, []string{path, path + "*", path[:1+r.IntN(len(path))] + "*", "*"}))
		}
		return rule
	}
	if r.IntN(3) == 0 {
		rule.Namespaces = some(r, w.Namespaces)
	}
	for range r.IntN(3) {
		gr := auditv1.GroupResources{Group: pick(r, append(w.APIGroups, "*"))}
		for range r.IntN(3) {
			res, sub := pick(r, w.Resources), pick(r, w.Subresources)
			gr.Resources = append(gr.Resources, pick(r, []string{res, res + "/" + sub, res + "/*", "*/" + sub, "*", "*/*"}))
		}
		if len(gr.Resources) > 0 && r.IntN(3) == 0 {
			gr.ResourceNames = some(r, w.Names)
		}
		rule.Resources = append(rule.Resources, gr)
	}
	return rule
}

// Request returns a request of a random user with random groups.
func (w Words) Request(r *rand.Rand) auditpolicy.Request {
	q := auditpolicy.Request{User: pick(r, w.Users), Groups: some(r, w.Groups)}
	if r.IntN(4) == 0 {
		q.Verb, q.Path = pick(r, w.Methods), pick(r, w.Paths)
		return q
	}
	q.Verb, q.Namespace, q.APIGroup = pick(r, w.Verbs), pick(r, w.Namespaces), pick(r, w.APIGroups)
	q.Resource, q.Subresource, q.Name = pick(r, w.Resources), pick(r, w.Subresources), pick(r, w.Names)
	return q
}

func stages(r *rand.Rand) []auditv1.Stage {
	var out []auditv1.Stage
	for _, s := range []auditv1.Stage{auditv1.StageRequestReceived, auditv1.StageResponseStarted, auditv1.StageResponseComplete, auditv1.StagePanic} {
		if r.IntN(6) == 0 {
			out = append(out, s)
		}
	}
	return out
}

func pick[T any](r *rand.Rand, from []T) T { return from[r.IntN(len(from))] }

func some(r *rand.Rand, from []string) []string {
	out := []string{pick(r, from)}
	for r.IntN(2) == 0 {
		out = append(out, pick(r, from))
	}
	return out
}
