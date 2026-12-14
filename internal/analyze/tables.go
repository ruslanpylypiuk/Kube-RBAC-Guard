package analyze

import (
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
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
	{"impersonate:", []groupResource{{"", "users"}, {"", "groups"}, {"", "serviceaccounts"}, {"", "nodes"}, {"authentication.k8s.io", "uids"}, {"authentication.k8s.io", "userextras"}}, "constrained impersonation check, never logged as a request verb"},
}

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

func verbMatchesRow(verb, row string) bool {
	if strings.HasSuffix(row, ":") {
		return strings.HasPrefix(verb, row)
	}
	return verb == row
}

// tupleReasons explains why one (verb, apiGroup, resource) tuple of a rule
// can be exercised without leaving an event credited to the subject.
func tupleReasons(verb, apiGroup, resource string) []string {
	var out []string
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
	for _, row := range unobservableVerbs {
		switch {
		case verbMatchesRow(verb, row.Verb):
			out = append(out, "verb "+verb+" is "+row.Why)
		case verb == rbacv1.VerbAll:
			for _, gr := range row.Scope {
				if reaches(gr) {
					out = append(out, "verb * includes "+strings.TrimSuffix(row.Verb, ":")+", "+row.Why)
					break
				}
			}
		}
	}
	if rbac.APIGroupMatches(&pattern, "") {
		for _, row := range unobservableResources {
			if resourceCovers(&pattern, row.Resource) {
				r := row.Resource
				if resource != r {
					r = resource + " includes " + row.Resource
				}
				out = append(out, "resource "+r+" is "+row.Why)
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
	{Kind: rbac.KindGroup, Name: "system:masters"},
	{Kind: rbac.KindGroup, Name: "system:nodes"},
	{Kind: rbac.KindServiceAccount, Name: "*", Namespace: "kube-system"},
	{MemberOf: "system:masters"},
}

func excluded(s rbac.Subject, observedGroups []string) bool {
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

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
