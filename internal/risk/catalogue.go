package risk

import "github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"

type entry struct {
	id string
	// why is one sentence on what the entry gives an attacker.
	why string
	// keepNamed keeps the level under resourceNames, where the name itself
	// is the danger: bind on cluster-admin, or the configmap aws-auth, and
	// for full-control, which includes both.
	// Otherwise a named rule is one level lower.
	keepNamed bool
	rows      []row
}

// row holds requests that share their levels: granted cluster-wide, by a
// RoleBinding in kube-system, and by one in any other namespace.
type row struct {
	verbs                          []string
	apiGroup                       string
	resources                      []string
	cluster, kubeSystem, namespace rbac.RiskLevel
}

// scope is where a binding grants, as far as the levels of a row tell it.
type scope int

const (
	inCluster scope = iota
	inKubeSystem
	inNamespace
)

func scopeOf(binding rbac.ObjectRef) scope {
	switch {
	case binding.Kind == rbac.KindClusterRoleBinding:
		return inCluster
	case binding.Namespace == "kube-system":
		return inKubeSystem
	}
	return inNamespace
}

func (r row) at(s scope) rbac.RiskLevel {
	switch s {
	case inCluster:
		return r.cluster
	case inKubeSystem:
		return r.kubeSystem
	}
	return r.namespace
}

const (
	fullControl = "full-control"

	crit = rbac.Critical
	high = rbac.High
	med  = rbac.Medium
	none = rbac.RiskLevel(0)

	admissionGroup = "admissionregistration.k8s.io"
	authnGroup     = "authentication.k8s.io"
	certsGroup     = "certificates.k8s.io"
	rbacGroup      = "rbac.authorization.k8s.io"
)

var (
	write  = []string{"create", "update", "patch"}
	change = []string{"update", "patch"}
	// proxied are the verbs an HTTP method maps to on a proxy subresource.
	proxied = []string{"get", "create", "update", "patch", "delete"}
)

// catalogue is the table in docs/plan.md, in its order, which breaks ties
// between risks of one level; full-control stays first.
// Writing bindings is left out, because the API server lets a subject bind
// only what it holds itself, and so is creating Secrets, which gives nothing
// without a read.
var catalogue = []entry{
	{id: fullControl, keepNamed: true, why: "Does anything to everything in reach.", rows: []row{
		{[]string{"*"}, "*", []string{"*"}, crit, crit, high},
	}},
	{id: "read-secrets", why: "Reads every credential stored in a Secret in reach.", rows: []row{
		{[]string{"get", "list", "watch"}, "", []string{"secrets"}, crit, crit, high},
		// An empty patch returns the Secret to whoever knows its name.
		{[]string{"patch"}, "", []string{"secrets"}, high, high, med},
	}},
	{id: "mint-tokens", why: "Issues a token for any ServiceAccount in reach and acts as it.", rows: []row{
		{[]string{"create"}, "", []string{"serviceaccounts/token"}, crit, crit, high},
	}},
	{id: "impersonate", keepNamed: true, why: "Acts as another identity, and as system:masters where it may impersonate groups.", rows: []row{
		{[]string{"impersonate"}, "", []string{"users", "groups"}, crit, none, none},
		{[]string{"impersonate"}, "", []string{"serviceaccounts"}, crit, crit, high},
		{[]string{"impersonate"}, authnGroup, []string{"uids", "userextras/*"}, med, none, none},
		// Constrained impersonation, limited by impersonate-on:*, is checked
		// in authentication.k8s.io and is one level lower.
		{[]string{"impersonate:user-info"}, authnGroup, []string{"users", "groups"}, high, none, none},
		{[]string{"impersonate:serviceaccount"}, authnGroup, []string{"serviceaccounts"}, high, high, med},
		{[]string{"impersonate:arbitrary-node"}, authnGroup, []string{"nodes"}, high, none, none},
	}},
	{id: "escalate-roles", keepNamed: true, why: "Writes a role that grants more than its author holds.", rows: []row{
		{[]string{"escalate"}, rbacGroup, []string{"clusterroles"}, crit, none, none},
		{[]string{"escalate"}, rbacGroup, []string{"roles"}, crit, crit, high},
	}},
	// In one namespace, bind on clusterroles still binds cluster-admin there.
	{id: "bind-roles", keepNamed: true, why: "Binds a role it does not hold, cluster-admin included.", rows: []row{
		{[]string{"bind"}, rbacGroup, []string{"clusterroles", "roles"}, crit, crit, high},
	}},
	{id: "kubelet-api", why: "Runs commands in any pod through the kubelet, past admission and the audit log.", rows: []row{
		{proxied, "", []string{"nodes/proxy"}, crit, none, none},
	}},
	// From Kubernetes 1.35 get alone is not enough by default.
	{id: "exec-pods", why: "Runs commands in running pods and takes over what they hold.", rows: []row{
		{[]string{"create", "get"}, "", []string{"pods/exec", "pods/attach"}, crit, crit, high},
		{change, "", []string{"pods/ephemeralcontainers"}, crit, crit, high},
	}},
	{id: "create-workloads", why: "Runs code as any ServiceAccount of the namespace and mounts its Secrets.", rows: []row{
		{[]string{"create"}, "", []string{"pods"}, crit, crit, high},
		{write, "", []string{"replicationcontrollers"}, crit, crit, high},
		{write, "apps", []string{"deployments", "daemonsets", "statefulsets", "replicasets"}, crit, crit, high},
		{write, "batch", []string{"jobs", "cronjobs"}, crit, crit, high},
	}},
	{id: "patch-pods", why: "Swaps the image of a running pod and runs code as its ServiceAccount.", rows: []row{
		{change, "", []string{"pods"}, high, high, med},
	}},
	{id: "admission", why: "Sees or changes every object as it is written, Secrets included.", rows: []row{
		{write, admissionGroup, []string{"mutatingwebhookconfigurations", "mutatingadmissionpolicies", "mutatingadmissionpolicybindings"}, crit, none, none},
		{write, admissionGroup, []string{"validatingwebhookconfigurations"}, high, none, none},
	}},
	{id: "aggregated-apis", why: "Receives the requests of a whole API group, credentials included.", rows: []row{
		{write, "apiregistration.k8s.io", []string{"apiservices"}, high, none, none},
	}},
	{id: "sign-certificates", keepNamed: true, why: "Together with its counterpart, issues a client certificate for another user.", rows: []row{
		{change, certsGroup, []string{"certificatesigningrequests/approval", "certificatesigningrequests/status"}, high, none, none},
		{[]string{"approve", "sign"}, certsGroup, []string{"signers"}, high, none, none},
	}},
	{id: "persistent-volumes", why: "Mounts a node's files through a hostPath volume.", rows: []row{
		{[]string{"create"}, "", []string{"persistentvolumes"}, high, none, none},
	}},
	{id: "steer-pods", why: "Draws pods to a chosen node by changing labels and taints.", rows: []row{
		{change, "", []string{"nodes"}, med, none, none},
	}},
	{id: "pod-security-labels", why: "Turns Pod Security off for a namespace.", rows: []row{
		{change, "", []string{"namespaces"}, med, med, med},
	}},
	{id: "reach-pods", why: "Reaches unauthenticated endpoints of pods past network policy.", rows: []row{
		{[]string{"create", "get"}, "", []string{"pods/portforward"}, med, med, med},
		{proxied, "", []string{"pods/proxy", "services/proxy"}, med, med, med},
	}},
	{id: "cluster-config", keepNamed: true, why: "Rewrites cluster settings in kube-system, such as aws-auth, which maps cloud identities to cluster groups.", rows: []row{
		{change, "", []string{"configmaps"}, high, high, none},
	}},
}
