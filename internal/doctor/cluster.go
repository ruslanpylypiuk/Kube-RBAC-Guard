package doctor

import (
	"context"
	"fmt"
	"slices"
	"strings"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

const rbacGroup = "rbac.authorization.k8s.io"

// listed are what the commands list, in every namespace.
var listed = []struct {
	group, resource string
	// without says what a report lacks without the resource, and which chart
	// grants it. It is empty for the RBAC, without which there is no report.
	without string
}{
	{rbacGroup, "roles", ""}, {rbacGroup, "clusterroles", ""}, {rbacGroup, "rolebindings", ""}, {rbacGroup, "clusterrolebindings", ""},
	{"apps", "deployments", unrun}, {"apps", "statefulsets", unrun}, {"apps", "daemonsets", unrun}, {"batch", "cronjobs", unrun},
	{"", "pods", podless}, {"apps", "replicasets", podless}, {"batch", "jobs", podless},
}

const (
	unrun   = "a report cannot tell which workloads did not run, so what a monthly CronJob needs can read Unused. The chart grants them."
	podless = "a report does not say whose pods started before the window, and the web UI knows no pods. The chart grants them with ui.enabled or publishSnapshot."
)

// Cluster checks that the API answers, that this identity may list what the
// commands list, and that the RBAC it reads can be dated. uid is the cluster's
// identity, empty when the RBAC cannot be read.
func Cluster(ctx context.Context, cs kubernetes.Interface) (checks []Check, uid string) {
	const api, permissions = "API", "permissions"
	who := "this identity"
	if r, err := cs.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{}); err == nil {
		who = r.Status.UserInfo.Username
	}
	var needed, optional, lacks []string
	for _, l := range listed {
		r, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: "list", Group: l.group, Resource: l.resource}},
		}, metav1.CreateOptions{})
		switch {
		case err != nil:
			return []Check{fail(api, "the Kubernetes API does not say what "+who+" may do: "+err.Error(), "Check --kubeconfig and --context, and that the API server is reachable from here.")}, ""
		case r.Status.Allowed:
		case l.without == "":
			needed = append(needed, l.resource)
		default:
			optional = append(optional, l.resource)
			if !slices.Contains(lacks, l.without) {
				lacks = append(lacks, l.without)
			}
		}
	}
	checks = []Check{pass(api, "it answers, and knows this identity as %s", who)}
	if len(needed) > 0 {
		return append(checks, fail(permissions, who+" may not list "+strings.Join(needed, ", ")+" in every namespace, so there is no RBAC to compare the log with",
			"Bind "+who+" to a ClusterRole that has it: kubectl create clusterrole kuberbacguard --verb=list --resource=roles,clusterroles,rolebindings,clusterrolebindings")), ""
	}
	if len(optional) > 0 {
		checks = append(checks, warn(permissions, who+" may list the RBAC, and not "+strings.Join(optional, ", "),
			"Without them "+strings.Join(lacks, " And ")))
	} else {
		checks = append(checks, pass(permissions, "%s may list the RBAC, and the workloads", who))
	}
	s, err := kube.LoadSnapshot(ctx, cs)
	if err != nil {
		return append(checks, fail(managedFields, "the RBAC cannot be read: "+err.Error(), "Run doctor again. If this stays, look for the reason in the API server's log.")), ""
	}
	return append(checks, Dated(s, "The API server did not send them, so something between here and it removes them. Read the RBAC from the API server itself.")), kube.Identity(s)
}

const managedFields = "managedFields"

// Dated checks that the RBAC objects say when they were last changed. otherwise
// is what to do when none does.
func Dated(s rbac.Snapshot, otherwise string) Check {
	total := 0
	var without []string
	add := func(m *metav1.ObjectMeta, kind string) {
		total++
		if len(m.ManagedFields) == 0 {
			without = append(without, rbac.ObjectRef{Kind: kind, Namespace: m.Namespace, Name: m.Name}.String())
		}
	}
	for i := range s.Roles {
		add(&s.Roles[i].ObjectMeta, rbac.KindRole)
	}
	for i := range s.ClusterRoles {
		add(&s.ClusterRoles[i].ObjectMeta, rbac.KindClusterRole)
	}
	for i := range s.RoleBindings {
		add(&s.RoleBindings[i].ObjectMeta, rbac.KindRoleBinding)
	}
	for i := range s.ClusterRoleBindings {
		add(&s.ClusterRoleBindings[i].ObjectMeta, rbac.KindClusterRoleBinding)
	}
	switch {
	case total == 0:
		return fail(managedFields, "there is no RBAC object at all", "Check that this is the right cluster, and that it authorizes with RBAC.")
	case len(without) == total:
		return fail(managedFields, fmt.Sprintf("none of the %d RBAC objects has them, so nothing tells how old a grant is, and nothing reads Unused", total), otherwise)
	case len(without) > 0:
		return warn(managedFields, fmt.Sprintf("%d of %d RBAC objects lack them, and what those grant reads Unobservable: %s", len(without), total, some(without)),
			"Nothing to do if you know these objects: a report proposes no removal in them.")
	}
	return pass(managedFields, "all %d RBAC objects have them, so a grant that is too new to judge is told apart", total)
}
