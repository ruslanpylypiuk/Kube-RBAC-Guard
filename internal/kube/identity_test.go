package kube

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

func TestIdentityIsTheUIDOfClusterAdmin(t *testing.T) {
	role := func(name, uid string) rbacv1.ClusterRole {
		return rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name, UID: k8stypes.UID(uid)}}
	}
	with := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{role("admin", "9c41"), role("cluster-admin", "3f2a"), role("view", "77")}}
	if got := Identity(with); got != "3f2a" {
		t.Errorf("identity = %q, want the UID of cluster-admin, 3f2a", got)
	}
	without := rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{role("admin", "9c41")}}
	if got := Identity(without); got != "" {
		t.Errorf("identity without cluster-admin = %q, want none", got)
	}
}
