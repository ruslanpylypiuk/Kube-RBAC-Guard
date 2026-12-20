package kube

import "github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"

// Identity returns the cluster's identity in s: the UID of ClusterRole
// cluster-admin, which every cluster has and which a cluster rebuilt under
// its old name does not keep. It is empty when s has no such role. The
// collector lists ClusterRoles already, so it costs no permission and no
// request.
func Identity(s rbac.Snapshot) string {
	for _, r := range s.ClusterRoles {
		if r.Name == "cluster-admin" {
			return string(r.UID)
		}
	}
	return ""
}
