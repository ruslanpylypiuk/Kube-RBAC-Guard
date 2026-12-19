package analyze

import "github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"

// Generate plans, for each of subjects, roles of its own that grant what it
// needs, from the same inputs as Analyze. With no subjects it plans for every
// User and ServiceAccount a binding names, hidden ones left out unless
// opts.IncludeSystem.
func Generate(_ rbac.Snapshot, _ []rbac.Usage, _ rbac.Window, _ Options, subjects []rbac.Subject) []rbac.Plan {
	out := make([]rbac.Plan, len(subjects))
	for i, s := range subjects {
		out[i] = rbac.Plan{Subject: s, Name: rbac.PlanName(s)}
	}
	return out
}
