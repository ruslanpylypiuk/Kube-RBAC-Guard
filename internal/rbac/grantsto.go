package rbac

import rbacv1 "k8s.io/api/rbac/v1"

// GrantsTo is ExpandGrants of the subjects that want accepts alone, in the same
// order. It looks at no rule of a binding that names none of them, so a few
// subjects of a large cluster cost little.
func GrantsTo(s Snapshot, want func(Subject) bool) []Grant {
	wanted := func(all []rbacv1.Subject, binding ObjectRef) []rbacv1.Subject {
		var out []rbacv1.Subject
		for _, bs := range all {
			if subject, ok := bindingSubject(bs, binding); ok && want(subject) {
				out = append(out, bs)
			}
		}
		return out
	}
	bindings, clusterBindings := s.RoleBindings, s.ClusterRoleBindings
	s.RoleBindings, s.ClusterRoleBindings = nil, nil
	for _, b := range bindings {
		if b.Subjects = wanted(b.Subjects, ObjectRef{Kind: KindRoleBinding, Namespace: b.Namespace, Name: b.Name}); len(b.Subjects) > 0 {
			s.RoleBindings = append(s.RoleBindings, b)
		}
	}
	for _, b := range clusterBindings {
		if b.Subjects = wanted(b.Subjects, ObjectRef{Kind: KindClusterRoleBinding, Name: b.Name}); len(b.Subjects) > 0 {
			s.ClusterRoleBindings = append(s.ClusterRoleBindings, b)
		}
	}
	return ExpandGrants(s)
}
