package rbac

import (
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
)

// With returns s with every object of set in place of the one of its kind,
// namespace and name, and without the deleted ones. If that changes a
// ClusterRole, the aggregated ones get the rules the aggregation controller
// would write, since the manifest of one carries none. s is left as it is.
func (s Snapshot) With(set Snapshot, deleted []ObjectRef) Snapshot {
	out := Snapshot{
		Roles:               with(s.Roles, set.Roles, deleted, roleObject),
		ClusterRoles:        with(s.ClusterRoles, set.ClusterRoles, deleted, clusterRoleObject),
		RoleBindings:        with(s.RoleBindings, set.RoleBindings, deleted, roleBindingObject),
		ClusterRoleBindings: with(s.ClusterRoleBindings, set.ClusterRoleBindings, deleted, clusterRoleBindingObject),
	}
	if len(set.ClusterRoles) > 0 || slices.ContainsFunc(deleted, func(r ObjectRef) bool { return r.Kind == KindClusterRole }) {
		aggregate(out.ClusterRoles)
	}
	return out
}

// object is what one object of a Snapshot grants.
type object struct {
	ref      ObjectRef
	rules    []rbacv1.PolicyRule
	subjects []Subject
	// role is the role a binding names. Its namespace is that of the binding.
	role ObjectRef
}

func roleObject(r rbacv1.Role) object {
	return object{ref: ObjectRef{Kind: KindRole, Namespace: r.Namespace, Name: r.Name}, rules: r.Rules}
}

func clusterRoleObject(r rbacv1.ClusterRole) object {
	return object{ref: ObjectRef{Kind: KindClusterRole, Name: r.Name}, rules: r.Rules}
}

func roleBindingObject(b rbacv1.RoleBinding) object {
	return bindingObject(ObjectRef{Kind: KindRoleBinding, Namespace: b.Namespace, Name: b.Name}, b.Subjects, b.RoleRef)
}

func clusterRoleBindingObject(b rbacv1.ClusterRoleBinding) object {
	return bindingObject(ObjectRef{Kind: KindClusterRoleBinding, Name: b.Name}, b.Subjects, b.RoleRef)
}

// bindingObject reads the subjects as the authorizer does, so that a manifest
// equals the object the API server stored from it with its defaults.
func bindingObject(ref ObjectRef, subjects []rbacv1.Subject, role rbacv1.RoleRef) object {
	o := object{ref: ref, role: ObjectRef{Kind: role.Kind, Name: role.Name}}
	for _, bs := range subjects {
		if s, ok := bindingSubject(bs, ref); ok {
			o.subjects = append(o.subjects, s)
		}
	}
	slices.SortFunc(o.subjects, CompareSubjects)
	o.subjects = slices.Compact(o.subjects)
	return o
}

func (s Snapshot) objects() map[ObjectRef]object {
	out := map[ObjectRef]object{}
	add := func(o object) { out[o.ref] = o }
	for _, r := range s.Roles {
		add(roleObject(r))
	}
	for _, r := range s.ClusterRoles {
		add(clusterRoleObject(r))
	}
	for _, b := range s.RoleBindings {
		add(roleBindingObject(b))
	}
	for _, b := range s.ClusterRoleBindings {
		add(clusterRoleBindingObject(b))
	}
	return out
}

// Refs names every object of s, in order.
func (s Snapshot) Refs() []ObjectRef {
	var out []ObjectRef
	for ref := range s.objects() {
		out = append(out, ref)
	}
	slices.SortFunc(out, CompareRefs)
	return out
}

func with[T any](now, set []T, deleted []ObjectRef, of func(T) object) []T {
	gone := map[ObjectRef]bool{}
	for _, r := range deleted {
		gone[r] = true
	}
	for _, o := range set {
		gone[of(o).ref] = true
	}
	kept := slices.DeleteFunc(slices.Clone(now), func(o T) bool { return gone[of(o).ref] })
	return append(kept, set...)
}

// aggregate writes the rules of every aggregated ClusterRole from its
// children, again while one of them changes, as a child may be aggregated too.
func aggregate(roles []rbacv1.ClusterRole) {
	names, byName := clusterRolesByName(roles)
	for range roles { // two that select each other could go on for ever
		changed := false
		for _, n := range names {
			parent := byName[n]
			if parent.AggregationRule == nil {
				continue
			}
			var rules []rbacv1.PolicyRule
			for _, c := range aggregated(parent, names, byName) {
				for _, r := range c.Rules {
					if !slices.ContainsFunc(rules, func(o rbacv1.PolicyRule) bool { return RulesEqual(o, r) }) {
						rules = append(rules, r)
					}
				}
			}
			if !slices.EqualFunc(rules, parent.Rules, RulesEqual) {
				parent.Rules, changed = rules, true
			}
		}
		if !changed {
			return
		}
	}
}

// ObjectChange is an object that differs between two Snapshots.
type ObjectChange struct {
	ObjectRef
	// Change is created, changed or deleted.
	Change string `json:"change"`
	// Rebound is set when the object is a binding whose roleRef differs. The
	// API server refuses such an update.
	Rebound bool `json:"rebound,omitempty"`
}

// Diff lists the objects that grant something else in after than in before.
// A label or an annotation alone is no difference.
func Diff(before, after Snapshot) []ObjectChange {
	was, is := before.objects(), after.objects()
	var out []ObjectChange
	for ref, o := range is {
		switch old, ok := was[ref]; {
		case !ok:
			out = append(out, ObjectChange{ObjectRef: ref, Change: "created"})
		case old.role != o.role || !slices.EqualFunc(old.rules, o.rules, RulesEqual) || !slices.Equal(old.subjects, o.subjects):
			out = append(out, ObjectChange{ObjectRef: ref, Change: "changed", Rebound: old.role != o.role})
		}
	}
	for ref := range was {
		if _, ok := is[ref]; !ok {
			out = append(out, ObjectChange{ObjectRef: ref, Change: "deleted"})
		}
	}
	slices.SortFunc(out, func(a, b ObjectChange) int { return CompareRefs(a.ObjectRef, b.ObjectRef) })
	return out
}
