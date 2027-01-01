package rbac

import (
	"cmp"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
)

const (
	KindRole               = "Role"
	KindClusterRole        = "ClusterRole"
	KindRoleBinding        = "RoleBinding"
	KindClusterRoleBinding = "ClusterRoleBinding"
)

// ExpandGrants turns every binding subject of every binding into one Grant per
// rule of the bound role. A subject listed twice in one binding, in any
// spelling the authorizer reads as the same, gets its grants once. Rules of
// aggregated ClusterRoles carry the child rules they were copied from.
// Bindings to missing roles grant nothing.
func ExpandGrants(s Snapshot) []Grant {
	roles := make(map[[2]string]*rbacv1.Role, len(s.Roles))
	for i := range s.Roles {
		r := &s.Roles[i]
		roles[[2]string{r.Namespace, r.Name}] = r
	}
	clusterRoles := make(map[string]*rbacv1.ClusterRole, len(s.ClusterRoles))
	for i := range s.ClusterRoles {
		clusterRoles[s.ClusterRoles[i].Name] = &s.ClusterRoles[i]
	}
	traced := TraceAggregation(s.ClusterRoles)

	var grants []Grant
	add := func(binding ObjectRef, subjects []rbacv1.Subject, roleRef rbacv1.RoleRef) {
		var role ObjectRef
		var rules []rbacv1.PolicyRule
		switch roleRef.Kind {
		case KindRole:
			if binding.Kind != KindRoleBinding {
				return
			}
			r, ok := roles[[2]string{binding.Namespace, roleRef.Name}]
			if !ok {
				return
			}
			role, rules = ObjectRef{Kind: KindRole, Namespace: r.Namespace, Name: r.Name}, r.Rules
		case KindClusterRole:
			r, ok := clusterRoles[roleRef.Name]
			if !ok {
				return
			}
			role, rules = ObjectRef{Kind: KindClusterRole, Name: r.Name}, r.Rules
		default:
			return
		}
		seen := map[Subject]bool{}
		for _, bs := range subjects {
			subject, ok := bindingSubject(bs, binding)
			if !ok || seen[subject] {
				continue
			}
			seen[subject] = true
			for i, rule := range rules {
				ref := RuleRef{Role: role, RuleIndex: i}
				grants = append(grants, Grant{
					Subject:        subject,
					Binding:        binding,
					Role:           role,
					RuleIndex:      i,
					Rule:           rule,
					AggregatedFrom: traced[ref],
				})
			}
		}
	}
	for _, b := range s.RoleBindings {
		add(ObjectRef{Kind: KindRoleBinding, Namespace: b.Namespace, Name: b.Name}, b.Subjects, b.RoleRef)
	}
	for _, b := range s.ClusterRoleBindings {
		add(ObjectRef{Kind: KindClusterRoleBinding, Name: b.Name}, b.Subjects, b.RoleRef)
	}
	slices.SortFunc(grants, CompareGrants)
	return grants
}

// DanglingBinding is a binding whose role does not exist. It grants nothing
// now; whoever creates the role grants its rules to Subjects at once.
type DanglingBinding struct {
	Binding  ObjectRef `json:"binding"`
	Role     ObjectRef `json:"role"`
	Subjects []Subject `json:"subjects"`
}

// DanglingBindings returns the bindings whose role is missing, by binding.
func DanglingBindings(s Snapshot) []DanglingBinding {
	roles := map[[2]string]bool{}
	for _, r := range s.Roles {
		roles[[2]string{r.Namespace, r.Name}] = true
	}
	clusterRoles := map[string]bool{}
	for _, r := range s.ClusterRoles {
		clusterRoles[r.Name] = true
	}
	var out []DanglingBinding
	add := func(binding ObjectRef, subjects []rbacv1.Subject, roleRef rbacv1.RoleRef) {
		var role ObjectRef
		switch {
		case roleRef.Kind == KindRole && binding.Kind == KindRoleBinding && !roles[[2]string{binding.Namespace, roleRef.Name}]:
			role = ObjectRef{Kind: KindRole, Namespace: binding.Namespace, Name: roleRef.Name}
		case roleRef.Kind == KindClusterRole && !clusterRoles[roleRef.Name]:
			role = ObjectRef{Kind: KindClusterRole, Name: roleRef.Name}
		default:
			return
		}
		d := DanglingBinding{Binding: binding, Role: role, Subjects: []Subject{}}
		for _, bs := range subjects {
			if subject, ok := bindingSubject(bs, binding); ok && !slices.Contains(d.Subjects, subject) {
				d.Subjects = append(d.Subjects, subject)
			}
		}
		slices.SortFunc(d.Subjects, CompareSubjects)
		out = append(out, d)
	}
	for _, b := range s.RoleBindings {
		add(ObjectRef{Kind: KindRoleBinding, Namespace: b.Namespace, Name: b.Name}, b.Subjects, b.RoleRef)
	}
	for _, b := range s.ClusterRoleBindings {
		add(ObjectRef{Kind: KindClusterRoleBinding, Name: b.Name}, b.Subjects, b.RoleRef)
	}
	slices.SortFunc(out, func(a, b DanglingBinding) int { return CompareRefs(a.Binding, b.Binding) })
	return out
}

// bindingSubject mirrors the authorizer's appliesToUser: a ServiceAccount
// without a namespace defaults to the RoleBinding's namespace, and never
// matches in a ClusterRoleBinding.
func bindingSubject(s rbacv1.Subject, binding ObjectRef) (Subject, bool) {
	switch s.Kind {
	case rbacv1.UserKind:
		return Subject{Kind: KindUser, Name: s.Name}, true
	case rbacv1.GroupKind:
		return Subject{Kind: KindGroup, Name: s.Name}, true
	case rbacv1.ServiceAccountKind:
		ns := s.Namespace
		if ns == "" {
			ns = binding.Namespace
		}
		if ns == "" {
			return Subject{}, false
		}
		return Subject{Kind: KindServiceAccount, Name: s.Name, Namespace: ns}, true
	}
	return Subject{}, false
}

// Covers reports whether binding subject s applies to a requester that was
// observed with the given groups.
func (s Subject) Covers(requester Subject, groups []string) bool {
	switch s.Kind {
	case KindGroup:
		return slices.Contains(groups, s.Name)
	case KindUser:
		return requester.Username() == s.Name
	case KindServiceAccount:
		return requester.Kind == KindServiceAccount && requester.Namespace == s.Namespace && requester.Name == s.Name
	}
	return false
}

// BoundAs lists the binding subjects that Covers a requester observed with the
// given groups.
func (s Subject) BoundAs(groups []string) []Subject {
	out := []Subject{{Kind: KindUser, Name: s.Username()}}
	if s.Kind == KindServiceAccount {
		out = append(out, s)
	}
	for _, g := range groups {
		out = append(out, Subject{Kind: KindGroup, Name: g})
	}
	return out
}

// InScope reports whether the binding's scope admits the access: a
// RoleBinding only applies to resource requests in its own namespace.
func (g Grant) InScope(k AccessKey) bool {
	if g.Binding.Kind != KindRoleBinding {
		return true
	}
	return k.NonResourceURL == "" && k.Namespace == g.Binding.Namespace
}

// Allows reports whether this grant authorizes the access for a requester
// observed with the given groups.
func (g Grant) Allows(k AccessKey, groups []string) bool {
	return g.Subject.Covers(k.Subject, groups) && g.InScope(k) && RuleAllows(k.Request(), &g.Rule)
}

func CompareSubjects(a, b Subject) int {
	return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}

func CompareRefs(a, b ObjectRef) int {
	return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}

func CompareRuleRefs(a, b RuleRef) int {
	return cmp.Or(CompareRefs(a.Role, b.Role), cmp.Compare(a.RuleIndex, b.RuleIndex))
}

func CompareGrants(a, b Grant) int {
	return cmp.Or(
		CompareSubjects(a.Subject, b.Subject),
		CompareRefs(a.Binding, b.Binding),
		CompareRefs(a.Role, b.Role),
		cmp.Compare(a.RuleIndex, b.RuleIndex),
	)
}

// NamePatterns returns the (apiGroup, resource) patterns of every rule that
// lists resourceNames. The collector keeps object names only for these.
func NamePatterns(s Snapshot) []NamedResource {
	seen := map[[2]string]bool{}
	collect := func(rules []rbacv1.PolicyRule) {
		for _, r := range rules {
			if len(r.ResourceNames) == 0 {
				continue
			}
			for _, g := range r.APIGroups {
				for _, res := range r.Resources {
					seen[[2]string{g, res}] = true
				}
			}
		}
	}
	for _, r := range s.Roles {
		collect(r.Rules)
	}
	for _, r := range s.ClusterRoles {
		collect(r.Rules)
	}
	out := make([]NamedResource, 0, len(seen))
	for k := range seen {
		out = append(out, NamedResource{APIGroup: k[0], Resource: k[1]})
	}
	slices.SortFunc(out, func(a, b NamedResource) int {
		return cmp.Or(cmp.Compare(a.APIGroup, b.APIGroup), cmp.Compare(a.Resource, b.Resource))
	})
	return out
}

// KeepName reports whether some pattern covers the request, using the same
// wildcard rules as RBAC.
func KeepName(patterns []NamedResource, apiGroup, resource, subresource string) bool {
	combined := resource
	if subresource != "" {
		combined = resource + "/" + subresource
	}
	for _, p := range patterns {
		rule := rbacv1.PolicyRule{APIGroups: []string{p.APIGroup}, Resources: []string{p.Resource}}
		if APIGroupMatches(&rule, apiGroup) && ResourceMatches(&rule, combined, subresource) {
			return true
		}
	}
	return false
}
