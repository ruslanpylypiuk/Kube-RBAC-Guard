package rbac

import (
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// TraceAggregation maps each rule of an aggregated ClusterRole to the
// non-aggregated child rules it equals. The aggregation controller rewrites
// the parent from its children, so an edit must be made in every child listed;
// children that are themselves aggregated are followed to their own children.
// A parent rule with no matching child maps to nothing.
func TraceAggregation(clusterRoles []rbacv1.ClusterRole) map[RuleRef][]RuleRef {
	names, byName := clusterRolesByName(clusterRoles)

	var leaves func(parent *rbacv1.ClusterRole, rule *rbacv1.PolicyRule, visited map[string]bool) []RuleRef
	leaves = func(parent *rbacv1.ClusterRole, rule *rbacv1.PolicyRule, visited map[string]bool) []RuleRef {
		var out []RuleRef
		for _, c := range aggregated(parent, names, byName) {
			if visited[c.Name] {
				continue
			}
			for j := range c.Rules {
				if !RulesEqual(*rule, c.Rules[j]) {
					continue
				}
				if c.AggregationRule != nil {
					visited[c.Name] = true
					out = append(out, leaves(c, rule, visited)...)
					delete(visited, c.Name)
					break
				}
				out = append(out, RuleRef{Role: ObjectRef{Kind: KindClusterRole, Name: c.Name}, RuleIndex: j})
			}
		}
		slices.SortFunc(out, CompareRuleRefs)
		return slices.Compact(out)
	}

	traced := map[RuleRef][]RuleRef{}
	for _, n := range names {
		parent := byName[n]
		if parent.AggregationRule == nil {
			continue
		}
		for i := range parent.Rules {
			ref := RuleRef{Role: ObjectRef{Kind: KindClusterRole, Name: parent.Name}, RuleIndex: i}
			traced[ref] = leaves(parent, &parent.Rules[i], map[string]bool{parent.Name: true})
		}
	}
	return traced
}

func clusterRolesByName(clusterRoles []rbacv1.ClusterRole) (names []string, byName map[string]*rbacv1.ClusterRole) {
	byName = make(map[string]*rbacv1.ClusterRole, len(clusterRoles))
	for i := range clusterRoles {
		byName[clusterRoles[i].Name] = &clusterRoles[i]
		names = append(names, clusterRoles[i].Name)
	}
	slices.Sort(names)
	return names, byName
}

// aggregated returns the ClusterRoles that parent selects, in the order the
// aggregation controller copies them: by selector, then by name.
func aggregated(parent *rbacv1.ClusterRole, names []string, byName map[string]*rbacv1.ClusterRole) []*rbacv1.ClusterRole {
	var out []*rbacv1.ClusterRole
	for _, ls := range parent.AggregationRule.ClusterRoleSelectors {
		sel, err := metav1.LabelSelectorAsSelector(&ls)
		if err != nil {
			continue
		}
		for _, n := range names {
			if c := byName[n]; n != parent.Name && sel.Matches(labels.Set(c.Labels)) && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// RulesEqual compares two rules field by field, treating nil and empty lists alike.
func RulesEqual(a, b rbacv1.PolicyRule) bool {
	return slices.Equal(a.Verbs, b.Verbs) &&
		slices.Equal(a.APIGroups, b.APIGroups) &&
		slices.Equal(a.Resources, b.Resources) &&
		slices.Equal(a.ResourceNames, b.ResourceNames) &&
		slices.Equal(a.NonResourceURLs, b.NonResourceURLs)
}
