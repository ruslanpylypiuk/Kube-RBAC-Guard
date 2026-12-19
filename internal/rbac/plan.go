package rbac

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Plan is the end state for one identity: roles and bindings of its own that
// grant what it needs and nothing it does not hold now, and the bindings it
// leaves for them.
type Plan struct {
	Subject Subject `json:"subject"`
	// Skipped says why there is no plan. Everything below is then empty.
	Skipped string `json:"skipped,omitempty"`
	// Name names every object the plan creates.
	Name string `json:"name,omitempty"`
	// Roles are created, each with a binding of the same name for Subject:
	// the ClusterRole, with no namespace, first, then a Role per namespace.
	Roles []PlannedRole `json:"roles"`
	// Leave are the bindings the identity is taken out of once the new ones
	// are in place.
	Leave []Leave `json:"leave"`
	// Keep are the bindings that still grant the identity something after
	// the plan, each with why it stays.
	Keep []Kept `json:"keep"`
	// Dropped and Narrowed are the permissions of the bindings it leaves that
	// nothing grants it in full afterwards: never used, or kept only in part.
	Dropped  []Change `json:"dropped"`
	Narrowed []Change `json:"narrowed"`
	Notes    []string `json:"notes,omitempty"`
}

// PlannedRole is a role the plan creates, in Namespace, or the ClusterRole
// when Namespace is empty.
type PlannedRole struct {
	Namespace string        `json:"namespace,omitempty"`
	Rules     []PlannedRule `json:"rules"`
}

// PlannedRule is one rule of a created role and why it is there: Used for
// requests seen, Unobservable for what the log cannot show, Excepted for
// what an exception keeps.
type PlannedRule struct {
	Rule    rbacv1.PolicyRule `json:"rule"`
	Verdict Verdict           `json:"verdict"`
	// Reason is what the log cannot show, or the exceptions that keep it.
	Reason string `json:"reason,omitempty"`
}

// Leave is a binding the identity is taken out of.
type Leave struct {
	Binding ObjectRef `json:"binding"`
	Role    ObjectRef `json:"role"`
	// Entries are the binding's subjects that name the identity, as the
	// binding spells them, at their index.
	Entries []Entry `json:"entries"`
	// Delete is set when the binding names no one else, so it binds no one
	// once Entries are out.
	Delete bool `json:"delete"`
}

// Entry is one subject of a binding, at its index.
type Entry struct {
	Index   int            `json:"index"`
	Subject rbacv1.Subject `json:"subject"`
}

// Kept is a binding that still grants the identity something after the
// plan. Subject is how it reaches the identity: by name or through a group.
type Kept struct {
	Binding ObjectRef `json:"binding"`
	Role    ObjectRef `json:"role"`
	Subject Subject   `json:"subject"`
	Why     string    `json:"why"`
}

// Change is one permission of a binding the identity leaves.
type Change struct {
	GrantRef
	Permission Permission `json:"permission"`
}

// PlanLabel marks the objects a plan creates with the plan's name, so that
// they can be applied, listed and taken back as one.
const PlanLabel = "kuberbacguard.io/plan"

// Objects are the roles and bindings the plan creates.
func (p Plan) Objects() Snapshot {
	var s Snapshot
	if p.Skipped != "" {
		return s
	}
	subject := p.Subject.BindingSubject()
	for _, r := range p.Roles {
		rules := make([]rbacv1.PolicyRule, len(r.Rules))
		for i, pr := range r.Rules {
			rules[i] = pr.Rule
		}
		meta := metav1.ObjectMeta{Name: p.Name, Namespace: r.Namespace, Labels: map[string]string{PlanLabel: p.Name}}
		if r.Namespace == "" {
			s.ClusterRoles = append(s.ClusterRoles, rbacv1.ClusterRole{TypeMeta: typeMeta(KindClusterRole), ObjectMeta: meta, Rules: rules})
			s.ClusterRoleBindings = append(s.ClusterRoleBindings, rbacv1.ClusterRoleBinding{TypeMeta: typeMeta(KindClusterRoleBinding),
				ObjectMeta: meta, Subjects: []rbacv1.Subject{subject}, RoleRef: roleRef(KindClusterRole, p.Name)})
			continue
		}
		s.Roles = append(s.Roles, rbacv1.Role{TypeMeta: typeMeta(KindRole), ObjectMeta: meta, Rules: rules})
		s.RoleBindings = append(s.RoleBindings, rbacv1.RoleBinding{TypeMeta: typeMeta(KindRoleBinding),
			ObjectMeta: meta, Subjects: []rbacv1.Subject{subject}, RoleRef: roleRef(KindRole, p.Name)})
	}
	return s
}

func typeMeta(kind string) metav1.TypeMeta {
	return metav1.TypeMeta{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: kind}
}

func roleRef(kind, name string) rbacv1.RoleRef {
	return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: name}
}

// Entries returns the subjects of a binding that name id itself, not a group
// of it, at their index, and whether any other subject is listed.
func Entries(subjects []rbacv1.Subject, binding ObjectRef, id Subject) (entries []Entry, others bool) {
	for i, bs := range subjects {
		s, ok := bindingSubject(bs, binding)
		if ok && s.Kind != KindGroup && s.Covers(id, nil) {
			entries = append(entries, Entry{Index: i, Subject: bs})
		} else {
			others = true
		}
	}
	return entries, others
}

// BindingSubject is the subject entry a binding uses for s.
func (s Subject) BindingSubject() rbacv1.Subject {
	if s.Kind == KindServiceAccount {
		return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: s.Name, Namespace: s.Namespace}
	}
	return rbacv1.Subject{Kind: string(s.Kind), APIGroup: rbacv1.GroupName, Name: s.Name}
}

// ParseSubject reads an identity as Subject.String writes it:
// ServiceAccount:<namespace>/<name> or User:<name>.
func ParseSubject(s string) (Subject, error) {
	kind, rest, _ := strings.Cut(s, ":")
	switch SubjectKind(kind) {
	case KindServiceAccount:
		ns, name, ok := strings.Cut(rest, "/")
		if !ok || ns == "" || name == "" {
			return Subject{}, fmt.Errorf("%q: a ServiceAccount is ServiceAccount:<namespace>/<name>", s)
		}
		return Subject{Kind: KindServiceAccount, Namespace: ns, Name: name}, nil
	case KindUser:
		if rest == "" {
			return Subject{}, fmt.Errorf("%q: a User is User:<name>", s)
		}
		return Subject{Kind: KindUser, Name: rest}, nil
	case KindGroup:
		return Subject{}, errors.New("a Group makes no requests of its own; generate for its members")
	}
	return Subject{}, fmt.Errorf("%q is not ServiceAccount:<namespace>/<name> or User:<name>", s)
}

const maxPlanName = 63

// PlanName names the objects a plan creates for s: kbg-sa-<namespace>.<name>
// or kbg-user-<name>. A namespace holds no dot, so the dot keeps team-a/bot
// and team/a-bot apart. A name with characters a DNS subdomain does not
// allow is folded to them, and one longer than 63 characters is cut; either
// way it ends in 8 hex characters of the SHA-256 of the identity, so that two
// identities never share a name.
func PlanName(s Subject) string {
	name := "kbg-user-" + s.Name
	if s.Kind == KindServiceAccount {
		name = "kbg-sa-" + s.Namespace + "." + s.Name
	}
	folded := fold(name)
	if folded == name && len(name) <= maxPlanName {
		return name
	}
	sum := sha256.Sum256([]byte(s.String()))
	tag := hex.EncodeToString(sum[:4])
	folded = folded[:min(len(folded), maxPlanName-len(tag)-1)]
	return strings.TrimRight(folded, "-.") + "-" + tag
}

// fold lowercases s and turns every character a DNS subdomain does not allow
// into '-'. A run of separators with a dot in it becomes one dot, so that
// every dot-separated label starts and ends with a letter or digit.
func fold(s string) string {
	var b strings.Builder
	run := ""
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			if strings.Contains(run, ".") {
				run = "."
			}
			if b.Len() > 0 {
				b.WriteString(run)
			}
			b.WriteRune(r)
			run = ""
		case r == '.':
			run += "."
		default:
			run += "-"
		}
	}
	return b.String()
}
