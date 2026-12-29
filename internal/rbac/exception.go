package rbac

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxReasonLen caps an exception's reason, in characters.
const MaxReasonLen = 200

// Exception keeps the never-used permissions it covers from being proposed
// for removal, until Until or, with a zero Until, for good. Usage matching is
// unaffected: a permission it covers reads Excepted only where it would read
// Unused, never where it reads Used or Unobservable.
type Exception struct {
	ID      string `json:"id"`
	Cluster string `json:"cluster"`
	Target
	// Until is when the exception lapses. Zero means it never does.
	Until     time.Time `json:"until,omitzero"`
	Reason    string    `json:"reason,omitempty"`
	CreatedBy string    `json:"createdBy"`
	CreatedAt time.Time `json:"createdAt"`
}

// Active reports whether the exception is in force at now.
func (e Exception) Active(now time.Time) bool { return e.Until.IsZero() || now.Before(e.Until) }

// ActiveExceptions returns the exceptions in force at now.
func ActiveExceptions(all []Exception, now time.Time) []Exception {
	var out []Exception
	for _, e := range all {
		if e.Active(now) {
			out = append(out, e)
		}
	}
	return out
}

// Target is the grant location an exception covers: one subject's grants
// through one binding of one role, narrowed by Scope; or, with SubjectScope,
// every grant of the subject, and then Binding and Role are empty.
type Target struct {
	Subject Subject   `json:"subject"`
	Binding ObjectRef `json:"binding,omitzero"`
	Role    ObjectRef `json:"role,omitzero"`
	Scope   Scope     `json:"scope"`
}

// String describes the target for a log line.
func (t Target) String() string {
	if t.Scope.kind == scopeSubject {
		return t.Subject.String() + ", " + t.Scope.String()
	}
	return fmt.Sprintf("%s, %s to %s, %s", t.Subject, t.Binding, t.Role, t.Scope)
}

// Validate refuses a target no grant could have: a subject, binding or role
// of an unknown kind, a namespace where none belongs or none where one does,
// or a Role bound from outside its namespace. A subject scope names no
// binding or role. A name with a control character, which could forge a line
// in the exception log, is refused too, and so is any field with a NUL or
// bytes that are not UTF-8, which a store's text column cannot hold.
func (t Target) Validate() error {
	s := t.Subject
	for _, name := range []string{s.Name, s.Namespace, t.Binding.Name, t.Binding.Namespace, t.Role.Name, t.Role.Namespace} {
		if strings.ContainsFunc(name, unicode.IsControl) {
			return fmt.Errorf("name %q has control characters", name)
		}
	}
	p := t.Scope.perm
	for _, f := range []string{string(s.Kind), s.Name, s.Namespace, t.Binding.Kind, t.Binding.Name, t.Binding.Namespace,
		t.Role.Kind, t.Role.Name, t.Role.Namespace, p.verb, p.apiGroup, p.resource, p.url} {
		if !utf8.ValidString(f) || strings.ContainsRune(f, 0) {
			return fmt.Errorf("%q holds a NUL or bytes that are not UTF-8", f)
		}
	}
	switch {
	case s.Name == "":
		return errors.New("subject.name is empty")
	case s.Kind == KindServiceAccount && s.Namespace == "":
		return errors.New("a ServiceAccount subject needs a namespace")
	case (s.Kind == KindUser || s.Kind == KindGroup) && s.Namespace != "":
		return fmt.Errorf("a %s subject has no namespace", s.Kind)
	case s.Kind != KindUser && s.Kind != KindGroup && s.Kind != KindServiceAccount:
		return fmt.Errorf("subject.kind %q is not User, Group or ServiceAccount", s.Kind)
	}
	b, r := t.Binding, t.Role
	if t.Scope.kind == scopeSubject {
		if b != (ObjectRef{}) || r != (ObjectRef{}) {
			return errors.New("a subject scope names no binding or role")
		}
		return nil
	}
	switch {
	case b.Name == "" || r.Name == "":
		return errors.New("binding.name and role.name must be set")
	case b.Kind == KindRoleBinding && b.Namespace == "":
		return errors.New("a RoleBinding needs a namespace")
	case b.Kind == KindClusterRoleBinding && b.Namespace != "":
		return errors.New("a ClusterRoleBinding has no namespace")
	case b.Kind != KindRoleBinding && b.Kind != KindClusterRoleBinding:
		return fmt.Errorf("binding.kind %q is not RoleBinding or ClusterRoleBinding", b.Kind)
	case r.Kind == KindRole && (b.Kind != KindRoleBinding || r.Namespace != b.Namespace):
		return errors.New("a Role is bound only by a RoleBinding in its own namespace")
	case r.Kind == KindClusterRole && r.Namespace != "":
		return errors.New("a ClusterRole has no namespace")
	case r.Kind != KindRole && r.Kind != KindClusterRole:
		return fmt.Errorf("role.kind %q is not Role or ClusterRole", r.Kind)
	}
	if t.Scope.kind == scopeInvalid {
		return errors.New("scope is missing")
	}
	return nil
}

// Covers reports whether the target reaches permission p of grant g.
func (t Target) Covers(g Grant, p Permission) bool {
	if t.Subject != g.Subject {
		return false
	}
	return t.Scope.kind == scopeSubject || t.Binding == g.Binding && t.Role == g.Role && t.Scope.covers(g.RuleIndex, p)
}

// Granted reports whether g grants something the target covers: for a
// permission scope, the permission as g's rule spells it.
func (t Target) Granted(g Grant) bool {
	p := t.Scope.perm
	if !t.Covers(g, Permission{Verb: p.verb, APIGroup: p.apiGroup, Resource: p.resource, NonResourceURL: p.url}) {
		return false
	}
	if t.Scope.kind != scopePermission {
		return true
	}
	if !slices.Contains(g.Rule.Verbs, p.verb) {
		return false
	}
	if p.url != "" {
		return slices.Contains(g.Rule.NonResourceURLs, p.url)
	}
	return slices.Contains(g.Rule.APIGroups, p.apiGroup) && slices.Contains(g.Rule.Resources, p.resource)
}

// ValidReason refuses a reason longer than MaxReasonLen characters or with
// control characters, so it renders on one line in a table cell.
func ValidReason(reason string) error {
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > MaxReasonLen {
		return fmt.Errorf("reason must be at most %d characters", MaxReasonLen)
	}
	if strings.ContainsFunc(reason, unicode.IsControl) {
		return errors.New("reason must be one line without control characters")
	}
	return nil
}

type scopeKind uint8

const (
	scopeInvalid scopeKind = iota
	scopeBinding
	scopeRule
	scopePermission
	scopeSubject
)

var scopeNames = [...]string{"", "binding", "rule", "permission", "subject"}

// Scope narrows a Target to everything granted through the binding, one rule
// of the role, or one permission of the role; or widens it to every grant of
// the subject, whatever binds it, now or later. Its fields are unexported,
// so a Scope comes only from BindingScope, RuleScope, PermissionScope,
// SubjectScope or valid JSON; the zero Scope covers nothing and refuses to
// marshal.
type Scope struct {
	kind      scopeKind
	ruleIndex int
	perm      permKey
}

type permKey struct{ verb, apiGroup, resource, url string }

func BindingScope() Scope { return Scope{kind: scopeBinding} }

// SubjectScope covers every permission of the subject that it never used,
// through any binding. Its Target names no binding or role.
func SubjectScope() Scope { return Scope{kind: scopeSubject} }

// IsSubject reports whether the scope is SubjectScope.
func (s Scope) IsSubject() bool { return s.kind == scopeSubject }

func RuleScope(ruleIndex int) (Scope, error) {
	if ruleIndex < 0 {
		return Scope{}, errors.New("scope.ruleIndex must not be negative")
	}
	return Scope{kind: scopeRule, ruleIndex: ruleIndex}, nil
}

// PermissionScope covers one (verb, apiGroup, resource) or (verb,
// nonResourceURL) tuple, exactly as Permission spells it, in every rule of the
// role. ruleIndex is the rule it was excepted in.
func PermissionScope(ruleIndex int, verb, apiGroup, resource, nonResourceURL string) (Scope, error) {
	switch {
	case ruleIndex < 0:
		return Scope{}, errors.New("scope.ruleIndex must not be negative")
	case verb == "":
		return Scope{}, errors.New("scope.verb is empty")
	case (resource == "") == (nonResourceURL == ""):
		return Scope{}, errors.New("scope needs exactly one of resource and nonResourceURL")
	case nonResourceURL != "" && apiGroup != "":
		return Scope{}, errors.New("a nonResourceURL scope has no apiGroup")
	}
	return Scope{kind: scopePermission, ruleIndex: ruleIndex, perm: permKey{verb, apiGroup, resource, nonResourceURL}}, nil
}

func (s Scope) covers(ruleIndex int, p Permission) bool {
	switch s.kind {
	case scopeBinding, scopeSubject:
		return true
	case scopeRule:
		return s.ruleIndex == ruleIndex
	case scopePermission:
		// in any rule: removing or splitting one shifts those after it
		return s.perm == permKey{p.Verb, p.APIGroup, p.Resource, p.NonResourceURL}
	}
	return false
}

// String describes the scope for a report: "the whole binding", "rule 2",
// "get secrets" or "all findings of the subject".
func (s Scope) String() string {
	switch s.kind {
	case scopeSubject:
		return "all findings of the subject"
	case scopeBinding:
		return "the whole binding"
	case scopeRule:
		return fmt.Sprintf("rule %d", s.ruleIndex)
	case scopePermission:
		what := s.perm.url
		if what == "" {
			what = s.perm.resource
			if s.perm.apiGroup != "" {
				what += "." + s.perm.apiGroup
			}
		}
		return s.perm.verb + " " + what
	}
	return ""
}

// scopeJSON is the wire form. apiGroup is a pointer so that a resource in the
// core group ("") is told apart from a non-resource URL, which has none.
type scopeJSON struct {
	Kind           string  `json:"kind"`
	RuleIndex      *int    `json:"ruleIndex,omitempty"`
	Verb           string  `json:"verb,omitempty"`
	APIGroup       *string `json:"apiGroup,omitempty"`
	Resource       string  `json:"resource,omitempty"`
	NonResourceURL string  `json:"nonResourceURL,omitempty"`
}

func (s Scope) MarshalJSON() ([]byte, error) {
	if s.kind == scopeInvalid || int(s.kind) >= len(scopeNames) {
		return nil, errors.New("invalid exception scope")
	}
	out := scopeJSON{Kind: scopeNames[s.kind]}
	if s.kind != scopeBinding && s.kind != scopeSubject {
		out.RuleIndex = &s.ruleIndex
	}
	if s.kind == scopePermission {
		out.Verb, out.Resource, out.NonResourceURL = s.perm.verb, s.perm.resource, s.perm.url
		if s.perm.url == "" {
			out.APIGroup = &s.perm.apiGroup
		}
	}
	return json.Marshal(out)
}

// UnmarshalJSON accepts only the fields the scope's kind uses.
func (s *Scope) UnmarshalJSON(b []byte) error {
	var in scopeJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("scope: %w", err)
	}
	hasPerm := in.Verb != "" || in.APIGroup != nil || in.Resource != "" || in.NonResourceURL != ""
	var err error
	switch in.Kind {
	case "binding", "subject":
		if in.RuleIndex != nil || hasPerm {
			return fmt.Errorf("a %s scope has no ruleIndex, verb or resource", in.Kind)
		}
		*s = BindingScope()
		if in.Kind == "subject" {
			*s = SubjectScope()
		}
	case "rule":
		if in.RuleIndex == nil || hasPerm {
			return errors.New("a rule scope has a ruleIndex and no verb or resource")
		}
		*s, err = RuleScope(*in.RuleIndex)
	case "permission":
		if in.RuleIndex == nil {
			return errors.New("a permission scope needs a ruleIndex")
		}
		if (in.APIGroup == nil) != (in.NonResourceURL != "") {
			return errors.New("a permission scope has apiGroup with a resource and none with a nonResourceURL")
		}
		group := ""
		if in.APIGroup != nil {
			group = *in.APIGroup
		}
		*s, err = PermissionScope(*in.RuleIndex, in.Verb, group, in.Resource, in.NonResourceURL)
	default:
		return fmt.Errorf("scope.kind %q is not subject, binding, rule or permission", in.Kind)
	}
	return err
}
