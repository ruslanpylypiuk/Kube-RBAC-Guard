// Package auditpolicy reads a Kubernetes audit policy and decides what the API
// server writes to the audit log under it.
package auditpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	auditinternal "k8s.io/apiserver/pkg/apis/audit"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
	"k8s.io/apiserver/pkg/apis/audit/validation"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/audit"
)

// Policy is what of an audit.k8s.io/v1 Policy decides which events are logged.
type Policy struct {
	OmitStages []auditv1.Stage      `json:"omitStages,omitempty"`
	Rules      []auditv1.PolicyRule `json:"rules"`
}

var strict = func() runtime.Decoder {
	scheme := runtime.NewScheme()
	utilruntime.Must(auditv1.AddToScheme(scheme))
	utilruntime.Must(auditinternal.AddToScheme(scheme))
	return serializer.NewCodecFactory(scheme, serializer.EnableStrict).UniversalDeserializer()
}()

// Parse reads a policy, in YAML or JSON, and refuses what the API server
// refuses. It also refuses a field it does not know, which the API server only
// warns of: a rule with a selector left out would look wider than it is, and
// hide the rules after it.
func Parse(data []byte) (*Policy, error) {
	obj, gvk, err := strict.Decode(data, nil, nil)
	switch {
	case runtime.IsStrictDecodingError(err):
		return nil, fmt.Errorf("%w; remove or correct the field: a rule cannot be judged without it", err)
	case runtime.IsNotRegisteredError(err), runtime.IsMissingKind(err), runtime.IsMissingVersion(err):
		return nil, fmt.Errorf("not an audit.k8s.io/v1 Policy: %w", err)
	case err != nil:
		return nil, err
	}
	v1, ok := obj.(*auditv1.Policy)
	if !ok {
		return nil, fmt.Errorf("not an audit.k8s.io/v1 Policy but a %s %s", gvk.GroupVersion(), gvk.Kind)
	}
	var internal auditinternal.Policy
	if err := auditv1.Convert_v1_Policy_To_audit_Policy(v1, &internal, nil); err != nil {
		return nil, err
	}
	if errs := validation.ValidatePolicy(&internal); len(errs) > 0 {
		return nil, errs.ToAggregate()
	}
	if len(v1.Rules) == 0 {
		return nil, errors.New("the policy has no rules")
	}
	return &Policy{OmitStages: v1.OmitStages, Rules: v1.Rules}, nil
}

// ReadFile parses the policy in the file at path.
func ReadFile(path string) (*Policy, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the path is an operator-supplied flag
	if err != nil {
		return nil, fmt.Errorf("audit policy: %w", err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("audit policy %s: %w", path, err)
	}
	return p, nil
}

// Text is the policy as Parse reads it, the same for policies that log the
// same way however their files are written.
func (p *Policy) Text() string {
	text, err := json.Marshal(auditv1.Policy{TypeMeta: metav1.TypeMeta{APIVersion: "audit.k8s.io/v1", Kind: "Policy"}, OmitStages: p.OmitStages, Rules: p.Rules})
	if err != nil {
		panic(err) // it holds only strings, lists and bools
	}
	return string(text)
}

// Request is what the audit policy is asked about a request. The user and the
// groups are the authenticated ones: the audit filter runs before
// impersonation.
type Request struct {
	User   string
	Groups []string
	Verb   string
	// Of a request for a resource, which has a Resource.
	Namespace, APIGroup, Resource, Subresource, Name string
	// Path is of any other request.
	Path string
}

// Decision is what the policy says of a request.
type Decision struct {
	// Rule is the index of the first rule that matches, -1 when none does.
	Rule  int
	Level auditv1.Level
	// OmitStages are the stages left out of the log, of the policy and of the
	// rule.
	OmitStages []auditv1.Stage
}

// Evaluate decides as k8s.io/apiserver/pkg/audit/policy does: the first rule
// that matches decides, and a request that none matches is not logged.
func (p *Policy) Evaluate(r Request) Decision {
	for i := range p.Rules {
		rule := &p.Rules[i]
		if isUser(rule, r) && hasShape(rule, r) {
			return p.decision(i)
		}
	}
	return p.decision(-1)
}

func (p *Policy) decision(rule int) Decision {
	if rule < 0 {
		return Decision{Rule: -1, Level: auditv1.LevelNone, OmitStages: p.OmitStages}
	}
	return Decision{Rule: rule, Level: p.Rules[rule].Level, OmitStages: slices.Concat(p.OmitStages, p.Rules[rule].OmitStages)}
}

// isUser reports whether the rule's users and userGroups match.
func isUser(rule *auditv1.PolicyRule, r Request) bool {
	return (len(rule.Users) == 0 || slices.Contains(rule.Users, r.User)) &&
		(len(rule.UserGroups) == 0 || slices.ContainsFunc(r.Groups, func(g string) bool { return slices.Contains(rule.UserGroups, g) }))
}

// hasShape reports whether everything else of the rule matches.
func hasShape(rule *auditv1.PolicyRule, r Request) bool {
	switch {
	case len(rule.Verbs) > 0 && !slices.Contains(rule.Verbs, r.Verb):
		return false
	case len(rule.Namespaces) > 0 || len(rule.Resources) > 0:
		return r.Resource != "" && (len(rule.Namespaces) == 0 || slices.Contains(rule.Namespaces, r.Namespace)) &&
			(len(rule.Resources) == 0 || slices.ContainsFunc(rule.Resources, func(gr auditv1.GroupResources) bool { return hasResource(gr, r) }))
	case len(rule.NonResourceURLs) > 0:
		return r.Resource == "" && slices.ContainsFunc(rule.NonResourceURLs, func(url string) bool { return hasPath(url, r.Path) })
	}
	return true
}

func hasResource(gr auditv1.GroupResources, r Request) bool {
	return hasGroup(gr, r.APIGroup) &&
		(len(gr.Resources) == 0 ||
			(len(gr.ResourceNames) == 0 || slices.Contains(gr.ResourceNames, r.Name)) &&
				slices.ContainsFunc(gr.Resources, func(res string) bool { return resourceMatches(res, r.Resource, r.Subresource) }))
}

func hasGroup(gr auditv1.GroupResources, group string) bool {
	return gr.Group == "*" || gr.Group == group
}

// resourceMatches reports whether a policy's resource names this one. "pods/*"
// names pods too, "*" every subresource, and "pods" none.
func resourceMatches(pattern, resource, subresource string) bool {
	combined := resource
	if subresource != "" {
		combined += "/" + subresource
	}
	return pattern == "*" || pattern == combined || pattern == resource+"/*" || subresource != "" && pattern == "*/"+subresource
}

func hasPath(pattern, path string) bool {
	return pattern == path || strings.HasSuffix(pattern, "*") && strings.HasPrefix(path, strings.TrimRight(pattern, "*"))
}

// Keeps reports whether an event that shows the outcome of the request is
// logged. longRunning requests, such as watch and exec, show it when their
// response starts and again when it is complete, every other one only when it
// is complete.
func (d Decision) Keeps(longRunning bool) bool {
	return d.Level != auditv1.LevelNone && (!slices.Contains(d.OmitStages, auditv1.StageResponseComplete) ||
		longRunning && !slices.Contains(d.OmitStages, auditv1.StageResponseStarted))
}

// RequestOf is what the API server asked its policy about the request of ev.
// ok is false for an event that does not tell: one without a user, which failed
// authentication, or one that a log service cut short.
func RequestOf(ev *auditv1.Event) (r Request, ok bool) {
	if ev.User.Username == "" || ev.Annotations[audit.TruncatedAnnotation] != "" {
		return r, false
	}
	r = Request{User: ev.User.Username, Groups: ev.User.Groups, Verb: ev.Verb}
	ref := ev.ObjectRef
	if ref == nil || ref.Resource == "" {
		r.Path = audit.NonResourcePath(ev.RequestURI)
		return r, true
	}
	r.Namespace, r.APIGroup, r.Resource, r.Subresource, r.Name = ref.Namespace, ref.APIGroup, ref.Resource, ref.Subresource, ref.Name
	if ev.Verb == "create" && ref.Subresource == "" {
		r.Name = "" // written into the event later, from the object
	}
	return r, true
}
