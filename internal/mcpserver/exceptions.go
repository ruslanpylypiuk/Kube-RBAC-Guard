package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

type addArgs struct {
	clusterArg
	Subject        string          `json:"subject" jsonschema:"as explain_subject writes it"`
	Scope          string          `json:"scope" jsonschema:"what to keep: permission (one of a rule), rule, binding (all it grants the subject) or subject (all the subject holds)"`
	Binding        *rbac.ObjectRef `json:"binding,omitempty" jsonschema:"for every scope but subject"`
	Role           *rbac.ObjectRef `json:"role,omitempty" jsonschema:"for every scope but subject"`
	RuleIndex      *int            `json:"ruleIndex,omitempty" jsonschema:"for scope permission and rule"`
	Verb           string          `json:"verb,omitempty" jsonschema:"for scope permission"`
	APIGroup       string          `json:"apiGroup,omitempty" jsonschema:"for scope permission; empty for the core group"`
	Resource       string          `json:"resource,omitempty" jsonschema:"for scope permission, unless it has a nonResourceURL"`
	NonResourceURL string          `json:"nonResourceURL,omitempty" jsonschema:"for scope permission, unless it has a resource"`
	Duration       string          `json:"duration" jsonschema:"7d, 30d or never; scope subject cannot be never"`
	Reason         string          `json:"reason" jsonschema:"why it is needed, on one line of at most 200 characters"`
	RequestedBy    string          `json:"requestedBy" jsonschema:"the person who asked for this; stored as the author"`
}

// target reads the target through the scope's own JSON, which refuses the
// fields a scope does not use.
func (in addArgs) target() (rbac.Target, error) {
	who, err := parseSubject(in.Subject)
	if err != nil {
		return rbac.Target{}, err
	}
	scope := map[string]any{"kind": in.Scope}
	for key, v := range map[string]string{"verb": in.Verb, "apiGroup": in.APIGroup, "resource": in.Resource, "nonResourceURL": in.NonResourceURL} {
		if v != "" || key == "apiGroup" && in.Resource != "" {
			scope[key] = v
		}
	}
	if in.RuleIndex != nil {
		scope["ruleIndex"] = *in.RuleIndex
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		return rbac.Target{}, err
	}
	t := rbac.Target{Subject: who}
	if err := json.Unmarshal(raw, &t.Scope); err != nil {
		return t, err
	}
	if in.Binding != nil {
		t.Binding = *in.Binding
	}
	if in.Role != nil {
		t.Role = *in.Role
	}
	return t, t.Validate()
}

// parseSubject is rbac.ParseSubject with groups, which hold permissions but
// make no request.
func parseSubject(s string) (rbac.Subject, error) {
	if name, ok := strings.CutPrefix(s, string(rbac.KindGroup)+":"); ok {
		return rbac.Subject{Kind: rbac.KindGroup, Name: name}, nil
	}
	return rbac.ParseSubject(s)
}

func (s *server) addException(ctx context.Context, in addArgs) (any, string, error) {
	t, err := in.target()
	if err != nil {
		return nil, "", err
	}
	by := strings.TrimSpace(in.RequestedBy)
	if by == "" {
		return nil, "", errors.New("requestedBy is empty: name the person who asked for the exception")
	}
	if err := rbac.ValidReason(by); err != nil {
		return nil, "", fmt.Errorf("requestedBy, like a reason: %w", err)
	}
	name, err := s.cluster(ctx, in.Cluster)
	if err != nil {
		return nil, "", err
	}
	a, err := s.Source.Analysis(ctx, name)
	if err != nil {
		return nil, "", err
	}
	// One that matches nothing would pass for protection.
	covers, unused := covered(a, t)
	if covers == 0 {
		return nil, "", fmt.Errorf("no permission in the report of cluster %q matches %q: copy the subject, binding, role, ruleIndex, verb, apiGroup and resource exactly from explain_subject", name, t)
	}
	e, err := s.Writer.Add(ctx, name, NewException{Target: t, Duration: in.Duration, Reason: in.Reason, By: by + " (via MCP)"})
	if err != nil {
		return nil, "", err
	}
	lapses := "never lapses"
	if !e.Until.IsZero() {
		lapses = "lapses at " + e.Until.Format(time.RFC3339)
	}
	s.Logf("mcp: exception %s added by %q in cluster %q: %q, %s", e.ID, e.CreatedBy, name, e.Target, lapses)
	return struct {
		rbac.Exception
		Covers int `json:"covers"`
		Unused int `json:"unusedBefore"`
	}{e, covers, unused}, fmt.Sprintf("Added exception %s in cluster %q, which %s. Permissions it covers: %d, of which Unused before: %d.",
		e.ID, name, lapses, covers, unused), nil
}

// covered counts the permissions that t covers, and those that read Unused.
func covered(a Analysis, t rbac.Target) (covers, unused int) {
	for _, f := range a.Result.Findings {
		for _, p := range f.Permissions {
			if t.Covers(f.Grant, p) {
				covers++
				if p.Verdict == rbac.Unused {
					unused++
				}
			}
		}
	}
	return covers, unused
}

type removeArgs struct {
	clusterArg
	ID          string `json:"id" jsonschema:"from list_exceptions"`
	RequestedBy string `json:"requestedBy" jsonschema:"the person who asked for this; written to the log"`
}

func (s *server) removeException(ctx context.Context, in removeArgs) (any, string, error) {
	if strings.TrimSpace(in.RequestedBy) == "" {
		return nil, "", errors.New("requestedBy is empty: name the person who asked for the removal")
	}
	name, err := s.cluster(ctx, in.Cluster)
	if err != nil {
		return nil, "", err
	}
	found, err := s.Writer.Remove(ctx, name, in.ID)
	if err != nil {
		return nil, "", err
	}
	if !found {
		return nil, "", fmt.Errorf("cluster %q has no exception %q: list_exceptions gives the ids", name, in.ID)
	}
	s.Logf("mcp: exception %q removed by %q (via MCP) in cluster %q", in.ID, in.RequestedBy, name)
	return struct {
		Cluster string `json:"cluster"`
		Removed string `json:"removed"`
	}{name, in.ID}, fmt.Sprintf("Removed exception %q in cluster %q. What it kept can be proposed for removal again.", in.ID, name), nil
}
