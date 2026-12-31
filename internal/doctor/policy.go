package doctor

import (
	"fmt"
	"slices"
	"strings"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

const (
	auditPolicy = "audit policy"
	inForce     = "policy in force"
	everything  = "Log every request at level Metadata: docs/getting-started.md has the policy. Until then give collect this policy with --audit-policy-file, so that a permission only such requests use reads Unobservable, not Unused."
)

var (
	reads  = []string{"get", "list", "watch"}
	writes = []string{"create", "update", "patch", "delete", "deletecollection"}
)

// Policy checks what p keeps out of the log, and that it is the policy under
// which the sample was written.
func Policy(p *auditpolicy.Policy, s Sample) []Check {
	var checks []Check
	if c := contradiction(p, s); c != nil {
		checks = append(checks, *c)
	}

	// what an ordinary ServiceAccount does to a resource that no rule names
	var lost []string
	for _, verb := range slices.Concat(reads, writes) {
		d := p.Evaluate(auditpolicy.Request{User: "system:serviceaccount:\x00:\x00", Groups: []string{"system:serviceaccounts", "system:serviceaccounts:\x00", "system:authenticated"},
			Verb: verb, Namespace: "\x00", APIGroup: "\x00", Resource: "\x00", Name: "\x00"})
		if !d.Keeps(verb == "watch") {
			lost = append(lost, verb)
		}
	}
	var rules []string
	for i, rule := range p.Rules {
		if d := (auditpolicy.Decision{Rule: i, Level: rule.Level, OmitStages: slices.Concat(p.OmitStages, rule.OmitStages)}); !d.Keeps(false) {
			why := "level None"
			if d.Level != auditv1.LevelNone {
				why = "without the stage ResponseComplete"
			}
			rules = append(rules, fmt.Sprintf("rules[%d] (%s)", i, why))
		}
	}
	rest := !slices.ContainsFunc(p.Rules, func(r auditv1.PolicyRule) bool {
		return len(r.Users)+len(r.UserGroups)+len(r.Verbs)+len(r.Namespaces)+len(r.Resources)+len(r.NonResourceURLs) == 0
	})
	switch {
	case len(lost) == len(reads)+len(writes):
		checks = append(checks, fail(auditPolicy, "it logs no request of an ordinary ServiceAccount to an ordinary resource, neither reads nor writes", everything))
	case len(lost) > 0:
		checks = append(checks, warn(auditPolicy, "it does not log "+strings.Join(lost, ", ")+" of an ordinary ServiceAccount to an ordinary resource", everything))
	case len(rules) > 0:
		checks = append(checks, warn(auditPolicy, fmt.Sprintf("it logs reads and writes, but not what these of its %d rules match: %s", len(p.Rules), some(rules)), everything))
	case rest:
		checks = append(checks, warn(auditPolicy, "it logs reads and writes, but it has no last rule for everything else, and what no rule matches is not logged", "End it with a rule that has a level and nothing else: - level: Metadata"))
	default:
		checks = append(checks, pass(auditPolicy, "it logs every request, reads and writes, with its outcome (%d rules)", len(p.Rules)))
	}
	return checks
}

// contradiction is the check that fails when an event of the sample is not as
// p has it logged. It is nil when none is.
func contradiction(p *auditpolicy.Policy, s Sample) *Check {
	n, compared := 0, 0
	var last string
	for _, ev := range s.Events {
		r, ok := auditpolicy.RequestOf(ev)
		if !ok {
			continue
		}
		compared++
		d := p.Evaluate(r)
		if d.Level == ev.Level && !slices.Contains(d.OmitStages, ev.Stage) {
			continue
		}
		n++
		says := "no rule matches it, so it is not logged"
		if d.Rule >= 0 {
			says = fmt.Sprintf("rules[%d] has level %s", d.Rule, d.Level)
			if d.Level == ev.Level {
				says = fmt.Sprintf("rules[%d] omits the stage %s", d.Rule, ev.Stage)
			}
		}
		what := r.Path
		if r.Resource != "" {
			what = strings.TrimSuffix(r.Resource+"/"+r.Subresource, "/")
		}
		last = fmt.Sprintf("%s %s by %s at %s was logged at level %s, stage %s, while %s", r.Verb, what, r.User, report.Stamp(ev.StageTimestamp.Time), ev.Level, ev.Stage, says)
	}
	if n == 0 {
		if compared > 0 {
			c := pass(inForce, "each of the %d events in the sample was logged as this policy says", compared)
			return &c
		}
		return nil
	}
	c := fail(inForce, fmt.Sprintf("%d of %d events in the sample were not logged as this policy says: %s", n, compared, last),
		"Give the policy the API server runs with now. After a change of its file the API server must restart.")
	return &c
}
