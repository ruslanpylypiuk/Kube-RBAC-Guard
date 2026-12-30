package auditpolicy_test

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
	"k8s.io/apiserver/pkg/audit/policy"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy/policytest"
)

// The API server's own loader and evaluator read the same bytes and answer the
// same requests.
func TestEvaluateAgreesWithTheAPIServer(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	levels, unmatched := map[auditv1.Level]int{}, 0
	for range 4000 {
		data, err := json.Marshal(policytest.Default.Policy(r))
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := policy.LoadPolicyFromBytes(data)
		if err != nil {
			t.Fatalf("the API server refuses the generated policy: %v\n%s", err, data)
		}
		ours, err := auditpolicy.Parse(data)
		if err != nil {
			t.Fatalf("Parse: %v\n%s", err, data)
		}
		// its evaluator adds the policy's stages to the rules it is given
		evaluator := policy.NewPolicyRuleEvaluator(theirs)
		for range 60 {
			q := policytest.Default.Request(r)
			want, got := evaluator.EvaluatePolicyRule(attributes(q)), ours.Evaluate(q)
			var stages []string
			for _, s := range want.OmitStages {
				stages = append(stages, string(s))
			}
			if string(got.Level) != string(want.Level) || !slices.Equal(names(got.OmitStages), sorted(stages)) {
				t.Fatalf("%+v: got %+v, the API server says level %s without %v\n%s", q, got, want.Level, want.OmitStages, data)
			}
			levels[got.Level]++
			if got.Rule < 0 {
				unmatched++
			} else if ours.Rules[got.Rule].Level != got.Level {
				t.Fatalf("%+v: rule %d has not the level %s\n%s", q, got.Rule, got.Level, data)
			}
		}
	}
	if len(levels) != 4 || unmatched == 0 {
		t.Errorf("the requests met levels %v, and %d no rule: not every outcome was compared", levels, unmatched)
	}
}

func attributes(q auditpolicy.Request) authorizer.Attributes {
	return authorizer.AttributesRecord{User: &user.DefaultInfo{Name: q.User, Groups: q.Groups}, Verb: q.Verb, Namespace: q.Namespace, APIGroup: q.APIGroup,
		Resource: q.Resource, Subresource: q.Subresource, Name: q.Name, ResourceRequest: q.Resource != "", Path: q.Path}
}

func names(stages []auditv1.Stage) []string {
	var out []string
	for _, s := range stages {
		out = append(out, string(s))
	}
	return sorted(out)
}

func sorted(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

func TestParse(t *testing.T) {
	const head = "apiVersion: audit.k8s.io/v1\nkind: Policy\n"
	for name, c := range map[string]struct{ policy, want string }{
		"empty":           {"", "not an audit.k8s.io/v1 Policy"},
		"not yaml":        {"{", ""},
		"no apiVersion":   {"kind: Policy\nrules: [{level: None}]", "not an audit.k8s.io/v1 Policy"},
		"old version":     {"apiVersion: audit.k8s.io/v1beta1\nkind: Policy\nrules: [{level: None}]", "not an audit.k8s.io/v1 Policy"},
		"another kind":    {"apiVersion: audit.k8s.io/v1\nkind: Event\nlevel: None", "but a audit.k8s.io/v1 Event"},
		"a ConfigMap":     {"apiVersion: v1\nkind: ConfigMap\ndata: {}", "not an audit.k8s.io/v1 Policy"},
		"no rules":        {head, "no rules"},
		"no level":        {head + "rules: [{verbs: [get]}]", "rules[0].level"},
		"unknown level":   {head + "rules: [{level: Everything}]", "rules[0].level"},
		"unknown stage":   {head + "omitStages: [Done]\nrules: [{level: None}]", "omitStages[0]"},
		"both kinds":      {head + "rules: [{level: None, namespaces: [a], nonResourceURLs: [/x]}]", "cannot apply to both"},
		"unknown field":   {head + "rules: [{level: None, user: [alice]}]", `unknown field "rules[0].user"; remove or correct the field`},
		"duplicate field": {head + "rules: [{level: None}]\nrules: [{level: Metadata}]", `"rules" already set`},
	} {
		p, err := auditpolicy.Parse([]byte(c.policy))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %+v, %v; want an error with %q", name, p, err, c.want)
		}
	}

	path := filepath.Join(t.TempDir(), "policy.yaml")
	if _, err := auditpolicy.ReadFile(path); err == nil {
		t.Error("a file that does not exist gives a policy")
	}
	if err := os.WriteFile(path, []byte(head+"rules: []"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auditpolicy.ReadFile(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("the error does not name the file: %v", err)
	}
	p, err := auditpolicy.ReadFile("../../hack/kind/audit-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if d := p.Evaluate(auditpolicy.Request{User: "alice", Verb: "get", Resource: "pods"}); d.Rule != 0 || !d.Keeps(false) {
		t.Errorf("the policy of the kind cluster logs everything, got %+v", d)
	}
}

func TestKeeps(t *testing.T) {
	const (
		received = auditv1.StageRequestReceived
		started  = auditv1.StageResponseStarted
		complete = auditv1.StageResponseComplete
	)
	for _, c := range []struct {
		level       auditv1.Level
		omit        []auditv1.Stage
		short, long bool
	}{
		{auditv1.LevelNone, nil, false, false},
		{auditv1.LevelMetadata, nil, true, true},
		{auditv1.LevelRequestResponse, []auditv1.Stage{received, started}, true, true},
		{auditv1.LevelMetadata, []auditv1.Stage{complete}, false, true},
		{auditv1.LevelMetadata, []auditv1.Stage{started, complete}, false, false},
	} {
		d := auditpolicy.Decision{Level: c.level, OmitStages: c.omit}
		if d.Keeps(false) != c.short || d.Keeps(true) != c.long {
			t.Errorf("%s without %v: a get is kept: %t, a watch: %t", c.level, c.omit, d.Keeps(false), d.Keeps(true))
		}
	}
}
