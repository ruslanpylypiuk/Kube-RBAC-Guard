package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
)

var checkedAt = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func written(t *testing.T, write func(io.Writer, Check) error, c Check) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := write(&buf, c); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGoldenCheck(t *testing.T) {
	before, usage, w := fixture(t)
	// Any Secret today, and one of them after the change.
	before = rbactest.Dated(before.With(rbac.Snapshot{ClusterRoles: []rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Name: "app-tls"},
		Rules: []rbacv1.PolicyRule{{Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{"secrets"}}}}}}, nil))
	set, err := kube.ReadManifests([]string{"testdata/check-after.yaml"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	after := before.With(set, []rbac.ObjectRef{{Kind: rbac.KindClusterRoleBinding, Name: "erin-rbac"}})
	c := BuildCheck(analyze.Check(before, after, usage, w, analyze.Options{}), CheckRules{FailOn: rbac.Critical, Strict: true}, true, checkedAt)

	raw := written(t, WriteCheckJSON, c)
	golden(t, "check.golden.json", raw)
	golden(t, "check.golden.md", written(t, WriteCheckMarkdown, c))
	golden(t, "check.golden.txt", written(t, WriteCheckText, c))

	var back Check
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if again := written(t, WriteCheckJSON, back); !bytes.Equal(raw, again) {
		t.Error("the JSON does not round-trip")
	}
}

// What fails a check, and what is only listed.
func TestCheckRules(t *testing.T) {
	refusal := func(n int64, unsure string) analyze.Refusal { return analyze.Refusal{Count: n, Unsure: unsure} }
	danger := func(l rbac.RiskLevel) analyze.NewGrant { return analyze.NewGrant{Level: l} }
	all := analyze.Change{
		Refused:  []analyze.Refusal{refusal(1, "")},
		Grants:   []analyze.NewGrant{danger(rbac.High), danger(rbac.Medium)},
		Losses:   []analyze.Loss{{}, {Reason: "another"}, {GrantRef: rbac.GrantRef{RuleIndex: 1}}},
		Objects:  []rbac.ObjectChange{{Rebound: true}, {}},
		Dangling: []rbac.DanglingBinding{{}},
	}
	rest := all
	rest.Refused = nil
	for name, tc := range map[string]struct {
		c      analyze.Change
		rules  CheckRules
		result string
		want   string
	}{
		"nothing":           {analyze.Change{}, CheckRules{rbac.Medium, true}, CheckPasses, "[]"},
		"a refusal":         {all, CheckRules{}, CheckFails, "[1 recorded request would be refused]"},
		"the rest is a row": {rest, CheckRules{}, CheckPasses, "[]"},
		"below the level":   {rest, CheckRules{FailOn: rbac.Critical}, CheckPasses, "[]"},
		"at the level":      {rest, CheckRules{FailOn: rbac.High}, CheckFails, "[1 new grant is High or worse]"},
		"above the level":   {rest, CheckRules{FailOn: rbac.Medium}, CheckFails, "[2 new grants are Medium or worse]"},
		"strict": {rest, CheckRules{Strict: true}, CheckFails,
			"[2 grants lose permissions of which the log cannot say that nobody needs them 2 bindings would not apply, or would grant nothing]"},
		"unsure": {analyze.Change{Refused: []analyze.Refusal{refusal(2, ""), refusal(3, ""), refusal(4, "x")}}, CheckRules{}, CheckFails,
			"[5 recorded requests would be refused, for 2 permissions 4 recorded requests may be refused, for 1 permission: the log does not tell which]"},
		"held": {analyze.Change{Held: []string{"the log ended"}}, CheckRules{Strict: true}, CheckUnknown, "[the log ended]"},
	} {
		c := BuildCheck(tc.c, tc.rules, false, checkedAt)
		if got := fmt.Sprint(c.Reasons); c.Result != tc.result || got != tc.want {
			t.Errorf("%s: %s %s, want %s %s", name, c.Result, got, tc.result, tc.want)
		}
		if raw := written(t, WriteCheckJSON, c); name == "nothing" && bytes.Contains(raw, []byte("null")) {
			t.Errorf("an empty list is null in\n%s", raw)
		}
	}
}

// A check that passes says what it saw and for how long, and never that the
// change is safe. One without an answer says why, and shows nothing else.
func TestCheckSaysWhatItRestsOn(t *testing.T) {
	_, usage, w := fixture(t)
	w.Gaps = []rbac.Gap{{From: w.Start, To: w.Start.Add(24 * time.Hour), Msg: "rotated away"}}
	pass := BuildCheck(analyze.Change{Window: w, Replayed: analyze.Replayed{Kinds: 2, Requests: 7, Subjects: 1, Unmatched: 1, Unchecked: 2}, Unused: 1}, CheckRules{}, false, checkedAt)
	held := BuildCheck(analyze.Check(rbac.Snapshot{}, rbac.Snapshot{}, usage, w, analyze.Options{}), CheckRules{}, false, checkedAt)
	for _, write := range []func(io.Writer, Check) error{WriteCheckText, WriteCheckMarkdown} {
		out := string(written(t, write, pass))
		for _, want := range []string{"No recorded request would be refused.", "Replayed 7 requests of 1 subject, recorded from Dec 1 00:00 to Dec 8 00:00 UTC (7d).",
			"The log covers 6d of it: 24h was not read.", "every object is as in the cluster", "Left out: 1 kind of request that nothing in today's RBAC allows",
			"; 2 kinds of request from system:masters", "1 permission that reads Unused: no recorded request used it."} {
			if !strings.Contains(out, want) {
				t.Errorf("no %q in\n%s", want, out)
			}
		}
		if strings.Contains(strings.ToLower(out), "safe") {
			t.Errorf("a check cannot say what is safe:\n%s", out)
		}
		out = string(written(t, write, held))
		if !strings.Contains(strings.ToLower(out), "no answer") || !strings.Contains(out, "no recorded request went through a grant") || strings.Contains(out, "would be refused") {
			t.Errorf("held, it reads\n%s", out)
		}
	}
}

// A comment on GitHub takes 65,536 characters.
func TestCheckIsShortEnoughForAComment(t *testing.T) {
	c := analyze.Change{Refused: slices.Repeat([]analyze.Refusal{{Subject: rbac.Subject{Kind: rbac.KindUser, Name: "u"}, Access: analyze.Access{Verb: "get", Resource: "pods"},
		Namespaces: strings.Split("a,b,c,d,e,f,g", ","), Count: 1}}, 1000)}
	out := string(written(t, WriteCheckMarkdown, BuildCheck(c, CheckRules{}, false, checkedAt)))
	if n := strings.Count(out, "| User:u |"); n != maxRows || !strings.Contains(out, "And 950 more in the JSON output.") || !strings.Contains(out, "a; b; c; d; e; and 2 more") || len(out) > 65536 {
		t.Errorf("%d rows in %d bytes:\n%.900s", n, len(out), out)
	}
}
