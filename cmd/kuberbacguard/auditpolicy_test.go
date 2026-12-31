package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

const noSecretReads = `apiVersion: audit.k8s.io/v1
kind: Policy
rules:
- {level: None, users: ["system:serviceaccount:demo:excess"], verbs: [get], resources: [{group: "", resources: [secrets]}]}
- {level: Metadata}
`

// verdictsOf is the verdict and the reason of every permission in the report
// of cluster "fixture" in db.
func verdictsOf(t *testing.T, db string, flags ...string) (map[string]string, report.Report) {
	t.Helper()
	b, err := json.Marshal(reportOf(t, db, flags...))
	if err != nil {
		t.Fatal(err)
	}
	r := decode[report.Report](t, string(b))
	return verdictsIn(r.Subjects), r
}

func verdictsIn(subjects []report.SubjectReport) map[string]string {
	out := map[string]string{}
	for _, s := range subjects {
		for _, b := range s.Bindings {
			for _, rule := range b.Rules {
				for _, p := range rule.Permissions {
					out[fmt.Sprintf("%s, %s, rule %d: %s %s%s", s.Subject, b.Binding, rule.RuleIndex, p.Verb, p.Resource, p.NonResourceURL)] = fmt.Sprintf("%s %s", p.Verdict, p.Reason)
				}
			}
		}
	}
	return out
}

// A policy that leaves out get secrets of one ServiceAccount makes that
// permission Unobservable and changes no other, whether report is given the
// file or the collector stored it.
func TestAPolicyDoubtsWhatItLeavesOut(t *testing.T) {
	policy := writeFile(t, "policy.yaml", noSecretReads)
	log := writeFile(t, "audit.log", strings.ReplaceAll(event(0, "allow"), "2026-12-15T", "2026-12-07T")+"\n")
	collected := func(flags ...string) string {
		t.Helper()
		db := fixtureDB(t)
		if err := runCollect(context.Background(), append([]string{"--db", db, "--cluster", "fixture", "--audit-log", log, "--follow=false", "--no-snapshot", "--metrics-listen", ""}, flags...)); err != nil {
			t.Fatal(err)
		}
		return db
	}
	plain, stored := collected(), collected("--audit-policy-file", policy)
	want, before := verdictsOf(t, plain)
	const key = "ServiceAccount:demo/excess, RoleBinding demo/excess, rule 1: get secrets"
	if !strings.HasPrefix(want[key], "Unused") {
		t.Fatalf("%s reads %q without a policy, want Unused", key, want[key])
	}
	want[key] = "Unobservable the audit policy may keep get on secrets out of the log: rules[0] has level None"
	for name, args := range map[string][]string{"given to report": {plain, "--audit-policy-file", policy}, "stored by collect": {stored}} {
		got, after := verdictsOf(t, args[0], args[1:]...)
		if !reflect.DeepEqual(got, want) {
			for k := range want {
				if got[k] != want[k] {
					t.Errorf("%s: %s: got %q, want %q", name, k, got[k], want[k])
				}
			}
		}
		if after.Summary.Unused != before.Summary.Unused-1 || after.Summary.Unobservable != before.Summary.Unobservable+1 {
			t.Errorf("%s: summary %+v, before %+v", name, after.Summary, before.Summary)
		}
		if !strings.Contains(strings.Join(after.Confidence, "\n"), "What the audit policy may keep out of it reads Unobservable") {
			t.Errorf("%s: confidence %q", name, after.Confidence)
		}
	}
	for name, args := range map[string][]string{"given": {"--db", plain, "--audit-policy-file", policy}, "stored": {"--db", stored}} {
		args = append(args, "--cluster", "fixture", "--snapshot-file", fixtureSnapshot, "--max-audit-lag", everLag)
		explained, _ := askMCP(t, args...).explained("fixture", "ServiceAccount:demo/excess")
		explained.Subject = rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}
		if got := verdictsIn([]report.SubjectReport{explained})[key]; got != want[key] {
			t.Errorf("mcp, %s: %q, want %q", name, got, want[key])
		}
		ui, _, _, stop := startServe(t, append(args, "--listen", "127.0.0.1:0", "--health-listen", "")...)
		_, body := get(t, "http://"+ui+"/api/v1/view", nil)
		stop()
		view := decode[struct{ Report report.Report }](t, body)
		got := verdictsIn(view.Report.Subjects) // and those of the control plane
		for k := range want {
			if got[k] != want[k] {
				t.Errorf("serve, %s: %s: got %q, want %q", name, k, got[k], want[k])
			}
		}
	}
	for db, kept := range map[string]bool{plain: false, stored: true} {
		out, err := generate(t, db, "--subject", "ServiceAccount:demo/excess")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, `resources: ["secrets"]`) != kept {
			t.Errorf("generate keeps get secrets: %v, want %v\n%s", !kept, kept, out)
		}
	}
}

// A policy that cannot be read ends every command with exit code 2, before it
// touches the database: what it leaves out would read Unused.
func TestAnUnreadablePolicyIsNoAnswer(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"typo.yaml":  strings.Replace(noSecretReads, "users:", "user:", 1),
		"level.yaml": strings.Replace(noSecretReads, "level: None", "level: Nothing", 1),
		"kind.yaml":  "apiVersion: v1\nkind: ConfigMap\n",
		"empty.yaml": "",
		"after.yaml": excessRole,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for command, args := range map[string][]string{
		"report":   nil,
		"generate": {"--all"},
		"check":    {"--after", "after.yaml"},
		"serve":    {"--listen", "127.0.0.1:0", "--health-listen", ""},
		"mcp":      nil,
		"collect":  {"--audit-log", "after.yaml", "--no-snapshot", "--metrics-listen", ""},
	} {
		for _, file := range []string{"typo.yaml", "level.yaml", "kind.yaml", "empty.yaml", "missing.yaml"} {
			stdout, stderr, code := kbg(t, dir, append([]string{command, "--db", "kbg.db", "--audit-policy-file", file}, args...)...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, " "+command+": audit policy") || !strings.Contains(stderr, file) {
				t.Errorf("%s with %s: exit %d, stdout %q, stderr %q; want exit 2 and the file named", command, file, code, stdout, stderr)
			}
			if _, err := os.Stat(filepath.Join(dir, "kbg.db")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s with %s made the database: %v", command, file, err)
			}
		}
	}
}
