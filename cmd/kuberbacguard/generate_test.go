package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

const fixtureSnapshot = "../../internal/report/testdata/snapshot.yaml"

// fixtureDB is a database holding the report fixture's usage.
func fixtureDB(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../internal/report/testdata/usage.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Window rbac.Window  `json:"window"`
		Usage  []rbac.Usage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "kbg.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Flush(context.Background(), in.Usage, in.Window, rbac.Cursor{Source: "file"}); err != nil {
		t.Fatal(err)
	}
	return db
}

func generate(t *testing.T, db string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := runGenerate(context.Background(), append([]string{"--db", db, "--cluster", "fixture", "--snapshot-file", fixtureSnapshot}, args...), &out)
	return out.String(), err
}

// The YAML for one identity applies as it is: its documents are the plan's
// roles and bindings, the rest comments that say what changes and how.
func TestGenerateWritesAppliableYAMLForOneIdentity(t *testing.T) {
	db := fixtureDB(t)
	out, err := generate(t, db, "--subject", "ServiceAccount:demo/excess")
	if err != nil {
		t.Fatal(err)
	}
	s, err := kube.ParseSnapshot([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Roles) != 1 || len(s.RoleBindings) != 1 || len(s.ClusterRoles) != 0 || len(s.ClusterRoleBindings) != 0 {
		t.Fatalf("want one Role and its RoleBinding, got %+v", s)
	}
	role := s.Roles[0]
	if role.Name != "kbg-sa-demo.excess" || role.Namespace != "demo" || role.Labels[rbac.PlanLabel] != role.Name {
		t.Errorf("role %s/%s labels %v", role.Namespace, role.Name, role.Labels)
	}
	verbs := map[string][]string{}
	for _, r := range role.Rules {
		for _, res := range r.Resources {
			verbs[res] = append(verbs[res], r.Verbs...)
		}
	}
	for res, want := range map[string][]string{"pods": {"get", "list", "watch"}, "pods/exec": {"create", "get"}, "secrets": nil} {
		slices.Sort(verbs[res])
		if !slices.Equal(verbs[res], want) {
			t.Errorf("%s: verbs %v, want the used ones, %v", res, verbs[res], want)
		}
	}
	for _, want := range []string{
		"# Leaves:\n#   RoleBinding demo/excess (Role demo/excess): subjects[0]; deleted at the end",
		"#        kubectl apply -f plan.yaml -l 'kuberbacguard.io/plan=kbg-sa-demo.excess'\n",
		"#        kubectl delete rolebinding/excess -n demo\n",
		"get secrets",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

// --all plans for the identities that have something taken away, JSON
// carries the steps, and an identity with no plan is an error.
func TestGenerateSelectsIdentities(t *testing.T) {
	db := fixtureDB(t)
	out, err := generate(t, db, "--all", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var ps report.Plans
	if err := json.Unmarshal([]byte(out), &ps); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range ps.Plans {
		got = append(got, p.Subject.String())
		if p.Skipped == "" && (len(p.Dropped)+len(p.Narrowed) == 0 || len(p.Steps) == 0) {
			t.Errorf("%s: takes nothing away or has no steps: %+v", p.Subject, p)
		}
	}
	if !slices.Contains(got, "ServiceAccount:demo/excess") || slices.Contains(got, "ServiceAccount:web/app") ||
		slices.Contains(got, "ServiceAccount:kube-system/coredns") {
		t.Errorf("--all planned for %v", got)
	}

	for _, tc := range []struct {
		args  []string
		usage bool
		want  string
	}{
		{nil, true, "pass --subject <identity> or --all"},
		{[]string{"--all", "--subject", "User:bob"}, true, "pass --subject <identity> or --all"},
		{[]string{"--subject", "Group:devs"}, true, "a Group makes no requests of its own"},
		{[]string{"--subject", "User:bob", "--format", "markdown"}, true, "--format must be yaml or json"},
		{[]string{"--subject", "User:nobody"}, false, "User:nobody: no plan: no binding names it"},
	} {
		_, err := generate(t, db, tc.args...)
		var ue usageError
		if err == nil || !strings.Contains(err.Error(), tc.want) || errors.As(err, &ue) != tc.usage {
			t.Errorf("%v: got %v, want %q (usage error %v)", tc.args, err, tc.want, tc.usage)
		}
	}
}
