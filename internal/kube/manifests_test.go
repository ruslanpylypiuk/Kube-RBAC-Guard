package kube

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadManifests(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const v1 = "apiVersion: rbac.authorization.k8s.io/v1\n"
	write("app/role.yaml", role+"---\n# nothing\n---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n---\n- hosts: all\n")
	write("app/deep/binding.yml", v1+"kind: RoleBinding\nmetadata: {name: b, namespace: app}\nroleRef: {kind: Role, name: r}\nsubjects: [{kind: User, name: alice}]\n")
	write("app/list.json", `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"c","namespace":"app"}}]}`)
	write("app/.git/role.yaml", "not: [closed")
	write("app/README.md", "not: [closed")
	write("app/iam.yaml", "apiVersion: iam.aws.crossplane.io/v1beta1\nkind: Role\nmetadata: {name: r}\n")
	twice := write("twice.txt", role)
	other := write("other.yaml", strings.Replace(role, "[get]", "[list]", 1))
	bare := write("bare.yaml", v1+"kind: Role\nmetadata: {name: r}\n")
	nameless := write("nameless.yaml", v1+"kind: ClusterRole\nmetadata: {labels: {a: b}}\n")
	wrong := write("wrong.yaml", v1+"kind: ClusterRole\nmetadata: {name: c}\nrules: {verbs: [get]}\n")
	template := write("template.yaml", v1+"kind: ClusterRole\nmetadata:\n  name: {{ include \"x\" . }}\n")
	app := filepath.Join(dir, "app")

	for name, tc := range map[string]struct {
		paths            []string
		stdin, namespace string
		want             string // the refs, or part of the error
	}{
		"a directory":              {paths: []string{app}, want: "[ClusterRole c Role app/r RoleBinding app/b]"},
		"a file read twice":        {paths: []string{app, twice}, want: "[ClusterRole c Role app/r RoleBinding app/b]"},
		"standard input":           {paths: []string{"-"}, stdin: role, want: "[Role app/r]"},
		"two versions of one role": {paths: []string{app, other}, want: "Role app/r is in " + filepath.Join(app, "role.yaml") + " too, and differs"},
		"no namespace":             {paths: []string{bare}, want: "Role r names no namespace: pass --namespace"},
		"the namespace given":      {paths: []string{bare}, namespace: "team", want: "[Role team/r]"},
		"no name":                  {paths: []string{nameless}, want: "a ClusterRole has no metadata.name"},
		"rules that are no list":   {paths: []string{wrong}, want: wrong + ": ClusterRole c: "},
		"a template":               {paths: []string{template}, want: "render a Helm chart or a Kustomize overlay first"},
		"a missing file":           {paths: []string{filepath.Join(dir, "none")}, want: "no such file"},
		"nothing of RBAC":          {paths: []string{"-"}, stdin: "kind: ConfigMap\n", want: "[]"},
	} {
		s, err := ReadManifests(tc.paths, strings.NewReader(tc.stdin), tc.namespace)
		got := fmt.Sprint(s.Refs())
		if err != nil {
			got = err.Error()
		}
		if got != tc.want && (err == nil || !strings.Contains(got, tc.want)) {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}
