package kube

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const role = `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: r, namespace: app}
rules: [{apiGroups: [""], resources: [pods], verbs: [get]}]
`

// A snapshot file is what kubectl writes, as YAML or JSON, in documents or a
// List; other kinds and empty documents are passed over.
func TestParseSnapshotReadsWhatKubectlWrites(t *testing.T) {
	for name, c := range map[string]struct {
		doc                                        string
		roles, clusterRoles, bindings, clusterBind int
	}{
		"documents": {role + "---\n---\nnull\n---\n" + `kind: ClusterRole
metadata: {name: c}
---
kind: RoleBinding
metadata: {name: b, namespace: app}
roleRef: {kind: Role, name: r}
subjects: [{kind: User, name: alice}]
---
kind: ConfigMap
metadata: {name: x}
`, 1, 1, 1, 0},
		"nested lists": {`kind: List
items:
- kind: ClusterRoleBindingList
  items:
  - kind: ClusterRoleBinding
    metadata: {name: crb}
    roleRef: {kind: ClusterRole, name: c}
- kind: RoleList
  items: [{kind: Role, metadata: {name: r, namespace: app}}, {kind: Role, metadata: {name: r2, namespace: app}}]
`, 2, 0, 0, 1},
		"JSON": {`{"kind":"ClusterRole","metadata":{"name":"c"},"rules":[]}`, 0, 1, 0, 0},
	} {
		s, err := ParseSnapshot([]byte(c.doc))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(s.Roles) != c.roles || len(s.ClusterRoles) != c.clusterRoles || len(s.RoleBindings) != c.bindings || len(s.ClusterRoleBindings) != c.clusterBind {
			t.Errorf("%s: %d roles, %d cluster roles, %d bindings, %d cluster bindings, want %d %d %d %d", name,
				len(s.Roles), len(s.ClusterRoles), len(s.RoleBindings), len(s.ClusterRoleBindings), c.roles, c.clusterRoles, c.bindings, c.clusterBind)
		}
	}
	s, err := ParseSnapshot([]byte(role))
	if err != nil || len(s.Roles) != 1 || len(s.Roles[0].Rules) != 1 || s.Roles[0].Rules[0].Verbs[0] != "get" || s.Roles[0].Namespace != "app" {
		t.Errorf("role read as %+v, %v", s.Roles, err)
	}
}

// A file that is not RBAC, or not readable as objects, is refused rather
// than read as a cluster with no grants, whose report would have nothing.
func TestParseSnapshotRefusesWhatItCannotRead(t *testing.T) {
	for name, c := range map[string]struct{ doc, want string }{
		"no RBAC object":          {"kind: ConfigMap\n---\nkind: ConfigMap\n---\nmetadata: {name: x}\n", "no Role, ClusterRole, RoleBinding or ClusterRoleBinding (it holds 1 without a kind, 2 ConfigMap)"},
		"empty":                   {"", "no Role, ClusterRole, RoleBinding or ClusterRoleBinding; write the snapshot with kubectl get"},
		"not YAML":                {"kind: Role\n  metadata: [\n", ""},
		"a scalar document":       {role + "---\njust text\n", ""},
		"rules that are a map":    {"kind: Role\nmetadata: {name: r}\nrules: {verbs: [get]}\n", ""},
		"a bad item in a List":    {"kind: List\nitems:\n- kind: Role\n  metadata: {name: r}\n- kind: ClusterRole\n  rules: 5\n", ""},
		"a binding's bad roleRef": {"kind: ClusterRoleBinding\nmetadata: {name: b}\nroleRef: [x]\n", ""},
	} {
		if _, err := ParseSnapshot([]byte(c.doc)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
}

func TestReadSnapshotFileNamesTheFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadSnapshotFile(filepath.Join(dir, "missing.yaml")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	path := filepath.Join(dir, "snap.yaml")
	if err := os.WriteFile(path, []byte("kind: ConfigMap\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshotFile(path); err == nil || !strings.HasPrefix(err.Error(), path+": no Role") {
		t.Errorf("a file of no RBAC: %v", err)
	}
	if err := os.WriteFile(path, []byte(role), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := ReadSnapshotFile(path); err != nil || len(s.Roles) != 1 {
		t.Errorf("a role: %+v, %v", s, err)
	}
}
