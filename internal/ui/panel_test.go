package ui

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

// Kubernetes takes an RBAC name with quotes, $( ), ; and line breaks, and
// the panel's copy buttons put such names into commands an admin pastes into
// a shell and YAML they apply. The shell must read each name as one word,
// YAML as one value, and a name with a line break gets nothing to copy.
func TestPanelCopiesQuoteNames(t *testing.T) {
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: app, namespace: demo}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: "x$(id);rm -rf ~'q", namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: app}
  subjects: [{kind: ServiceAccount, name: evil, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: "y\nkubectl delete ns demo", namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: app}
  subjects: [{kind: ServiceAccount, name: nl, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: "--all", namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: app}
  subjects: [{kind: ServiceAccount, name: flag, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: "r$(id)", namespace: demo}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: "r$(id)", namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: "r$(id)"}
  subjects: [{kind: ServiceAccount, name: app, namespace: demo}, {kind: Group, name: "ops: #1"}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: "n\u2028rules: []", namespace: demo}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: nb, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: "n\u2028rules: []"}
  subjects: [{kind: ServiceAccount, name: app2, namespace: demo}]
`))
	if err != nil {
		t.Fatal(err)
	}
	app := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "app"}
	app2 := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "app2"}
	w := rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 2, EventsCounted: 2})
	view := View{Report: report.Build(analyze.Analyze(snap, []rbac.Usage{use(app, "get", "pods", "demo"), use(app2, "get", "pods", "demo")},
		w, analyze.Options{IncludeSystem: true}), t0), GeneratedAt: t0}
	got := panelCopies(t, view)

	for _, c := range []struct{ id, copy string }{
		{"demo/evil", `kubectl delete 'rolebinding/x$(id);rm -rf ~'\''q' -n demo`},
		{"demo/flag", `kubectl delete rolebinding/--all -n demo`},
		{"demo/app", `#   kubectl patch 'role/r$(id)' -n demo --type merge --patch-file narrowed.yaml`},
		{"group/ops: #1", `# kubectl edit 'rolebinding/r$(id)' -n demo`},
		{"group/ops: #1", `  name: "ops: #1"`},
	} {
		if !slices.ContainsFunc(got[c.id].Copies, func(s string) bool { return slices.Contains(strings.Split(s, "\n"), c.copy) }) {
			t.Errorf("%s: no copy has the line %q; copies %q", c.id, c.copy, got[c.id].Copies)
		}
	}
	// a line break in the binding's or the role's name: nothing with it to copy, and the panel says why
	for id, planted := range map[string]string{"demo/nl": "delete ns", "demo/app2": "\u2028"} {
		p := got[id]
		if slices.ContainsFunc(p.Copies, func(s string) bool { return strings.Contains(s, planted) }) || !strings.Contains(p.Text, "control characters") {
			t.Errorf("%s: copies %q, want none with %q and a warning in %q", id, p.Copies, planted, p.Text)
		}
	}
}

type panelText struct {
	Copies []string // what each copy button puts on the clipboard
	Text   string   // the panel's text
}

// RBAC takes a ServiceAccount by its username, as a User, and the report has
// a subject for each spelling. The panel of one says that the other holds
// more and links to it; the panel of a workload whose account is bound only
// by its username said that no binding names it.
func TestPanelLinksBothSpellingsOfAServiceAccount(t *testing.T) {
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: reader}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: by-name}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: reader}
  subjects:
  - {kind: ServiceAccount, name: both, namespace: demo}
  - {kind: ServiceAccount, name: plain, namespace: demo}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: by-username}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
  subjects:
  - {kind: User, apiGroup: rbac.authorization.k8s.io, name: "system:serviceaccount:demo:both"}
  - {kind: User, apiGroup: rbac.authorization.k8s.io, name: "system:serviceaccount:demo:app"}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: cluster-admin}
  rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
`))
	if err != nil {
		t.Fatal(err)
	}
	w := rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 2, EventsCounted: 2}
	view := View{Report: report.Build(analyze.Analyze(snap, nil, w, analyze.Options{}), t0), GeneratedAt: t0, WorkloadsRead: true,
		Workloads: []kube.Workload{{Namespace: "demo", Kind: "Deployment", Name: "web", ServiceAccount: "app", Pods: []string{"web-1"}}}}
	var got map[string]struct{ Text, Link string }
	runModel(t, view, panelJS(t)+`const m = M.buildModel(view, ''), res = {};
for (const node of m.nodes) {
  const panel = {};
  P.drawPanel(panel, node, m);
  const link = /<button class="link" type="button" data-id="([^"]*)"/.exec(panel.innerHTML);
  res[node.id] = { text: panel.innerHTML.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' '), link: link ? link[1] : '' };
}
out(res);`, &got)
	const holdsMore, isSA = "Other bindings name this ServiceAccount by its username", "This is a ServiceAccount."
	for id, want := range map[string]struct{ link, text string }{
		"demo/web":                             {"user/system:serviceaccount:demo:app", holdsMore},
		"demo/both":                            {"user/system:serviceaccount:demo:both", holdsMore},
		"user/system:serviceaccount:demo:app":  {"demo/web", isSA},
		"user/system:serviceaccount:demo:both": {"demo/both", isSA},
		"demo/plain":                           {},
	} {
		g, ok := got[id]
		if !ok || g.Link != want.link || !strings.Contains(g.Text, want.text) || want.text == "" && (strings.Contains(g.Text, holdsMore) || strings.Contains(g.Text, isSA)) {
			t.Errorf("%s: link %q, text %.300q; want a link to %q and %q", id, g.Link, g.Text, want.link, want.text)
		}
	}
	if strings.Contains(got["demo/web"].Text, "names this identity") {
		t.Errorf("demo/web, bound by its username alone: %.300q", got["demo/web"].Text)
	}
}

// panelCopies draws the panel of each identity in view with web/panel.js and
// returns its copies and text by node id.
func panelCopies(t *testing.T, view View) map[string]panelText {
	t.Helper()
	got := map[string]panelText{}
	runModel(t, view, panelJS(t)+`globalThis.window = { isSecureContext: true };
globalThis.setTimeout = () => {};
let clip;
Object.defineProperty(globalThis, 'navigator', { value: { clipboard: { writeText: async s => { clip = s; } } } });
const text = h => h.replace(/<[^>]*>/g, '').replace(/&(amp|lt|gt|quot|#39);/g, (_, e) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" })[e]);
const m = M.buildModel(view, '');
const res = {};
for (const node of m.nodes) {
  const panel = {};
  P.drawPanel(panel, node, m);
  const h = panel.innerHTML;
  // a copy button in an advice copies the block that follows the advice
  const copies = [...h.matchAll(/<button class="copy" type="button">[^<]*<\/button><\/p>(<pre class="yaml">[\s\S]*?<\/pre>)/g)].map(x => text(x[1]));
  for (const [, b] of h.matchAll(/data-binding="(\d+)"/g)) {
    clip = undefined;
    P.handleCopy({ dataset: { binding: b }, textContent: 'Copy' }, node);
    await null;
    copies.push(clip);
  }
  res[node.id] = { copies, text: text(h) };
}
out(res);`, &got)
	return got
}

// panelJS imports panel.js as P, for runModel.
func panelJS(t *testing.T) string {
	t.Helper()
	panel, err := filepath.Abs("web/panel.js")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := json.Marshal("file://" + filepath.ToSlash(panel))
	return `globalThis.document = { createElement: () => ({ getContext: () => ({}) }) };
const P = await import(` + string(src) + `);
`
}

// A wildcard rule is one permission, so an identity bound to cluster-admin
// that used one verb on one resource read "Uses all 1 granted permissions.
// Nothing to trim." Its panel must say what it used and that it holds
// dangerous access it did not use. And a role whose every rule goes is
// removed, not narrowed: no copy offers it with no rules.
func TestPanelTellsWhatAWildcardUsed(t *testing.T) {
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: everything}
  rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: runner-admin}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: everything}
  subjects: [{kind: ServiceAccount, name: runner, namespace: ci}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: old, namespace: demo}
  rules: [{apiGroups: [""], resources: [services], verbs: [get]}, {apiGroups: [""], resources: [configmaps], verbs: [list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: old, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: old}
  subjects: [{kind: ServiceAccount, name: old, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: app, namespace: demo}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: app, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: app}
  subjects: [{kind: ServiceAccount, name: old, namespace: demo}]
`))
	if err != nil {
		t.Fatal(err)
	}
	runner := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "ci", Name: "runner"}
	old := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "old"}
	in := Inputs{Cluster: "kind", Snapshot: snap, Workloads: []kube.Workload{}, At: t0,
		Usage:  []rbac.Usage{use(runner, "patch", "deployments.apps", "ci"), use(old, "get", "pods", "demo")},
		Window: rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 2, EventsCounted: 2})}
	got := panelCopies(t, in.View(0))

	p := got["ci/runner"]
	if strings.Contains(p.Text, "Nothing to trim") || !strings.Contains(p.Text, "dangerous access it did not use") || !strings.Contains(p.Text, "patch deployments.apps") {
		t.Errorf("ci/runner panel says %q; want what it used and the dangerous access it did not", p.Text)
	}
	for _, c := range got["demo/old"].Copies {
		if strings.Contains(c, "rules: []") {
			t.Errorf("demo/old: a copy narrows role old to no rules:\n%s", c)
		}
	}
}
