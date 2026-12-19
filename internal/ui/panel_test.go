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
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

// Kubernetes takes an RBAC name with quotes, $( ), ; and line breaks, and
// the panel's copy buttons put such names into commands an admin pastes into
// a shell and YAML they apply. The shell must read each name as one word,
// YAML as one value, and a name with a line break gets nothing to copy.
func TestPanelCopiesQuoteNames(t *testing.T) {
	snap, err := kube.ParseSnapshot([]byte(`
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
	w := rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 2, EventsCounted: 2}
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

// panelCopies draws the panel of each identity in view with web/panel.js and
// returns its copies and text by node id.
func panelCopies(t *testing.T, view View) map[string]panelText {
	t.Helper()
	panel, err := filepath.Abs("web/panel.js")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := json.Marshal("file://" + filepath.ToSlash(panel))
	got := map[string]panelText{}
	runModel(t, view, `globalThis.document = { createElement: () => ({ getContext: () => ({}) }) };
globalThis.window = { isSecureContext: true };
globalThis.setTimeout = () => {};
let clip;
Object.defineProperty(globalThis, 'navigator', { value: { clipboard: { writeText: async s => { clip = s; } } } });
const P = await import(`+string(src)+`);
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
