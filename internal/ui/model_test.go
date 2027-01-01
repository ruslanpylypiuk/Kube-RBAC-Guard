package ui

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/analyze"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"

	rbacv1 "k8s.io/api/rbac/v1"
)

// The map's rings, the panel's meter and its "Uses X of Y" come from the
// counts web/model.js makes of a view. An unused permission in a binding that
// Kubernetes maintains along with its role is counted as managed, not as a
// removal candidate, and a role Kubernetes manages offers no rule edits. A
// binding of the operator's own to such a role still counts as unused: it can
// be removed.
func TestModelCountsManagedPermissionsApart(t *testing.T) {
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: system:basic-user, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules: [{apiGroups: [authorization.k8s.io], resources: [selfsubjectaccessreviews, selfsubjectrulesreviews], verbs: [create]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: system:basic-user, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:basic-user}
  subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: edit, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list, delete]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: ci-edit, namespace: ci}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
  subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: reader, namespace: ci}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: reader, namespace: ci}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: reader}
  subjects: [{kind: ServiceAccount, name: ci, namespace: ci}]
`))
	if err != nil {
		t.Fatal(err)
	}
	ci := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "ci", Name: "ci"}
	review := rbac.Usage{AccessKey: rbac.AccessKey{Cluster: "kind", Subject: ci, Verb: "create", APIGroup: "authorization.k8s.io", Resource: "selfsubjectaccessreviews"},
		Count: 3, FirstSeen: t0, LastSeen: t0}
	w := rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 5, EventsCounted: 5})
	usage := []rbac.Usage{review, use(ci, "list", "pods", "ci")}
	nodes := modelNodes(t, analyze.Analyze(snap, usage, w, analyze.Options{IncludeSystem: true}))
	if len(nodes) != 1 || nodes[0].ID != "ci/ci" {
		t.Fatalf("nodes %+v", nodes)
	}
	// system:basic-user: create selfsubjectaccessreviews used, create selfsubjectrulesreviews managed.
	// edit, bound by ci-edit, which is the operator's: list used, get and delete unused.
	// reader: list used, get unused.
	n := nodes[0]
	if n.Stats.Used != 3 || n.Stats.Unused != 3 || n.Stats.Managed != 1 || n.Stats.Unobs != 0 || n.Stats.Total != 7 {
		t.Errorf("stats %+v, want 3 used, 3 unused, 1 managed of 7", n.Stats)
	}
	// Only reader's rule can be narrowed; edit is restored by the API server.
	if n.Actions.Remove != 0 || n.Actions.Narrow != 1 {
		t.Errorf("actions %+v, want one rule to narrow", n.Actions)
	}

	// An excepted permission leaves the removal candidates, so the ring and
	// the counts, and is counted on its own.
	getPods, _ := rbac.PermissionScope(0, "get", "", "pods", "")
	reader := rbac.Exception{ID: "x", Cluster: "kind", Target: rbac.Target{Subject: ci,
		Binding: rbac.ObjectRef{Kind: rbac.KindRoleBinding, Namespace: "ci", Name: "reader"},
		Role:    rbac.ObjectRef{Kind: rbac.KindRole, Namespace: "ci", Name: "reader"}, Scope: getPods}}
	excepted := modelNodes(t, analyze.Analyze(snap, usage, w, analyze.Options{IncludeSystem: true, Exceptions: []rbac.Exception{reader}}))[0]
	if s := excepted.Stats; s.Used != 3 || s.Unused != 2 || s.Excepted != 1 || s.Managed != 1 || s.Total != 7 {
		t.Errorf("stats with an exception %+v, want 3 used, 2 unused, 1 excepted, 1 managed of 7", s)
	}
	// reader's rule now keeps get: nothing to narrow there.
	if a := excepted.Actions; a.Remove != 0 || a.Narrow != 0 {
		t.Errorf("actions with an exception %+v, want none", a)
	}
}

type modelNode struct {
	ID      string
	Stats   struct{ Used, Unused, Managed, Excepted, Unobs, Total int }
	Actions struct{ Remove, Narrow int }
}

// modelNodes runs web/model.js with node on the view of res and returns its
// nodes' counts.
func modelNodes(t *testing.T, res analyze.Result) []modelNode {
	t.Helper()
	view := View{Report: report.Build(res, t0), GeneratedAt: t0,
		Workloads: []Workload{{Namespace: "ci", Kind: "Deployment", Name: "ci", ServiceAccount: "ci", Pods: []string{"ci-1"}}}}
	var nodes []modelNode
	runModel(t, view, `const m = M.buildModel(view, '');
out(m.nodes.map(n => ({ id: n.id, stats: n.stats, actions: n.actions })));`, &nodes)
	return nodes
}

// The page tells when a never-used permission was last used by matching old
// requests to it, as RBAC does: pods/* matches nothing.
func TestModelCoversWhatRBACMatches(t *testing.T) {
	type request struct {
		Verb           string `json:"verb"`
		APIGroup       string `json:"apiGroup"`
		Resource       string `json:"resource,omitempty"`
		NonResourceURL string `json:"nonResourceURL,omitempty"`
	}
	var granted, asked []request
	for _, verb := range []string{"get", "*"} {
		for _, group := range []string{"", "apps", "*"} {
			for _, resource := range []string{"pods", "pods/log", "pods/*", "*/log", "*/*", "*"} {
				granted = append(granted, request{Verb: verb, APIGroup: group, Resource: resource})
			}
		}
		for _, url := range []string{"/metrics", "/api*", "/api**", "*"} {
			granted = append(granted, request{Verb: verb, NonResourceURL: url})
		}
	}
	for _, verb := range []string{"get", "list"} {
		for _, group := range []string{"", "apps"} {
			for _, resource := range []string{"pods", "pods/log", "pods/exec", "nodes/log"} {
				asked = append(asked, request{Verb: verb, APIGroup: group, Resource: resource})
			}
		}
		for _, url := range []string{"/metrics", "/metrics/cadvisor", "/api", "/apis"} {
			asked = append(asked, request{Verb: verb, NonResourceURL: url})
		}
	}
	var got [][]bool
	runModel(t, map[string]any{"granted": granted, "asked": asked}, `out(view.granted.map(p => view.asked.map(o => M.covers(p, o))));`, &got)
	for i, p := range granted {
		rule := rbacv1.PolicyRule{Verbs: []string{p.Verb}, APIGroups: []string{p.APIGroup}, Resources: []string{p.Resource}}
		if p.NonResourceURL != "" {
			rule = rbacv1.PolicyRule{Verbs: []string{p.Verb}, NonResourceURLs: []string{p.NonResourceURL}}
		}
		for j, o := range asked {
			want := rbac.VerbMatches(&rule, o.Verb)
			if o.NonResourceURL != "" {
				want = want && rbac.NonResourceURLMatches(&rule, o.NonResourceURL)
			} else {
				_, sub, _ := strings.Cut(o.Resource, "/")
				want = want && rbac.APIGroupMatches(&rule, o.APIGroup) && rbac.ResourceMatches(&rule, o.Resource, sub)
			}
			if got[i][j] != want {
				t.Errorf("%+v covers %+v: %v, want %v", p, o, got[i][j], want)
			}
		}
	}
}

// runModel runs js with node, with web/model.js imported as M and view as
// the parsed JSON of view. js calls out once with its result, which is
// decoded into result.
func runModel(t *testing.T, view any, js string, result any) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	body, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	model, err := filepath.Abs("web/model.js")
	if err != nil {
		t.Fatal(err)
	}
	src, _ := json.Marshal("file://" + filepath.ToSlash(model))
	script := `import * as M from ` + string(src) + `;
let input = '';
for await (const chunk of process.stdin) input += chunk;
const view = JSON.parse(input);
const out = v => console.log(JSON.stringify(v));
` + js
	cmd := exec.Command(node, "--input-type=module", "-e", script)
	cmd.Stdin = bytes.NewReader(body)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, stderr.String())
	}
	if err := json.Unmarshal(out, result); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// A rule another binding of the same role still uses stays in the role: the
// page offers no rule edit for it, and knows so from the server's flag, not
// from the wording of the note.
func TestModelKeepsSharedRules(t *testing.T) {
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: pod-reader}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: a, namespace: a}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pod-reader}
  subjects: [{kind: ServiceAccount, name: a, namespace: a}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: b, namespace: b}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pod-reader}
  subjects: [{kind: ServiceAccount, name: b, namespace: b}]
`))
	if err != nil {
		t.Fatal(err)
	}
	a := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "a", Name: "a"}
	w := rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 1, EventsCounted: 1})
	view := View{Report: report.Build(analyze.Analyze(snap, []rbac.Usage{use(a, "get", "pods", "a")}, w, analyze.Options{IncludeSystem: true}), t0)}
	for i := range view.Report.Subjects {
		for j := range view.Report.Subjects[i].Bindings {
			for k := range view.Report.Subjects[i].Bindings[j].Rules {
				view.Report.Subjects[i].Bindings[j].Rules[k].Note = ""
			}
		}
	}
	var actions map[string]struct{ Remove, Narrow int }
	runModel(t, view, `out(Object.fromEntries(M.buildModel(view, '').nodes.map(n => [n.id, n.actions])));`, &actions)
	// a narrows its rule to get; b's unused rule stays for a.
	if actions["a/a"].Narrow != 1 || actions["b/b"].Narrow != 0 || actions["b/b"].Remove != 0 {
		t.Errorf("actions %+v, want a rule to narrow for a/a only", actions)
	}
}

// candidatesView is a cluster with each kind of removal candidate:
//
//	kube-system/ctrl  Kubernetes' own binding and role, never used: nothing to remove
//	kube-system/helm  its own binding to the managed cluster-admin, never used: delete the binding
//	demo/app          uses get pods of its role app: narrow it to get
//	demo/old          its binding old never used: delete it; also in shared, which app uses: leave it
//	ci/runner         a workload in ci with no bindings
func candidatesView(t *testing.T) View {
	t.Helper()
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: system:controller:ctrl, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules: [{apiGroups: [""], resources: [nodes], verbs: [get, list, watch]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: system:controller:ctrl, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: system:controller:ctrl}
  subjects: [{kind: ServiceAccount, name: ctrl, namespace: kube-system}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: cluster-admin, annotations: {rbac.authorization.kubernetes.io/autoupdate: "true"}}
  rules: [{apiGroups: [""], resources: [secrets], verbs: [get, list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: helm-admin}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
  subjects: [{kind: ServiceAccount, name: helm, namespace: kube-system}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: app, namespace: demo}
  rules: [{apiGroups: [""], resources: [pods], verbs: [get, list, watch, patch, delete]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: app, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: app}
  subjects: [{kind: ServiceAccount, name: app, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: old, namespace: demo}
  rules: [{apiGroups: [""], resources: [configmaps], verbs: [get, list, watch]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: old, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: old}
  subjects: [{kind: ServiceAccount, name: old, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: events, namespace: demo}
  rules: [{apiGroups: [""], resources: [events], verbs: [create]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: shared, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: events}
  subjects: [{kind: ServiceAccount, name: app, namespace: demo}, {kind: ServiceAccount, name: old, namespace: demo}]
`))
	if err != nil {
		t.Fatal(err)
	}
	app := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "app"}
	usage := []rbac.Usage{use(app, "get", "pods", "demo"), use(app, "create", "events", "demo")}
	w := rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 3, EventsCounted: 3})
	return View{Report: marked(analyze.Analyze(snap, usage, w, analyze.Options{IncludeSystem: true})), GeneratedAt: t0, Coverage: coverage(w),
		Workloads: []Workload{
			{Namespace: "demo", Kind: "Deployment", Name: "app", ServiceAccount: "app", Pods: []string{"app-1"}},
			{Namespace: "ci", Kind: "Deployment", Name: "runner", ServiceAccount: "runner", Pods: []string{"runner-1"}},
		}}
}

// "Hide system identities" hides every system identity, kube-system's
// workloads and accounts included, even one holding a removal candidate.
func TestModelHidesAllSystemIdentities(t *testing.T) {
	var got struct {
		SystemCount int
		Hidden      []string
	}
	// and what Kubernetes names for itself, but not a group of the operator's,
	// or a ServiceAccount that a binding names by its username
	view := candidatesView(t)
	for _, s := range []rbac.Subject{{Kind: rbac.KindGroup, Name: "system:authenticated"}, {Kind: rbac.KindGroup, Name: "admins"},
		{Kind: rbac.KindUser, Name: "system:serviceaccount:demo:bot"}} {
		view.Report.Subjects = append(view.Report.Subjects, report.SubjectReport{Subject: s})
	}
	markSystem(view.Report.Subjects)
	runModel(t, view, `const m = M.buildModel(view, '');
out({ systemCount: m.systemCount, hidden: m.nodes.filter(n => n.system).map(n => n.id) });`, &got)
	if want := "kube-system/ctrl,kube-system/helm,group/system:authenticated"; got.SystemCount != 3 || strings.Join(got.Hidden, ",") != want {
		t.Errorf("hidden %d %v, want %s", got.SystemCount, got.Hidden, want)
	}
}

// The labels say what an idle threshold did: "unused in the last week"
// when it moved the window, and when the window is shorter, how long was
// observed instead of a threshold that did not apply.
func TestModelIdleLabels(t *testing.T) {
	view := candidatesView(t)
	view.IdlePresets = idleList
	var got map[string]struct {
		Idle, UnusedLabel, Within string
	}
	// the hour-long window: a week covers all of it; then as if the server had moved it
	runModel(t, view, `const r = {};
for (const idle of ['', '3d', '7d']) r['short ' + idle] = M.buildModel(view, idle);
view.report.window.observedFrom = view.report.window.start;
r['moved 7d'] = M.buildModel(view, '7d');
r['moved 30d'] = M.buildModel(view, '30d');
out(Object.fromEntries(Object.entries(r).map(([k, m]) => [k, { idle: m.idle, unusedLabel: m.unusedLabel, within: m.within }])));`, &got)
	want := map[string][3]string{
		"short ":    {"", "unused", ""},
		"short 3d":  {"", "unused in the 1h 0m observed", " in the 1h 0m observed"},
		"short 7d":  {"", "unused in the 1h 0m observed", " in the 1h 0m observed"},
		"moved 7d":  {"7d", "unused in the last week", " in the last week"},
		"moved 30d": {"30d", "unused in the last month", " in the last month"},
	}
	for k, w := range want {
		if g := got[k]; g.Idle != w[0] || g.UnusedLabel != w[1] || g.Within != w[2] {
			t.Errorf("%s: %+v, want %q", k, g, w)
		}
	}
	var labels []string
	runModel(t, view, `out(M.buildModel(view, '').idlePresets.map(p => p.label + ' / ' + p.last));`, &labels)
	if want := []string{"3 days / the last 3 days", "1 week / the last week", "1 month / the last month"}; !slices.Equal(labels, want) {
		t.Errorf("preset labels %q, want %q", labels, want)
	}
}

// Each identity knows the bindings it can be taken out of, and which of them
// no subject used, so they can be deleted whole.
func TestModelRemovals(t *testing.T) {
	var got map[string][]string
	runModel(t, candidatesView(t), `const m = M.buildModel(view, '');
out(Object.fromEntries(m.nodes.map(n => [n.id, n.removals.map(r => (r.whole ? 'delete ' : 'leave ') + r.binding.binding.name)])));`, &got)
	want := map[string]string{"kube-system/ctrl": "", "kube-system/helm": "delete helm-admin", "demo/app": "", "demo/old": "delete old,leave shared", "ci/runner": ""}
	for id, w := range want {
		if g := strings.Join(got[id], ","); g != w {
			t.Errorf("%s: removals %q, want %q", id, g, w)
		}
	}
}

// The candidates list and the empty search put an identity with a binding
// to delete first, then the most never-used permissions; one with nothing
// to remove is not a candidate.
func TestModelRanksCandidates(t *testing.T) {
	var got []string
	runModel(t, candidatesView(t), `const m = M.buildModel(view, '');
out(M.rankCandidates(m.nodes).map(n => n.id + ': ' + M.candidateText(n)));`, &got)
	want := []string{
		"demo/old: delete a binding · leave a binding · 4 never used",
		"kube-system/helm: delete a binding · 2 never used",
		"demo/app: 4 never used",
	}
	if !slices.Equal(got, want) {
		t.Errorf("ranked\n%q\nwant\n%q", got, want)
	}
}

// Search finds identities by their own names first, then by the roles,
// bindings and resources they hold, and says through which.
func TestModelSearch(t *testing.T) {
	var got map[string][]string
	runModel(t, candidatesView(t), `const m = M.buildModel(view, '');
out(Object.fromEntries(['app', 'cluster-admin', 'secrets', 'shared', 'demo', 'nothing', ' '].map(q => [q, M.search(m.nodes, q).map(h => h.node.id + (h.via ? ' via ' + h.via : ''))])));`, &got)
	want := map[string][]string{
		"app":           {"demo/app"},
		"cluster-admin": {"kube-system/helm via role cluster-admin"},
		"secrets":       {"kube-system/helm via holds secrets"},
		"shared":        {"demo/app via binding shared", "demo/old via binding shared"},
		"demo":          {"demo/app", "demo/old"},
		"nothing":       {},
		" ":             {},
	}
	for q, w := range want {
		if !slices.Equal(got[q], w) {
			t.Errorf("%q found %q, want %q", q, got[q], w)
		}
	}
}

// risksView is a cluster with something for each part of the Dangerous list:
//
//	demo/ci             secrets: never used; cluster-admin: one get pods, so its wildcard can be narrowed
//	kube-system/helm    secrets never used, hidden with the system identities
//	system:authenticated  may list secrets: everyone, so never hidden
func risksView(t *testing.T) View {
	t.Helper()
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: mixed, namespace: demo}
  rules: [{apiGroups: [""], resources: [secrets, pods], verbs: [get, list]}, {apiGroups: [""], resources: [pods], verbs: [create, patch]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: mixed, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: mixed}
  subjects: [{kind: ServiceAccount, name: ci, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: admin-ish}
  rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: admin-ish}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: admin-ish}
  subjects: [{kind: ServiceAccount, name: ci, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata: {name: secrets}
  rules: [{apiGroups: [""], resources: [secrets], verbs: [list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: all}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: secrets}
  subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: system:authenticated}, {kind: ServiceAccount, name: helm, namespace: kube-system}]
`))
	if err != nil {
		t.Fatal(err)
	}
	ci := rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "ci"}
	w := rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 1, EventsCounted: 1})
	return View{Report: marked(analyze.Analyze(snap, []rbac.Usage{use(ci, "get", "pods", "demo")}, w, analyze.Options{IncludeSystem: true})), GeneratedAt: t0}
}

// marked is the report of res with the subjects marked that a view marks.
func marked(res analyze.Result) report.Report {
	r := report.Build(res, t0)
	markSystem(r.Subjects)
	return r
}

// The Dangerous list follows "Hide system identities", counts the rows that
// hides, and keeps what everyone holds. Its number counts every row it
// lists to remove, narrow or review, so the badge matches the list.
func TestModelDangerLists(t *testing.T) {
	var got map[string]struct {
		N, Hidden              int
		Remove, Narrow, Review []string
		Panel                  []string
	}
	runModel(t, risksView(t), `const m = M.buildModel(view, '');
const lists = hide => {
  const d = M.dangerLists(m, hide), name = wild => r => r.node.id + ': ' + M.permissionsText(r.permissions) + '. ' + Object.values(M.actionOf(r, wild)).filter(Boolean).join('. ');
  return { n: d.n, hidden: d.hidden, remove: d.remove.map(name(false)), narrow: d.narrow.map(name(true)), review: d.review.map(r => r.node.id + ': ' + r.why) };
};
// the pinned panel's card reads the node's own rows
out({ on: lists(true), off: lists(false), panel: { panel: [M.actionOf(m.byId.get('group/system:authenticated').dangers.remove[0], false).text] } });`, &got)
	const (
		// no subject of the binding used it, so it goes whole
		everyone = "group/system:authenticated: list secrets. Delete ClusterRoleBinding all"
		helm     = "kube-system/helm: list secrets. Delete ClusterRoleBinding all"
		ciRead   = "demo/ci: get, list secrets. Remove from Role demo/mixed, rule 0. No other identity needs it there."
		ciCreate = "demo/ci: create, patch pods. Remove from Role demo/mixed, rule 1. No other identity needs it there."
		ciAdmin  = "demo/ci: * *.*. Replace the wildcard in ClusterRole admin-ish, rule 0, after checking for uses the log misses. List only what the identity uses. No other identity needs it there. The log cannot show: " +
			"verb * includes bind, checked when a binding is written, never logged as a request verb; +16 more."
		review = "group/system:authenticated: held by every signed-in identity and every ServiceAccount"
	)
	if want := []string{"Delete ClusterRoleBinding all"}; !slices.Equal(got["panel"].Panel, want) {
		t.Errorf("panel card %q, want %q", got["panel"].Panel, want)
	}
	delete(got, "panel")
	for name, want := range map[string]struct {
		n, hidden int
		remove    []string
	}{
		"on":  {5, 1, []string{everyone, ciRead, ciCreate}},
		"off": {6, 0, []string{everyone, helm, ciRead, ciCreate}},
	} {
		g := got[name]
		if g.N != want.n || g.Hidden != want.hidden {
			t.Errorf("%s: %d rows, %d hidden, want %d and %d", name, g.N, g.Hidden, want.n, want.hidden)
		}
		slices.Sort(g.Remove)
		slices.Sort(want.remove)
		if !slices.Equal(g.Remove, want.remove) {
			t.Errorf("%s: remove\n%s\nwant\n%s", name, strings.Join(g.Remove, "\n"), strings.Join(want.remove, "\n"))
		}
		if !slices.Equal(g.Narrow, []string{ciAdmin}) || !slices.Equal(g.Review, []string{review}) {
			t.Errorf("%s: narrow %q, review %q", name, g.Narrow, g.Review)
		}
	}
}

// A danger says which objects its rule names, as resourceNames limit it to
// those: the rule with the row's index in the row's own binding, not the one
// with that index in another binding of the identity.
func TestModelDangersNameTheirObjects(t *testing.T) {
	snap, err := rbactest.ParseSnapshot([]byte(`
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: some, namespace: demo}
  rules: [{apiGroups: [""], resources: [secrets], verbs: [get], resourceNames: [tls, ca]}, {apiGroups: [""], resources: [secrets], verbs: [list]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: some, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: some}
  subjects: [{kind: ServiceAccount, name: ci, namespace: demo}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: every, namespace: demo}
  rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}, {apiGroups: [""], resources: [secrets], verbs: [delete, list], resourceNames: [old]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: every, namespace: demo}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: every}
  subjects: [{kind: ServiceAccount, name: ci, namespace: demo}]
`))
	if err != nil {
		t.Fatal(err)
	}
	w := rbactest.Heard(rbac.Window{Cluster: "kind", Start: t0, End: t0.Add(time.Hour), EventsSeen: 1, EventsCounted: 1})
	view := View{Report: marked(analyze.Analyze(snap, nil, w, analyze.Options{IncludeSystem: true})), GeneratedAt: t0}
	var got struct{ List, Panel []string }
	runModel(t, view, `const m = M.buildModel(view, ''), d = M.dangerLists(m, true);
const rows = d => [...d.remove, ...d.narrow, ...d.review].map(r => r.binding.name + ' ' + r.ruleIndex + ': ' + (r.names || ['all']).join(' ')).sort();
out({ list: rows(d), panel: rows(m.byId.get('demo/ci').dangers) });`, &got)
	want := []string{"every 0: all", "every 1: old", "some 0: tls ca", "some 1: all"}
	if !slices.Equal(got.List, want) || !slices.Equal(got.Panel, want) {
		t.Errorf("the list names %q, the panel %q, want %q", got.List, got.Panel, want)
	}
}

// Only a never-used High or Critical permission is marked, and not one that
// is used, kept by an exception or restored by Kubernetes.
func TestModelMarksDangers(t *testing.T) {
	var got struct {
		CI    int
		Marks []bool
		Tip   string
		Text  string
	}
	runModel(t, risksView(t), `const m = M.buildModel(view, '');
const p = (verdict, level) => ({ verdict, risk: { level, id: 'read-secrets' } });
out({
  ci: m.byId.get('demo/ci').stats.danger,
  marks: [M.dangerOf(p('Unused', 'Critical')), M.dangerOf(p('Unused', 'High')), M.dangerOf(p('Unused', 'Medium')), M.dangerOf({ verdict: 'Unused' }),
    M.dangerOf(p('Used', 'High')), M.dangerOf(p('Excepted', 'High')), M.dangerOf(p('Unobservable', 'High')), M.dangerOf(p('Unused', 'High'), true)].map(Boolean),
  tip: M.dangerTip({ level: 'High', id: 'read-secrets' }, view.report.risks.catalogue),
  text: M.permissionsText(['a', 'b', 'c', 'd', 'e'].map(resource => ({ verb: 'get', resource, apiGroup: 'x.io' }))),
});`, &got)
	// get and list secrets, create pods; patch pods is Medium in one namespace
	if got.CI != 3 {
		t.Errorf("%d marks on demo/ci, want 3", got.CI)
	}
	if want := []bool{true, true, false, false, false, false, false, false}; !slices.Equal(got.Marks, want) {
		t.Errorf("marked %v, want %v", got.Marks, want)
	}
	if want := "High: Reads every credential stored in a Secret in reach."; got.Tip != want {
		t.Errorf("tooltip %q, want %q", got.Tip, want)
	}
	if want := "get a.x.io, b.x.io, c.x.io; +2 more"; got.Text != want {
		t.Errorf("permissions %q, want %q", got.Text, want)
	}
}

// Resources share a row of the chain only at the same level of a danger: the
// marker says the level of the row's first resource.
func TestModelGroupsRowsByDangerLevel(t *testing.T) {
	var got []string
	runModel(t, struct{}{}, `const p = (resource, level) => ({ verb: 'create', apiGroup: 'admissionregistration.k8s.io', resource, verdict: 'Unused', risk: { level, id: 'admission' } });
const binding = { binding: { kind: 'ClusterRoleBinding', name: 'b' }, role: { kind: 'ClusterRole', name: 'r' },
  rules: [{ permissions: [p('validatingwebhookconfigurations', 'High'), p('mutatingwebhookconfigurations', 'Critical'), p('mutatingadmissionpolicies', 'Critical')] }] };
out(M.groupRows(binding).map(r => r.verbs[0].danger.level + ' ' + r.names.join(' ')));`, &got)
	if want := []string{"High validatingwebhookconfigurations", "Critical mutatingwebhookconfigurations mutatingadmissionpolicies"}; !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
}

// A rule can hold any character, so resources share a row of the chain only
// when their group and verbs do, whatever the names are made of.
func TestModelGroupsRowsByWholeValues(t *testing.T) {
	var got []string
	runModel(t, struct{}{}, `const p = (verb, apiGroup, resource) => ({ verb, apiGroup, resource, verdict: 'Unobservable' });
const binding = { binding: { kind: 'ClusterRoleBinding', name: 'b' }, role: { kind: 'ClusterRole', name: 'r' },
  rules: [{ permissions: [p('get', '', 'nodes/proxy'), p('list', '', 'nodes/proxy'), p('get:Unobservable,list', '', 'pods'), p('use', 'a|b', 'c'), p('use', 'a', 'b|c')] }] };
out(M.groupRows(binding).map(r => [r.group, ...r.names, ...r.verbs.map(v => v.verb)].join(' ')));`, &got)
	if want := []string{" nodes/proxy get list", " pods get:Unobservable,list", "a|b c use", "a b|c use"}; !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
}

// The Dangerous list names an identity once, over all its rows, and keeps the
// worst identity first.
func TestModelGroupsDangersByIdentity(t *testing.T) {
	var got []string
	runModel(t, struct{}{}, `const r = (id, level) => ({ node: { id }, level });
out(M.byIdentity([r('a', 'Critical'), r('b', 'High'), r('a', 'Medium')]).map(g => g[0].node.id + ' ' + g.map(x => x.level).join(' ')));`, &got)
	if want := []string{"a Critical Medium", "b High"}; !slices.Equal(got, want) {
		t.Errorf("groups %q, want %q", got, want)
	}
}

// A held view says how long ago RBAC was read above its reasons, from the
// time the server names, so the view's bytes stay the same while it ages.
func TestModelHeldHead(t *testing.T) {
	view := candidatesView(t)
	var plain struct{ Held *Held }
	runModel(t, view, `out({ held: M.buildModel(view, '').held });`, &plain)
	if plain.Held != nil {
		t.Errorf("a view that is not held: held %+v", plain.Held)
	}
	view.Held = &Held{RBACReadAt: t0, WindowEnd: t0, Reasons: []string{"why"}}
	var got []string
	runModel(t, view, `const m = M.buildModel(view, ''), at = Date.parse(view.held.rbacReadAt);
out([m.held.reasons[0], M.heldHead(m.held, at + 30e3), M.heldHead(m.held, at + 2 * 36e5 + 24 * 6e4), M.heldHead(m.held, at + 3 * 864e5)]);`, &got)
	want := []string{"why", "Nothing is proposed. RBAC was read under a minute ago.", "Nothing is proposed. RBAC was read 2h 24m ago.",
		"Nothing is proposed. RBAC was read 3 days ago."}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
