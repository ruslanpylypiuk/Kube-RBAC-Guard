package ui

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// moduleURL is a front-end module as node imports it.
func moduleURL(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs("web/" + name)
	if err != nil {
		t.Fatal(err)
	}
	src, _ := json.Marshal("file://" + filepath.ToSlash(path))
	return string(src)
}

// The switcher's list tells each cluster's ages, marks the one shown, gives a
// held one its dot and its reasons, and takes no HTML from a name.
func TestSwitcherRows(t *testing.T) {
	list := []Cluster{
		{Name: "a", RBACCheckedAt: t0, RBACAge: new(int64(30)), AuditLag: new(int64(0))},
		{Name: "b", RBACCheckedAt: t0, RBACAge: new(int64(8640)), AuditLag: new(int64(11100)), Held: &Held{Reasons: []string{"why", "and why"}}},
		{Name: "<c>", Held: &Held{Reasons: []string{"There is no view"}}},
		{Name: "d", RBACCheckedAt: t0, Held: &Held{Reasons: []string{"dated later"}}},
	}
	var got struct{ Rows, Empty string }
	runModel(t, list, `globalThis.document = { createElement: () => ({ getContext: () => ({}) }) };
const { clusterRows } = await import(`+moduleURL(t, "clusters.js")+`);
out({ Rows: clusterRows(view, 'b'), Empty: clusterRows([], '') });`, &got)
	rows := strings.Split(strings.TrimSuffix(got.Rows, "</li>"), "</li>")
	if len(rows) != len(list) {
		t.Fatalf("%d rows: %s", len(rows), got.Rows)
	}
	for i, want := range [][]string{
		{`data-cluster="a">`, `<i class="">`, "RBAC read under a minute ago, log as recent"},
		{`data-cluster="b" aria-current="true" title="why. and why"`, `<i class="held">`, "Nothing proposed: RBAC read 2h 24m ago, log 3h 5m behind"},
		{`data-cluster="&lt;c&gt;"`, `<i class="held">`, "<b>&lt;c&gt;</b>", "No view: no RBAC is stored"},
		{`data-cluster="d"`, `<i class="held">`, "RBAC of unknown age, no log yet"},
	} {
		for _, part := range want {
			if !strings.Contains(rows[i], part) {
				t.Errorf("row %d lacks %q: %s", i, part, rows[i])
			}
		}
	}
	if !strings.Contains(got.Empty, "No collector has stored a cluster") {
		t.Errorf("no clusters: %s", got.Empty)
	}
}

// On a page of every cluster the dialogs name the cluster they are about; on
// a page of one they read as before.
func TestDialogsNameTheCluster(t *testing.T) {
	view := candidatesView(t)
	view.ExceptionDurations = durationList
	var got struct{ One, All []string }
	runModel(t, view, `globalThis.document = { createElement: () => ({ getContext: () => ({}) }) };
const P = await import(`+moduleURL(t, "panel.js")+`);
const target = h => h.match(/<p[^>]*class="target">(.*?)<\/p>/)[1].replace(/<[^>]*>/g, '');
const m = M.buildModel(view, ''), node = m.nodes.find(n => n.subject && n.subject.subject.kind === 'ServiceAccount');
const dialogs = cluster => {
  const model = { ...m, cluster };
  return [P.exceptForm(P.exceptTarget({ dataset: { except: 'subject' } }, node), node, model), P.planHtml(node, model, { error: 'no', status: 503 })].map(target);
};
out({ One: dialogs(''), All: dialogs('prod-eu') });`, &got)
	if len(got.One) != 2 {
		t.Fatalf("dialogs %q", got.One)
	}
	for i, one := range got.One {
		if strings.Contains(one, "cluster") || !strings.Contains(got.All[i], " in cluster prod-eu") || strings.Replace(got.All[i], " in cluster prod-eu", "", 1) != one {
			t.Errorf("one cluster: %q, every cluster: %q", one, got.All[i])
		}
	}
}

// The first request boot.js preloads is the one data.js then makes, so
// nothing is fetched twice.
func TestPreloadIsTheFirstRequest(t *testing.T) {
	boot, err := web.ReadFile("web/boot.js")
	if err != nil {
		t.Fatal(err)
	}
	var got [][2]string
	runModel(t, map[string]string{"boot": string(boot)}, `globalThis.localStorage = { getItem: () => null };
globalThis.matchMedia = () => ({ matches: false });
let asked;
globalThis.fetch = async url => { asked = url; return new Response('{}', { headers: { 'Content-Type': 'application/json' } }); };
const D = await import(`+moduleURL(t, "data.js")+`);
const res = [];
for (const [all, hash, idle, cluster] of [
  [false, '', '7d', ''], [false, '#idle=all&cluster=a', '', ''], [false, '#idle=3d', '3d', ''],
  [true, '', '7d', null], [true, '#cluster=prod%2Feu%26x', '7d', 'prod/eu&x'], [true, '#cluster=a&idle=all', '', 'a']]) {
  let link;
  globalThis.document = { documentElement: { dataset: all ? { allClusters: '' } : {} }, createElement: () => (link = {}), head: { append() {} } };
  globalThis.location = { hash };
  (0, eval)(view.boot);
  await (cluster === null ? D.loadClusters() : D.loadView(idle, '', cluster));
  res.push([link.href, asked]);
}
out(res);`, &got)
	want := []string{"api/v1/view?idle=7d", "api/v1/view", "api/v1/view?idle=3d", "api/v1/clusters",
		"api/v1/view?idle=7d&cluster=prod%2Feu%26x", "api/v1/view?cluster=a"}
	for i, w := range want {
		if i >= len(got) || got[i] != [2]string{w, w} {
			t.Errorf("case %d: preloaded and asked %q, want %q", i, got, w)
		}
	}
}
