package ui

import (
	"encoding/json"
	"path/filepath"
	"slices"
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
	var got struct{ Rows, Overview, Empty string }
	runModel(t, list, `globalThis.document = { createElement: () => ({ getContext: () => ({}) }) };
const { clusterRows } = await import(`+moduleURL(t, "clusters.js")+`);
out({ Rows: clusterRows(view, 'b'), Overview: clusterRows(view, ''), Empty: clusterRows([], '') });`, &got)
	rows := strings.Split(strings.TrimSuffix(got.Rows, "</li>"), "</li>")
	if len(rows) != len(list)+1 || !strings.Contains(rows[0], `data-cluster="">`) || !strings.Contains(rows[0], "All clusters") {
		t.Fatalf("%d rows: %s", len(rows), got.Rows)
	}
	if !strings.Contains(got.Overview, `data-cluster="" aria-current="true"`) || strings.Count(got.Overview, "aria-current") != 1 {
		t.Errorf("on the overview: %s", got.Overview)
	}
	rows = rows[1:]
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
	var got [][3]string
	runModel(t, map[string]string{"boot": string(boot)}, `globalThis.localStorage = { getItem: () => null };
globalThis.matchMedia = () => ({ matches: false });
let asked;
globalThis.fetch = async url => { asked = url; return new Response('{}', { headers: { 'Content-Type': 'application/json' } }); };
const D = await import(`+moduleURL(t, "data.js")+`);
const res = [];
for (const [all, hash, idle, cluster] of [
  [false, '', 'auto', ''], [false, '#idle=all&cluster=a', '', ''], [false, '#idle=3d', '3d', ''],
  [true, '', 'auto', null], [true, '#cluster=prod%2Feu%26x', 'auto', 'prod/eu&x'], [true, '#cluster=a&idle=all', '', 'a']]) {
  const links = [];
  globalThis.document = { documentElement: { dataset: all ? { allClusters: '' } : {} }, createElement: () => ({}), head: { append: l => links.push(l) } };
  globalThis.location = { hash };
  (0, eval)(view.boot);
  await (cluster === null ? D.loadClusters() : D.loadView(idle, '', cluster));
  res.push([links.filter(l => l.as === 'fetch').map(l => l.href).join(' '), asked, links.filter(l => l.as !== 'fetch').map(l => l.href).join(' ')]);
}
out(res);`, &got)
	// the overview's files are for a page of every cluster only
	for i, want := range [][2]string{{"api/v1/view?idle=auto"}, {"api/v1/view"}, {"api/v1/view?idle=3d"}, {"api/v1/clusters", "fleet.css fleet.js"},
		{"api/v1/view?idle=auto&cluster=prod%2Feu%26x", "fleet.css"}, {"api/v1/view?cluster=a", "fleet.css"}} {
		if i >= len(got) || got[i] != [3]string{want[0], want[0], want[1]} {
			t.Errorf("case %d: preloaded, asked and loaded beside it %q, want %q", i, got, want)
		}
	}
}

// Undo of several exceptions, one of which is gone already: the server then
// removes none and names it, so the page asks again for the rest. Any other
// refusal is an error.
func TestUndoRemovesWhatIsLeft(t *testing.T) {
	var got []struct {
		Asked []string
		Err   string
	}
	runModel(t, nil, `const D = await import(`+moduleURL(t, "data.js")+`);
const res = [];
for (const [ids, there, status] of [[['A', 'B', 'C'], ['A', 'C']], [['A'], []], [['A', 'B'], ['A', 'B'], 500]]) {
  const asked = [];
  let error = '';
  globalThis.fetch = async (url, { method }) => {
    asked.push(method + ' ' + url);
    const missing = new URL(url, 'http://x').searchParams.getAll('id').filter(id => !there.includes(id));
    if (status) return new Response('{"error":"no"}', { status });
    return missing.length ? new Response(JSON.stringify({ error: 'gone', missing }), { status: 404 }) : new Response(null, { status: 204 });
  };
  await D.removeExceptions(ids, 'a').catch(err => { error = err.message; });
  res.push({ asked, err: error });
}
out(res);`, &got)
	const url = "DELETE api/v1/exceptions?"
	for i, want := range []struct {
		asked []string
		err   string
	}{{[]string{url + "id=A&id=B&id=C&cluster=a", url + "id=A&id=C&cluster=a"}, ""}, {[]string{url + "id=A&cluster=a"}, ""},
		{[]string{url + "id=A&id=B&cluster=a"}, "No."}} {
		if i >= len(got) || !slices.Equal(got[i].Asked, want.asked) || got[i].Err != want.err {
			t.Errorf("case %d: %+v, want %+v", i, got, want)
		}
	}
}
