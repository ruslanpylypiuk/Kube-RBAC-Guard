package ui

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auth"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac/rbactest"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/report"
)

const day = 24 * time.Hour

// grown are inputs over 40 days of a log to end, in which a collector's reads
// date everything and one of them, at added, first found patch pods in the
// role demo/excess.
func grown(t *testing.T, end, added time.Time) Inputs {
	t.Helper()
	was, is := parsed(t, snapshotYAML), parsed(t, strings.Replace(snapshotYAML, "[get, list, delete]", "[get, list, delete, patch]", 1))
	start := end.Add(-40 * day)
	h := rbac.History{}
	for _, r := range []struct {
		s  rbac.Snapshot
		at time.Time
	}{{was, start.Add(-day)}, {is, added}} {
		h = rbac.Fold(h, rbac.ReadOf(r.s, r.at, rbac.Date{At: r.at, By: rbac.ByRead}), true)
	}
	used := use(rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: "demo", Name: "excess"}, "get", "pods", "demo")
	used.FirstSeen, used.LastSeen = end, end
	return Inputs{Cluster: "kind", Snapshot: is, Dates: &h, Usage: []rbac.Usage{used}, At: end,
		Window: rbactest.Heard(rbac.Window{Cluster: "kind", Start: start, End: end, EventsSeen: 2, EventsCounted: 2})}
}

// The page names the first day a threshold can judge a permission. It is when
// the server's window starts after the permission's date, whatever the log
// lacks in between.
func TestJudgedFromIsWhenTheWindowPasses(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	type permission struct {
		At     time.Time     `json:"at"`
		MS     int64         `json:"ms"`
		Window rbac.Window   `json:"window"`
		idle   time.Duration // MS
	}
	hours := func(n int) time.Duration { return time.Duration(rng.Intn(n)) * time.Hour }
	var all []permission
	for range 500 {
		w := rbactest.Heard(rbac.Window{Start: t0, End: t0.Add(40 * day)})
		p := permission{At: t0.Add(30*day + hours(240)), idle: 3*day + hours(240)}
		for range rng.Intn(5) {
			g := rbac.Gap{From: t0.Add(25*day + hours(360))}
			g.To = g.From.Add(hours(72))
			switch rng.Intn(6) {
			case 0:
				g.From = time.Time{}
			case 1:
				g.To = time.Time{}
			case 2:
				g.Class = "watch"
			case 3:
				g.Quiet = true
			}
			w.Gaps = append(w.Gaps, g)
		}
		p.MS, p.Window = p.idle.Milliseconds(), w
		all = append(all, p)
	}
	var got []int64
	runModel(t, all, `out(view.map(p => M.judgedFrom(p.at, p.ms, p.window)));`, &got)
	later := 0
	for i, p := range all {
		from, w := time.UnixMilli(got[i]), p.Window
		// the log goes on without another gap, and one with no known end ends here
		w.Gaps = slices.Clone(w.Gaps)
		for j := range w.Gaps {
			if w.Gaps[j].To.IsZero() || w.Gaps[j].To.After(w.End) {
				w.Gaps[j].To = w.End
			}
		}
		judged := func(end time.Time) bool { w.End = end; return w.CoveredSince(p.idle).After(p.At) }
		if from.Before(p.Window.End) {
			if !judged(p.Window.End) {
				t.Errorf("%+v: judged from %v, which is over, and the window does not judge it", p, from)
			}
			continue
		}
		later++
		if before, after := judged(from.Add(-time.Second)), judged(from.Add(time.Second)); before || !after {
			t.Errorf("%+v: judged from %v; the window judges it a second before %v, a second after %v", p, from, before, after)
		}
	}
	if later < 100 || later == len(all) {
		t.Errorf("%d of %d are judged after the window's end, want some of both", later, len(all))
	}
}

// Only a permission that is too new and nothing else is new on the page, and
// it says since when and the first day a threshold can judge it. One that no
// read has dated names no day.
func TestModelNewPermission(t *testing.T) {
	end := time.Now().Truncate(time.Second)
	added := end.Add(-2*time.Hour - 14*time.Minute)
	in := grown(t, end, added)
	const tell = `const p = view.report.subjects.find(s => s.subject.name === 'excess').bindings[0].rules[0].permissions;
const news = p.filter(M.newOf).map(x => x.verb), at = '` + "%s" + `';
const text = (idle, since = M.newOf(p[3]), now = Date.parse(at)) => M.newText(since, M.buildModel(view, idle), at => M.agoText(at, Date.parse(at) + 134 * 6e4), now)
  .replace(M.dateText(new Date(Date.parse(at) + 7 * 864e5).toISOString()), 'in 7 days').replace(M.dateText(new Date(Date.parse(at) + 30 * 864e5).toISOString()), 'in 30 days');
`
	var got struct {
		News       []string
		Fresh      int
		Text, Rows []string
		By         map[string]string
	}
	js := fmt.Sprintf(tell, added.UTC().Format(time.RFC3339))
	runModel(t, in.View(7*day), js+`
const b = view.report.subjects.find(s => s.subject.name === 'excess').bindings[0];
out({ news, fresh: M.buildModel(view, '7d').nodes.find(n => n.name === 'excess').stats.fresh, text: [text('7d'), text('30d'), text('')],
  rows: M.groupRows(b)[0].verbs.map(v => [v.verb, v.verdict, v.refs.length, v.fresh ? 'new' : ''].join(' ')),
  by: Object.fromEntries(['unread', 'own', 'log', 'reader', 'none'].map(by => { const f = M.newOf({ ...p[3], heldSince: by === 'reader' || by === 'none' ? { by } : { by, at } }); return [by, f ? text('7d', f) : '']; })) });`, &got)
	if !slices.Equal(got.News, []string{"patch"}) || got.Fresh != 1 {
		t.Errorf("new are %q, %d counted; want patch alone", got.News, got.Fresh)
	}
	if want := []string{
		"First read 2h 14m ago. Can be judged from in 7 days at the earliest.",
		"First read 2h 14m ago. Can be judged from in 30 days at the earliest.",
		"First read 2h 14m ago. Can be judged from in 7 days at the earliest, with the 1 week threshold.",
	}; !slices.Equal(got.Text, want) {
		t.Errorf("text %q, want %q", got.Text, want)
	}
	// Except covers a verb's refs: a new permission has none.
	if want := []string{"get Used 0 ", "list Unused 1 ", "patch Unobservable 0 new", "delete Unused 1 "}; !slices.Equal(got.Rows, want) {
		t.Errorf("chain verbs %q, want %q", got.Rows, want)
	}
	for by, want := range map[string]string{
		"unread": "Changed, or may have, while no collector ran, and read again 2h 14m ago. Can be judged from in 7 days at the earliest.",
		"own":    "Its role or binding was created or changed 2h 14m ago. Can be judged from in 7 days at the earliest.",
		"log":    "Its ServiceAccount was created 2h 14m ago. Can be judged from in 7 days at the earliest.",
		"reader": "Added or changed after the collector's last read, so not dated yet.",
		"none":   "",
	} {
		if got.By[by] != want {
			t.Errorf("by %s: %q, want %q", by, got.By[by], want)
		}
	}

	// The report on the whole window counts what the page calls new.
	whole, fresh := in.View(0), 0
	runModel(t, whole, `out(view.report.subjects.flatMap(s => s.bindings).flatMap(b => b.rules).flatMap(r => r.permissions).filter(M.newOf).length);`, &fresh)
	if line := fmt.Sprintf("%d permission reads Unobservable because its role, binding or ServiceAccount was created or changed inside the 40d window.", fresh); fresh != 1 ||
		!slices.ContainsFunc(whole.Report.Confidence, func(c string) bool { return strings.HasPrefix(c, line) }) {
		t.Errorf("the page calls %d new, the report says %q", fresh, whole.Report.Confidence)
	}

	// A day that is over reads as today: the whole window, which never judges
	// it, says from when the default threshold does.
	added = end.Add(-20 * day)
	js = fmt.Sprintf(tell, added.UTC().Format(time.RFC3339))
	var text string
	runModel(t, grown(t, end, added).View(0), js+`const now = Date.parse(at) + 20 * 864e5;
out(text('', M.newOf(p[3]), now).replace(M.dateText(now), 'today'));`, &text)
	if want := "First read 2h 14m ago. Can be judged from today at the earliest, with the 1 week threshold."; text != want {
		t.Errorf("text %q, want %q", text, want)
	}
}

// A CronJob that did not run in the window takes its ServiceAccount's
// permissions out of what the page counts as unused and as new, out of the
// plan, and has no node on the map, which shows pods.
func TestModelWorkloadThatDidNotRun(t *testing.T) {
	end := time.Now().Truncate(time.Second)
	in := grown(t, end, end.Add(-2*time.Hour))
	web := rbac.Workload{Namespace: "demo", Kind: "Deployment", Name: "web", ServiceAccount: "excess", Pods: []string{"web-1"}, Started: end.Add(-39 * day), Replicas: new(int32(1))}
	report := rbac.Workload{Namespace: "demo", Kind: "CronJob", Name: "report", ServiceAccount: "excess", Schedule: "0 3 1 * *", LastRun: end.Add(-41 * day), Created: end.Add(-300 * day)}
	for _, tc := range []struct {
		workloads            []rbac.Workload
		unused, fresh, young int
		plan                 string
	}{
		{[]rbac.Workload{web}, 2, 1, 1, ""},
		{[]rbac.Workload{web, report}, 0, 0, 0, "its CronJob demo/report did not run in the window: it last ran at "},
	} {
		in.Workloads = rbac.Workloads{Read: true, Items: tc.workloads}
		v := in.View(0)
		if len(v.Workloads) != 1 || v.Workloads[0].Name != "web" || !v.WorkloadsRead {
			t.Errorf("%d workloads: the map has %+v, read %v", len(tc.workloads), v.Workloads, v.WorkloadsRead)
		}
		var got struct{ Unused, Fresh int }
		runModel(t, v, `const s = M.buildModel(view, '').nodes.find(n => n.name === 'web' || n.name === 'excess').stats; out({ unused: s.unused, fresh: s.fresh });`, &got)
		young := 0
		for _, c := range v.Report.Confidence {
			if strings.HasPrefix(c, "1 permission reads Unobservable because its role, binding") {
				young++
			}
		}
		if got.Unused != tc.unused || got.Fresh != tc.fresh || young != tc.young {
			t.Errorf("%d workloads: the page counts %+v, the report %d new; want %d, %d and %d", len(tc.workloads), got, young, tc.unused, tc.fresh, tc.young)
		}
		s, _ := newServer(auth.None{}, static(in))
		if body := get(s.Handler(), planURL(excessSA.String(), "")).Body.String(); !strings.Contains(body, tc.plan) || tc.plan != "" && strings.Contains(body, "kubectl patch") {
			t.Errorf("%d workloads: the plan does not say %q, or takes something away:\n%s", len(tc.workloads), tc.plan, body)
		}
		if body := get(s.Handler(), planURL(excessSA.String(), "7d")).Body.String(); strings.Contains(body, "its CronJob demo/report runs less often than the window") != (tc.plan != "") {
			t.Errorf("%d workloads, idle 7d: the plan does not go by the threshold:\n%s", len(tc.workloads), body)
		}
	}
}

// Waiting settles only the date: with a second reason a permission is not
// new, unless that is a log shorter than the threshold, which grows meanwhile.
func TestModelNewWithAnotherReason(t *testing.T) {
	var got []bool
	runModel(t, struct{}{}, `const p = reason => !!M.newOf({ verdict: 'Unobservable', heldSince: { at: '2026-12-14T09:00:00Z', by: 'read' }, reason });
out([p('patch pods was first read in Role a at b'), p('the audit log covers 2h, less than the 7d idle threshold; patch pods was first read in Role a at b'),
  p('patch pods was first read in Role a at b; the kubelet checks it'), !!M.newOf({ verdict: 'Unobservable', reason: 'the kubelet checks it' }),
  !!M.newOf({ verdict: 'Used', heldSince: { at: '2026-12-14T09:00:00Z', by: 'read' } })]);`, &got)
	if want := []bool{true, true, false, false, false}; !slices.Equal(got, want) {
		t.Errorf("new %v, want %v", got, want)
	}
}

// A verb of the chain that several rules grant is new only when every rule
// that makes it unobservable is, and goes by the latest of their dates.
// Resources of different dates do not share a row.
func TestModelGroupsRowsByDate(t *testing.T) {
	var got []string
	runModel(t, struct{}{}, `const p = (resource, at, more = '') => ({ verb: 'list', apiGroup: '', resource, verdict: 'Unobservable', reason: 'new' + more, ...(at && { heldSince: at === 'reader' ? { by: at } : { by: 'read', at } }) });
const early = '2026-12-14T09:00:00Z', late = '2026-12-14T09:00:05Z';
const binding = { binding: { kind: 'RoleBinding', name: 'b' }, role: { kind: 'Role', name: 'r' },
  rules: [{ permissions: [p('a', early), p('b', early), p('c', late), p('d', late), p('e', early), p('f', early)] },
    { permissions: [p('c', early), p('d', 'reader'), p('e', ''), p('f', early, '; another'), { ...p('b', ''), verdict: 'Used', count: 1 }] }] };
out(M.groupRows(binding).map(r => [...r.names, r.verbs[0].verdict, r.verbs[0].fresh ? r.verbs[0].fresh.at || r.verbs[0].fresh.by : '-'].join(' ')));`, &got)
	if want := []string{"a b Unobservable 2026-12-14T09:00:00Z", "b Used -", "c Unobservable 2026-12-14T09:00:05Z", "d Unobservable reader", "e f Unobservable -"}; !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
}

// Two rules that grant a verb of the chain and read differently each have a
// chip of it, in either order, so that neither hides the other.
func TestModelGroupsRulesInAnyOrder(t *testing.T) {
	var got map[string][]string
	runModel(t, struct{}{}, `const p = { Used: { verdict: 'Used', count: 1 }, Unused: { verdict: 'Unused' }, Excepted: { verdict: 'Excepted', exception: 'e' },
  Unobservable: { verdict: 'Unobservable', reason: 'the kubelet checks it' }, New: { verdict: 'Unobservable', reason: 'new', heldSince: { at: '2026-12-14T09:00:00Z', by: 'read' } } };
const read = (...keys) => { const v = M.groupRows({ binding: { kind: 'RoleBinding', name: 'b' }, role: { kind: 'Role', name: 'r' },
  rules: keys.map(k => ({ permissions: [{ verb: 'get', apiGroup: '', resource: 'secrets', ...p[k] }] })) }); return v.map(r => r.verbs[0].verdict + (r.verbs[0].fresh ? ' new' : '')).sort().join(', '); };
const pairs = Object.keys(p).flatMap((a, i, all) => all.slice(i + 1).map(b => [a, b]));
out(Object.fromEntries(pairs.map(([a, b]) => [a + ' ' + b, [read(a, b), read(b, a)]])));`, &got)
	for pair, want := range map[string]string{
		"Used Unused": "Unused, Used", "Used Excepted": "Excepted, Used", "Used Unobservable": "Unobservable, Used", "Used New": "Unobservable new, Used",
		"Unused Excepted": "Excepted, Unused", "Unused Unobservable": "Unobservable, Unused", "Unused New": "Unobservable new, Unused",
		"Excepted Unobservable": "Excepted, Unobservable", "Excepted New": "Excepted, Unobservable new",
		// one verdict, for two reasons: waiting does not cure both
		"Unobservable New": "Unobservable",
	} {
		if !slices.Equal(got[pair], []string{want, want}) {
			t.Errorf("%s: reads %q in the two orders, want %s", pair, got[pair], want)
		}
	}
}

// The panel says of a new permission since when and until when, offers to
// except the unused ones beside it only, and keeps it in the narrowed rule.
func TestPanelTellsWhatIsNew(t *testing.T) {
	end := time.Now()
	view := grown(t, end, end.Add(-2*time.Hour)).View(7 * day)
	p := panelCopies(t, view)["demo/excess"]
	for _, want := range []string{"Too new to judge: patch pods. First read 2h 0m ago.", "at the earliest, with the 1 week threshold.", "1 unobservable, 1 too new to judge",
		"Narrow it to what was observed and what is too new to judge:", "patch pods: Too new to judge."} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("the panel lacks %q: %s", want, p.Text)
		}
	}
	if len(p.Copies) == 0 || slices.ContainsFunc(p.Copies, func(c string) bool { return !strings.Contains(c, "patch") || strings.Contains(c, "delete") }) {
		t.Errorf("narrowed rules %q, want patch kept and delete gone", p.Copies)
	}
	var offered []string
	runModel(t, view, panelJS(t)+`
const m = M.buildModel(view, '7d'), node = m.nodes.find(n => n.name === 'excess'), panel = {};
P.drawPanel(panel, node, m);
out([...panel.innerHTML.matchAll(/data-except="permission" data-b="(\d+)" data-r="(\d+)" data-p="(\d+)"/g)].map(([, b, r, p]) => node.subject.bindings[b].rules[r].permissions[p].verb));`, &offered)
	if want := []string{"list", "delete"}; !slices.Equal(offered, want) {
		t.Errorf("excepts are offered for %q, want %q", offered, want)
	}
}

// The strip shows only while the report says that its history lacks a part of
// the window and some unused permission goes by it. Its key, by which it is
// dismissed, names the latest stretch that nobody read.
func TestModelDatingText(t *testing.T) {
	from, hole, old := t0.Add(day), t0.Add(2*day), t0.Add(-time.Hour)
	read := func(at time.Time) rbac.Date { return rbac.Date{At: at, By: rbac.ByRead} }
	reader := rbac.Date{By: rbac.ByReader}
	w := rbactest.Heard(rbac.Window{Start: t0, End: t0.Add(7 * day)})
	var got []string
	runModel(t, []report.Report{
		{Window: w},
		{Window: w, Dating: &report.Dating{From: read(from), Unbroken: read(from)}},
		{Window: w, Dating: &report.Dating{From: read(from), Unbroken: read(from), Weak: 3}},
		{Window: w, Dating: &report.Dating{From: read(old), Unbroken: read(hole), Weak: 3}},
		{Window: w, Dating: &report.Dating{From: read(from), Unbroken: read(hole), Weak: 3}},
		{Window: w, Dating: &report.Dating{From: read(old), Unbroken: reader, Weak: 3}},
		{Window: w, Dating: &report.Dating{From: read(from), Unbroken: reader, Weak: 3}},
	}, `out(view.map(report => {
  const t = M.datingText(report);
  return t ? [t.key, t.text].join(' | ').replace(M.timeText('2026-12-15T09:00:00Z'), 'FROM').replace(M.timeText('2026-12-16T09:00:00Z'), 'HOLE') : '';
}));`, &got)
	const history = "The RBAC history of this cluster "
	if want := []string{"", "",
		"2026-12-15T09:00:00Z | " + history + "starts FROM",
		"2026-12-16T09:00:00Z | " + history + "has a gap that ended HOLE",
		"2026-12-16T09:00:00Z | " + history + "starts FROM and has a gap that ended HOLE",
		"reader | " + history + "ends at the collector's last read",
		"reader | " + history + "starts FROM and ends at the collector's last read",
	}; !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
