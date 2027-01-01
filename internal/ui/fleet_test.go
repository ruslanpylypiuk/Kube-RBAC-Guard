package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// overviewList has a cluster in every state the overview tells apart.
func overviewList() []Cluster {
	hours := func(h float64) *int64 { return new(int64(h * 3600)) }
	held := func(stale bool, why string) *Held { return &Held{Reasons: []string{why}, StaleRBAC: stale} }
	counts := func(unused, total, candidates, dangerous, critical int) *Summary {
		return &Summary{Idle: week, Covered: 14 * 24 * 3600, Removals: &Removals{Unused: unused, Total: total, Candidates: candidates}, Dangerous: dangerous, Critical: critical}
	}
	kept := counts(0, 50, 0, 0, 0)
	kept.Excepted = 1
	many := counts(36, 100, 14, 2, 0)
	many.Excepted = 3
	short := counts(1, 300, 1, 0, 0)
	short.Idle, short.Covered = "", 5400
	seconds := counts(0, 24, 0, 0, 0)
	seconds.Idle, seconds.Covered = "", 30
	return []Cluster{
		{Name: "clean", RBACCheckedAt: t0, RBACAge: hours(.1), AuditLag: hours(0), Summary: counts(0, 24, 0, 0, 0)},
		{Name: "new", RBACCheckedAt: t0, RBACAge: hours(.1), AuditLag: hours(0), Summary: seconds},
		{Name: "few", RBACCheckedAt: t0, RBACAge: hours(.1), AuditLag: hours(0), Summary: short},
		{Name: "many", RBACCheckedAt: t0, RBACAge: hours(.1), AuditLag: hours(.1), Summary: many},
		{Name: "kept", RBACCheckedAt: t0, RBACAge: hours(.1), AuditLag: hours(0), Summary: kept},
		{Name: "critical", RBACCheckedAt: t0, RBACAge: hours(.1), AuditLag: hours(0), Summary: counts(5, 50, 2, 1, 1)},
		{Name: "empty", RBACCheckedAt: t0, RBACAge: hours(.1), NoView: "No request is stored yet."},
		{Name: "<norbac>", Held: held(false, "There is no view: run it with --publish-snapshot")},
		{Name: "lag", RBACCheckedAt: t0, RBACAge: hours(.1), AuditLag: hours(5.5), Held: held(false, "log"), Summary: &Summary{Idle: week, Dangerous: 4}},
		{Name: "stale", RBACCheckedAt: t0, RBACAge: hours(54), AuditLag: hours(0), Held: held(true, "old"), Summary: &Summary{Idle: week, Dangerous: 5, Critical: 1, Excepted: 2}},
		{Name: "future", RBACCheckedAt: t0, Held: held(true, "dated later")},
		{Name: "stopped", RBACCheckedAt: t0, RBACAge: hours(300), AuditLag: hours(0), StoppedAt: t0.Add(3 * time.Hour), Held: held(true, "old"), Summary: &Summary{Idle: week}},
	}
}

const importFleet = `globalThis.document = { createElement: () => ({ getContext: () => ({}) }) };
const F = await import(%s);
const text = h => h.replace(/<svg.*?<\/svg>/g, s => '[' + s.replace(/<[^>]*>/g, '') + '] ').replace(/<(em|i)>|<\/(b|span|strong|small)>/g, ' ').replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
`

// The clusters come by attention: stopped, held, without RBAC, without a
// view, then the most dangerous and the most to remove. Each card says its
// state, and the numbers of its summary as they are.
func TestOverviewCards(t *testing.T) {
	var got struct{ Cards, HTML []string }
	runModel(t, overviewList(), fmt.Sprintf(importFleet, moduleURL(t, "fleet.js"))+`const rows = F.order(view.map(F.rowOf));
const html = rows.map(r => F.cards([r]));
out({ cards: html.map((h, i) => rows[i].state + ': ' + text(h)), html });`, &got)
	want := []string{
		"stopped: [12d] stopped Stopped reporting 12 days 9h ago Neither its audit log nor its RBAC has moved since. Check its collector.",
		"held: [2d] stale RBAC read 2 days 6h ago Nothing is proposed: the grants may have changed since. [] 5 dangerous to review + 2 excepted",
		"held: [5h] lag Log ends 5h 30m before the RBAC Nothing is proposed: the grants and requests since then are not in the log. [] 4 dangerous to review",
		"held: [?] future RBAC of unknown age Nothing is proposed: its RBAC is dated after the database&#39;s own time.",
		"norbac: [?] &lt;norbac&gt; No RBAC is stored There is no view: run it with --publish-snapshot.",
		"noview: [?] empty There is no view No request is stored yet.",
		"act: [10%] critical [] 2 removal candidates [] 1 dangerous 1 critical RBAC read 6m ago",
		"act: [36%] many [] 14 removal candidates [] 2 dangerous + 3 excepted RBAC read 6m ago, log 6m behind",
		"act: [&lt;1%] few [] 1 removal candidate [] 0 dangerous Only 1h 30m of audit log so far",
		"clean: [0%] clean [] 0 removal candidates [] 0 dangerous RBAC read 6m ago",
		"clean: [0%] kept [] 0 removal candidates [] 0 dangerous + 1 excepted RBAC read 6m ago",
		"clean: [0%] new [] 0 removal candidates [] 0 dangerous Only seconds of audit log so far",
	}
	if !slices.Equal(got.Cards, want) {
		t.Errorf("cards\n%s\nwant\n%s", strings.Join(got.Cards, "\n"), strings.Join(want, "\n"))
	}
	if said := `, 2 dangerous grants, and 3 kept by exceptions. RBAC read`; !slices.ContainsFunc(got.HTML, func(h string) bool { return strings.Contains(h, said) }) {
		t.Errorf("no card's name says %q", said)
	}
	for i, h := range got.HTML {
		if strings.Contains(h, "<norbac>") || strings.Count(h, "<a ") != 1 || !strings.Contains(h, `href="#cluster=`) {
			t.Errorf("card %d: %s", i, h)
		}
	}
}

// A cluster that proposes nothing shows no number of anything to remove, in
// its card or to a screen reader, whatever the answer holds: the server never
// sends removals with held, and the card does not depend on it.
func TestOverviewHeldCardHasNoRemovals(t *testing.T) {
	var list []Cluster
	for _, c := range overviewList() {
		if c.Held != nil || c.NoView != "" {
			c.Summary = &Summary{Idle: week, Removals: &Removals{Unused: 77, Total: 100, Candidates: 88}, Dangerous: 3}
			list = append(list, c)
		}
	}
	var got []string
	runModel(t, list, fmt.Sprintf(importFleet, moduleURL(t, "fleet.js"))+`out(view.map(c => F.cards([F.rowOf(c)])));`, &got)
	if len(got) != 6 {
		t.Fatalf("%d cards", len(got))
	}
	for i, h := range got {
		for _, no := range []string{"77", "88", "removal", "unused", `class="arc"`} {
			if strings.Contains(h, no) {
				t.Errorf("%s has %q: %s", list[i].Name, no, h)
			}
		}
	}
}

// While a cluster is still counted the others keep their places, by name the
// first time, and only the ones that need attention for another reason come
// before them. So a card moves once, when the last number is in.
func TestOverviewOrderWhileCounting(t *testing.T) {
	var got map[string][]string
	runModel(t, overviewList(), fmt.Sprintf(importFleet, moduleURL(t, "fleet.js"))+`const names = rows => rows.map(r => r.name);
const rows = (...counting) => view.filter(c => ['clean', 'few', 'many', 'critical', 'stale'].includes(c.name)).map(c => F.rowOf(counting.includes(c.name) ? { ...c, summary: undefined } : c));
const places = new Map(names(F.order(rows())).map((n, i) => [n, i]));
out({ first: names(F.order(rows('clean', 'few', 'many', 'critical'))), half: names(F.order(rows('few', 'many'))), done: names(F.order(rows())), again: names(F.order(rows('critical'), places)) });`, &got)
	for name, want := range map[string]string{
		"first": "stale clean critical few many", "half": "stale clean critical few many",
		"done": "stale critical many few clean", "again": "stale critical many few clean",
	} {
		if g := strings.Join(got[name], " "); g != want {
			t.Errorf("%s: %s, want %s", name, g, want)
		}
	}
}
