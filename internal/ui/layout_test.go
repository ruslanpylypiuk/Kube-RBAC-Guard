package ui

import (
	"fmt"
	"testing"
)

// A bubble of a crowded map stands for every node of its namespace, as its
// ring and its mark do: the accounts without pods beside the workloads.
func TestBubbleCountsEveryNode(t *testing.T) {
	var got map[string]struct {
		Sub, Aria string
		Dots      int
	}
	runModel(t, nil, fmt.Sprintf(`globalThis.document = { createElement: () => ({ getContext: () => ({ measureText: s => ({ width: s.length * 6 }) }) }) };
const { layout } = await import(%s), { drawMap } = await import(%s);
const node = (ns, name, type, total) => ({ id: ns + '/' + name, ns, name, type, kind: type === 'workload' ? 'Deployment' : 'ServiceAccount', podless: type === 'identity', lead: true,
  atRisk: false, stats: { unused: total, total } });
const nodes = [node('both', 'api', 'workload', 2), node('both', 'web', 'workload', 2), node('both', 'old-backup', 'identity', 3),
  node('run', 'api', 'workload', 2), node('idle', 'a', 'identity', 1), node('idle', 'b', 'identity', 1), node('bare', 'api', 'workload', 0)];
const L = layout(nodes, { hideSystem: true, ns: null, W: 375, H: 400 }), map = { classList: { add() {}, remove() {} }, style: {}, contains: () => false, getBoundingClientRect() {}, querySelectorAll: () => [] };
map.ownerSVGElement = { classList: map.classList, style: {} };
globalThis.cancelAnimationFrame = () => {};
drawMap(map, L);
out(Object.fromEntries(map.innerHTML.split('<g class="bubble').slice(1).map(h => [/data-ns="([^"]*)/.exec(h)[1],
  { sub: /class="sub"[^>]*>([^<]*)/.exec(h)[1], aria: /aria-label="([^"]*)/.exec(h)[1], dots: h.split('class="dot"').length - 1 }])));`,
		moduleURL(t, "layout.js"), moduleURL(t, "map.js")), &got)
	for ns, want := range map[string]struct {
		sub, aria string
		dots      int
	}{
		"both": {"2 workloads · 1 identity", "Open both, 2 workloads, 1 identity, 7 of 7 permissions unused", 3},
		"run":  {"1 workload", "Open run, 1 workload, 2 of 2 permissions unused", 1},
		"idle": {"2 identities", "Open idle, 2 identities, 2 of 2 permissions unused", 2},
		"bare": {"1 workload · no RBAC grants", "Open bare, 1 workload, no RBAC grants", 1},
	} {
		if g := got[ns]; g.Sub != want.sub || g.Aria != want.aria || g.Dots != want.dots {
			t.Errorf("%s: %+v, want %+v", ns, g, want)
		}
	}
}

// The map stays over a footer that wraps: each bubble, with its name, ends
// above it.
func TestLayoutLeavesTheFooterRoom(t *testing.T) {
	var got map[string]float64
	runModel(t, nil, fmt.Sprintf(`globalThis.document = { createElement: () => ({ getContext: () => ({ measureText: s => ({ width: s.length * 6 }) }) }) };
const { layout } = await import(%s);
const nodes = ['a', 'b', 'c', 'd', 'e', 'f'].flatMap(ns => ['x', 'y', 'z'].map(name => ({ id: ns + name, ns, name, type: 'workload', kind: 'Pod', lead: true, atRisk: false, stats: { unused: 1, total: 2 } })));
const end = foot => { const L = layout(nodes, { hideSystem: true, ns: null, W: 375, H: 812, top: 82, foot }); return L.bubbles ? L.ty + L.size.h * L.s : -1; };
out({ 40: end(40), 113: end(113) });`, moduleURL(t, "layout.js")), &got)
	if got["40"] < 0 || got["40"] > 812-40 || got["113"] < 0 || got["113"] > 812-113 {
		t.Errorf("the map ends at %v", got)
	}
}

// A reason reads with its times and lengths in the page's words, and a name
// that looks like one stays as it is.
func TestPlainTimes(t *testing.T) {
	t.Setenv("TZ", "UTC")
	var got map[string]string
	in := map[string]string{
		"RoleBinding a/b was created at 2001-12-30T16:23:26Z, so it existed for only 47h59m of the 312h57m window": "RoleBinding a/b was created at 30 Dec 2001, 16:23, so it existed for only 47h 59m of the 13-day window",
		"the audit log covers 312h57m, less than the 30d idle threshold":                                           "the audit log covers 13 days, less than the 1 month idle threshold",
		"the audit log covers 5h of a 3d span, less than the 7d idle threshold":                                    "the audit log covers 5 hours of a 3-day span, less than the 1 week idle threshold",
		"the log was not read for 50h10m of the 80h it should hold; the 45m in which nothing was written":          "the log was not read for 2 days 2h of the 80 hours it should hold; the 45m in which nothing was written",
		"up to 24h pass between two runs, and the window is 13h5m":                                                 "up to 1 day pass between two runs, and the window is 13h 5m",
		"CronJob ops/24h did not run; ClusterRole 24h and the 3d-printer of 7d, for 24h-jobs":                      "CronJob ops/24h did not run; ClusterRole 24h and the 3d-printer of 7d, for 24h-jobs",
		"no list request was recorded from 2001-12-30T16:23:26Z to 2001-12-31T01:00:00Z while other requests were": "no list request was recorded from 30 Dec 2001, 16:23 to 31 Dec 2001, 01:00 while other requests were",
		"for 40s, for only 3 of the 12 rules":                                                                      "for 40s, for only 3 of the 12 rules",
	}
	runModel(t, in, `out(Object.fromEntries(Object.keys(view).map(s => [s, M.plainTimes(s)])));`, &got)
	for s, want := range in {
		if got[s] != want {
			t.Errorf("%s\n got %s\nwant %s", s, got[s], want)
		}
	}
}
