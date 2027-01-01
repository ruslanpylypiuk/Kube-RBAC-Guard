package ui

import "testing"

// The map is drawn as large as any way to break its namespaces into rows lets
// it, and where that would be too small to read, at the smallest readable
// size in the way that takes the least height. Each namespace then has its
// own place inside the map's size.
func TestLayoutIsTheLargestThatFits(t *testing.T) {
	var got []string
	runModel(t, struct{}{}, `globalThis.document = { createElement: () => ({ getContext: () => ({ measureText: text => ({ width: text.length * 6.7 }) }) }) };
const { layout } = await import(`+moduleURL(t, "layout.js")+`);
const node = (ns, i, type) => ({ id: ns + '/' + i, name: 'app-' + 'x'.repeat(i % 9) + i, ns, type, lead: true, system: false, podless: type !== 'workload', atRisk: i % 5 === 0,
  stats: { total: i % 4 * 9, unused: i % 3 * 5 } });
const cluster = (namespaces, per) => Array.from({ length: namespaces }, (_, n) => Array.from({ length: 1 + (n * 7 + per) % per }, (_, i) => node('team-' + 'y'.repeat(n % 11) + n, i, i % 4 ? 'workload' : 'identity'))).flat();
// the size of blocks in rows at most maxW wide
const sizeOf = (blocks, maxW, gap) => {
  const rows = [[]];
  for (const b of blocks) { const row = rows.at(-1); if (row.length && row.reduce((w, x) => w + x.w + gap, 0) + b.w > maxW + 1e-6) rows.push([b]); else row.push(b); }
  return { w: Math.max(...rows.map(r => r.reduce((w, b) => w + b.w + gap, -gap))), h: rows.reduce((h, r) => h + Math.max(...r.map(b => b.h)) + gap, -gap) };
};
const wrong = [];
const few = Array.from({ length: 48 }, (_, i) => [2 + i % 16, 1 + i % 5]);
for (const [namespaces, per] of [...few, [1, 3], [25, 12], [120, 9], [401, 5]]) for (const [W, H] of [[1440, 900], [1000, 700], [390, 844], [2560, 1300]]) {
  const L = layout(cluster(namespaces, per), { hideSystem: true, ns: null, W, H }), blocks = L.bubbles || L.blocks, gap = L.bubbles ? 0 : 26;
  const what = [namespaces, per, W, H, L.bubbles ? 'bubbles' : 'regions'].join(' '), area = { w: W - 64, h: H - 78 - 58 }, near = (a, b) => Math.abs(a - b) < 1e-3;
  if (blocks.length !== namespaces) wrong.push(what + ': ' + blocks.length + ' namespaces');
  const sizes = blocks.map((_, i) => sizeOf(blocks, blocks.slice(0, i + 1).reduce((w, b) => w + b.w + gap, -gap), gap));
  const scale = Math.max(...sizes.map(s => Math.min(L.bubbles ? 1.1 : 1.22, area.w / s.w, area.h / s.h))), floor = 10 / (L.bubbles ? 11.5 : 11);
  if (!near(L.s, Math.max(scale, floor))) wrong.push(what + ': drawn at ' + L.s + ', want ' + Math.max(scale, floor));
  if (scale >= floor && (L.size.w * L.s > area.w + 1e-3 || L.size.h * L.s > area.h + 1e-3)) wrong.push(what + ': does not fit');
  const wide = sizes.filter(s => s.w * floor <= area.w);
  if (scale < floor && wide.length && !near(L.size.h, Math.min(...wide.map(s => s.h)))) wrong.push(what + ': ' + L.size.h + ' high');
  blocks.forEach((a, i) => {
    if (a.x < -1e-6 || a.y < -1e-6 || a.x + a.w > L.size.w + 1e-6 || a.y + a.h > L.size.h + 1e-6) wrong.push(what + ': ' + i + ' is outside');
    for (const b of blocks.slice(i + 1)) if (a.x + a.w > b.x + 1e-6 && b.x + b.w > a.x + 1e-6 && a.y + a.h > b.y + 1e-6 && b.y + b.h > a.y + 1e-6) wrong.push(what + ': ' + i + ' overlaps another');
  });
}
out(wrong);`, &got)
	for _, w := range got {
		t.Error(w)
	}
}
