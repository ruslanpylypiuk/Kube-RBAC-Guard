/* Where everything sits: namespaces as regions while they fit, as summary bubbles once the map gets crowded. */
import { CLUSTER } from './model.js';
import { UI, textWidth, fit, plural } from './util.js';

const F_LABEL = `500 12px ${UI}`, F_IDENTITY = `11px ${UI}`, F_TITLE = `600 12.5px ${UI}`, F_SUB = `12px ${UI}`;
export const PAD = 26;
const TITLE = 32;
// room kept free for the top controls, the legend and the page edge
const TOP = 78, BOTTOM = 58, SIDE = 32;
const CROWDED_BELOW = .8;

function regionsOf(nodes) {
  const by = new Map();
  for (const n of nodes) {
    if (!by.has(n.ns)) by.set(n.ns, { ns: n.ns, workloads: [], identities: [] });
    by.get(n.ns)[n.type === 'workload' ? 'workloads' : 'identities'].push(n);
  }
  const regions = [...by.values()];
  for (const r of regions) {
    r.workloads.sort((a, b) => a.name.localeCompare(b.name));
    r.identities.sort((a, b) => a.name.localeCompare(b.name));
    r.title = r.ns === CLUSTER ? 'Users and groups' : r.ns;
    const bits = [];
    if (r.ns === CLUSTER) bits.push('cluster-wide');
    if (r.workloads.length) bits.push(plural(r.workloads.length, 'workload'));
    if (r.identities.length && r.ns !== CLUSTER) bits.push(`${plural(r.identities.length, 'account')} without pods`);
    r.sub = bits.join(' · ');
    r.stats = { unused: 0, total: 0 };
    r.atRisk = 0;
    for (const n of [...r.workloads, ...r.identities]) { r.stats.unused += n.stats.unused; r.stats.total += n.stats.total; r.atRisk += n.atRisk ? 1 : 0; }
  }
  return regions.sort((a, b) => (a.ns === CLUSTER) - (b.ns === CLUSTER) || b.workloads.length - a.workloads.length || a.ns.localeCompare(b.ns));
}

/* One region: workloads in a staggered grid, identities without pods in a quieter row below. Identities have names
   while there are few, or, with nameCols, always, in at most that many columns: an open namespace names everyone in it. */
function blockFor(region, compact, nameCols = 0) {
  const W = region.workloads, S = region.identities;
  const cw = compact ? 56 : 148, ch = compact ? 52 : 106;
  const cols = Math.max(1, Math.min(W.length, Math.ceil(Math.sqrt(W.length * (compact ? 2.4 : 1.7)))));
  const rows = Math.ceil(W.length / cols);
  const gridW = W.length ? cols * cw + (rows > 1 ? cw / 2 : 0) : 0;
  const labeled = nameCols > 0 || (S.length <= 8 && !compact);
  const icw = labeled ? (compact ? 104 : 128) : 28, ich = labeled ? (compact ? 48 : 56) : 28;
  const titleW = (region.ns === CLUSTER ? 0 : 22) + textWidth(region.title, F_TITLE) + 12 + textWidth(region.sub, F_SUB);
  const innerW = Math.max(gridW, titleW, Math.min(S.length, nameCols || (labeled ? 4 : 14)) * icw);
  const icols = Math.max(1, Math.floor(innerW / icw)), irows = Math.ceil(S.length / icols);
  const gridTop = TITLE + 8, identityTop = gridTop + rows * ch + (rows ? 4 : 0);
  const items = [];
  W.forEach((n, i) => {
    const row = Math.floor(i / cols), col = i % cols;
    const inRow = Math.min(cols, W.length - row * cols);
    const rowW = inRow * cw + (rows > 1 && row % 2 ? cw / 2 : 0);
    const x0 = PAD + (innerW - (rows > 1 ? gridW : rowW)) / 2;
    const weight = Math.sqrt(n.stats.total);
    const r = n.stats.total ? (compact ? 8 + Math.min(5, weight * .62) : 15 + Math.min(11, weight * 1.4)) : (compact ? 8 : 14);
    items.push({
      n, r, compact, x: x0 + cw / 2 + col * cw + (row % 2 ? cw / 2 : 0), y: gridTop + (compact ? 22 : 36) + row * ch,
      label: compact ? '' : fit(n.name, F_LABEL, cw - 10),
    });
  });
  S.forEach((n, i) => {
    const row = Math.floor(i / icols), col = i % icols;
    const inRow = Math.min(icols, S.length - row * icols);
    const x0 = PAD + (labeled ? (innerW - inRow * icw) / 2 : 0);
    items.push({
      n, r: labeled ? 9 : 6, compact: !labeled, x: x0 + icw / 2 + col * icw, y: identityTop + (labeled ? 18 : 14) + row * ich,
      label: labeled ? fit(n.name, F_IDENTITY, icw - 10) : '',
    });
  });
  return { region, items, w: innerW + PAD * 2, h: identityTop + irows * ich + 12 };
}

function shelf(blocks, maxW, gap) {
  const rows = [];
  let cur = { items: [], w: 0, h: 0 };
  for (const b of blocks) {
    if (cur.items.length && cur.w + gap + b.w > maxW) { rows.push(cur); cur = { items: [], w: 0, h: 0 }; }
    b.x = cur.w + (cur.items.length ? gap : 0);
    cur.w = b.x + b.w; cur.h = Math.max(cur.h, b.h); cur.items.push(b);
  }
  rows.push(cur);
  const w = Math.max(...rows.map(r => r.w));
  let y = 0;
  for (const r of rows) {
    for (const b of r.items) { b.x += (w - r.w) / 2; b.y = y + (r.h - b.h) / 2; }
    y += r.h + gap;
  }
  return { w, h: y - gap };
}

/* Try each shelf width and keep the one that lets the map be drawn largest. */
function bestShelf(blocks, gap, availW, availH, maxScale) {
  let best = null, acc = 0;
  for (const maxW of blocks.map(b => (acc += b.w + gap) - gap)) {
    const copy = blocks.map(b => ({ ...b }));
    const size = shelf(copy, maxW, gap);
    const s = Math.min(maxScale, availW / size.w, availH / size.h);
    if (!best || s > best.s + 1e-6) best = { s, size, blocks: copy };
  }
  return best;
}

/* ns is the namespace opened from a bubble; it only applies while the map is crowded. top is the height of a notice under the header.
   s, tx and ty are the camera, which starts at fit; shift slides the map aside for a pinned chain. */
export function layout(nodes, { hideSystem, ns, W, H, top = 0 }) {
  const area = { x: SIDE, y: TOP + top, w: W - SIDE * 2, h: H - TOP - top - BOTTOM };
  const visible = nodes.filter(n => !(hideSystem && n.system));
  const L = { W, H, top, s: 1, tx: 0, ty: 0, shift: { x: 0, y: 0 }, fit: null, size: null, crowded: false, single: null, ns: null, bubbles: null, blocks: [], pos: new Map(), visible };
  const regions = regionsOf(visible);
  if (!regions.length) return L;

  let pick = bestShelf(regions.map(r => blockFor(r, false)), 26, area.w, area.h, 1.22);
  L.crowded = pick.s < CROWDED_BELOW;
  if (L.crowded) {
    L.single = (ns && regions.find(r => r.ns === ns)) || null;
    if (L.single) {
      L.ns = L.single.ns;
      // the widest that is drawn largest: fewer columns of names suit a narrow window
      const tries = compact => [4, 3, 2, 1].map(cols => bestShelf([blockFor(L.single, compact, cols)], 0, area.w, area.h - 30, compact ? 1.4 : 1.15));
      const best = list => list.reduce((a, b) => b.s > a.s + 1e-6 ? b : a);
      pick = best(tries(false));
      if (pick.s < CROWDED_BELOW) pick = best(tries(true));
    } else {
      const bubbles = regions.map(region => {
        const n = region.workloads.length || region.identities.length;
        return { region, n, rad: Math.min(64, 22 + 5 * Math.sqrt(n)), w: 176, h: 196 };
      });
      pick = bestShelf(bubbles, 0, area.w, area.h, 1.1);
      L.bubbles = pick.blocks;
    }
  }
  L.s = pick.s;
  L.tx = area.x + (area.w - pick.size.w * L.s) / 2;
  L.ty = area.y + (area.h - pick.size.h * L.s) / 2 + (L.single ? 14 : 0);
  L.fit = { s: L.s, tx: L.tx, ty: L.ty };
  L.size = pick.size;
  if (!L.bubbles) {
    L.blocks = pick.blocks;
    for (const b of L.blocks) for (const it of b.items) L.pos.set(it.n.id, { x: b.x + it.x, y: b.y + it.y, r: it.r, n: it.n, el: null });
  }
  return L;
}

export const screenOf = (L, p) => ({ x: p.x * L.s + L.tx + L.shift.x, y: p.y * L.s + L.ty + L.shift.y, r: p.r * L.s });
