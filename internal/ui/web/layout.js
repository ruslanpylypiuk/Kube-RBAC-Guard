/* Where everything sits: namespaces as regions while they fit, as summary bubbles once the map gets crowded. */
import { CLUSTER } from './model.js';
import { UI, textWidth, fit, plural } from './util.js';

const F_LABEL = `500 12px ${UI}`, F_IDENTITY = `11px ${UI}`, F_TITLE = `600 12.5px ${UI}`, F_SUB = `12px ${UI}`, F_BUBBLE_SUB = `11.5px ${UI}`;
export const PAD = 26;
const TITLE = 32;
// room kept free for the top controls, over the footer and at the page edge
const TOP = 78, OVER_FOOT = 18, SIDE = 32;
// the least room the map is laid out in, however tall the notices over it grow
const MIN_AREA = 160;
/* The smallest the map's text may render, in px. A map that needs smaller text to fit is drawn at this size from its top
   left, where the most to review is, and overflows: it pans. The smallest text is 11px on regions, 11.5px on bubbles. */
const MIN_TEXT = 10;
const REGION_FLOOR = MIN_TEXT / 11, BUBBLE_FLOOR = MIN_TEXT / 11.5;
// regions that would draw their names smaller than that collapse to bubbles
const CROWDED_BELOW = REGION_FLOOR;
const TITLE_MAX = 240, BUBBLE_W = 176;
// cells of the workload grid: full size with names, smaller with names, and unnamed for a namespace with nothing granted
const CELL = {
  full: { w: 148, h: 106, aspect: 1.7, y: 36 },
  compact: { w: 104, h: 74, aspect: 2, y: 26 },
  quiet: { w: 56, h: 52, aspect: 2.4, y: 22 },
};

/* Cuts a name in its middle, so names that share a prefix stay apart: "dev-stor…ings-worker", "dev-stor…embeddings-api". */
export function fitMiddle(text, font, max) {
  if (textWidth(text, font) <= max) return text;
  const cut = k => { const head = Math.max(1, Math.round(k * .4)); return text.slice(0, head) + '…' + text.slice(text.length - (k - head)); };
  let lo = 1, hi = text.length - 1;
  while (lo < hi) {
    const k = (lo + hi + 1) >> 1;
    if (textWidth(cut(k), font) <= max) lo = k; else hi = k - 1;
  }
  return cut(lo);
}

/* Labels that a cut made alike, such as nginx-in…viceaccount twice, show where their names differ instead:
   …internal-serviceaccount, …external-serviceaccount. Each item has its label, the full name, and the font and width
   the label was fitted to. */
function distinctLabels(items) {
  const alike = new Map();
  for (const it of items) if (it.label) alike.set(it.label, [...(alike.get(it.label) || []), it]);
  const differ = (a, b) => { let i = 0; while (i < a.length && a[i] === b[i]) i++; return i; };
  for (const group of alike.values()) for (const it of group) {
    const others = group.filter(o => o.full !== it.full);
    if (!others.length) continue;
    const at = Math.min(...others.map(o => differ(it.full, o.full))), dash = it.full.lastIndexOf('-', at - 1);
    const from = at - dash <= 8 ? dash + 1 : Math.max(0, at - 2);
    it.label = fit(from > 0 ? '…' + it.full.slice(from) : it.full, it.font, it.max);
  }
}

// what a node gives to review: dangerous access, then unused permissions, then any grant at all
const findings = n => (n.atRisk ? 4 : 0) + (n.stats.unused ? 2 : 0) + (n.stats.total ? 1 : 0);
const byFindings = (a, b) => findings(b) - findings(a) || a.name.localeCompare(b.name);

function regionsOf(nodes) {
  const by = new Map();
  for (const n of nodes) {
    if (!by.has(n.ns)) by.set(n.ns, { ns: n.ns, workloads: [], identities: [] });
    by.get(n.ns)[n.type === 'workload' ? 'workloads' : 'identities'].push(n);
  }
  const regions = [...by.values()];
  for (const r of regions) {
    r.workloads.sort(byFindings);
    r.identities.sort(byFindings);
    r.title = r.ns === CLUSTER ? 'Users and groups' : r.ns;
    r.stats = { unused: 0, total: 0 };
    r.atRisk = r.withUnused = r.granted = 0;
    // workloads that run as one account hold its permissions once
    for (const n of [...r.workloads, ...r.identities]) {
      if (!n.lead) continue;
      r.stats.unused += n.stats.unused; r.stats.total += n.stats.total;
      r.atRisk += n.atRisk ? 1 : 0; r.withUnused += n.stats.unused ? 1 : 0; r.granted += n.stats.total ? 1 : 0;
    }
    const podless = r.identities.filter(n => n.podless).length, accounts = r.identities.length - podless;
    const bits = [];
    if (r.ns === CLUSTER) bits.push('cluster-wide');
    if (r.workloads.length) bits.push(plural(r.workloads.length, 'workload'));
    if (r.ns !== CLUSTER && podless) bits.push(`${plural(podless, 'account')} without pods`);
    if (r.ns !== CLUSTER && accounts) bits.push(plural(accounts, 'account'));
    if (!r.stats.total) bits.push('no RBAC grants');
    r.sub = bits.join(' · ');
  }
  // the most to review first: dangerous access, then unused permissions, then grants; namespaces with no grant last
  return regions.sort((a, b) => b.atRisk - a.atRisk || b.withUnused - a.withUnused || b.granted - a.granted
    || b.workloads.length + b.identities.length - a.workloads.length - a.identities.length
    || (a.ns === CLUSTER) - (b.ns === CLUSTER) || a.ns.localeCompare(b.ns));
}

/* "2 workloads · 1 identity": everyone a bubble stands for. */
export const membersText = (r, sep = ' · ') => [r.workloads.length && plural(r.workloads.length, 'workload'),
  r.identities.length && plural(r.identities.length, 'identity', 'identities')].filter(Boolean).join(sep);

/* One region: workloads in a staggered grid, identities without pods in a quieter row below. mode picks the CELL size.
   Identities have names while there are few, those with findings always, and with nameCols everyone, in at most that
   many columns: an open namespace names everyone in it. maxW caps the grid's width. */
function blockFor(region, mode, nameCols = 0, maxW = Infinity) {
  const W = region.workloads, S = region.identities, cell = CELL[mode], cw = cell.w, ch = cell.h;
  const fitCols = Math.floor((maxW - PAD * 2 - cw / 2) / cw);
  const cols = Math.max(1, Math.min(W.length, Math.ceil(Math.sqrt(W.length * cell.aspect)), fitCols));
  const rows = Math.ceil(W.length / cols);
  const gridW = W.length ? cols * cw + (rows > 1 ? cw / 2 : 0) : 0;
  // identities come sorted by findings, so the named ones lead
  const named = mode === 'quiet' ? 0 : nameCols > 0 || S.length <= 8 ? S.length : S.filter(n => n.stats.unused || n.atRisk).length;
  const icw = mode === 'compact' ? 104 : 128, ich = mode === 'compact' ? 48 : 56, ucw = 28;
  region.titleText = fitMiddle(region.title, F_TITLE, TITLE_MAX);
  const titleW = (region.ns === CLUSTER ? 0 : 22) + textWidth(region.titleText, F_TITLE) + 12 + textWidth(region.sub, F_SUB);
  const innerW = Math.max(gridW, titleW, Math.min(named, nameCols || 4) * icw, Math.min(S.length - named, 14) * ucw);
  const icols = Math.max(1, Math.floor(innerW / icw)), irows = Math.ceil(named / icols);
  const ucols = Math.max(1, Math.floor(innerW / ucw)), urows = Math.ceil((S.length - named) / ucols);
  const gridTop = TITLE + 8, identityTop = gridTop + rows * ch + (rows ? 4 : 0), unnamedTop = identityTop + irows * ich;
  const items = [];
  W.forEach((n, i) => {
    const row = Math.floor(i / cols), col = i % cols;
    const inRow = Math.min(cols, W.length - row * cols);
    const rowW = inRow * cw + (rows > 1 && row % 2 ? cw / 2 : 0);
    const x0 = PAD + (innerW - (rows > 1 ? gridW : rowW)) / 2;
    const weight = Math.sqrt(n.stats.total);
    const r = mode === 'full' ? (n.stats.total ? 15 + Math.min(11, weight * 1.4) : 12)
      : mode === 'compact' ? (n.stats.total ? 9 + Math.min(6, weight * .7) : 8) : 7;
    items.push({
      n, r, compact: mode !== 'full', x: x0 + cw / 2 + col * cw + (row % 2 ? cw / 2 : 0), y: gridTop + cell.y + row * ch,
      label: mode === 'quiet' ? '' : fitMiddle(n.name, F_LABEL, cw - 10), full: n.name, font: F_LABEL, max: cw - 10,
    });
  });
  S.forEach((n, i) => {
    if (i < named) {
      const row = Math.floor(i / icols), col = i % icols, inRow = Math.min(icols, named - row * icols);
      const x0 = PAD + (innerW - inRow * icw) / 2;
      items.push({ n, r: 9, compact: false, x: x0 + icw / 2 + col * icw, y: identityTop + 18 + row * ich, label: fitMiddle(n.name, F_IDENTITY, icw - 10), full: n.name, font: F_IDENTITY, max: icw - 10 });
    } else {
      const j = i - named, row = Math.floor(j / ucols), col = j % ucols;
      items.push({ n, r: 6, compact: true, x: PAD + ucw / 2 + col * ucw, y: unnamedTop + 14 + row * ucw, label: '' });
    }
  });
  distinctLabels(items);
  return { region, items, w: innerW + PAD * 2, h: unnamedTop + urows * ucw + 12 };
}

/* The size shelf gives the blocks at maxW, without placing them. */
function shelfSize(blocks, maxW, gap) {
  let w = 0, h = 0, rowW = 0, rowH = 0;
  for (const b of blocks) {
    if (rowW && rowW + gap + b.w > maxW) { w = Math.max(w, rowW); h += rowH + gap; rowW = rowH = 0; }
    rowW = (rowW ? rowW + gap : 0) + b.w;
    rowH = Math.max(rowH, b.h);
  }
  return { w: Math.max(w, rowW), h: h + rowH };
}

/* align: how a block shorter than its row sits in it, centred or on the row's bottom. */
function shelf(blocks, maxW, gap, align) {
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
    for (const b of r.items) { b.x += (w - r.w) / 2; b.y = y + (r.h - b.h) / (align === 'bottom' ? 1 : 2); }
    y += r.h + gap;
  }
  return { w, h: y - gap };
}

/* Tries each shelf width and keeps the one that lets the map be drawn largest; raw is that scale. Below floor the text
   would be too small to read: the map is drawn at floor, in the shelf width that fits the area's width with the least
   height, and overflows downwards. */
function bestShelf(blocks, gap, area, maxScale, floor, align = '') {
  let best = null, flow = null, acc = 0;
  for (const maxW of blocks.map(b => (acc += b.w + gap) - gap)) {
    const size = shelfSize(blocks, maxW, gap);
    const s = Math.min(maxScale, area.w / size.w, area.h / size.h);
    if (!best || s > best.s + 1e-6) best = { s, size, maxW };
    if (size.w * floor <= area.w && (!flow || size.h < flow.size.h)) flow = { size, maxW };
  }
  const pick = best.s >= floor ? best : flow || best, placed = blocks.map(b => ({ ...b }));
  return { s: Math.max(best.s, floor), raw: best.s, size: shelf(placed, pick.maxW, gap, align), blocks: placed };
}

/* ns is the namespace opened from a bubble; it only applies while the map is crowded. top is the height of the notices under
   the header, foot that of the footer, whose key wraps in a narrow window.
   s, tx and ty are the camera, which starts at fit; shift slides the map aside for a pinned chain. */
export function layout(nodes, { hideSystem, ns, W, H, top = 0, foot = 40 }) {
  const area = { x: SIDE, y: TOP + top, w: Math.max(MIN_AREA, W - SIDE * 2), h: Math.max(MIN_AREA, H - TOP - top - foot - OVER_FOOT) };
  const visible = nodes.filter(n => !(hideSystem && n.system));
  const L = { W, H, top, foot, s: 1, tx: 0, ty: 0, shift: { x: 0, y: 0 }, fit: null, size: null, crowded: false, single: null, ns: null, bubbles: null, blocks: [], pos: new Map(), visible };
  const regions = regionsOf(visible);
  if (!regions.length) return L;

  // every namespace with names; when that is crowded, those with nothing granted drawn small and unnamed
  const overview = quiet => bestShelf(regions.map(r => blockFor(r, quiet && !r.stats.total ? 'quiet' : 'full')), 26, area, 1.22, REGION_FLOOR);
  let pick = overview(false);
  if (pick.raw < CROWDED_BELOW && regions.some(r => !r.stats.total)) pick = overview(true);
  L.crowded = pick.raw < CROWDED_BELOW;
  if (L.crowded) {
    L.single = (ns && regions.find(r => r.ns === ns)) || null;
    if (L.single) {
      L.ns = L.single.ns;
      const room = { ...area, h: area.h - 30 };
      // the widest that is drawn largest: fewer columns of names suit a narrow window
      const tries = mode => [4, 3, 2, 1].map(cols => bestShelf([blockFor(L.single, mode, cols)], 0, room, mode === 'full' ? 1.15 : 1.4, REGION_FLOOR));
      const best = list => list.reduce((a, b) => b.raw > a.raw + 1e-6 ? b : a);
      pick = best(tries('full'));
      if (pick.raw < CROWDED_BELOW) pick = best(tries('compact'));
      // too many to name at a readable size: as wide as the window, as many names to a row as fit, and taller than it
      if (pick.raw < REGION_FLOOR) {
        const maxW = room.w / REGION_FLOOR;
        pick = bestShelf([blockFor(L.single, 'compact', Math.max(1, Math.floor((maxW - PAD * 2) / 104)), maxW)], 0, room, 1.4, REGION_FLOOR);
      }
    } else {
      const bubbles = regions.map(region => {
        // the ring and the mark count the accounts without pods too
        const n = region.workloads.length + region.identities.length;
        // a namespace with nothing granted has nothing to review: a smaller bubble, under a shorter slot
        return region.stats.total ? { region, n, rad: Math.min(64, 22 + 5 * Math.sqrt(n)), w: BUBBLE_W, h: 196 }
          : { region, n, rad: Math.min(28, 12 + 2.5 * Math.sqrt(n)), w: BUBBLE_W, h: 136 };
      });
      const titles = bubbles.map(b => ({ b, label: fitMiddle(b.region.title, F_TITLE, BUBBLE_W - 12), full: b.region.title, font: F_TITLE, max: BUBBLE_W - 12 }));
      distinctLabels(titles);
      for (const t of titles) t.b.title = t.label;
      for (const b of bubbles) {
        const r = b.region, what = membersText(r);
        const bare = [`${what} · no RBAC grants`, `${what}, no grants`].find(t => textWidth(t, F_BUBBLE_SUB) <= BUBBLE_W - 8);
        b.sub = r.stats.total ? fit(what, F_BUBBLE_SUB, BUBBLE_W - 8) : bare || fit(`${what}, no grants`, F_BUBBLE_SUB, BUBBLE_W - 8);
      }
      pick = bestShelf(bubbles, 0, area, 1.1, BUBBLE_FLOOR, 'bottom');
      L.bubbles = pick.blocks;
    }
  }
  L.s = pick.s;
  // centred while it fits, else from its top left
  const w = pick.size.w * L.s, h = pick.size.h * L.s;
  L.tx = area.x + Math.max(0, (area.w - w) / 2);
  L.ty = area.y + Math.max(0, (area.h - h) / 2) + (L.single ? 14 : 0);
  L.fit = { s: L.s, tx: L.tx, ty: L.ty };
  L.size = pick.size;
  if (!L.bubbles) {
    L.blocks = pick.blocks;
    for (const b of L.blocks) for (const it of b.items) L.pos.set(it.n.id, { x: b.x + it.x, y: b.y + it.y, r: it.r, n: it.n, label: it.label, el: null });
  }
  return L;
}

export const screenOf = (L, p) => ({ x: p.x * L.s + L.tx + L.shift.x, y: p.y * L.s + L.ty + L.shift.y, r: p.r * L.s });
