/* The access chain of the focused node: identity, binding, role, then one row per group of resources with a chip per verb. */
import { MANAGED_TIP, bindingsOf, groupRows, roleKey, verbOrder, verdictClass, roleManaged, exceptedTip, dangerTip } from './model.js';
import { screenOf, fitMiddle } from './layout.js';
import { setCamera } from './map.js';
import { UI, esc, clamp, plural, fmt, f1, textWidth as tw, fit, iconSvg, markSvg } from './util.js';

const F_PILL = `600 12px ${UI}`, F_CAP = `11px ${UI}`, F_SUM = `600 12px ${UI}`, F_MORE = `11.5px ${UI}`;
const F_RES = `500 12.5px ${UI}`, F_GROUP = `12.5px ${UI}`, F_KIND = `11.5px ${UI}`, F_CHIP = `12.5px ${UI}`, F_COUNT = `11px ${UI}`, F_BADGE = `500 10.5px ${UI}`;
// column names over the rows, in small caps with .06em letter spacing (app.css), and the except tag on a chip
const F_COL = `600 10px ${UI}`, F_KEY = `11px ${UI}`, F_EX = `600 11px ${UI}`;
const ROW_H = 28, HEAD = 36, GROUP_GAP = 16, GROUP_MIN = 76;
// room between the card's header line and the first row's top for the column names
const COLS = 22, EX_H = 18;
const PILL_ICON = 31, LINK = 30, VIA = 18, ROLE_GAP = 24, BRACKET = 26, CARD_PAD = 14, CHIP_GAP = 14;
const MAX_ROLES = 4;
// status dot and the gap after it
const DOT = 11;
// room between a never-used marker's edge and the dot on its left, the verb on its right
const HL_PAD = 4.5;
// widest verb grid before chips flow instead
const MAX_ALIGNED = 340;
// widths the chain may take, roomiest first; the first set that fits the window is used
// via: whether a role's caption names its binding's kind, which its icon shows as well
// chips: how many verbs a row may show; every unused or dangerous one shows in any case, unless capped, as the sets after WHOLE are
const NARROW = { sa: 120, role: 120, resources: 140, via: false };
const LIMITS = [{ sa: 190, role: 240, resources: 236, chips: 5, via: true }, { sa: 190, role: 200, resources: 208, chips: 5, via: true },
  { sa: 170, role: 170, resources: 180, chips: 4, via: true }, { ...NARROW, chips: 3 }, ...[7, 6, 5, 4, 3].map(chips => ({ ...NARROW, chips, capped: true }))];
const WHOLE = 4;
// most of a row's room a long API group may take: its names tell the rows apart
const GROUP_SHARE = .4;
// the map's labels (map.js, app.css), as a focused node draws them: bold
const F_NODE = `650 12px ${UI}`, F_NODE_ID = `650 11px ${UI}`;
const EDGE = 12;
const NO_ROLES = 'No role bindings in this report';
const BADGE = 'managed', BADGE_W = () => tw(BADGE, F_BADGE) + 12;
// the pinned panel's width: --panel-w in app.css, at most the window's
let panelW = 0;
const panelWidth = () => Math.min(panelW ||= parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--panel-w')) || 0, innerWidth);

/* The rows of a binding, kept per binding of the current view. */
const rowsCache = new WeakMap();
function rowsFor(binding) {
  let rows = rowsCache.get(binding);
  if (!rows) rowsCache.set(binding, rows = groupRows(binding));
  return rows;
}

/* "secrets, configmaps +2": as many of names as fit in room. */
function fitNames(names, room) {
  for (let k = names.length; k >= 1; k--) {
    const text = names.slice(0, k).join(', ') + (k < names.length ? ` +${names.length - k}` : '');
    if (tw(text, F_RES) <= room) return text;
  }
  // cut in the middle: resources of one group often share their start, such as secretproviderclasses and secretproviderclasspodstatuses
  return fitMiddle(names[0], F_RES, room - (names.length > 1 ? 26 : 0)) + (names.length > 1 ? ` +${names.length - 1}` : '');
}
/* "apps/deployments", and the objects a rule names after it, only: "secrets [tls-cert]". */
function resourceLabel(row, max) {
  const all = row.names.length === 1 && row.names[0] === '*' && (row.group === '*' || row.group === 'url');
  const names = !all ? row.names : [row.group === 'url' ? 'all non-resource URLs' : 'all resources'];
  const whole = all || row.group === 'url' || !row.group ? '' : row.group.replace(/\.k8s\.io$/, '');
  const group = whole && (tw(whole + '/', F_GROUP) > max * GROUP_SHARE ? fit(whole, F_GROUP, max * GROUP_SHARE - tw('/', F_GROUP)) : whole) + '/';
  const groupW = group ? tw(group, F_GROUP) : 0;
  const room = max - groupW, objects = row.only && row.only.length ? row.only : null, brackets = tw(' []', F_RES);
  const only = objects ? ` [${fitNames(objects, Math.max(room / 2, room - tw(names.join(', '), F_RES)) - brackets)}]` : '';
  const text = all ? names[0] : fitNames(names, room - (only && tw(only, F_RES)));
  const full = (whole ? whole + '/' : '') + names.join(', ') + (objects ? ` [${objects.join(', ')}]` : '');
  return { group, groupW, text, only, full: group + text + only === full ? '' : full, w: groupW + tw(text + only, F_RES) };
}

/* What a row may not hide, the worst first: a count of hidden verbs or rows takes the look of the worst of them. */
const WORST = ['danger', 'unused', 'review', 'kept', 'excepted', 'unobs', 'managed', 'used'];
const STATE = { danger: 'unused, dangerous', unused: 'unused', review: 'unobservable, dangerous', kept: 'excepted, dangerous', excepted: 'excepted', unobs: 'unobservable', managed: 'managed by Kubernetes', used: 'used' };
const rankOf = (v, managed) => { const cls = verdictClass(v.verdict, managed);
  return WORST.indexOf(cls === 'unused' && v.danger ? 'danger' : v.risky ? (cls === 'excepted' ? 'kept' : 'review') : cls); };
// the first states, which a count may hide only for want of room
const TOLD = WORST.indexOf('kept') + 1;
const worstOf = rows => WORST[Math.min(...rows.flatMap(row => row.verbs.map(v => rankOf(v, row.managed))))];
// the class and the mark of such a count; one that hides only used verbs has none. The triangles are the map's
const flag = worst => worst === 'danger' ? ' unused danger' : worst && worst !== 'used' ? ' ' + worst : '';
const flagSvg = (worst, x, y) => ['danger', 'review', 'kept'].includes(worst) ? markSvg(worst === 'kept' ? 'danger-kept' : 'danger', x, y, 3.6) : markSvg(worst, x, y, 3);
const verbText = verb => verb === '*' ? 'any verb' : verb;

/* A chip per verb. Past limits.chips the used ones go first into a count after the last; an unused or a dangerous one
   goes there only when capped. */
function chipsFor(row, { chips: max, capped }, unjudged) {
  const ranked = row.verbs.map((v, i) => ({ v, i, rank: rankOf(v, row.managed) })).sort((a, b) => a.rank - b.rank || a.i - b.i);
  const told = ranked.filter(r => r.rank < TOLD).length;
  const room = row.verbs.length <= max ? max : capped ? max - 1 : Math.max(max - 1, told);
  const shown = ranked.slice(0, room).sort((a, b) => a.i - b.i).map(r => r.v), hidden = ranked.slice(room);
  let x = 0;
  const chips = shown.map(v => {
    const cls = verdictClass(v.verdict, row.managed);
    const fresh = cls === 'unobs' ? v.fresh : null;
    const count = cls === 'used' && v.count ? fmt(v.count) : fresh ? 'new' : '';
    const verb = verbText(v.verb);
    const chip = { x, w: DOT + tw(verb, F_CHIP) + (count ? 4 + tw(count, F_COUNT) : 0), verb, count, cls, exception: v.exception, refs: v.refs, danger: cls === 'unused' ? v.danger : null, fresh };
    x += chip.w + CHIP_GAP;
    return chip;
  });
  if (hidden.length) {
    const rest = `+${hidden.length}`, worst = WORST[hidden[0].rank], w = (flag(worst) ? DOT : 0) + tw(rest, F_CHIP);
    const title = WORST.map((state, rank) => [state, hidden.filter(r => r.rank === rank).map(r => verbText(r.v.verb))]).filter(([, verbs]) => verbs.length)
      .map(([state, verbs]) => `${verbs.join(', ')}: ${unjudged ? STATE[state].replace('unobservable', 'not judged') : STATE[state]}`).join('; ');
    chips.push({ x: x + 2, w, verb: rest, count: '', cls: 'rest', worst, title });
    x += 2 + w + CHIP_GAP;
  }
  return { chips, w: x - CHIP_GAP };
}

/* Puts each verb in its own column across all rows of the chain, so get, list and watch line up, and returns the columns,
   { verb, x, w, end } each, end being how far its name may reach. The counts of hidden verbs are no verb: they go after the
   last column. Falls back to the flowing layout, and returns null, when the columns would be too wide. */
function alignVerbs(rows) {
  const widths = new Map();
  for (const row of rows) for (const c of row.chips) if (c.cls !== 'rest') widths.set(c.verb, Math.max(widths.get(c.verb) || 0, c.w));
  const verbs = [...widths.keys()].sort((a, b) => verbOrder(a === 'any verb' ? '*' : a) - verbOrder(b === 'any verb' ? '*' : b));
  const total = verbs.reduce((sum, v) => sum + widths.get(v) + CHIP_GAP, 0), rests = rows.flatMap(row => row.chips.filter(c => c.cls === 'rest'));
  if (total + Math.max(0, ...rests.map(c => c.w)) > MAX_ALIGNED) return null;
  const at = new Map();
  let x = 0;
  for (const v of verbs) { at.set(v, x); x += widths.get(v) + CHIP_GAP; }
  for (const row of rows) {
    let end = 0;
    for (const c of row.chips) {
      c.x = c.cls === 'rest' ? total : at.get(c.verb);
      end = Math.max(end, c.x + c.w + CHIP_GAP);
    }
    row.w = end - CHIP_GAP;
  }
  return verbs.map((verb, i) => ({ verb, x: at.get(verb), w: widths.get(verb), end: i + 1 < verbs.length ? at.get(verbs[i + 1]) : rests.length ? total : Infinity }));
}

/* The column names over the rows: one per verb when they line up, else "Verbs" and a key to the chips' marks. */
const upper = s => s.toUpperCase();
const capsW = text => tw(upper(text), F_COL) + text.length * .6;
function legendFor(t, unjudged) {
  const parts = [['used', 'used'], unjudged ? ['unobs', 'not judged'] : ['unused', 'not used'], ...(t.excepted ? [['excepted', 'excepted']] : []), ...(t.managed ? [['managed', 'managed']] : [])];
  const items = parts.map(([cls, text]) => ({ cls, text, w: 10 + tw(text, F_KEY) }));
  return { items, w: items.reduce((sum, it) => sum + it.w + 12, -12) };
}

const moreRows = n => `+${plural(n, 'more row')} in the panel`;
/* A count of what only the panel shows, marked when unused or dangerous permissions are among it. */
const alarming = worst => !!worst && WORST.indexOf(worst) < TOLD;
const moreW = (text, worst) => tw(text, F_MORE) + (alarming(worst) ? DOT : 0);
const moreSvg = (text, worst, x, y) => (alarming(worst) ? flagSvg(worst, x + 3, y - 4) : '')
  + `<text class="more${alarming(worst) ? flag(worst) : ''}" x="${f1(x + (alarming(worst) ? DOT : 0))}" y="${f1(y)}">${text}</text>`;

/* Sizes of everything in the chain, before it is placed beside the node. room is the height it may take;
   rows that do not fit are left to the panel. words: { unusedLabel, unjudged }. lines, when given, is how many rows to try. */
function plan(node, room, limits, words, lines = 0) {
  const bindings = bindingsOf(node.subject), shown = bindings.slice(0, MAX_ROLES);
  const all = shown.map(rowsFor);
  const maxLines = lines || clamp(Math.floor((room - HEAD - 24 - (shown.length - 1) * GROUP_GAP) / ROW_H), shown.length, 12);
  const share = Math.max(1, Math.floor(maxLines / Math.max(1, shown.length)));
  let spare = maxLines - all.reduce((sum, rows) => sum + Math.min(rows.length, share), 0);
  const roles = shown.map((b, i) => {
    let take = Math.min(all[i].length, share);
    const extra = Math.min(all[i].length - take, Math.max(0, spare));
    take += extra; spare -= extra;
    if (all[i].length > take && take > 1) take -= 1;
    const name = fitMiddle(b.role.name, F_PILL, limits.role), badge = roleManaged(b);
    const title = [name === b.role.name ? '' : b.role.name, badge ? MANAGED_TIP : ''].filter(Boolean).join('. ');
    const scope = b.binding.kind === 'ClusterRoleBinding' ? 'cluster-wide' : `in ${b.binding.namespace || node.ns}`;
    return {
      b, key: roleKey(b), name, badge, title, pillW: PILL_ICON + tw(name, F_PILL) + 12 + (badge ? BADGE_W() + 4 : 0), via: limits.via ? `${b.binding.kind} · ${scope}` : scope,
      rows: all[i].slice(0, take).map(row => ({
        label: resourceLabel(row, limits.resources), what: (row.group && row.group !== 'url' ? row.group + '/' : '') + row.names.join(', ') + (row.only ? ` named ${row.only.join(', ')}` : ''),
        ...chipsFor(row, limits, words.unjudged),
      })), more: all[i].length - take, worst: worstOf(all[i].slice(take)),
    };
  });

  const columns = alignVerbs(roles.flatMap(r => r.rows));

  const workload = node.type === 'workload';
  const saName = workload ? node.sa : node.name;
  const sa = {
    kind: workload ? 'ServiceAccount' : node.kind,
    name: fitMiddle(saName, F_PILL, limits.sa), full: saName,
    cap: workload ? 'ServiceAccount' : node.podless ? 'ServiceAccount · no running pod' : node.kind,
  };
  sa.w = PILL_ICON + tw(sa.name, F_PILL) + 12;
  sa.colW = Math.max(sa.w, tw(sa.cap, F_CAP) + 4);
  if (!roles.length) return { limits, sa, roles, more: 0, w: sa.colW + LINK + tw(NO_ROLES, F_MORE), h: 80 };

  const t = node.stats;
  const sum = [['used', t.used, 'used'], ['unused', t.unused, words.unusedLabel], ['excepted', t.excepted, 'excepted'], ['managed', t.managed, 'managed by Kubernetes'],
    ['unobs', t.unobs, words.unjudged ? 'not judged' : 'unobservable']]
    .filter(part => part[1] || part[0] === 'used' || (part[0] === 'unused' && !words.unjudged))
    .map(([cls, n, label]) => ({ cls, n, label, w: 13 + tw(`${n} ${label}`, F_SUM) + 16 }));
  const more = bindings.length - shown.length, worst = worstOf(bindings.slice(MAX_ROLES).flatMap(rowsFor));
  const sumW = sum.reduce((a, part) => a + part.w, 0) + (more ? moreW(`+${plural(more, 'more role')}`, worst) : -16);

  const roleW = Math.max(...roles.map(r => Math.max(r.pillW, tw(r.b.role.kind, F_CAP) + 4, tw(r.via, F_CAP) + 4)));
  const labelW = Math.max(capsW('Resource'), ...roles.flatMap(r => r.rows.map(row => row.label.w)));
  const chipsW = Math.max(sumW - labelW - 14, ...roles.flatMap(r => r.rows.map(row => row.w)), ...roles.map(r => r.more ? moreW(moreRows(r.more), r.worst) - labelW - 14 : 0),
    columns ? 0 : capsW('Verbs'));
  const cardW = BRACKET + labelW + 14 + chipsW + CARD_PAD;
  for (const r of roles) {
    r.lines = r.rows.length + (r.more ? 1 : 0);
    r.h = Math.max(GROUP_MIN, r.lines * ROW_H);
    r.pad = (r.h - r.lines * ROW_H) / 2;
  }
  // the first group's rows sit centred on its role; the column names need room above them
  let y = HEAD + 6 + Math.max(0, COLS - 6 - roles[0].pad);
  for (const r of roles) {
    r.top = y; r.mid = y + r.h / 2;
    y += r.h + GROUP_GAP;
  }
  // a role with one row still takes GROUP_MIN: one row fewer until the chain fits, down to one per role
  if (y - GROUP_GAP + 6 > room && maxLines > shown.length) return plan(node, room, limits, words, maxLines - 1);
  const legend = columns ? null : legendFor(t, words.unjudged);
  return {
    limits, sa, roles, sum, more, worst, roleW, labelW, chipsW, cardW, columns, legend: legend && capsW('Verbs') + 16 + legend.w <= chipsW ? legend : null,
    w: sa.colW + LINK + VIA + 8 + roleW + ROLE_GAP + cardW, h: y - GROUP_GAP + 6,
  };
}

const curveH = (x1, y1, x2, y2) => { const d = (x2 - x1) / 2; return `M${f1(x1)},${f1(y1)}C${f1(x1 + d)},${f1(y1)} ${f1(x2 - d)},${f1(y2)} ${f1(x2)},${f1(y2)}`; };
const curveV = (x1, y1, x2, y2) => { const m = (y1 + y2) / 2; return `M${f1(x1)},${f1(y1)}C${f1(x1)},${f1(m)} ${f1(x2)},${f1(m)} ${f1(x2)},${f1(y2)}`; };
const line = (x1, y1, x2, y2) => `M${f1(x1)},${f1(y1)}L${f1(x2)},${f1(y2)}`;

/* A hovered chain stays while the pointer travels from its node to the chain's pills: the page hovers by the pointer
   entering and leaving nodes, so the map's background between them, and the chain itself, count as its node. Another
   node on the way is hovered as before. hovered maps the chain to its node's element and the box it reaches over, in the
   SVG's pixels, and the page's hold, called with true as the pointer comes into that box and false as it leaves, while
   the chain is not pinned. */
const hovered = new WeakMap(), listening = new WeakSet();
function keepHover(chainEl) {
  if (listening.has(chainEl)) return;
  listening.add(chainEl);
  const svg = chainEl.ownerSVGElement;
  let kept = false;
  svg.addEventListener('pointermove', e => {
    const h = hovered.get(chainEl);
    if (!h || !h.el.isConnected || !chainEl.firstChild || e.buttons) { kept = false; return; }
    const at = svg.getBoundingClientRect(), x = e.clientX - at.left, y = e.clientY - at.top;
    const onNode = h.el.contains(e.target), other = !onNode && !!e.target.closest('.node');
    const inside = x >= h.box.x1 && x <= h.box.x2 && y >= h.box.y1 && y <= h.box.y2;
    if (onNode || other) kept = false;
    else if (inside && !kept) { kept = true; h.hold(true); }
    else if (!inside && kept) { kept = false; h.hold(false); }
  });
  svg.addEventListener('pointerleave', () => {
    const h = hovered.get(chainEl);
    if (kept && h && h.el.isConnected) h.hold(false);
    kept = false;
  });
}

/* The chain unfolds to the right of the node, to the left when the right has no room, above or below as a last resort.
   A pinned chain shares the screen with the panel, so unless slide is off the map slides to keep node and chain in view.
   quiet draws it without the entrance animation; prefer keeps it on the left when it was there and still fits.
   exceptions maps an exception's id to it, for the tooltips of excepted verbs, and catalogue a danger's id to what it
   gives, for those of dangerous ones; unjudged is set when the view judged nothing unused; tellNew writes that of a new one. offerExcept makes a pinned chain's never-used verbs lead to the panel, where they
   can be excepted. Returns the side it took. */
export function drawChain({ mapEl, chainEl }, node, L, pinned,
  { unusedLabel = 'never used', unjudged = '', quiet = false, prefer = '', slide = true, exceptions = new Map(), catalogue = {}, tellNew = () => '', offerExcept = false, hold = () => {} } = {}) {
  chainEl.classList.toggle('quiet', quiet);
  chainEl.classList.toggle('pinned', pinned);
  const p = L.pos.get(node.id);
  const viewW = L.W - (pinned ? panelWidth() : 0), top = 70 + L.top, bottom = L.H - L.foot - 10;
  let sp = screenOf(L, p);
  const reach = sp.r + 32;
  const fitsRight = c => sp.x + reach + c.w + EDGE <= viewW, fitsLeft = c => sp.x - reach - c.w >= EDGE;
  // planned only as far as needed: roomiest first, stopping at the first that fits beside the node, or else anywhere. One
  // that hides unused or dangerous verbs comes only after those
  const plans = [], words = { unusedLabel, unjudged }, planAt = i => plans[i] || (plans[i] = plan(node, bottom - top, LIMITS[i], words));
  const first = (fits, from, to) => { for (let i = from; i < to; i++) if (fits(planAt(i))) return planAt(i); };
  const roomiest = (beside, anywhere) => first(beside, 0, WHOLE) || first(anywhere, 0, WHOLE) || first(beside, WHOLE, LIMITS.length)
    || first(anywhere, WHOLE, LIMITS.length) || planAt(LIMITS.length - 1);
  const workload = node.type === 'workload';
  const pods = workload ? (node.kind === 'Pod' ? 'bare pod' : `${node.kind} · ${plural(node.pods.length, 'pod')}`) : '';
  const labelH = (p.r + 18) * L.s + (workload ? 22 : 8);
  let c;
  if (pinned && slide) {
    const bx = sp.x - L.shift.x, by = sp.y - L.shift.y;
    // the node's name and kind, centred under it, stay on screen
    const named = Math.max(p.label ? tw(p.label, workload ? F_NODE : F_NODE_ID) * L.s : 0, pods ? tw(pods, F_KIND) : 0) / 2 + EDGE;
    const leftmost = Math.max(sp.r + 30, 66, named), low = Math.max(top + sp.r, bottom - labelH);
    const beside = c => leftmost + reach + c.w + EDGE <= viewW;
    c = roomiest(beside, c => c.w <= viewW - EDGE * 2);
    let x, y = clamp(by, top + sp.r, Math.max(top + sp.r, bottom - sp.r - 24));
    if (beside(c)) x = clamp(bx, leftmost, Math.max(leftmost, viewW - reach - c.w - EDGE));
    else {
      // no room beside the node: the chain goes above it, its identity over the node, so the node moves down and left
      x = clamp(c.w > viewW - EDGE * 2 ? bx : EDGE + c.sa.w / 2, leftmost, Math.max(leftmost, viewW - leftmost));
      if (c.w <= viewW - EDGE * 2) y = clamp(top + c.h + 34 + sp.r, top + sp.r, low);
    }
    const shift = { x: x - bx, y: y - by };
    if (shift.x !== L.shift.x || shift.y !== L.shift.y) { L.shift = shift; setCamera(mapEl, L); sp = screenOf(L, p); }
  } else {
    c = roomiest(c => fitsRight(c) || fitsLeft(c), c => c.w <= viewW - EDGE * 2);
  }
  // beside a pinned panel in a narrow window: no chain rather than one under the panel; the panel has it all
  if (pinned && c.w > viewW - EDGE * 2) {
    chainEl.innerHTML = '';
    hovered.set(chainEl, null);
    return 'none';
  }
  const besideY = () => clamp(sp.y - c.h / 2 - (c.roles.length ? HEAD / 2 : 0), top, Math.max(top, bottom - c.h));
  let x0, y0, saY, mode;
  if (prefer === 'left' && fitsLeft(c)) { mode = 'left'; x0 = sp.x - reach - c.w; saY = sp.y; y0 = besideY(); }
  else if (fitsRight(c)) { mode = 'right'; x0 = sp.x + reach; saY = sp.y; y0 = besideY(); }
  else if (fitsLeft(c)) { mode = 'left'; x0 = sp.x - reach - c.w; saY = sp.y; y0 = besideY(); }
  else {
    const roomAbove = sp.y - sp.r - 34 - top, roomBelow = bottom - (sp.y + labelH + 48);
    mode = c.h <= roomAbove || (c.h > roomBelow && roomAbove > roomBelow) ? 'above' : 'below';
    const room = mode === 'above' ? roomAbove : roomBelow;
    if (c.h > room) c = plan(node, room, c.limits, words);
    x0 = clamp(sp.x - c.sa.w / 2, EDGE, Math.max(EDGE, viewW - c.w - EDGE));
    // the identity lines up with the role nearest the node, so the first link runs straight
    if (mode === 'above') {
      y0 = Math.max(top, sp.y - sp.r - 34 - c.h);
      saY = c.roles.length ? y0 + c.roles[c.roles.length - 1].mid : y0 + c.h - 14;
    } else {
      y0 = Math.min(sp.y + labelH + 48, Math.max(top, bottom - c.h));
      saY = c.roles.length ? y0 + c.roles[0].mid : y0 + 14;
    }
  }
  const rtl = mode === 'left';
  const col = rtl
    ? { card: 0, row: CARD_PAD, chips: CARD_PAD + c.labelW + 14, bracket: c.cardW - 12, role: c.cardW + ROLE_GAP, via: c.cardW + ROLE_GAP + c.roleW + 8, sa: c.w - c.sa.w }
    : { sa: 0, via: c.sa.colW + LINK, role: c.sa.colW + LINK + VIA + 8 };
  if (!rtl) {
    col.card = col.role + (c.roleW || 0) + ROLE_GAP;
    col.bracket = col.card + 12;
    col.row = col.card + BRACKET;
    col.chips = col.row + (c.labelW || 0) + 14;
  }

  let links = '', out = '', step = 0;
  const delay = () => `d${Math.min(step, 9)}`;
  const stage = inner => { const g = `<g class="stage ${delay()}${rtl ? ' rtl' : ''}">${inner}</g>`; step++; return g; };
  const link = d => { links += `<path class="link ${delay()}" pathLength="1" d="${d}"/>`; };
  const cap = (text, px, pw, y, attrs = '') => `<text class="cap" ${attrs} x="${f1(rtl ? px + pw - 4 : px + 4)}" y="${f1(y)}"${rtl ? ' text-anchor="end"' : ''}>${esc(text)}</text>`;
  const pill = (cls, px, py, pw, kind, name, attrs = '', badge = false, title = '') => `<g class="pill ${cls}" ${attrs}>${title ? `<title>${esc(title)}</title>` : ''}<rect x="${f1(px)}" y="${f1(py - 14)}" width="${f1(pw)}" height="28" rx="14"/>`
    + iconSvg(kind, px + 16, py, 18) + `<text x="${f1(px + PILL_ICON)}" y="${f1(py + 4)}">${esc(name)}</text>`
    + (badge ? `<rect class="badge" x="${f1(px + pw - 8 - BADGE_W())}" y="${f1(py - 8.5)}" width="${f1(BADGE_W())}" height="17" rx="8.5"/>`
      + `<text class="badge" x="${f1(px + pw - 8 - BADGE_W() / 2)}" y="${f1(py + 3.6)}" text-anchor="middle">${BADGE}</text>` : '') + `</g>`;

  if (workload) out += `<text class="kind" x="${f1(sp.x)}" y="${f1(sp.y + (p.r + 18) * L.s + 17)}">${esc(pods)}</text>`;

  // node -> identity
  const sx = x0 + col.sa, saOut = rtl ? sx : sx + c.sa.w;
  if (mode === 'right') link(line(sp.x + sp.r + 8, sp.y, sx, saY));
  else if (rtl) link(line(sp.x - sp.r - 8, sp.y, sx + c.sa.w, saY));
  else if (mode === 'above') link(curveV(sp.x, sp.y - sp.r - 8, sx + c.sa.w / 2, saY + 14));
  else link(curveV(sp.x, sp.y + labelH, sx + c.sa.w / 2, saY - 32));
  out += stage(cap(c.sa.cap, sx, c.sa.w, saY - 21) + pill(c.sa.name === c.sa.full ? '' : 'trunc', sx, saY, c.sa.w, c.sa.kind, c.sa.name, '', false, c.sa.name === c.sa.full ? '' : c.sa.full));

  keepHover(chainEl);
  hovered.set(chainEl, pinned ? null : {
    el: p.el, hold, box: { x1: Math.min(x0, sp.x - sp.r), x2: Math.max(x0 + c.w, sp.x + sp.r), y1: Math.min(y0, saY - 28, sp.y - sp.r), y2: Math.max(y0 + c.h, saY + 14, sp.y + sp.r) },
  });
  if (!c.roles.length) {
    const tx = x0 + (rtl ? 0 : c.sa.colW + LINK);
    link(rtl ? line(saOut, saY, tx + tw(NO_ROLES, F_MORE) + 8, saY) : line(saOut, saY, tx - 8, saY));
    out += stage(`<text class="more" x="${f1(tx)}" y="${f1(saY + 4)}">${NO_ROLES}</text>`);
    chainEl.innerHTML = links + out;
    return mode;
  }

  // the card behind the permission rows, with the totals as its header
  const cardX = x0 + col.card, cardEdge = rtl ? cardX + c.cardW : cardX;
  let head = '', hx = x0 + col.row;
  for (const part of c.sum) {
    head += markSvg(part.cls, hx + 4, y0 + 19) + `<text class="sum" x="${f1(hx + 13)}" y="${f1(y0 + 23)}"><tspan class="n">${part.n}</tspan> ${part.label}</text>`;
    hx += part.w;
  }
  if (c.more) head += moreSvg(`+${plural(c.more, 'more role')}`, c.worst, hx, y0 + 23);
  // the column names, just over the first row
  const colY = y0 + c.roles[0].top + c.roles[0].pad - 8, cx0 = x0 + col.chips;
  let cols = `<text class="colh" x="${f1(x0 + col.row)}" y="${f1(colY)}">RESOURCE</text>`;
  if (c.columns) {
    c.columns.forEach(k => {
      const room = Math.min(k.end, c.chipsW + CARD_PAD - 4) - k.x - 6;
      cols += `<text class="colh" x="${f1(cx0 + k.x)}" y="${f1(colY)}">${esc(fit(upper(k.verb), F_COL, room))}</text>`;
    });
  } else {
    cols += `<text class="colh" x="${f1(cx0)}" y="${f1(colY)}">VERBS</text>`;
    if (c.legend) {
      let lx = cx0 + c.chipsW - c.legend.w;
      for (const it of c.legend.items) {
        cols += markSvg(it.cls, lx + 3, colY - 3.5, 2.6) + `<text class="key" x="${f1(lx + 10)}" y="${f1(colY)}">${esc(it.text)}</text>`;
        lx += it.w + 12;
      }
    }
  }
  out += stage(`<rect class="card" x="${f1(cardX)}" y="${f1(y0)}" width="${f1(c.cardW)}" height="${f1(c.h)}" rx="14"/>`
    + `<path class="rule-line" d="${line(cardX, y0 + HEAD, cardX + c.cardW, y0 + HEAD)}"/>` + head + `<g class="cols">${cols}</g>`);

  c.roles.forEach((r, ri) => {
    const py = y0 + r.mid, rx = x0 + col.role + (rtl ? c.roleW - r.pillW : 0);
    const roleIn = rtl ? rx + r.pillW : rx, roleOut = rtl ? rx : rx + r.pillW;
    const viaX = x0 + col.via + VIA / 2;
    // identity -> binding -> role -> card
    const gap = rtl ? -VIA / 2 - 2 : VIA / 2 + 2;
    link(curveH(saOut, saY, viaX - gap, py));
    link(line(viaX + gap, py, roleIn, py));
    link(line(roleOut, py, cardEdge, py));
    const b = r.b.binding;
    out += stage(`<g class="via-icon"><title>${esc(b.kind)} ${esc(b.name)}</title><circle cx="${f1(viaX)}" cy="${f1(py)}" r="12"/>${iconSvg(b.kind, viaX, py, VIA)}</g>`
      + cap(r.b.role.kind, rx, r.pillW, py - 21) + pill('role', rx, py, r.pillW, r.b.role.kind, r.name, `data-role="${esc(r.key)}"`, r.badge, r.title)
      + cap(r.via, rx, r.pillW, py + 31, `data-via="${esc(r.via)}"`));

    const first = y0 + r.top + (r.h - r.lines * ROW_H) / 2 + ROW_H / 2, last = first + (r.lines - 1) * ROW_H;
    const bx = x0 + col.bracket, k = rtl ? -6 : 6;
    let group = `<path class="bracket" d="${line(cardEdge, py, r.lines > 1 ? bx : bx + k, py)}`
      + (r.lines > 1 ? `M${f1(bx + k)},${f1(first)}Q${f1(bx)},${f1(first)} ${f1(bx)},${f1(first + 6)}L${f1(bx)},${f1(last - 6)}Q${f1(bx)},${f1(last)} ${f1(bx + k)},${f1(last)}` : '') + `"/>`;
    if (ri) group += `<path class="rule-line" d="${line(cardX, y0 + r.top - GROUP_GAP / 2, cardX + c.cardW, y0 + r.top - GROUP_GAP / 2)}"/>`;
    out += stage(group);
    r.rows.forEach((row, j) => {
      const ry = first + j * ROW_H, lx = x0 + col.row, cx = x0 + col.chips;
      let s = (row.label.group ? `<text class="grp" x="${f1(lx)}" y="${f1(ry + 4)}">${esc(row.label.group)}</text>` : '')
        + `<text class="res${row.label.full ? ' trunc' : ''}" x="${f1(lx + row.label.groupW)}" y="${f1(ry + 4)}">${row.label.full ? `<title>${esc(row.label.full)}</title>` : ''}${esc(row.label.text)}${row.label.only ? `<tspan class="only">${esc(row.label.only)}</tspan>` : ''}</text>`;
      for (const chip of row.chips) {
        const x = cx + chip.x;
        if (chip.cls === 'rest') {
          const marked = flag(chip.worst);
          s += `<g class="c rest${marked}"><title>${esc(chip.title)}</title>${marked ? flagSvg(chip.worst, x + 3, ry) : ''}`
            + `<text x="${f1(x + (marked ? DOT : 0))}" y="${f1(ry + 4.5)}">${esc(chip.verb)}</text></g>`;
          continue;
        }
        // never used: a marker highlight behind the dot and the verb, as wide on both sides. In a pinned chain it is a
        // button: hovered or focused it shows an Except tag on its top edge, and either opens the except form.
        const offer = chip.cls === 'unused' && pinned && offerExcept && chip.refs.length;
        const tip = chip.cls === 'excepted' ? exceptedTip(exceptions.get(chip.exception)) : chip.danger ? dangerTip(chip.danger, catalogue)
          : chip.fresh ? tellNew(chip.fresh) : '';
        const attrs = offer ? ` data-b="${ri}" data-refs="${chip.refs.map(ref => ref.join('.')).join(' ')}" tabindex="0" role="button"`
          + ` aria-label="${esc(`${chip.verb} ${row.what}: ${unusedLabel}. ${tip ? tip + ' ' : ''}Except it`)}"` : '';
        s += `<g class="c ${chip.cls}${chip.danger ? ' danger' : chip.fresh ? ' fresh' : ''}"${attrs}>${tip ? `<title>${esc(tip)}</title>` : ''}`
          + (chip.cls === 'unused' || chip.cls === 'managed' ? `<rect class="hl" x="${f1(x - HL_PAD)}" y="${f1(ry - 8.5)}" width="${f1(chip.w + HL_PAD * 2)}" height="18" rx="4"/>` : '')
          + markSvg(chip.danger ? 'danger' : chip.cls, x + 3, ry, chip.danger ? 3.6 : 3)
          + `<text x="${f1(x + DOT)}" y="${f1(ry + 4.5)}"><tspan class="v">${esc(chip.verb)}</tspan>${chip.count ? `<tspan class="n" dx="4">${chip.count}</tspan>` : ''}</text>`
          + (offer ? `<g class="ex" aria-hidden="true"><rect x="${f1(x - HL_PAD)}" y="${f1(ry - 8.5 - EX_H + 1)}" width="${f1(tw('Except', F_EX) + 14)}" height="${EX_H}" rx="4"/>`
            + `<text x="${f1(x - HL_PAD + 7)}" y="${f1(ry - 8.5 - EX_H / 2 + 4.8)}">Except</text></g>` : '') + `</g>`;
      }
      out += stage(s);
    });
    if (r.more) out += stage(moreSvg(moreRows(r.more), r.worst, x0 + col.row, first + r.rows.length * ROW_H + 4));
  });
  chainEl.innerHTML = links + out;

  // nodes that sit under the chain fade further, so its text stays clean
  const left = x0 + (mode === 'right' ? col.via : 0) - 12, right = x0 + (rtl ? col.via + VIA : c.w) + 12;
  for (const q of L.pos.values()) {
    if (!q.el || q === p) continue;
    const s = screenOf(L, q);
    if (s.x + s.r > left && s.x - s.r < right && s.y + s.r > y0 - 8 && s.y - s.r < y0 + c.h + 8) q.el.classList.add('under');
  }
  return mode;
}
