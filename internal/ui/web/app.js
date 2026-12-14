/* KubeRBACGuard focus map: calm by default, the access chain on hover, the full detail on click. */
import { $, esc, clamp, plural, span, f1, iconHtml, markHtml, loadIcons } from './util.js';
import { loadView, changeException } from './data.js';
import { CLUSTER, MANAGED_TIP, buildModel, isEmpty, observedWindow, rankCandidates, candidateText, search as searchNodes } from './model.js';
import { layout, screenOf } from './layout.js';
import { drawMap, setCamera, ring } from './map.js';
import { drawChain } from './chain.js';
import { drawPanel, handleCopy, exceptTarget, exceptForm, showAll } from './panel.js';

const THEME_KEY = 'krg-theme', NOTICE_KEY = 'krg-notice-dismissed';
// shorter than this, the audit window misses permissions used daily or weekly
const SHORT_WINDOW_MS = 7 * 24 * 3600e3;
const POLL_MS = 60000, POLL_WAITING_MS = 10000;
const svg = $('#svg'), mapEl = $('#map'), chainEl = $('#chain'), panel = $('#panel');
const search = $('#q'), results = $('#results'), idleSel = $('#idle');

/* UI state, mirrored in the URL hash so every screen can be linked and screenshotted. */
// cam: the camera the user moved to, { k: zoom relative to fit, cx, cy: the map point at the window's centre }
const st = { theme: 'dark', hideSystem: true, hover: null, pin: null, ns: null, query: '', idle: '', cam: null };
let raw = null;   // the view as the server sent it
let rawIdle = ''; // the idle preset it was fetched with
let rawTag = '';  // its entity tag, sent with each poll
let M = null;     // model built from it, null while there is nothing to draw
let L = null;     // current layout, null while a status message replaces the map
let readOnly = false; // the server refuses exceptions, so the page offers none
let pollTimer = 0, statusAction = null;

const stored = key => { try { return localStorage.getItem(key); } catch { return null; } };
const storedTheme = () => stored(THEME_KEY);
function readHash() {
  const o = Object.fromEntries(new URLSearchParams(location.hash.slice(1)));
  st.theme = [o.theme, storedTheme(), 'dark'].find(t => t === 'dark' || t === 'light');
  st.hideSystem = o.system !== 'show';
  st.hover = o.hover || null;
  st.pin = o.pin || null;
  st.ns = o.ns || null;
  st.query = o.q || '';
  // checked against the server's presets once a view has them; before, a wrong one is answered 400 and dropped
  st.idle = o.idle && (!M || M.idlePresets.some(p => p.name === o.idle)) ? o.idle : '';
  const k = +o.zoom, at = (o.at || '').split(',').map(Number);
  st.cam = k > 0 && at.length === 2 && at.every(Number.isFinite) ? { k, cx: at[0], cy: at[1] } : null;
  document.documentElement.dataset.theme = st.theme;
}
function writeHash() {
  const enc = v => encodeURIComponent(v).replace(/%2F/g, '/').replace(/%3A/g, ':');
  const parts = [];
  if (!st.hideSystem) parts.push('system=show');
  if (st.idle) parts.push('idle=' + st.idle);
  if (st.ns && L && L.crowded) parts.push('ns=' + enc(st.ns));
  if (st.cam) parts.push(`zoom=${st.cam.k.toFixed(2)}`, `at=${Math.round(st.cam.cx)},${Math.round(st.cam.cy)}`);
  if (st.pin) parts.push('pin=' + enc(st.pin));
  if (st.theme !== 'dark') parts.push('theme=' + st.theme);
  history.replaceState(null, '', location.pathname + location.search + (parts.length ? '#' + parts.join('&') : ''));
}

/* ---------- status: nothing to draw yet, or the view could not be loaded ---------- */
function showStatus(kind, title, text, action) {
  L = null;
  mapEl.innerHTML = chainEl.innerHTML = $('#legend').innerHTML = '';
  $('#foot').hidden = true;
  $('#notice').hidden = $('#loss').hidden = true;
  svg.classList.remove('has-focus', 'is-pinned', 'searching');
  document.body.classList.remove('pinned');
  $('#crumb').hidden = true;
  document.body.classList.toggle('blank', kind !== 'filtered');
  $('#status').className = kind;
  $('#status').hidden = false;
  $('#statusTitle').textContent = title;
  $('#statusText').textContent = text;
  statusAction = action ? action.run : null;
  $('#statusAction').hidden = !action;
  if (action) $('#statusAction').textContent = action.label;
}
$('#statusAction').addEventListener('click', () => statusAction && statusAction());

/* ---------- from view to screen ---------- */
function render() {
  const view = raw;
  const report = (view && view.report) || {};
  $('#cluster').textContent = report.cluster || '';
  if (isEmpty(view)) {
    M = null;
    showStatus('waiting', 'Waiting for the collector',
      'No audit events have been stored yet. The map appears once the collector has processed its first requests; this page checks again every few seconds.');
    return;
  }
  M = buildModel(view, rawIdle);
  M.readOnly = readOnly;
  drawIdle();
  drawNotice();
  drawCandidates();
  // the label hides in a narrow window; the switch keeps its name
  const sysText = `Hide system identities (${M.quiet})`;
  $('#sysLabel').textContent = sysText;
  $('#sys').setAttribute('aria-label', sysText);
  const wanted = M.byId.get(st.pin || st.hover);
  if (wanted) {
    if (wanted.quiet) st.hideSystem = false;
    st.ns = wanted.ns;
  }
  $('#sys').checked = st.hideSystem;
  search.value = st.query;
  redraw();
}

function redraw() {
  const top = $('#notices').offsetHeight;
  document.body.style.setProperty('--notices-h', top + 'px');
  L = layout(M.nodes, { hideSystem: st.hideSystem, ns: st.ns, W: innerWidth, H: innerHeight, top });
  st.ns = L.ns;
  if (!L.visible.length) {
    showStatus('filtered', 'Nothing to remove here', 'Every workload and identity in this report belongs to the control plane or to kube-system, and none holds a permission to remove.',
      { label: 'Show system identities', run: () => { st.hideSystem = false; $('#sys').checked = false; redraw(); } });
    return;
  }
  $('#status').hidden = true;
  $('#foot').hidden = false;
  document.body.classList.remove('blank');
  if (st.cam) restoreCamera(st.cam);
  drawMap(mapEl, L);
  roveAfterDraw();
  zoomReadout();
  $('#crumb').hidden = !L.single;
  focusKey = null; focusEl = null;
  applySearch();
  applyFocus();
}

/* Offers only the thresholds shorter than what the collector has seen. */
function drawIdle() {
  const w = observedWindow(M.report.window);
  const offered = M.idlePresets.filter(p => p.ms < new Date(w.end) - new Date(w.start));
  if (!offered.some(p => p.name === st.idle)) st.idle = '';
  idleSel.innerHTML = '<option value="">Whole window</option>' + offered.map(p => `<option value="${p.name}">${p.name}</option>`).join('');
  idleSel.value = st.idle;
  idleSel.disabled = !offered.length;
  $('#idleBox').classList.toggle('on', !!M.idle);
}

/* Activity the collector missed, which may show as never used: always in front, never dismissed.
   Until the collector has seen a week, says that rarer use looks like no use: dismissed once per collection. */
const noticeKey = () => `${M.report.cluster}@${observedWindow(M.report.window).start}`;
function drawNotice() {
  $('#lossText').innerHTML = M.dataLoss.map((line, i) => `<p>${i ? '' : '<b>Some activity is missing from the audit log.</b> '}${esc(line)}</p>`).join('');
  $('#loss').hidden = !M.dataLoss.length;
  const w = observedWindow(M.report.window), ms = new Date(w.end) - new Date(w.start);
  $('#noticeText').innerHTML = `<b>Observed for ${esc(span(w))}.</b> Permissions used less often, such as by daily jobs or weekly backups, show as never used. `
    + 'Collect for at least 7 days before removing anything.';
  $('#notice').hidden = !(ms > 0 && ms < SHORT_WINDOW_MS && stored(NOTICE_KEY) !== noticeKey());
}
$('#noticeClose').addEventListener('click', () => {
  try { localStorage.setItem(NOTICE_KEY, noticeKey()); } catch { /* private mode: dismissed for this page */ }
  $('#notice').hidden = true;
  if (M) redraw();
});

/* focused is the node whose chain is shown, if any. */
function drawLegend(focused) {
  const w = M.report.window || {};
  const idle = M.idle ? ` · unused if idle for ${M.idle}` : '';
  const updated = raw.generatedAt ? ` · updated ${new Date(raw.generatedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : '';
  $('#legend').innerHTML = focused
    ? `<span><i class="chip used">list <b>26</b></i>used, with request count</span>`
      + `<span><i class="chip unused">get</i>${M.idle ? `not used in the last ${M.idle}` : 'never used'}, removal candidate</span>`
      + (focused.stats.excepted ? `<span><i class="chip excepted">${markHtml('excepted')}get</i>excepted: never used, kept on purpose</span>` : '')
      + (focused.stats.managed ? `<span title="${esc(MANAGED_TIP)}"><i class="chip managed">get</i>${M.unusedLabel}, managed by Kubernetes: edits are reverted on restart</span>` : '')
      + `<span><i class="chip unobs">get</i>not observable, keep</span>`
    : `<span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(7, 42, 2.6)}</svg>share of granted permissions ${M.unusedLabel}, roles Kubernetes manages aside</span>`
      + `<span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(4.5, 30, 1.6)}</svg>identity without a running pod</span>`
      + `<span class="sep">${esc(w.cluster || M.report.cluster || '')} · ${span(observedWindow(w))} of audit log${idle} · ${(w.eventsCounted || 0).toLocaleString('en-US')} requests${updated}</span>`;
}

/* ---------- focus: hover peeks, click pins ---------- */
let focusEl = null, focusKey = null;
let chainAt = null, chainSide = '';   // where the focused node was when its chain was drawn, and the side the chain took
function applyFocus() {
  const id = st.pin || st.hover;
  const p = id && L.pos.get(id);
  const pinned = !!(p && st.pin === id);
  if (st.pin && !pinned) st.pin = null;
  svg.classList.toggle('has-focus', !!p);
  svg.classList.toggle('is-pinned', pinned);
  document.body.classList.toggle('pinned', pinned);
  if (focusEl) focusEl.classList.remove('is-focus');
  focusEl = p ? p.el : null;
  if (focusEl) focusEl.classList.add('is-focus');
  const key = p ? `${id}|${pinned}|${L.W}x${L.H}` : '';
  if (key !== focusKey) {
    focusKey = key;
    if (!pinned && (L.shift.x || L.shift.y)) { L.shift = { x: 0, y: 0 }; setCamera(mapEl, L); }
    drawFocusChain(false);
    if (pinned) drawPanel(panel, p.n, M);
    drawLegend(p ? p.n : null);
  }
  writeHash();
}
function drawFocusChain(quiet) {
  const id = st.pin || st.hover, p = id && L.pos.get(id);
  clearMarks('shared');
  clearMarks('under');
  // a chain moved with the camera snaps back without its transition; the reflow is only needed then
  if (chainEl.style.transform) {
    chainEl.classList.add('snap');
    chainEl.style.transform = '';
    chainEl.getBoundingClientRect();
    chainEl.classList.remove('snap');
  }
  chainAt = null;
  if (!p) { chainEl.innerHTML = ''; return; }
  chainSide = drawChain({ mapEl, chainEl }, p.n, L, st.pin === id,
    { unusedLabel: M.unusedLabel, quiet, prefer: quiet ? chainSide : '', slide: !held, exceptions: M.exceptions, offerExcept: !M.readOnly });
  const sp = screenOf(L, p);
  chainAt = { id, x: sp.x, y: sp.y };
}
/* focus: a pin moves keyboard focus to the panel's heading, and an unpin back to the node that was pinned. */
function pin(id, focus = false) {
  held = false;
  const was = st.pin;
  // a node inside a collapsed namespace: open the namespace first
  if (id && !L.pos.has(id) && M.byId.has(id)) {
    st.ns = M.byId.get(id).ns;
    st.pin = id;
    st.cam = null;
    redraw();
  } else {
    st.pin = id && L.pos.has(id) ? id : null;
    applyFocus();
  }
  if (!focus) return;
  if (st.pin) { const h = panel.querySelector('h2'); if (h) h.focus({ preventScroll: true }); }
  else if (was && L.pos.has(was)) { const el = L.pos.get(was).el; rove(el); el.focus({ preventScroll: true }); }
}

/* ---------- keyboard on the map: one item in the tab order, the arrow keys move to the nearest item that way ---------- */
let roveKey = '';
const roveKeyOf = el => el.dataset.id ? 'n ' + el.dataset.id : 'b ' + el.dataset.ns;
function rove(el) {
  if (!el) return;
  for (const it of mapEl.querySelectorAll('[tabindex="0"]')) if (it !== el) it.tabIndex = -1;
  el.tabIndex = 0;
  roveKey = roveKeyOf(el);
}
function roveAfterDraw() {
  const items = [...mapEl.querySelectorAll('.node, .bubble')];
  rove(items.find(el => el.dataset.id === st.pin) || items.find(el => roveKeyOf(el) === roveKey) || items[0]);
}
const ARROWS = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
function nextItem(from, key) {
  const centre = el => { const r = (el.querySelector('.hit') || el).getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; };
  const a = centre(from), [dx, dy] = ARROWS[key];
  let best = null, score = Infinity;
  for (const el of mapEl.querySelectorAll('.node, .bubble')) {
    if (el === from) continue;
    const b = centre(el), along = (b.x - a.x) * dx + (b.y - a.y) * dy, across = Math.abs((b.x - a.x) * dy + (b.y - a.y) * dx);
    // ahead of the item, and nearer the line of travel counts more than nearer along it
    if (along > 1 && along + across * 2 < score) { score = along + across * 2; best = el; }
  }
  return best;
}
function clearMarks(cls) { for (const el of mapEl.querySelectorAll('.' + cls)) el.classList.remove(cls); }
function openNamespace(ns) { st.ns = ns; st.pin = st.hover = null; st.cam = null; held = false; redraw(); }

let hoverIn = 0, hoverOut = 0;
mapEl.addEventListener('pointerover', e => {
  const node = e.target.closest('.node');
  if (!node || st.pin || dragging()) return;
  clearTimeout(hoverOut); clearTimeout(hoverIn);
  hoverIn = setTimeout(() => { st.hover = node.dataset.id; applyFocus(); }, st.hover ? 45 : 70);
});
mapEl.addEventListener('pointerout', e => {
  const node = e.target.closest('.node');
  if (!node || node.contains(e.relatedTarget) || st.pin || dragging()) return;
  clearTimeout(hoverIn);
  hoverOut = setTimeout(() => { st.hover = null; applyFocus(); }, 120);
});
// on the document, not the map: Chrome makes an SVG element with a focus listener a tab stop of its own
document.addEventListener('focusin', e => {
  if (!mapEl.contains(e.target)) return;
  rove(e.target.closest('.node, .bubble'));
  const node = e.target.closest('.node');
  if (node && !st.pin) { st.hover = node.dataset.id; applyFocus(); }
});
document.addEventListener('focusout', e => { if (mapEl.contains(e.target) && !st.pin && st.hover) { st.hover = null; applyFocus(); } });
svg.addEventListener('click', e => {
  if (!L || swallowClick) return;
  const node = e.target.closest('.node'), bubble = e.target.closest('.bubble'), chip = e.target.closest('#chain .c[data-b]');
  if (chip) showRole(+chip.dataset.b);
  else if (node) {
    const id = node.dataset.id;
    if (st.pin === id) { st.hover = id; pin(null, true); } else pin(id, true);
  } else if (bubble) openNamespace(bubble.dataset.ns);
  else if (!e.target.closest('.pill, .via-icon, .c')) pin(null);
});

/* ---------- camera: drag to pan, wheel or pinch to zoom, buttons and keys for both ---------- */
const SLOP = 4, STEP = 1.4, MARGIN = 96;
let held = false;          // the user moved the camera since the last pin, so a pinned chain no longer slides the map
let swallowClick = false;  // the click that ends a drag is not a click on what it ends over
let moved = false, settleTimer = 0;
const pointers = new Map();
const dragging = () => svg.classList.contains('dragging');
const zoomRange = () => [L.fit.s * .5, Math.max(3, L.fit.s * 1.5)];

// keeps some of the map on screen, so it cannot be lost off an edge
function clampPan() {
  L.tx = clamp(L.tx, MARGIN - L.size.w * L.s, L.W - MARGIN);
  L.ty = clamp(L.ty, MARGIN - L.size.h * L.s, L.H - MARGIN);
}
function restoreCamera({ k, cx, cy }) {
  L.s = clamp(L.fit.s * k, ...zoomRange());
  L.tx = L.W / 2 - cx * L.s;
  L.ty = L.H / 2 - cy * L.s;
  clampPan();
}
// the slide that made room for a pinned chain becomes part of the camera the user now moves
function takeCamera() {
  L.tx += L.shift.x;
  L.ty += L.shift.y;
  L.shift = { x: 0, y: 0 };
  held = true;
}
function panBy(dx, dy) {
  L.tx += dx;
  L.ty += dy;
  clampPan();
}
function zoomAt(x, y, factor) {
  const s = clamp(L.s * factor, ...zoomRange()), f = s / L.s;
  L.tx = x - (x - L.tx) * f;
  L.ty = y - (y - L.ty) * f;
  L.s = s;
  clampPan();
}
/* Moves the map to the camera, animated for buttons and keys, at once for gestures. The chain is moved with
   its node while the camera moves and drawn again, at the new scale, once it settles. */
function moveCamera(animate) {
  svg.classList.toggle('moving', !animate);
  setCamera(mapEl, L);
  if (chainAt) {
    const sp = screenOf(L, L.pos.get(chainAt.id));
    chainEl.style.transform = `translate(${f1(sp.x - chainAt.x)}px, ${f1(sp.y - chainAt.y)}px)`;
  }
  zoomReadout();
  clearTimeout(settleTimer);
  settleTimer = setTimeout(settle, animate ? 480 : 160);
}
function settle() {
  clearTimeout(settleTimer);
  svg.classList.remove('moving');
  if (!L) return;
  st.cam = held ? { k: L.s / L.fit.s, cx: (L.W / 2 - L.tx) / L.s, cy: (L.H / 2 - L.ty) / L.s } : null;
  if (chainAt) drawFocusChain(true);
  writeHash();
}
function zoomBy(factor) {
  if (!L || !L.fit) return;
  const right = document.body.classList.contains('pinned') ? panel.getBoundingClientRect().left : L.W;
  takeCamera();
  zoomAt(right / 2, L.H / 2, factor);
  moveCamera(true);
}
function fitCamera() {
  if (!L || !L.fit) return;
  Object.assign(L, L.fit);
  L.shift = { x: 0, y: 0 };
  held = false;
  moveCamera(true);
}
function zoomReadout() {
  if (!L || !L.fit) return;
  const [lo, hi] = zoomRange();
  $('#zoomLevel').textContent = Math.round(L.s / L.fit.s * 100) + '%';
  $('#zoomOut').disabled = L.s <= lo + 1e-6;
  $('#zoomIn').disabled = L.s >= hi - 1e-6;
}

svg.addEventListener('pointerdown', e => {
  if (!L || !L.fit || (e.pointerType === 'mouse' && e.button !== 0)) return;
  pointers.set(e.pointerId, { x: e.clientX, y: e.clientY, x0: e.clientX, y0: e.clientY });
  if (pointers.size === 1) moved = false;
});
addEventListener('pointermove', e => {
  const last = pointers.get(e.pointerId);
  if (!last || !L || !L.fit) return;
  const now = { x: e.clientX, y: e.clientY, x0: last.x0, y0: last.y0 };
  if (pointers.size === 1) {
    if (!moved && Math.hypot(now.x - last.x0, now.y - last.y0) < SLOP) return;
    if (!moved) { moved = true; takeCamera(); svg.classList.add('dragging'); }
    panBy(now.x - last.x, now.y - last.y);
  } else {
    // two fingers: pan with their midpoint, zoom with their spread
    const other = [...pointers].find(([id]) => id !== e.pointerId)[1];
    const before = Math.hypot(last.x - other.x, last.y - other.y), after = Math.hypot(now.x - other.x, now.y - other.y);
    if (!moved) { moved = true; takeCamera(); svg.classList.add('dragging'); }
    panBy((now.x - last.x) / 2, (now.y - last.y) / 2);
    if (before > 0) zoomAt((now.x + other.x) / 2, (now.y + other.y) / 2, after / before);
  }
  pointers.set(e.pointerId, now);
  moveCamera(false);
});
function lift(e) {
  if (!pointers.delete(e.pointerId) || pointers.size || !moved) return;
  svg.classList.remove('dragging');
  swallowClick = true;
  setTimeout(() => { swallowClick = false; });
  settle();
  // hover was held still while dragging; catch up with what the pointer is over now
  if (!st.pin && e.pointerType === 'mouse') {
    const hit = document.elementFromPoint(e.clientX, e.clientY), node = hit && hit.closest('#map .node');
    const id = node ? node.dataset.id : null;
    if (id !== st.hover) { st.hover = id; applyFocus(); }
  }
}
addEventListener('pointerup', lift);
addEventListener('pointercancel', lift);
svg.addEventListener('wheel', e => {
  if (!L || !L.fit) return;
  e.preventDefault();
  // the scale d3-zoom uses: a mouse notch is about 20%, a trackpad pinch (ctrlKey) is ten times as sensitive
  const delta = -e.deltaY * (e.deltaMode === 1 ? .05 : e.deltaMode ? 1 : .002) * (e.ctrlKey ? 10 : 1);
  takeCamera();
  zoomAt(e.clientX, e.clientY, 2 ** delta);
  moveCamera(false);
}, { passive: false });
$('#zoomIn').addEventListener('click', () => zoomBy(STEP));
$('#zoomOut').addEventListener('click', () => zoomBy(1 / STEP));
$('#zoomFit').addEventListener('click', fitCamera);

/* Hovering a role in the chain lights up everyone else who holds it. */
chainEl.addEventListener('pointerover', e => {
  const role = e.target.closest('.pill.role');
  if (!role) return;
  const ids = [...(M.shares.get(role.dataset.role) || [])].filter(id => id !== (st.pin || st.hover));
  for (const id of ids) { const p = L.pos.get(id); if (p && p.el) p.el.classList.add('shared'); }
  role.nextElementSibling.textContent = ids.length ? `also granted to ${ids.length} other${ids.length === 1 ? '' : 's'}` : 'granted only here';
});
chainEl.addEventListener('pointerout', e => {
  const role = e.target.closest('.pill.role');
  if (!role) return;
  clearMarks('shared');
  role.nextElementSibling.textContent = role.nextElementSibling.dataset.via;
});

panel.addEventListener('click', e => {
  if (e.target.closest('.close')) return pin(null, true);
  const more = e.target.closest('[data-grid-more]');
  if (more) {
    const rest = more.closest('.rule').querySelector('tbody.more');
    rest.hidden = !rest.hidden;
    more.setAttribute('aria-expanded', String(!rest.hidden));
    more.textContent = rest.hidden ? showAll(more.dataset.gridMore) : 'Show fewer';
    return;
  }
  const except = e.target.closest('button[data-except]'), remove = e.target.closest('button[data-remove]');
  if (except) return openExcept(except);
  if (e.target.closest('[data-cancel]')) return closeExcept(true);
  if (remove) return removeException(remove);
  const button = e.target.closest('button.copy');
  if (button && M && M.byId.has(st.pin)) handleCopy(button, M.byId.get(st.pin));
});

/* ---------- exceptions: added and removed from the pinned panel ---------- */
const motion = () => matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
let draft = null; // the open except form: { body, opener }

/* A never-used verb clicked in the pinned chain: the panel shows its role, focused on its first never-used cell. */
function showRole(index) {
  const role = panel.querySelector(`.role[data-b="${index}"]`);
  if (!role) return;
  role.scrollIntoView({ block: 'start', behavior: motion() });
  const cell = role.querySelector('button.cell');
  if (cell) cell.focus({ preventScroll: true });
  role.classList.remove('flash');
  void role.offsetWidth;
  role.classList.add('flash');
}
function openExcept(button) {
  const node = M && M.byId.get(st.pin);
  if (!node) return;
  closeExcept(false);
  const target = exceptTarget(button, node);
  const slot = button.closest(button.dataset.except === 'binding' ? '.role' : '.rule').querySelector(':scope > .slot');
  slot.innerHTML = exceptForm(target, node, M);
  draft = { body: target.body, opener: button };
  button.setAttribute('aria-expanded', 'true');
  slot.querySelector('input').focus({ preventScroll: true });
  slot.scrollIntoView({ block: 'nearest', behavior: motion() });
}
function closeExcept(refocus) {
  const form = panel.querySelector('form.except');
  if (form) form.remove();
  if (draft) {
    draft.opener.removeAttribute('aria-expanded');
    if (refocus && draft.opener.isConnected) draft.opener.focus();
  }
  draft = null;
}
/* After a change the view is fetched again; focus goes to what the change left behind. */
async function afterChange(...focus) {
  await load(true);
  const el = focus.map(sel => panel.querySelector(sel)).find(Boolean);
  if (el) el.focus({ preventScroll: true });
}
function busy(el, on) {
  el.classList.toggle('busy', on);
  for (const b of el.querySelectorAll('button')) b.disabled = on;
}
panel.addEventListener('submit', async e => {
  const form = e.target.closest('form.except');
  if (!form) return;
  e.preventDefault();
  if (!draft || form.classList.contains('busy')) return;
  // Enter in the reason field submits with the first choice, the shortest
  const duration = (e.submitter && e.submitter.value) || M.exceptionDurations[0].name, error = form.querySelector('.error');
  busy(form, true);
  try {
    const created = await changeException('POST', { body: { ...draft.body, duration, reason: form.elements.reason.value.trim() } });
    draft = null;
    await afterChange(`[data-remove="${CSS.escape(created.id)}"]`);
  } catch (err) {
    error.textContent = err.message || String(err);
    error.hidden = false;
    busy(form, false);
  }
});
async function removeException(button) {
  const item = button.closest('li');
  busy(item, true);
  try {
    await changeException('DELETE', { id: button.dataset.remove });
    await afterChange('[data-remove]', '.close');
  } catch (err) {
    busy(item, false);
    const error = item.querySelector('.error') || item.querySelector('div').appendChild(document.createElement('p'));
    error.className = 'error';
    error.setAttribute('role', 'alert');
    error.textContent = err.message || String(err);
  }
}

/* ---------- controls ---------- */
$('#up').addEventListener('click', () => openNamespace(null));
$('#sys').addEventListener('change', e => { st.hideSystem = e.target.checked; if (M) redraw(); });
idleSel.addEventListener('change', async () => {
  st.idle = idleSel.value;
  writeHash();
  $('#idleBox').classList.add('busy');
  try {
    await load();
    idleSel.title = '';
  } catch (err) {
    st.idle = idleSel.value = rawIdle;
    writeHash();
    idleSel.title = `Could not load that view: ${err.message || err}`;
  } finally {
    $('#idleBox').classList.remove('busy');
  }
});
$('#theme').addEventListener('click', () => {
  st.theme = st.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = st.theme;
  try { localStorage.setItem(THEME_KEY, st.theme); } catch { /* private mode: the choice lasts for this page */ }
  writeHash();
});

/* Search dims everything that does not match while typing; Enter flies to the pick and pins it. It finds identities by
   name, namespace, and the roles, bindings and resources they hold. With nothing typed it lists the removal candidates,
   most to remove first. Matches the switch hides are counted in a last row that shows them. */
const MAX_RESULTS = 7;
let options = [], selected = 0;
function applySearch() {
  if (!L) return;
  const term = st.query.trim();
  const found = searchNodes(M.nodes, term), shown = found.filter(h => !(st.hideSystem && h.node.quiet)), hidden = found.length - shown.length;
  svg.classList.toggle('searching', !!term);
  const ids = new Set(shown.map(h => h.node.id)), namespaces = new Set(shown.map(h => h.node.ns));
  for (const [id, p] of L.pos) if (p.el) p.el.classList.toggle('match', ids.has(id));
  for (const bubble of mapEl.querySelectorAll('.bubble')) bubble.classList.toggle('match', namespaces.has(bubble.dataset.ns));
  options = term ? shown.slice(0, MAX_RESULTS)
    : rankCandidates(M.nodes).slice(0, MAX_RESULTS).map(node => ({ node, via: candidateText(node, M.unusedLabel) }));
  if (hidden) options.push({ unhide: hidden });
  selected = clamp(selected, 0, Math.max(0, options.length - 1));
  const open = document.activeElement === search && (!!term || options.length > 0);
  results.hidden = !open;
  search.setAttribute('aria-expanded', String(open));
  const where = n => n.ns === CLUSTER ? n.kind : n.ns;
  const row = (o, i) => o.unhide
    ? `<li role="option" id="r${i}" class="unhide" data-unhide aria-selected="${i === selected}">${plural(o.unhide, 'hidden match', 'hidden matches')}: show system identities</li>`
    : `<li role="option" id="r${i}" data-id="${esc(o.node.id)}" aria-selected="${i === selected}">${iconHtml(o.node.kind)}<span class="name" title="${esc(o.node.name)}">${esc(o.node.name)}</span>`
      + `<span class="meta">${esc(term ? where(o.node) + (o.via ? ' · ' + o.via : '') : o.via)}</span></li>`;
  results.innerHTML = (term ? '' : '<li class="head" role="presentation">Most to remove</li>') + (options.length ? options.map(row).join('')
    : `<li class="none">Nothing named “${esc(term)}”. Try a workload, namespace, account, role or resource.</li>`);
  if (open && options.length) search.setAttribute('aria-activedescendant', 'r' + selected);
  else search.removeAttribute('aria-activedescendant');
}
function choose(o) {
  if (!o) return;
  if (o.unhide) { st.hideSystem = false; $('#sys').checked = false; redraw(); return; }
  flyTo(o.node.id);
}
function flyTo(id) {
  st.query = search.value = '';
  search.blur();
  applySearch();
  pin(id, true);
}
search.addEventListener('input', () => { st.query = search.value; selected = 0; applySearch(); });
search.addEventListener('focus', applySearch);
search.addEventListener('blur', () => setTimeout(() => { if (document.activeElement !== search) { results.hidden = true; search.setAttribute('aria-expanded', 'false'); } }, 120));
search.addEventListener('keydown', e => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); selected += e.key === 'ArrowDown' ? 1 : -1; applySearch(); }
  else if (e.key === 'Enter') { e.preventDefault(); choose(options[selected]); }
  else if (e.key === 'Escape') { e.stopPropagation(); st.query = search.value = ''; search.blur(); applySearch(); }
});
results.addEventListener('pointerdown', e => {
  const item = e.target.closest('li[role="option"]');
  if (item) { e.preventDefault(); choose(options[+item.id.slice(1)]); }
});

/* The removal candidates, most to remove first, behind a button in the header. A pick flies to it and pins it. */
const candsBtn = $('#candsBtn'), candList = $('#candList');
function drawCandidates() {
  const ranked = rankCandidates(M.nodes), label = plural(ranked.length, 'removal candidate');
  $('#candsN').textContent = ranked.length;
  candsBtn.disabled = !ranked.length;
  candsBtn.setAttribute('aria-label', label);
  candsBtn.title = ranked.length ? `${label}: identities with permissions never used${M.within}` : `No removal candidates${M.within}`;
  candList.querySelector('ol').innerHTML = ranked.map(n => `<li><button type="button" data-id="${esc(n.id)}">${iconHtml(n.kind)}<span><b>${esc(n.name)}</b>`
    + `<small>${esc((n.ns === CLUSTER ? n.kind : n.ns) + ' · ' + candidateText(n, M.unusedLabel))}</small></span></button></li>`).join('');
  if (!ranked.length) showCandidates(false);
}
function showCandidates(open, focus = false) {
  candList.hidden = !open;
  candsBtn.setAttribute('aria-expanded', String(open));
  if (open && focus) { const first = candList.querySelector('button'); if (first) first.focus(); }
}
candsBtn.addEventListener('click', e => showCandidates(candList.hidden, e.detail === 0));
candList.addEventListener('click', e => {
  const item = e.target.closest('button[data-id]');
  if (item) { showCandidates(false); pin(item.dataset.id, true); }
});
candList.addEventListener('keydown', e => {
  if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
  e.preventDefault();
  const items = [...candList.querySelectorAll('button')], at = items.indexOf(document.activeElement);
  items[clamp(at + (e.key === 'ArrowDown' ? 1 : -1), 0, items.length - 1)].focus();
});
addEventListener('pointerdown', e => { if (!candList.hidden && !e.target.closest('.cands')) showCandidates(false); });

addEventListener('keydown', e => {
  const active = document.activeElement;
  // typing a reason: no shortcuts, and Escape closes the form, not the panel
  if (active && active.closest('form.except')) {
    if (e.key === 'Escape') { e.preventDefault(); closeExcept(true); }
    return;
  }
  if (e.key === 'Escape' && !candList.hidden) { showCandidates(false); candsBtn.focus(); return; }
  if (e.key === '/' && active !== search) { e.preventDefault(); search.focus(); }
  else if (e.key === 'Escape' && L) { if (st.pin) pin(null, true); else if (L.single) openNamespace(null); }
  else if (ARROWS[e.key] && active && active.matches('#map .node, #map .bubble')) {
    e.preventDefault();
    const next = nextItem(active, e.key);
    if (next) next.focus({ preventScroll: true });
  }
  else if ((e.key === 'Enter' || e.key === ' ') && active && active.closest('#map')) { e.preventDefault(); active.dispatchEvent(new MouseEvent('click', { bubbles: true })); }
  else if (active !== search && !e.metaKey && !e.ctrlKey && !e.altKey && ['+', '=', '-', '_', '0'].includes(e.key)) {
    e.preventDefault();
    if (e.key === '0') fitCamera(); else zoomBy(e.key === '+' || e.key === '=' ? STEP : 1 / STEP);
  }
});
let resizing = 0;
addEventListener('resize', () => { cancelAnimationFrame(resizing); resizing = requestAnimationFrame(() => { if (M) redraw(); }); });
addEventListener('hashchange', () => {
  readHash();
  if (raw && st.idle !== rawIdle) load().catch(() => {});
  else if (raw) render();
});

/* ---------- loading ---------- */
let loads = 0;
/* force redraws even an unchanged view, after a change made here. */
async function load(force = false) {
  const idle = st.idle, seq = ++loads;
  const next = await loadView(idle, !force && raw && idle === rawIdle ? rawTag : '');
  // a later load, for another threshold, has the newer answer
  if (seq !== loads) return;
  $('#signout').hidden = next.auth !== 'oidc';
  readOnly = next.readOnly;
  if (!next.view) return;
  raw = next.view;
  rawIdle = idle;
  rawTag = next.etag;
  const scroll = panel.scrollTop;
  render();
  panel.scrollTop = scroll;
}
async function refresh() {
  try {
    // an open except form is not swept away by a newer view
    if (!raw || (!document.hidden && !panel.querySelector('form.except'))) await load();
  } catch (err) {
    // a threshold from an old link that the server does not offer
    if (err.status === 400 && st.idle && !raw) {
      st.idle = '';
      writeHash();
      return refresh();
    }
    if (err.signIn) {
      M = null;
      showStatus('failed', 'Signed out', 'Your session has ended. Sign in again to see the cluster.', { label: 'Sign in', run: () => location.reload() });
      return;
    }
    if (!raw) showStatus('failed', 'Could not load the cluster view', err.message || String(err), { label: 'Try again', run: refresh });
  }
  schedule();
}
function schedule() {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(refresh, M ? POLL_MS : POLL_WAITING_MS);
}
readHash();
// without the sprite the map still works, its rings just stay empty
loadIcons().catch(() => {}).then(refresh).then(() => setTimeout(() => document.documentElement.classList.remove('booting'), 60));
