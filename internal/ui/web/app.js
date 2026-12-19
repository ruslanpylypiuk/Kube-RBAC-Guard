/* KubeRBACGuard focus map: calm by default, the access chain on hover, the full detail on click. */
import { $, esc, clamp, plural, sentence, f1, iconHtml, markHtml, loadIcons } from './util.js';
import { loadView, changeException } from './data.js';
import {
  CLUSTER, MANAGED_TIP, buildModel, isEmpty, observedWindow, span, rankCandidates, candidateText, search as searchNodes,
  subjectKey, scopeText, dateText, untilText, dangerLists, actionOf, byIdentity, permissionsText, reasonsText, keptText, dangerText,
} from './model.js';
import { layout, screenOf } from './layout.js';
import { drawMap, setCamera, ring } from './map.js';
import { drawChain } from './chain.js';
import { drawPanel, handleCopy, exceptTarget, exceptForm, exceptText, showAll, grantText, targetHtml, NEVER_WHY } from './panel.js';

const THEME_KEY = 'krg-theme', NOTICE_KEY = 'krg-notice-dismissed';
/* The idle threshold with none in the link. Weekly jobs, such as backups and reports, are the longest common regular
   cadence: 3 days flags them as unused, and a month delays every finding by a month. 'all' in the link is the whole window. */
const DEFAULT_IDLE = '7d';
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
  st.idle = o.idle === 'all' ? '' : o.idle && (!M || M.idlePresets.some(p => p.name === o.idle)) ? o.idle : DEFAULT_IDLE;
  const k = +o.zoom, at = (o.at || '').split(',').map(Number);
  st.cam = k > 0 && at.length === 2 && at.every(Number.isFinite) ? { k, cx: at[0], cy: at[1] } : null;
  document.documentElement.dataset.theme = st.theme;
}
function writeHash() {
  const enc = v => encodeURIComponent(v).replace(/%2F/g, '/').replace(/%3A/g, ':');
  const parts = [];
  if (!st.hideSystem) parts.push('system=show');
  if (st.idle !== DEFAULT_IDLE) parts.push('idle=' + (st.idle || 'all'));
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
  $('#notice').hidden = $('#loss').hidden = $('#stale').hidden = true;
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
  if (view && view.unusable) {
    M = null;
    showStatus('failed', 'No request was credited', `${view.unusable} This page checks again every few seconds.`);
    return;
  }
  if (isEmpty(view)) {
    M = null;
    const others = (view && view.otherClusters) || [];
    if (others.length) showStatus('waiting', `No events for cluster ${report.cluster}`,
      `This database holds events for ${others.length === 1 ? 'cluster' : 'clusters'} ${others.join(', ')}, not for ${report.cluster}. `
      + `Serve it with --cluster ${others[0]}, or wait for the collector of ${report.cluster}; this page checks again every few seconds.`);
    else showStatus('waiting', 'Waiting for the collector',
      'No audit events have been stored yet. The map appears once the collector has processed its first requests; this page checks again every few seconds.');
    return;
  }
  M = buildModel(view, rawIdle);
  M.readOnly = readOnly;
  const wanted = M.byId.get(st.pin || st.hover);
  if (wanted) {
    if (wanted.system) st.hideSystem = false;
    st.ns = wanted.ns;
  }
  drawIdle();
  drawNotice();
  drawDangers();
  drawCandidates();
  drawExceptions();
  // the label hides in a narrow window; the switch keeps its name
  const sysText = `Hide system identities (${M.systemCount})`;
  $('#sysLabel').textContent = sysText;
  $('#sys').setAttribute('aria-label', sysText);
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
    showStatus('filtered', 'Only system identities here', 'Every workload and identity in this report belongs to the control plane or to kube-system, which the switch hides.',
      { label: 'Show system identities', run: () => showSystem() });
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

/* "Hide system identities": on, no control-plane or kube-system identity is on the map, in the header's lists or in search. */
function setHideSystem(on) {
  st.hideSystem = on;
  $('#sys').checked = on;
  drawDangers();
  drawCandidates();
}
function showSystem() {
  setHideSystem(false);
  redraw();
}

/* Offers every threshold. One as long as the window or longer covers the whole of it, and its option says so while the
   list is open; closed, the picker shows the short name, so the header keeps its room. */
function drawIdle() {
  const w = observedWindow(M.report.window), ms = new Date(w.end) - new Date(w.start);
  if (st.idle && !M.idlePresets.some(p => p.name === st.idle)) st.idle = DEFAULT_IDLE;
  idleSel.innerHTML = '<option value="all">Whole window</option>' + M.idlePresets.map(p => `<option value="${esc(p.name)}" data-short="${esc(p.label)}"`
    + ` data-long="${esc(p.label + (ms > 0 && p.ms >= ms ? ` (longer than the ${M.observed} observed)` : ''))}">${esc(p.label)}</option>`).join('');
  idleSel.value = st.idle || 'all';
  idleHints(false);
  $('#idleBox').classList.toggle('on', !!st.idle);
  idleSel.title = M.preset && !M.idle ? `${M.preset.label} is longer than the ${M.observed} observed: the whole window counts` : '';
}
// long: the options as the list shows them while it opens; the picker keeps its closed width meanwhile
function idleHints(long) {
  idleSel.style.width = long ? idleSel.offsetWidth + 'px' : '';
  for (const o of idleSel.options) if (o.dataset.short) o.textContent = long ? o.dataset.long : o.dataset.short;
}
idleSel.addEventListener('pointerdown', () => idleHints(true));
idleSel.addEventListener('keydown', e => { if ([' ', 'Enter', 'ArrowDown', 'ArrowUp', 'F4'].includes(e.key)) idleHints(true); });
idleSel.addEventListener('blur', () => idleHints(false));

/* Warnings that the inputs may not support the findings, then activity the collector missed, which may show as never
   used: always in front, never dismissed.
   Until the collector has seen a week, says that rarer use looks like no use: dismissed once per collection. */
const noticeKey = () => `${M.report.cluster}@${observedWindow(M.report.window).start}`;
function drawNotice() {
  // not every line is missing activity: object names not recorded is missing detail
  const warnings = (M.report.warnings || []).map(line => `<p><b>Warning.</b> ${esc(line)}</p>`);
  const loss = M.dataLoss.map((line, i) => `<p>${i ? '' : '<b>The audit data is incomplete.</b> '}${esc(line)}</p>`);
  $('#lossText').innerHTML = warnings.concat(loss).join('');
  $('#loss').hidden = !warnings.length && !loss.length;
  const short = shortWindow();
  // a threshold longer than the log: the server calls nothing unused, so say why and how to see the short window
  $('#noticeText').innerHTML = !short ? '' : M.preset && !M.idle
    ? `<b>Observed for ${esc(short)}, less than the ${esc(M.preset.label)} threshold.</b> Nothing can be called unused yet. Pick Whole window to see what went unused in the ${esc(short)}.`
    : `<b>Observed for ${esc(short)}.</b> Permissions used less often, such as by daily jobs or weekly backups, show as never used. `
      + 'Collect for at least 7 days before removing anything.';
  $('#notice').hidden = !short || stored(NOTICE_KEY) === noticeKey();
}
/* The length of a window too short to act on, else ''. */
function shortWindow() {
  const w = observedWindow(M.report.window), ms = new Date(w.end) - new Date(w.start);
  return ms > 0 && ms < SHORT_WINDOW_MS ? span(w) : '';
}
$('#noticeClose').addEventListener('click', () => {
  try { localStorage.setItem(NOTICE_KEY, noticeKey()); } catch { /* private mode: dismissed for this page */ }
  $('#notice').hidden = true;
  if (M) redraw();
});

/* focused is the node whose chain is shown, if any. */
function drawLegend(focused) {
  const w = M.report.window || {};
  const idle = M.idle ? ` · unused if idle for ${M.preset.label}` : M.preset ? ` · shorter than the ${M.preset.label} threshold` : '';
  const updated = raw.generatedAt ? ` · updated ${new Date(raw.generatedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : '';
  $('#legend').innerHTML = focused
    ? `<span><i class="chip used">list <b>26</b></i>used, with request count</span>`
      + `<span><i class="chip unused">get</i>${M.unusedLabel}, removal candidate</span>`
      + (focused.stats.danger ? `<span><i class="chip unused danger">${markHtml('danger')}get</i>dangerous, look here first</span>` : '')
      + (focused.stats.excepted ? `<span><i class="chip excepted">${markHtml('excepted')}get</i>excepted: unused, kept on purpose</span>` : '')
      + (focused.stats.managed ? `<span title="${esc(MANAGED_TIP)}"><i class="chip managed">get</i>${M.unusedLabel}, managed by Kubernetes: edits are reverted on restart</span>` : '')
      + `<span><i class="chip unobs">get</i>not observable, keep</span>`
    : `<span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(7, 42, 2.6)}</svg><span>share of granted permissions ${M.unusedLabel}<span class="aside">, roles Kubernetes manages aside</span></span></span>`
      + `<span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(4.5, 30, 1.6)}</svg>identity without a running pod</span>`
      + (L && L.visible.some(n => n.atRisk) ? `<span>${markHtml('danger')}dangerous access</span>` : '')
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
    { unusedLabel: M.unusedLabel, quiet, prefer: quiet ? chainSide : '', slide: !held, exceptions: M.exceptions, catalogue: M.report.risks.catalogue, offerExcept: !M.readOnly });
  const sp = screenOf(L, p);
  chainAt = { id, x: sp.x, y: sp.y };
}
/* focus: a pin moves keyboard focus to the panel's heading, and an unpin back to the node that was pinned. A node the
   switch hides shows the system identities first. */
function pin(id, focus = false) {
  held = false;
  const was = st.pin, node = id && M.byId.get(id);
  if (node && node.system && st.hideSystem) setHideSystem(false);
  // no map yet, or a node inside a collapsed namespace: draw the map around it first
  if (node && !(L && L.pos.has(id))) {
    st.ns = node.ns;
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
  const node = e.target.closest('.node'), bubble = e.target.closest('.bubble'), chip = e.target.closest('#chain .c[data-refs]');
  if (chip) openExcept(chip);
  else if (node) {
    const id = node.dataset.id;
    if (st.pin === id) { st.hover = id; pin(null, true); } else pin(id, true);
  } else if (bubble) openNamespace(bubble.dataset.ns);
  else if (!e.target.closest('.pill, .via-icon, .c')) pin(null);
});

/* ---------- camera: drag to pan, wheel or pinch to zoom, buttons and keys for both ---------- */
const SLOP = 4, STEP = 1.4;
let held = false;          // the user moved the camera since the last pin, so a pinned chain no longer slides the map
let swallowClick = false;  // the click that ends a drag is not a click on what it ends over
let moved = false, settleTimer = 0;
const pointers = new Map();
const dragging = () => svg.classList.contains('dragging');
const zoomRange = () => [L.fit.s * .5, Math.max(3, L.fit.s * 1.5)];

// keeps a third of the map, or of the window when the map is larger, between the header and the footer
const BAR_H = 60, FOOT_H = 40;
function clampPan() {
  const w = L.size.w * L.s, h = L.size.h * L.s, top = BAR_H + L.top, bottom = L.H - FOOT_H;
  const kx = Math.min(w, L.W) / 3, ky = Math.min(h, bottom - top) / 3;
  L.tx = clamp(L.tx, kx - w, L.W - kx);
  L.ty = clamp(L.ty, top + ky - h, bottom - ky);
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
  if (remove) return removeException(remove);
  const button = e.target.closest('button.copy');
  if (button && M && M.byId.has(st.pin)) handleCopy(button, M.byId.get(st.pin));
});

/* ---------- exceptions: added from the pinned panel and chain, removed there and from the list in the header ---------- */
const dlg = $('#except'), toasts = $('#toasts');
let draft = null; // the open except dialog: { target, node, opener, origin }

/* The selector that finds opener again after the panel and the chain are drawn anew. */
function selectorOf(el) {
  const keys = ['except', 'b', 'r', 'p', 'refs'].filter(k => el.dataset[k] != null);
  return (el.closest('#chain') ? '#chain ' : '#panel ') + el.tagName.toLowerCase() + keys.map(k => `[data-${k}="${CSS.escape(el.dataset[k])}"]`).join('');
}
const GAP = 8, EDGE = 12, NARROW = 640;
/* Next to what opened it: under it, over it, or beside it, whichever has room first; centred in a narrow or short window. */
function placeExcept() {
  const a = draft.opener.isConnected ? draft.opener.getBoundingClientRect() : null;
  const w = dlg.offsetWidth, h = dlg.offsetHeight, W = innerWidth, H = innerHeight;
  const anchored = !!a && W >= NARROW && h + 2 * EDGE <= H;
  dlg.classList.toggle('anchored', anchored);
  dlg.classList.remove('above');
  if (!anchored) { dlg.style.left = dlg.style.top = ''; return; }
  const below = a.bottom + GAP + h <= H - EDGE, above = a.top - GAP - h >= EDGE;
  let left = clamp(a.left + a.width / 2 - w / 2, EDGE, W - w - EDGE), top;
  if (below || above) top = below ? a.bottom + GAP : a.top - GAP - h;
  else {
    left = a.left - GAP - w >= EDGE ? a.left - GAP - w : clamp(a.right + GAP, EDGE, W - w - EDGE);
    top = clamp(a.top + a.height / 2 - h / 2, EDGE, H - h - EDGE);
  }
  dlg.classList.toggle('above', !below && above);
  dlg.style.left = left + 'px';
  dlg.style.top = top + 'px';
}
/* opener is an except button of the panel, or a never-used verb of the pinned chain. */
function openExcept(opener) {
  const node = M && M.byId.get(st.pin);
  if (!node || !node.subject || M.readOnly) return;
  if (draft) closeExcept(false);
  const target = exceptTarget(opener, node);
  dlg.innerHTML = exceptForm(target, node, M);
  draft = { target, node, opener, origin: selectorOf(opener) };
  opener.setAttribute('aria-expanded', 'true');
  if (!opener.closest('#chain')) opener.scrollIntoView({ block: 'nearest' });
  dlg.showModal();
  placeExcept();
  dlg.querySelector('input[name="reason"]').focus();
}
function closeExcept(refocus) {
  if (dlg.open) dlg.close();
  if (!draft) return;
  const { opener } = draft;
  draft = null;
  opener.removeAttribute('aria-expanded');
  if (refocus && opener.isConnected) opener.focus({ preventScroll: true });
}
const exceptBusy = () => !!dlg.querySelector('form.busy');
/* The words that follow the choices: the target, the effect of the scope, the date it lapses, the button. */
function syncExcept() {
  const form = dlg.querySelector('form'), scope = form.elements.scope;
  const all = draft.target.kind === 'subject' || (!!scope && scope.value === 'subject');
  // all findings of an identity must lapse
  const durations = [...form.elements.duration];
  for (const input of durations) {
    input.disabled = all && !M.exceptionDurations.find(d => d.name === input.value).ms;
    const label = input.closest('label');
    label.title = input.disabled ? NEVER_WHY : label.textContent;
  }
  if (durations.some(input => input.checked && input.disabled)) durations.findLast(input => !input.disabled).checked = true;
  form.querySelector('.never-why').hidden = !durations.some(input => input.disabled);
  const t = exceptText(draft.target, draft.node, all, M.exceptionDurations.find(d => d.name === form.elements.duration.value));
  dlg.querySelector('.target').innerHTML = targetHtml(t);
  dlg.querySelector('.effect').textContent = t.effect;
  dlg.querySelector('.until').textContent = t.until;
  form.querySelector('.primary').textContent = t.action;
  form.querySelector('.error').hidden = true;
}
dlg.addEventListener('change', () => { if (draft) syncExcept(); });
dlg.addEventListener('click', e => { if (e.target.closest('[data-cancel]') && !exceptBusy()) closeExcept(true); });
// a press that starts and ends on the backdrop closes it, a drag out of the reason does not
let pressedOutside = false;
dlg.addEventListener('pointerdown', e => { pressedOutside = e.target === dlg; });
dlg.addEventListener('pointerup', e => { if (pressedOutside && e.target === dlg && !exceptBusy()) closeExcept(true); pressedOutside = false; });
dlg.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    // the dialog's own: the page's Escape would unpin the panel
    e.preventDefault();
    e.stopPropagation();
    if (!exceptBusy()) closeExcept(true);
  } else if (e.key === 'Tab') {
    // focus stays in the dialog: past the last control it goes back to the first
    const items = [...dlg.querySelectorAll('button:not(:disabled), input:not(:disabled)')].filter(el => el.type !== 'radio' || el.checked);
    const first = items[0], last = items.at(-1);
    if (e.shiftKey ? document.activeElement === first : document.activeElement === last) { e.preventDefault(); (e.shiftKey ? last : first).focus(); }
  }
});
dlg.addEventListener('cancel', e => { e.preventDefault(); if (!exceptBusy()) closeExcept(true); });
dlg.addEventListener('close', () => { if (draft) closeExcept(true); });
addEventListener('resize', () => { if (draft) placeExcept(); });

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
dlg.addEventListener('submit', async e => {
  e.preventDefault();
  const form = e.target;
  if (!draft || form.classList.contains('busy')) return;
  const { target, node, origin } = draft, error = form.querySelector('.error'), primary = form.querySelector('.primary');
  const all = target.kind === 'subject' || (!!form.elements.scope && form.elements.scope.value === 'subject');
  const duration = form.elements.duration.value, reason = form.elements.reason.value.trim();
  // a verb of the chain may stand for several permissions: one exception each
  const bodies = all ? [{ subject: target.bodies[0].subject, scope: { kind: 'subject' } }] : target.bodies;
  const label = primary.textContent, created = [];
  busy(form, true);
  form.setAttribute('aria-busy', 'true');
  primary.textContent = 'Saving…';
  try {
    for (const body of bodies) created.push(await changeException('POST', { body: { ...body, duration, reason } }));
  } catch (err) {
    const msg = err.message || String(err);
    error.textContent = created.length ? `${msg} ${created.length} of ${bodies.length} were saved; saving again replaces them.` : msg;
    error.hidden = false;
    busy(form, false);
    form.removeAttribute('aria-busy');
    primary.textContent = label;
    return;
  }
  closeExcept(false);
  const ids = created.map(x => x.id);
  showToast(`Excepted ${all ? `all of ${node.name}` : target.short} ${untilText(created[0])}`,
    { run: () => removeAll(ids), done: 'Exception removed', origin });
  await afterChange(`[data-remove="${CSS.escape(created[0].id)}"]`, 'h2').catch(() => {});
});

/* ---------- the toast after a change: what changed, and Undo, which changes it back ---------- */
const TOAST_MS = 8000;
let toastTimer = 0;
let undoable = null; // { run, done, origin }: what Undo does, what the toast says after it, and the selector focus goes back to
function showToast(text, undo = null) {
  clearTimeout(toastTimer);
  toasts.innerHTML = `<div class="toast">${markHtml('excepted')}<span class="msg">${esc(text)}</span>`
    + (undo ? `<button class="undo" type="button">Undo</button>` : '')
    + `<button class="btn icon" type="button" data-dismiss aria-label="Dismiss"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4.5 4.5 7 7M11.5 4.5l-7 7"/></svg></button></div>`;
  undoable = undo;
  armToast(undo ? TOAST_MS : 3000);
}
function armToast(ms) {
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    const toast = toasts.firstElementChild;
    // kept while the pointer or focus is on it, and while Undo is under way
    if (toast && (toast.matches(':hover') || toast.contains(document.activeElement) || toast.classList.contains('busy'))) return armToast(1500);
    hideToast();
  }, ms);
}
function hideToast() {
  clearTimeout(toastTimer);
  const toast = toasts.firstElementChild;
  if (!toast) return;
  const had = toast.contains(document.activeElement);
  toast.remove();
  undoable = null;
  if (had) { const h = panel.querySelector('h2'); if (h && document.body.classList.contains('pinned')) h.focus({ preventScroll: true }); }
}
toasts.addEventListener('click', async e => {
  const toast = e.target.closest('.toast');
  if (!toast) return;
  if (e.target.closest('[data-dismiss]')) return hideToast();
  if (!e.target.closest('.undo') || !undoable || toast.classList.contains('busy')) return;
  const { run, done, origin } = undoable;
  busy(toast, true);
  try {
    await run();
    await load(true);
    const back = origin && document.querySelector(origin);
    showToast(done);
    if (back) back.focus({ preventScroll: true });
  } catch (err) {
    busy(toast, false);
    toast.querySelector('.msg').textContent = `Could not undo: ${err.message || err}`;
    armToast(TOAST_MS);
  }
});
toasts.addEventListener('keydown', e => { if (e.key === 'Escape') { e.stopPropagation(); hideToast(); } });

async function removeAll(ids) {
  // already removed elsewhere is as good as undone
  for (const id of ids) {
    try { await changeException('DELETE', { id }); } catch (err) { if (err.status !== 404) throw err; }
  }
}
/* Removes exception e; the toast's Undo puts it back as it was: its scope, reason and end date. */
async function removeOne(e, origin) {
  await changeException('DELETE', { id: e.id });
  const body = { subject: e.subject, scope: e.scope, reason: e.reason || '' };
  if (e.scope.kind !== 'subject') Object.assign(body, { binding: e.binding, role: e.role });
  if (e.until) body.until = e.until; else body.duration = 'never';
  showToast(`Removed the exception for ${scopeText(e.scope)} of ${e.subject.name}`,
    { run: () => changeException('POST', { body }), done: 'Exception restored', origin });
}
async function removeException(button) {
  const item = button.closest('li'), e = M.exceptions.get(button.dataset.remove);
  busy(item, true);
  try {
    await removeOne(e, '#panel [data-remove]');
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
$('#sys').addEventListener('change', e => { if (M) { setHideSystem(e.target.checked); redraw(); } else st.hideSystem = e.target.checked; });
idleSel.addEventListener('change', async () => {
  idleHints(false);
  st.idle = idleSel.value === 'all' ? '' : idleSel.value;
  writeHash();
  $('#idleBox').classList.add('busy');
  const asked = idleSel.selectedOptions[0].dataset.short || 'whole window';
  try {
    await load();
  } catch (err) {
    st.idle = rawIdle;
    idleSel.value = rawIdle || 'all';
    writeHash();
    markStale(err, `Could not switch to ${asked === 'whole window' ? 'the whole window' : asked}.`);
  } finally {
    $('#idleBox').classList.remove('busy');
  }
});
/* Below 600px the threshold, the switch and the theme wait behind a menu button. */
const menuBtn = $('#menuBtn'), settings = $('#settings');
function showMenu(open, focus = false) {
  settings.classList.toggle('open', open);
  menuBtn.setAttribute('aria-expanded', String(open));
  if (open && focus) settings.querySelector('select, input, button').focus();
}
const menuOpen = () => settings.classList.contains('open');
menuBtn.addEventListener('click', e => showMenu(!menuOpen(), e.detail === 0));
addEventListener('pointerdown', e => { if (menuOpen() && !menuBtn.contains(e.target) && !settings.contains(e.target)) showMenu(false); });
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
const shownBySwitch = n => !(st.hideSystem && n.system);
function applySearch() {
  if (!L) return;
  const term = st.query.trim();
  const found = searchNodes(M.nodes, term), shown = found.filter(h => shownBySwitch(h.node));
  svg.classList.toggle('searching', !!term);
  const ids = new Set(shown.map(h => h.node.id)), namespaces = new Set(shown.map(h => h.node.ns));
  for (const [id, p] of L.pos) if (p.el) p.el.classList.toggle('match', ids.has(id));
  for (const bubble of mapEl.querySelectorAll('.bubble')) bubble.classList.toggle('match', namespaces.has(bubble.dataset.ns));
  const ranked = term ? [] : rankCandidates(M.nodes), listed = ranked.filter(shownBySwitch);
  const hidden = term ? found.length - shown.length : ranked.length - listed.length;
  options = term ? shown.slice(0, MAX_RESULTS) : listed.slice(0, MAX_RESULTS).map(node => ({ node, via: candidateText(node, M.unusedLabel) }));
  if (hidden) options.push({ unhide: hidden, term: !!term });
  selected = clamp(selected, 0, Math.max(0, options.length - 1));
  const open = document.activeElement === search && (!!term || options.length > 0);
  results.hidden = !open;
  search.setAttribute('aria-expanded', String(open));
  const where = n => n.ns === CLUSTER ? n.kind : n.ns;
  const row = (o, i) => o.unhide
    ? `<li role="option" id="r${i}" class="unhide" data-unhide aria-selected="${i === selected}">${o.term ? `${plural(o.unhide, 'hidden match', 'hidden matches')}: show system identities` : `${o.unhide} more in system identities`}</li>`
    : `<li role="option" id="r${i}" data-id="${esc(o.node.id)}" aria-selected="${i === selected}">${iconHtml(o.node.kind)}<span class="name" title="${esc(o.node.name)}">${esc(o.node.name)}</span>`
      + `<span class="meta">${esc(term ? where(o.node) + (o.via ? ' · ' + o.via : '') : o.via)}</span></li>`;
  results.innerHTML = (term ? '' : '<li class="head" role="presentation">Most to remove</li>') + (options.length ? options.map(row).join('')
    : `<li class="none">Nothing named “${esc(term)}”. Try a workload, namespace, account, role or resource.</li>`);
  if (open && options.length) search.setAttribute('aria-activedescendant', 'r' + selected);
  else search.removeAttribute('aria-activedescendant');
}
function choose(o) {
  if (!o) return;
  if (o.unhide) { showSystem(); return; }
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

/* ---------- the header's lists: dangerous permissions, removal candidates and exceptions, each behind a button ---------- */
const popovers = [];
/* A list that opens under its button, one at a time, kept inside the window; the arrow keys move between its buttons. */
function popover(btn, box) {
  const p = {
    btn, box,
    show(open, focus = false) {
      if (open) for (const other of popovers) if (other !== p) other.show(false);
      box.hidden = !open;
      btn.setAttribute('aria-expanded', String(open));
      if (open) {
        const at = btn.parentElement.getBoundingClientRect().left;
        box.style.left = clamp(btn.getBoundingClientRect().right - box.offsetWidth, 16, innerWidth - box.offsetWidth - 16) - at + 'px';
      }
      if (open && focus) { const first = box.querySelector('button:not(:disabled)'); if (first) first.focus(); }
    },
  };
  btn.addEventListener('click', e => p.show(box.hidden, e.detail === 0));
  box.addEventListener('keydown', e => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    const items = [...box.querySelectorAll('button:not(:disabled)')], at = items.indexOf(document.activeElement);
    const next = items[at + (e.key === 'ArrowDown' ? 1 : -1)];
    // past the last one the key scrolls the list to the text after it
    if (next) { e.preventDefault(); next.focus(); }
  });
  popovers.push(p);
  return p;
}
addEventListener('pointerdown', e => { for (const p of popovers) if (!p.box.hidden && !p.btn.parentElement.contains(e.target)) p.show(false); });

/* The dangerous permissions: what to remove, what to narrow, and what nobody can tell from the audit log, by identity, each
   with the safe thing to do or why there is none; then those an exception keeps, with who excepted them and until when, so
   an exception never hides a danger. A pick flies to the identity and pins it. What is left out is always counted, so an
   empty list does not read as nothing dangerous. */
const riskBtn = $('#riskBtn'), riskList = $('#riskList'), risks = popover(riskBtn, riskList);
function drawDangers() {
  const d = dangerLists(M, st.hideSystem), { catalogue, managed } = M.report.risks, short = shortWindow();
  $('#riskN').textContent = d.n;
  riskBtn.setAttribute('aria-label', `Dangerous: ${plural(d.n, 'grant')} to remove, narrow or review`);
  const row = (r, { text, note }) => {
    const from = `${r.role.kind} ${r.role.name}, rule ${r.ruleIndex}, via ${r.binding.kind} ${r.binding.name}.`;
    return `<li><button type="button" data-id="${esc(r.node.id)}" title="${esc([...r.ids.slice(1).map(id => catalogue[id]), note, from].filter(Boolean).join(' '))}">`
      + `<code title="${esc(permissionsText(r.permissions, Infinity))}">${esc(permissionsText(r.permissions))}</code><em class="level ${esc(r.level)}">${esc(r.level)}</em>`
      + `<small>${esc(dangerText(r.ids[0], catalogue, r.names))}</small><small class="do">${esc(text)}</small></button></li>`;
  };
  const identity = rows => {
    const { subject: s, node, everyone } = rows[0];
    const about = s.kind + (s.name === node.name ? '' : ` ${s.name}`) + (s.namespace ? ` in ${s.namespace}` : '') + (everyone ? ', everyone' : '');
    return `<h4>${iconHtml(node.kind)}<b>${esc(node.name)}</b><span title="${esc(about)}">${esc(about)}</span></h4>`;
  };
  const part = (title, intro, rows, action) => rows.length ? `<section><h3>${title} <b class="n">${rows.length}</b><span>${esc(intro)}</span></h3>`
    + byIdentity(rows).map(g => `${identity(g)}<ol aria-label="${esc(g[0].node.name)}">${g.map(r => row(r, action(r))).join('')}</ol>`).join('') + '</section>' : '';
  const left = managed ? `${managed} managed by Kubernetes` : '';
  // a threshold longer than the log puts every unused danger in Review: say so once, not on every row
  const early = M.preset && !M.idle;
  const own = r => {
    const rest = r.why.split('; ').filter(p => !/ idle threshold$/.test(p)).join('; ');
    return rest ? sentence(reasonsText(rest)) : `Not used in the ${short || M.observed} observed.`;
  };
  $('#riskParts').innerHTML = (early ? `<p class="short">Only ${esc(short || M.observed)} of audit log, less than the ${esc(M.preset.label)} threshold. Nothing is called unused yet, so unused dangerous permissions wait in Review.</p>`
    : short ? `<p class="short">Only ${esc(short)} of audit log so far. Collect 7 days before you remove anything.</p>` : '')
    + (part('Remove', short ? '' : M.unusedLabel, d.remove, r => actionOf(r, false))
      + part('Narrow', 'wildcards whose dangerous part is unused', d.narrow, r => actionOf(r, true))
      + part('Review', 'the audit log cannot tell, or everyone holds it', d.review, r => ({ text: own(r), note: '' }))
      || '<section><p>None to remove, narrow or review.</p></section>')
    + part('Excepted', 'still dangerous, kept by an exception', d.kept, r => ({ text: keptText(r, M.exceptions), note: '' }))
    + `<div class="foot-row"><span>${left ? `Not listed: ${left}. ` : ''}Deletes and custom resources are not checked.</span>`
    + (d.hidden ? `<button type="button" data-unhide>Show ${d.hidden} in system identities</button>` : '') + '</div>';
}
riskList.addEventListener('click', e => {
  const item = e.target.closest('button[data-id]');
  if (item) { risks.show(false); pin(item.dataset.id, true); }
  else if (e.target.closest('[data-unhide]')) {
    showSystem();
    riskList.scrollTop = 0;
    const first = riskList.querySelector('button');
    if (first) first.focus();
  }
});

/* The removal candidates, most to remove first, as the switch leaves them; a last row counts those it hides and shows
   them. A pick flies to it and pins it. */
const candsBtn = $('#candsBtn'), candList = $('#candList'), cands = popover(candsBtn, candList);
function drawCandidates() {
  const all = rankCandidates(M.nodes), ranked = all.filter(shownBySwitch), hidden = all.length - ranked.length;
  const label = plural(ranked.length, 'removal candidate');
  $('#candsN').textContent = ranked.length;
  candsBtn.disabled = !all.length;
  candsBtn.setAttribute('aria-label', label);
  candsBtn.title = ranked.length ? `${label}: identities with permissions ${M.unusedLabel}` : `No removal candidates${M.within}`;
  candList.querySelector('ol').innerHTML = ranked.map(n => `<li><button type="button" data-id="${esc(n.id)}">${iconHtml(n.kind)}<span><b>${esc(n.name)}</b>`
    + `<small>${esc((n.ns === CLUSTER ? n.kind : n.ns) + ' · ' + candidateText(n, M.unusedLabel))}</small></span></button></li>`).join('')
    + (hidden ? `<li class="unhide"><button type="button" data-unhide>${hidden} more in system identities</button></li>` : '');
  if (!all.length) cands.show(false);
}
candList.addEventListener('click', e => {
  const item = e.target.closest('button[data-id]');
  if (item) { cands.show(false); pin(item.dataset.id, true); }
  else if (e.target.closest('[data-unhide]')) {
    showSystem();
    const first = candList.querySelector('button');
    if (first) first.focus();
  }
});

/* Every exception in force, newest first: whose, what it covers, why, who set it, when, and until when. A pick flies to
   the identity and pins it; Remove takes the exception away. */
const excBtn = $('#excBtn'), excList = $('#excList'), excs = popover(excBtn, excList);
const nodeOfSubject = s => { const k = subjectKey(s); return M.nodes.find(n => n.skey === k) || null; };
function drawExceptions() {
  const list = [...M.exceptions.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  $('#excN').textContent = list.length;
  excBtn.setAttribute('aria-label', plural(list.length, 'exception'));
  excList.querySelector('ol').innerHTML = list.length ? list.map(e => {
    const n = nodeOfSubject(e.subject), s = e.subject, identity = `${s.kind} ${s.namespace ? s.namespace + '/' : ''}${s.name}`;
    const what = e.scope.kind === 'subject' ? 'All findings, in every binding'
      : (e.scope.kind === 'binding' ? 'Everything unused in' : e.scope.kind === 'rule' ? `Rule ${e.scope.ruleIndex} of` : scopeText(e.scope).replace(/, rule (\d+)$/, ', rule $1 of'))
        + ` ${e.role.kind} ${e.role.name}`;
    const when = [e.reason && `“${e.reason}”`, `by ${e.createdBy || 'unknown'}`, `created ${dateText(e.createdAt)}`, e.until ? `expires ${dateText(e.until)}` : 'never expires'];
    return `<li><button type="button" class="go"${n ? ` data-id="${esc(n.id)}"` : ' disabled'} title="${esc(grantText(e))}">${iconHtml(n ? n.kind : s.kind)}<span>`
      + `<b>${esc(n ? n.name : s.name)} <i>${esc(identity)}</i></b><small>${esc(what)}</small><small class="when">${esc(when.filter(Boolean).join(' · '))}</small></span></button>`
      + (M.readOnly ? '' : `<button class="mini" type="button" data-drop="${esc(e.id)}" aria-label="${esc(`Remove the exception for ${s.name}: ${what}`)}">Remove</button>`)
      + `<p class="error" role="alert" hidden></p></li>`;
  }).join('') : `<li class="none">No exceptions in force. Except an unused permission from the panel of a pinned identity.</li>`;
}
excList.addEventListener('click', async e => {
  const go = e.target.closest('button[data-id]'), drop = e.target.closest('button[data-drop]');
  if (go) { excs.show(false); pin(go.dataset.id, true); return; }
  if (!drop) return;
  const item = drop.closest('li'), next = item.nextElementSibling || item.previousElementSibling;
  const nextId = next && next.querySelector('[data-drop]') ? next.querySelector('[data-drop]').dataset.drop : '';
  busy(item, true);
  try {
    await removeOne(M.exceptions.get(drop.dataset.drop), '#excBtn');
    await load(true);
    (excList.querySelector(`[data-drop="${CSS.escape(nextId)}"]`) || excBtn).focus();
  } catch (err) {
    busy(item, false);
    const error = item.querySelector('.error');
    error.textContent = err.message || String(err);
    error.hidden = false;
  }
});

addEventListener('keydown', e => {
  const active = document.activeElement;
  // the except dialog answers its own keys
  if (dlg.open) return;
  const open = popovers.find(p => !p.box.hidden);
  if (e.key === 'Escape' && open) { open.show(false); open.btn.focus(); return; }
  if (e.key === 'Escape' && menuOpen()) { showMenu(false); menuBtn.focus(); return; }
  if (e.key === '/' && active !== search) { e.preventDefault(); search.focus(); }
  else if (e.key === 'Escape' && L) { if (st.pin) pin(null, true); else if (L.single) openNamespace(null); }
  else if (ARROWS[e.key] && active && active.matches('#map .node, #map .bubble')) {
    e.preventDefault();
    const next = nextItem(active, e.key);
    if (next) next.focus({ preventScroll: true });
  }
  else if ((e.key === 'Enter' || e.key === ' ') && active && (active.closest('#map') || active.matches('#chain [data-refs]'))) {
    e.preventDefault();
    active.dispatchEvent(new MouseEvent('click', { bubbles: true }));
  }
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
/* The view on screen could not be brought up to date: a strip says so, with when it is from, until a load succeeds. */
function markStale(err, what = 'Not up to date.') {
  const at = raw && raw.generatedAt ? new Date(raw.generatedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
  // fetch rejects with a TypeError when no answer came at all
  const why = err instanceof TypeError ? 'The server did not answer.' : String(err.message || err).replace(/[^.!?]$/, '$&.');
  $('#staleText').innerHTML = `<b>${esc(what)}</b> ${esc(why)} ${at ? `This view is from ${esc(at)}; ` : ''}the page keeps trying.`;
  const shown = !$('#stale').hidden;
  $('#stale').hidden = false;
  if (!shown && M && L) redraw();
}
$('#staleRetry').addEventListener('click', () => { clearTimeout(pollTimer); refresh(); });

let loads = 0;
/* force redraws even an unchanged view, after a change made here. */
async function load(force = false) {
  const idle = st.idle, seq = ++loads;
  const next = await loadView(idle, !force && raw && idle === rawIdle ? rawTag : '');
  // a later load, for another threshold, has the newer answer
  if (seq !== loads) return;
  $('#signout').hidden = next.auth !== 'oidc';
  readOnly = next.readOnly;
  // up to date again: a new view is drawn anew, an unchanged one only makes room
  const stale = !$('#stale').hidden;
  $('#stale').hidden = true;
  if (!next.view) { if (stale && M && L) redraw(); return; }
  raw = next.view;
  rawIdle = idle;
  rawTag = next.etag;
  const scroll = panel.scrollTop;
  render();
  panel.scrollTop = scroll;
}
async function refresh() {
  try {
    // an open except dialog is not swept away by a newer view
    if (!raw || (!document.hidden && !dlg.open)) await load();
  } catch (err) {
    // a threshold from an old link that the server does not offer: the default, then the whole window
    if (err.status === 400 && st.idle && !raw) {
      st.idle = st.idle === DEFAULT_IDLE ? '' : DEFAULT_IDLE;
      writeHash();
      return refresh();
    }
    if (err.signIn) {
      M = null;
      showStatus('failed', 'Signed out', 'Your session has ended. Sign in again to see the cluster.', { label: 'Sign in', run: () => location.reload() });
      return;
    }
    if (!raw) showStatus('failed', 'Could not load the cluster view', err.message || String(err), { label: 'Try again', run: refresh });
    else markStale(err);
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
