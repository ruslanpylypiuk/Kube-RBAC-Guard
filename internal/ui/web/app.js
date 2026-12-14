/* KubeRBACGuard focus map: calm by default, the access chain on hover, the full detail on click. */
import { $, esc, clamp, span, iconHtml, loadIcons } from './util.js';
import { loadView } from './data.js';
import { CLUSTER, buildModel, isEmpty } from './model.js';
import { layout } from './layout.js';
import { drawMap, setCamera, ring } from './map.js';
import { drawChain } from './chain.js';
import { drawPanel, handleCopy } from './panel.js';

const THEME_KEY = 'krg-theme';
const POLL_MS = 60000, POLL_WAITING_MS = 10000;
const svg = $('#svg'), mapEl = $('#map'), chainEl = $('#chain'), panel = $('#panel');
const search = $('#q'), results = $('#results');

/* UI state, mirrored in the URL hash so every screen can be linked and screenshotted. */
const st = { theme: 'dark', hideSystem: true, hover: null, pin: null, ns: null, query: '' };
let raw = null;   // the view as the server sent it
let M = null;     // model built from it, null while there is nothing to draw
let L = null;     // current layout, null while a status message replaces the map
let pollTimer = 0, statusAction = null;

const storedTheme = () => { try { return localStorage.getItem(THEME_KEY); } catch { return null; } };
function readHash() {
  const o = Object.fromEntries(new URLSearchParams(location.hash.slice(1)));
  st.theme = [o.theme, storedTheme(), 'dark'].find(t => t === 'dark' || t === 'light');
  st.hideSystem = o.system !== 'show';
  st.hover = o.hover || null;
  st.pin = o.pin || null;
  st.ns = o.ns || null;
  st.query = o.q || '';
  document.documentElement.dataset.theme = st.theme;
}
function writeHash() {
  const enc = v => encodeURIComponent(v).replace(/%2F/g, '/').replace(/%3A/g, ':');
  const parts = [];
  if (!st.hideSystem) parts.push('system=show');
  if (st.ns && L && L.crowded) parts.push('ns=' + enc(st.ns));
  if (st.pin) parts.push('pin=' + enc(st.pin));
  if (st.theme !== 'dark') parts.push('theme=' + st.theme);
  history.replaceState(null, '', location.pathname + location.search + (parts.length ? '#' + parts.join('&') : ''));
}

/* ---------- status: nothing to draw yet, or the view could not be loaded ---------- */
function showStatus(kind, title, text, action) {
  L = null;
  mapEl.innerHTML = chainEl.innerHTML = $('#legend').innerHTML = '';
  $('#foot').hidden = true;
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
  M = buildModel(view);
  $('#sysLabel').textContent = `Hide system identities (${M.systemIdentities})`;
  const wanted = M.byId.get(st.pin || st.hover);
  if (wanted) {
    if (wanted.system) st.hideSystem = false;
    st.ns = wanted.ns;
  }
  $('#sys').checked = st.hideSystem;
  search.value = st.query;
  redraw();
}

function redraw() {
  L = layout(M.nodes, { hideSystem: st.hideSystem, ns: st.ns, W: innerWidth, H: innerHeight });
  st.ns = L.ns;
  if (!L.visible.length) {
    showStatus('filtered', 'Only system identities here', 'Every workload and identity in this report belongs to the control plane or to kube-system.',
      { label: 'Show system identities', run: () => { st.hideSystem = false; $('#sys').checked = false; redraw(); } });
    return;
  }
  $('#status').hidden = true;
  $('#foot').hidden = false;
  document.body.classList.remove('blank');
  drawMap(mapEl, L);
  $('#crumb').hidden = !L.single;
  focusKey = null; focusEl = null;
  applySearch();
  applyFocus();
}

function drawLegend(focused) {
  const w = M.report.window || {};
  const updated = raw.generatedAt ? ` · updated ${new Date(raw.generatedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : '';
  $('#legend').innerHTML = focused
    ? `<span><i class="chip used">list <b>26</b></i>used, with request count</span>`
      + `<span><i class="chip unused"><span>get</span></i>never used, removal candidate</span>`
      + `<span><i class="chip unobs">get</i>not observable, keep</span>`
    : `<span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(7, 42, 2.6)}</svg>share of granted permissions never used</span>`
      + `<span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(4.5, 30, 1.6)}</svg>identity without a running pod</span>`
      + `<span class="sep">${esc(w.cluster || M.report.cluster || '')} · ${span(w)} of audit log · ${(w.eventsCounted || 0).toLocaleString('en-US')} requests${updated}</span>`;
}

/* ---------- focus: hover peeks, click pins ---------- */
let focusEl = null, focusKey = null;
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
  const key = p ? `${id}|${pinned}|${L.W}x${L.H}|${L.s}` : '';
  if (key !== focusKey) {
    focusKey = key;
    clearMarks('shared');
    clearMarks('under');
    if (!pinned && L.shift) setCamera(mapEl, L, 0);
    if (p) drawChain({ mapEl, chainEl }, p.n, L, pinned); else chainEl.innerHTML = '';
    if (pinned) drawPanel(panel, p.n, M);
    drawLegend(!!p);
  }
  writeHash();
}
function pin(id) {
  // a node inside a collapsed namespace: open the namespace first
  if (id && !L.pos.has(id) && M.byId.has(id)) {
    st.ns = M.byId.get(id).ns;
    st.pin = id;
    redraw();
    return;
  }
  st.pin = id && L.pos.has(id) ? id : null;
  applyFocus();
}
function clearMarks(cls) { for (const el of mapEl.querySelectorAll('.' + cls)) el.classList.remove(cls); }
function openNamespace(ns) { st.ns = ns; st.pin = st.hover = null; redraw(); }

let hoverIn = 0, hoverOut = 0;
mapEl.addEventListener('pointerover', e => {
  const node = e.target.closest('.node');
  if (!node || st.pin) return;
  clearTimeout(hoverOut); clearTimeout(hoverIn);
  hoverIn = setTimeout(() => { st.hover = node.dataset.id; applyFocus(); }, st.hover ? 45 : 70);
});
mapEl.addEventListener('pointerout', e => {
  const node = e.target.closest('.node');
  if (!node || node.contains(e.relatedTarget) || st.pin) return;
  clearTimeout(hoverIn);
  hoverOut = setTimeout(() => { st.hover = null; applyFocus(); }, 120);
});
mapEl.addEventListener('focusin', e => {
  const node = e.target.closest('.node');
  if (node && !st.pin) { st.hover = node.dataset.id; applyFocus(); }
});
mapEl.addEventListener('focusout', () => { if (!st.pin && st.hover) { st.hover = null; applyFocus(); } });
svg.addEventListener('click', e => {
  if (!L) return;
  const node = e.target.closest('.node'), bubble = e.target.closest('.bubble');
  if (node) {
    const id = node.dataset.id;
    if (st.pin === id) { st.hover = id; pin(null); } else pin(id);
  } else if (bubble) openNamespace(bubble.dataset.ns);
  else if (!e.target.closest('.pill, .via-icon')) pin(null);
});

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
  if (e.target.closest('.close')) return pin(null);
  const button = e.target.closest('button.copy');
  if (button && M && M.byId.has(st.pin)) handleCopy(button, M.byId.get(st.pin));
});

/* ---------- controls ---------- */
$('#up').addEventListener('click', () => openNamespace(null));
$('#sys').addEventListener('change', e => { st.hideSystem = e.target.checked; if (M) redraw(); });
$('#theme').addEventListener('click', () => {
  st.theme = st.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = st.theme;
  try { localStorage.setItem(THEME_KEY, st.theme); } catch { /* private mode: the choice lasts for this page */ }
  writeHash();
});

/* Search dims everything that does not match while typing; Enter flies to the pick and pins it. */
let hits = [], selected = 0;
function applySearch() {
  if (!L) return;
  const term = st.query.trim().toLowerCase();
  const starts = n => n.name.toLowerCase().startsWith(term);
  hits = term ? L.visible
    .filter(n => n.name.toLowerCase().includes(term) || (n.ns !== CLUSTER && n.ns.toLowerCase().includes(term)))
    .sort((a, b) => starts(b) - starts(a) || (b.type === 'workload') - (a.type === 'workload') || a.name.localeCompare(b.name)) : [];
  svg.classList.toggle('searching', !!term);
  const ids = new Set(hits.map(n => n.id)), namespaces = new Set(hits.map(n => n.ns));
  for (const [id, p] of L.pos) if (p.el) p.el.classList.toggle('match', ids.has(id));
  for (const bubble of mapEl.querySelectorAll('.bubble')) bubble.classList.toggle('match', namespaces.has(bubble.dataset.ns));
  selected = clamp(selected, 0, Math.max(0, Math.min(hits.length, 7) - 1));
  const open = !!term && document.activeElement === search;
  results.hidden = !open;
  search.setAttribute('aria-expanded', String(open));
  results.innerHTML = hits.length
    ? hits.slice(0, 7).map((n, i) => `<li role="option" data-id="${esc(n.id)}" aria-selected="${i === selected}">${iconHtml(n.kind)}<span class="name">${esc(n.name)}</span>`
      + `<span class="meta">${esc(n.kind)}${n.ns === CLUSTER ? '' : ' · ' + esc(n.ns)}</span></li>`).join('')
    : `<li class="none">Nothing named “${esc(st.query.trim())}”. Try a workload, namespace or account.</li>`;
}
function flyTo(id) {
  st.query = search.value = '';
  search.blur();
  applySearch();
  pin(id);
}
search.addEventListener('input', () => { st.query = search.value; selected = 0; applySearch(); });
search.addEventListener('focus', applySearch);
search.addEventListener('blur', () => setTimeout(() => { results.hidden = true; }, 120));
search.addEventListener('keydown', e => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); selected += e.key === 'ArrowDown' ? 1 : -1; applySearch(); }
  else if (e.key === 'Enter' && hits[selected]) flyTo(hits[selected].id);
  else if (e.key === 'Escape') { e.stopPropagation(); st.query = search.value = ''; search.blur(); applySearch(); }
});
results.addEventListener('pointerdown', e => {
  const item = e.target.closest('li[data-id]');
  if (item) { e.preventDefault(); flyTo(item.dataset.id); }
});

addEventListener('keydown', e => {
  const active = document.activeElement;
  if (e.key === '/' && active !== search) { e.preventDefault(); search.focus(); }
  else if (e.key === 'Escape' && L) { if (st.pin) pin(null); else if (L.single) openNamespace(null); }
  else if ((e.key === 'Enter' || e.key === ' ') && active && active.closest('#map')) { e.preventDefault(); active.dispatchEvent(new MouseEvent('click', { bubbles: true })); }
});
addEventListener('resize', () => { if (M) redraw(); });
addEventListener('hashchange', () => { readHash(); if (raw) render(); });

/* ---------- loading ---------- */
async function load() {
  const next = await loadView();
  $('#signout').hidden = next.auth !== 'oidc';
  if (raw && next.view.generatedAt === raw.generatedAt) return;
  raw = next.view;
  const scroll = panel.scrollTop;
  render();
  panel.scrollTop = scroll;
}
async function refresh() {
  try {
    if (!raw || !document.hidden) await load();
  } catch (err) {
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
