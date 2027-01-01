/* KubeRBACGuard focus map: calm by default, the access chain on hover, the full detail on click. */
import { $, esc, clamp, plural, sentence, f1, iconHtml, markHtml, loadIcons } from './util.js';
import { loadView, loadClusters, changeException, removeExceptions, loadPlan } from './data.js';
import {
  CLUSTER, MANAGED_TIP, buildModel, isEmpty, observedWindow, span, rankCandidates, candidateText, search as searchNodes, indexNodes,
  subjectKey, scopeText, dateText, untilText, dangerLists, actionOf, byIdentity, permissionsText, reasonsText, keptText, dangerText,
  lengthText, heldHead, newText, timeText, datingText,
} from './model.js';
import { layout, screenOf } from './layout.js';
import { drawMap, setCamera, ring } from './map.js';
import { drawChain } from './chain.js';
import { drawPanel, ageTimes, handleCopy, copyWith, exceptTarget, exceptForm, exceptText, showAll, grantText, targetHtml, NEVER_WHY, planSubject, planHtml } from './panel.js';

const THEME_KEY = 'krg-theme', NOTICE_KEY = 'krg-notice-dismissed', LOSS_KEY = 'krg-loss-open', DATING_KEY = 'krg-dating-dismissed@';
/* The idle threshold asked for first with none in the link. Each view then names the one to open on: this, or '' for the
   whole window while the audit log covers less. 'all' in the link is the whole window. */
// boot.js asks for the view with it before this module runs
const DEFAULT_IDLE = '7d', DEFAULT_IDLE_MS = 7 * 24 * 3600e3;
// shorter than this, the audit window misses permissions used daily or weekly
const SHORT_WINDOW_MS = 7 * 24 * 3600e3;
const POLL_MS = 60000, POLL_WAITING_MS = 10000, POLL_COUNTING_MS = 400;
// the server marks the page when it serves every cluster of a database, not one
const ALL = 'allClusters' in document.documentElement.dataset;
const svg = $('#svg'), mapEl = $('#map'), chainEl = $('#chain'), panel = $('#panel');
const search = $('#q'), results = $('#results'), idleSel = $('#idle');

/* UI state, mirrored in the URL hash so every screen can be linked and screenshotted. */
// cam: the camera the user moved to, { k: zoom relative to fit, cx, cy: the map point at the window's centre }
// idleAuto: no threshold in the link, so the page picks one from how long the log covers
// cluster: the one shown on a page of every cluster, '' for its overview and on a page of one
const st = { cluster: '', theme: 'dark', hideSystem: true, hover: null, pin: null, ns: null, query: '', idle: '', idleAuto: true, cam: null };
let raw = null;   // the view as the server sent it
let rawIdle = ''; // the idle preset it was fetched with
let rawTag = '';  // its entity tag, sent with each poll
let M = null;     // model built from it, null while there is nothing to draw
let L = null;     // current layout, null while a status message replaces the map
let readOnly = false; // the server refuses exceptions, so the page offers none
let autoIdle = DEFAULT_IDLE; // the threshold with none in the link, as the last view named it
let pollTimer = 0, statusAction = null;

const stored = key => { try { return localStorage.getItem(key); } catch { return null; } };
const store = (key, value) => { try { if (value == null) localStorage.removeItem(key); else localStorage.setItem(key, value); } catch { /* private mode: for this page only */ } };
const storedTheme = () => stored(THEME_KEY);
// kept: a media query list nothing refers to is collected, and its change listener with it
const lightScheme = matchMedia('(prefers-color-scheme: light)');
const systemTheme = () => lightScheme.matches ? 'light' : 'dark';
// picked here before, or named by the link: until then the theme follows the system's and the link leaves it out
const themePicked = () => !!storedTheme() || new URLSearchParams(location.hash.slice(1)).has('theme');
function readHash() {
  const o = Object.fromEntries(new URLSearchParams(location.hash.slice(1)));
  st.theme = [o.theme, storedTheme()].find(t => t === 'dark' || t === 'light') || systemTheme();
  st.cluster = (ALL && o.cluster) || '';
  st.hideSystem = o.system !== 'show';
  st.hover = o.hover || null;
  st.pin = o.pin || null;
  st.ns = o.ns || null;
  st.query = o.q || '';
  // checked against the server's presets once a view has them; before, a wrong one is answered 400 and dropped
  const known = !!o.idle && o.idle !== 'all' && (!M || M.idlePresets.some(p => p.name === o.idle));
  st.idleAuto = o.idle !== 'all' && !known;
  st.idle = o.idle === 'all' ? '' : known ? o.idle : autoIdle;
  const k = +o.zoom, at = (o.at || '').split(',').map(Number);
  st.cam = k > 0 && at.length === 2 && at.every(Number.isFinite) ? { k, cx: at[0], cy: at[1] } : null;
  document.documentElement.dataset.theme = st.theme;
}
function writeHash() {
  const enc = v => encodeURIComponent(v).replace(/%2F/g, '/').replace(/%3A/g, ':');
  const parts = [];
  if (st.cluster) parts.push('cluster=' + enc(st.cluster));
  if (!st.hideSystem) parts.push('system=show');
  if (!st.idleAuto) parts.push('idle=' + (st.idle || 'all'));
  if (st.ns && L && L.crowded) parts.push('ns=' + enc(st.ns));
  if (st.cam) parts.push(`zoom=${st.cam.k.toFixed(2)}`, `at=${Math.round(st.cam.cx)},${Math.round(st.cam.cy)}`);
  if (st.pin) parts.push('pin=' + enc(st.pin));
  if (themePicked() && st.theme !== systemTheme()) parts.push('theme=' + st.theme);
  // hover calls this on every move, and browsers limit how often a page may replace its URL
  const hash = parts.length ? '#' + parts.join('&') : '';
  if (hash !== location.hash) history.replaceState(null, '', location.pathname + location.search + hash);
}
/* Until the user picks a theme, it follows the system's. */
lightScheme.addEventListener('change', () => {
  if (!themePicked()) st.theme = document.documentElement.dataset.theme = systemTheme();
});

/* ---------- status: nothing to draw yet, or the view could not be loaded ---------- */
function showStatus(kind, title, text, action) {
  loaded();
  L = null;
  mapEl.innerHTML = chainEl.innerHTML = $('#legend').innerHTML = '';
  $('#foot').hidden = $('#more').hidden = $('#mapTitle').hidden = true;
  $('#notice').hidden = $('#dating').hidden = $('#loss').hidden = $('#stale').hidden = true;
  svg.classList.remove('has-focus', 'is-pinned', 'searching');
  document.body.classList.remove('pinned', 'fleet');
  drawCrumb();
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
/* The page opens on a loading status; a first view that takes a while says why. */
const slow = setTimeout(() => {
  $('#statusText').textContent = 'Still loading. The server reads the audit data and lists the cluster\'s RBAC and workloads, which takes longer on a large cluster.';
}, 5000);
function loaded() {
  clearTimeout(slow);
  $('#stage').removeAttribute('aria-busy');
}

/* The way up: from an opened namespace to all of them, and from a cluster to the overview. */
function drawCrumb() {
  const up = L && L.single ? 'All namespaces' : st.cluster ? 'All clusters' : '';
  $('#crumb').hidden = !up;
  $('#up').lastChild.textContent = up;
}

/* ---------- from view to screen ---------- */
function nameCluster(cluster) {
  $('#cluster').textContent = $('#cluster').title = cluster;
  document.title = cluster ? `${cluster} · KubeRBACGuard` : 'KubeRBACGuard';
}
function render() {
  const view = raw;
  const report = (view && view.report) || {};
  nameCluster(report.cluster || '');
  if (view && view.unusable) {
    M = null;
    showStatus('failed', 'No request was credited', `${sentence(view.unusable)} This page checks again every few seconds.`);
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
  M.cluster = st.cluster;
  const wanted = M.byId.get(st.pin || st.hover);
  if (wanted) {
    if (wanted.system) st.hideSystem = false;
    st.ns = wanted.ns;
  }
  drawIdle();
  drawNotice();
  drawDating();
  drawDangers();
  drawCandidates();
  drawExceptions();
  // the label shortens, then hides, as the window narrows; the switch keeps its name
  const sysText = `Hide system identities (${M.systemCount})`;
  $('#sysLabel').innerHTML = `Hide system<span class="aside"> identities</span> (${M.systemCount})`;
  $('#sys').setAttribute('aria-label', sysText);
  $('#sys').checked = st.hideSystem;
  search.value = st.query;
  redraw();
}

function redraw() {
  // a camera still on its way is kept as well as one at rest
  if (L && L.fit && settleTimer) keepCamera();
  const top = $('#notices').offsetHeight;
  document.body.style.setProperty('--notices-h', top + 'px');
  L = layout(M.nodes, { hideSystem: st.hideSystem, ns: st.ns, W: innerWidth, H: innerHeight, top, foot: footHeight() });
  st.ns = L.ns;
  if (!L.visible.length) {
    showStatus('filtered', 'Only system identities here', 'Every workload and identity in this report belongs to the control plane or to kube-system, which the switch hides.',
      { label: 'Show system identities', run: () => showSystem() });
    return;
  }
  loaded();
  $('#status').hidden = true;
  $('#mapTitle').textContent = `Cluster ${M.report.cluster}`;
  $('#mapTitle').hidden = false;
  document.body.classList.remove('blank');
  if (st.cam) restoreCamera(st.cam);
  quietly(() => drawMap(mapEl, L, M.unjudged));
  drawMore();
  roveAfterDraw();
  zoomReadout();
  drawCrumb();
  focusKey = null; focusEl = null;
  applySearch();
  applyFocus();
}

/* How tall the footer is under the whole map. A pinned panel narrows it and a shown chain changes its key, so then what it
   was before counts. */
let footH = 40;
function footHeight() {
  const foot = $('#foot');
  foot.hidden = false;
  if (innerWidth <= 900 || !document.body.classList.contains('pinned')) {
    drawLegend(null);
    // at its full width, which a closing panel has yet to give back
    Object.assign(foot.style, { right: 0, transition: 'none' });
    footH = foot.offsetHeight;
    Object.assign(foot.style, { right: '', transition: '' });
    document.body.style.setProperty('--foot-h', footH + 'px');
  }
  return footH;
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

/* "Unused means" never in the log, or idle for one of the thresholds. One as long as the time the log covered or longer
   calls nothing unused, and its option says so while the list is open; closed, the picker shows the short name, so the
   header keeps its room. */
function drawIdle() {
  const ms = M.coveredMs;
  if (st.idle && !M.idlePresets.some(p => p.name === st.idle)) { st.idle = autoIdle; st.idleAuto = true; }
  idleSel.innerHTML = '<option value="all">never in the log</option>' + M.idlePresets.map(p => `<option value="${esc(p.name)}" data-short="idle ${esc(p.label)}"`
    + ` data-long="${esc(`idle ${p.label}` + (ms > 0 && p.ms >= ms ? ` (longer than the ${M.observed} the log covers)` : ''))}">idle ${esc(p.label)}</option>`).join('');
  idleSel.value = st.idle || 'all';
  idleHints(false);
  $('#idleBox').classList.toggle('on', !!st.idle);
  idleSel.title = blocked() ? `The log covers ${M.observed}, less than ${M.preset.label}: nothing counts as unused yet` : '';
}
const blocked = () => !!(M && M.blocked);
// long: the options as the list shows them while it opens; the picker keeps its closed width meanwhile
function idleHints(long) {
  idleSel.style.width = long ? idleSel.offsetWidth + 'px' : '';
  for (const o of idleSel.options) if (o.dataset.short) o.textContent = long ? o.dataset.long : o.dataset.short;
}
idleSel.addEventListener('pointerdown', () => idleHints(true));
idleSel.addEventListener('keydown', e => { if ([' ', 'Enter', 'ArrowDown', 'ArrowUp', 'F4'].includes(e.key)) idleHints(true); });
idleSel.addEventListener('blur', () => idleHints(false));

/* Warnings that the inputs may not support the findings, then activity the collector missed, which may show as unused:
   always in front, never dismissed, but one line until opened, which is remembered per collection.
   Until the log covers a week, says that rarer use looks like no use: dismissed once per collection. A threshold longer
   than the log calls nothing unused: that one says how to see the window instead, and stays. */
const noticeKey = () => `${M.report.cluster}@${observedWindow(M.report.window).start}`;
let noticeIdle = null; // the threshold the notice's button switches to
function drawNotice() {
  drawLoss();
  const short = shortWindow(), stuck = blocked();
  let text = '';
  noticeIdle = null;
  if (stuck) {
    text = `<b>The audit log covers ${esc(M.observed)}, less than the ${esc(M.preset.label)} threshold,</b> so nothing counts as unused yet.`;
    noticeIdle = { idle: '', label: `Show what went unused in the ${M.observed}` };
  } else if (short && !M.preset) {
    text = `<b>Only ${esc(short)} of audit log so far,</b> so this shows everything it never saw used: weekly jobs may show as unused until it covers a week.`;
    noticeIdle = { idle: DEFAULT_IDLE, label: `Use the ${lengthText(DEFAULT_IDLE_MS).label} threshold` };
  } else if (short) {
    text = `<b>Only ${esc(short)} of audit log so far,</b> so uses rarer than that, such as weekly jobs, show as unused until it covers a week.`;
  }
  $('#noticeText').innerHTML = text;
  $('#noticeAction').hidden = !noticeIdle;
  if (noticeIdle) $('#noticeAction').textContent = noticeIdle.label;
  $('#noticeClose').hidden = stuck;
  $('#notice').hidden = !text || (!stuck && stored(NOTICE_KEY) === noticeKey());
}
/* How long the log covered, when that is too short to act on, else ''. */
const shortWindow = () => M.coveredMs > 0 && M.coveredMs < SHORT_WINDOW_MS ? M.observed : '';
$('#noticeClose').addEventListener('click', () => {
  store(NOTICE_KEY, noticeKey());
  $('#notice').hidden = true;
  if (M) redraw();
});
$('#noticeAction').addEventListener('click', () => { if (noticeIdle) switchIdle(noticeIdle.idle); });

/* Dismissed per cluster, until a new stretch nobody read. */
function drawDating() {
  const line = datingText(M.report);
  $('#dating').hidden = !line || stored(DATING_KEY + M.report.cluster) === line.key;
  if (line) $('#datingText').textContent = line.text;
}
$('#datingClose').addEventListener('click', () => {
  store(DATING_KEY + M.report.cluster, datingText(M.report).key);
  $('#dating').hidden = true;
  redraw();
});

/* One line, the first of them, until opened. */
function drawLoss() {
  // not every line is missing activity: object names not recorded is missing detail. A held view's first warnings say
  // why nothing is proposed, under how long ago RBAC was read
  const held = M.held ? M.held.reasons.length : 0;
  const lines = (M.report.warnings || []).map((line, i) => [i >= held ? 'Warning.' : i ? '' : heldHead(M.held), line])
    .concat(M.dataLoss.map((line, i) => [i ? '' : 'The audit data is incomplete.', line]));
  $('#loss').hidden = !lines.length;
  if (!lines.length) return;
  const open = stored(LOSS_KEY) === noticeKey(), [head, first] = lines[0];
  // the cause, without the list of times or names after it
  const cause = first.split(': ')[0].replace(/[^.]$/, '$&.');
  const more = lines.length > 1 || cause.length < first.length;
  $('#loss').classList.toggle('open', open || !more);
  $('#lossText').innerHTML = open || !more ? lines.map(([b, line]) => `<p>${b ? `<b>${esc(b)}</b> ` : ''}${esc(line)}</p>`).join('')
    : `<p><b>${esc(head)}</b> ${esc(cause)}${lines.length > 1 ? ` <span class="more">${plural(lines.length - 1, 'more note')}</span>` : ''}</p>`;
  $('#lossMore').hidden = !more;
  $('#lossMore').textContent = open ? 'Show less' : 'Details';
  $('#lossMore').setAttribute('aria-expanded', String(open));
}
$('#lossMore').addEventListener('click', () => {
  if (!M) return;
  store(LOSS_KEY, stored(LOSS_KEY) === noticeKey() ? null : noticeKey());
  drawLoss();
  redraw();
});
/* The notices wrap anew when a pin narrows them or one is collapsed, and what sits under them moves with them. Unpinned,
   the map gets more or less room and is drawn again; pinned, only the offset follows, so the panel keeps focus and scroll. */
let noticesH = -1;
new ResizeObserver(() => {
  const h = $('#notices').offsetHeight;
  if (h === noticesH) return;
  noticesH = h;
  document.body.style.setProperty('--notices-h', h + 'px');
  if (M && !document.body.classList.contains('pinned')) redraw();
}).observe($('#notices'));

/* focused is the node whose chain is shown, if any. */
function drawLegend(focused) {
  const w = M.report.window || {}, visible = focused ? [] : M.nodes.filter(shownBySwitch);
  const idle = M.idle ? ` · unused means idle ${M.preset.label}` : blocked() ? ` · shorter than the ${M.preset.label} threshold` : '';
  const updated = raw.generatedAt ? ` · updated ${new Date(raw.generatedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : '';
  $('#legend').innerHTML = focused
    ? `<span><i class="chip used">list <b>26</b></i>used, with request count</span>`
      + (M.unjudged ? '' : `<span><i class="chip unused">get</i>${M.unusedLabel}, removal candidate</span>`)
      + (focused.stats.danger ? `<span><i class="chip unused danger">${markHtml('danger')}get</i>dangerous, look here first</span>` : '')
      + (focused.stats.excepted ? `<span><i class="chip excepted">${markHtml('excepted')}get</i>excepted: unused, kept on purpose</span>` : '')
      + (focused.stats.managed ? `<span title="${esc(MANAGED_TIP)}"><i class="chip managed">get</i>${M.unusedLabel}, managed by Kubernetes: edits are reverted on restart</span>` : '')
      + (focused.stats.fresh ? `<span><i class="chip unobs">get <b>new</b></i>too new to judge, keep</span>` : '')
      + `<span><i class="chip unobs">get</i>${M.unjudged || 'unobservable'}, keep</span>`
    : `<span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(7, M.unjudged ? 0 : 42, 2.6)}</svg><span>${M.unjudged ? `unused permissions are ${M.unjudged}`
      : `share of granted permissions ${M.unusedLabel}<span class="aside">, roles Kubernetes manages aside</span>`}</span></span>`
      + `<span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(4.5, M.unjudged ? 0 : 30, 1.6)}</svg>${M.workloadsRead ? 'identity without a running pod' : 'identity (workloads were not read)'}</span>`
      + (visible.some(n => n.atRisk) ? `<span>${markHtml('danger')}dangerous access</span>` : '')
      + (visible.some(n => n.riskKept) ? `<span>${markHtml('danger-kept')}dangerous, kept by an exception</span>` : '')
      + (visible.some(n => !n.stats.total) ? `<span><svg viewBox="-9 -9 18 18" aria-hidden="true"><circle r="5.5" fill="none" stroke="currentColor" stroke-width="1.3" stroke-dasharray="2 3.2" opacity=".6"/></svg>no RBAC grants</span>` : '')
      + `<span class="sep">${esc(w.cluster || M.report.cluster || '')} · ${esc(logText())}${idle} · ${(w.eventsCounted || 0).toLocaleString('en-US')} requests${updated}</span>`;
}

/* "2h 29m of audit log", and the span it is spread over when that is longer. */
function logText() {
  const w = observedWindow(M.report.window || {}), all = span(w);
  return `${M.observed} of audit log` + (new Date(w.end) - new Date(w.start) > M.coveredMs && all !== M.observed ? ` over ${all}` : '');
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
    { unusedLabel: M.unusedLabel, unjudged: M.unjudged, quiet, prefer: quiet ? chainSide : '', slide: !held, exceptions: M.exceptions, catalogue: M.report.risks.catalogue, offerExcept: !M.readOnly, hold: holdHover,
      tellNew: since => `Too new to judge. ${newText(since, M, timeText)}` });
  const sp = screenOf(L, p);
  chainAt = { id, x: sp.x, y: sp.y };
}
/* focus: a pin moves keyboard focus to the panel's heading, and an unpin back to the node that was pinned. A node the
   switch hides shows the system identities first. hover: the node whose chain an unpin leaves, the one under the pointer. */
function pin(id, focus = false, hover = null) {
  held = false;
  st.hover = id ? null : hover;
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
  else if (was && L.pos.has(was)) { const el = L.pos.get(was).el; rove(el); focusQuietly(el); }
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
/* The pointer on its way from a hovered node to its chain keeps the chain; leaving the chain's reach lets it go. */
function holdHover(inside) {
  if (st.pin || dragging()) return;
  clearTimeout(hoverOut); clearTimeout(hoverIn);
  if (!inside) hoverOut = setTimeout(() => { st.hover = null; applyFocus(); }, 120);
}
/* Focus the page puts back on a map item opens no chain, and losing it while the map is drawn anew closes none. */
let quiet = false;
function quietly(run) {
  quiet = true;
  try { run(); } finally { quiet = false; }
}
const focusQuietly = el => quietly(() => el.focus({ preventScroll: true }));
// on the document, not the map: Chrome makes an SVG element with a focus listener a tab stop of its own
document.addEventListener('focusin', e => {
  if (quiet || !mapEl.contains(e.target)) return;
  const item = e.target.closest('.node, .bubble');
  rove(item);
  // a press focuses what is under the pointer, which is in view
  if (item && item.matches(':focus-visible')) reveal(item);
  const node = e.target.closest('.node');
  if (node && !st.pin) { st.hover = node.dataset.id; applyFocus(); }
});
document.addEventListener('focusout', e => { if (!quiet && mapEl.contains(e.target) && !st.pin && st.hover) { st.hover = null; applyFocus(); } });
svg.addEventListener('click', e => {
  if (!L || swallowClick) return;
  const node = e.target.closest('.node'), bubble = e.target.closest('.bubble'), chip = e.target.closest('#chain .c[data-refs]');
  if (chip) openExcept(chip);
  else if (node) {
    const id = node.dataset.id;
    if (st.pin === id) pin(null, true, id); else pin(id, true);
  } else if (bubble) openNamespace(bubble.dataset.ns);
  else if (!e.target.closest('.pill, .via-icon, .c')) pin(null);
});

/* ---------- camera: drag to pan, wheel or pinch to zoom, buttons and keys for both ---------- */
const SLOP = 4, STEP = 1.4, PAN = 120;
let held = false;          // the user moved the camera since the last pin, so a pinned chain no longer slides the map
let swallowClick = false;  // the click that ends a drag is not a click on what it ends over
let moved = false, settleTimer = 0;
const pointers = new Map();
const dragging = () => svg.classList.contains('dragging');
const zoomRange = () => [L.fit.s * .5, Math.max(3, L.fit.s * 1.5)];

// keeps a third of the map, or of the window when the map is larger, between the header and the footer
const BAR_H = 60;
function clampPan() {
  const w = L.size.w * L.s, h = L.size.h * L.s, top = BAR_H + L.top, bottom = L.H - L.foot;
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
/* The arrow keys and "More below": by so much, as far as the map goes. */
function slideBy(dx, dy) {
  if (!L || !L.fit) return;
  takeCamera();
  panBy(dx, dy);
  moveCamera(true);
}
/* Slides the map just enough to show an item, a node with its name or a bubble, whole. */
function reveal(el) {
  if (!L || !L.fit) return;
  const p = L.pos.get(el.dataset.id), b = !p && L.bubbles && L.bubbles.find(b => b.region.ns === el.dataset.ns);
  if (!p && !b) return;
  const at = (x, y) => screenOf(L, { x, y, r: 0 });
  const [from, to] = p ? [at(p.x - p.r - 30, p.y - p.r - 12), at(p.x + p.r + 30, p.y + p.r + 26)] : [at(b.x, b.y), at(b.x + b.w, b.y + b.h)];
  const into = (a, z, lo, hi) => a < lo ? lo - a : z > hi ? Math.max(hi - z, lo - a) : 0;
  const covered = document.body.classList.contains('pinned') && innerWidth > 900 ? panel.offsetWidth : 0;
  const dx = into(from.x, to.x, 8, L.W - covered - 8);
  const dy = into(from.y, to.y, BAR_H + L.top + ($('#crumb').hidden ? 8 : 40), L.H - L.foot - ($('#more').hidden ? 8 : 48));
  if (dx || dy) slideBy(dx, dy);
}
/* The map goes on under the footer: a button says so and slides to it. */
const below = () => L.ty + L.shift.y + L.size.h * L.s - (L.H - L.foot);
function drawMore() {
  $('#more').hidden = !L || !L.fit || below() <= 16;
}
$('#more').addEventListener('click', () => slideBy(0, -Math.min(below() + 18, (L.H - L.foot - BAR_H - L.top) * .7)));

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
  drawMore();
  clearTimeout(settleTimer);
  settleTimer = setTimeout(settle, animate ? 480 : 160);
}
function keepCamera() {
  st.cam = held ? { k: L.s / L.fit.s, cx: (L.W / 2 - L.tx) / L.s, cy: (L.H / 2 - L.ty) / L.s } : null;
}
function settle() {
  clearTimeout(settleTimer);
  settleTimer = 0;
  svg.classList.remove('moving');
  if (!L || !L.fit) return;
  keepCamera();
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
  // workloads that run as one ServiceAccount hold it once
  const self = M.byId.get(st.pin || st.hover), others = new Set(ids.map(id => M.byId.get(id).skey));
  if (self) others.delete(self.skey);
  role.nextElementSibling.textContent = others.size ? `also granted to ${others.size} other${others.size === 1 ? '' : 's'}` : 'granted only here';
});
chainEl.addEventListener('pointerout', e => {
  const role = e.target.closest('.pill.role');
  if (!role) return;
  clearMarks('shared');
  role.nextElementSibling.textContent = role.nextElementSibling.dataset.via;
});

panel.addEventListener('click', e => {
  if (e.target.closest('.close')) return pin(null, true);
  const twin = e.target.closest('button[data-id]');
  if (twin) return pin(twin.dataset.id, true);
  const more = e.target.closest('[data-grid-more]');
  if (more) return showGrid(more, more.getAttribute('aria-expanded') !== 'true');
  const except = e.target.closest('button[data-except]'), remove = e.target.closest('button[data-remove]');
  if (except) return openExcept(except);
  const plan = e.target.closest('button[data-plan]');
  if (plan) return openPlan(plan);
  if (remove) return removeException(remove);
  const button = e.target.closest('button.copy');
  if (button && M && M.byId.has(st.pin)) handleCopy(button, M.byId.get(st.pin));
});

/* more is the button under a rule grid that shows the rows past the first few, or hides them again. */
function showGrid(more, open) {
  more.closest('.rule').querySelector('tbody.more').hidden = !open;
  more.setAttribute('aria-expanded', String(open));
  more.textContent = open ? 'Show fewer' : showAll(more.dataset.gridMore);
}

/* What drawing root anew would lose: its scroll, the grids shown in full, the open details and the focus. Returns what
   puts them back, each where the same thing is drawn again. */
function keepState(root) {
  const FOCUSABLE = 'button, summary, input, [tabindex]';
  const sig = el => el.tagName + JSON.stringify(el.dataset) + el.textContent.trim().slice(0, 80);
  const active = document.activeElement, items = [...root.querySelectorAll(FOCUSABLE)];
  const at = root.contains(active) ? items.indexOf(active) : -1, was = at >= 0 ? sig(active) : '';
  const grids = [...root.querySelectorAll('[data-grid-more]')].map(b => b.getAttribute('aria-expanded') === 'true' && b.dataset.gridMore);
  const open = [...root.querySelectorAll('details')].map(d => d.open && d.querySelector('summary').textContent);
  const scroll = root.scrollTop;
  return () => {
    [...root.querySelectorAll('[data-grid-more]')].forEach((b, i) => { if (grids[i] && grids[i] === b.dataset.gridMore) showGrid(b, true); });
    [...root.querySelectorAll('details')].forEach((d, i) => { if (open[i] && open[i] === d.querySelector('summary').textContent) d.open = true; });
    root.scrollTop = scroll;
    if (at < 0 || !document.body.contains(root)) return;
    // the same control, the one nearest where it was when there are several alike
    const same = [...root.querySelectorAll(FOCUSABLE)].map((el, i) => ({ el, d: Math.abs(i - at) })).filter(x => sig(x.el) === was);
    if (same.length) same.sort((a, b) => a.d - b.d)[0].el.focus({ preventScroll: true });
  };
}

/* ---------- exceptions: added from the pinned panel and chain, removed there and from the list in the header ---------- */
const dlg = $('#except'), toasts = $('#toasts');
let draft = null; // the open except dialog: { target, node, opener, origin }

/* The selector that finds opener again after the panel and the chain are drawn anew. */
function selectorOf(el) {
  const keys = ['except', 'b', 'r', 'p', 'refs'].filter(k => el.dataset[k] != null);
  return (el.closest('#chain') ? '#chain ' : '#panel ') + el.tagName.toLowerCase() + keys.map(k => `[data-${k}="${CSS.escape(el.dataset[k])}"]`).join('');
}
const GAP = 8, EDGE = 12, NARROW = 640;
/* A dialog next to what opened it: under it, over it, or beside it, whichever has room first; centred in a narrow or short
   window. */
function place(dialog, opener) {
  const a = opener.isConnected ? opener.getBoundingClientRect() : null;
  const w = dialog.offsetWidth, h = dialog.offsetHeight, W = innerWidth, H = innerHeight;
  const anchored = !!a && W >= NARROW && h + 2 * EDGE <= H;
  dialog.classList.toggle('anchored', anchored);
  dialog.classList.remove('above');
  if (!anchored) { dialog.style.left = dialog.style.top = ''; return; }
  const below = a.bottom + GAP + h <= H - EDGE, above = a.top - GAP - h >= EDGE;
  let left = clamp(a.left + a.width / 2 - w / 2, EDGE, W - w - EDGE), top;
  if (below || above) top = below ? a.bottom + GAP : a.top - GAP - h;
  else {
    left = a.left - GAP - w >= EDGE ? a.left - GAP - w : clamp(a.right + GAP, EDGE, W - w - EDGE);
    top = clamp(a.top + a.height / 2 - h / 2, EDGE, H - h - EDGE);
  }
  dialog.classList.toggle('above', !below && above);
  dialog.style.left = left + 'px';
  dialog.style.top = top + 'px';
}
/* A press that starts and ends on a dialog's backdrop closes it; a drag out of it does not. */
function closeOnBackdrop(dialog, close) {
  let outside = false;
  dialog.addEventListener('pointerdown', e => { outside = e.target === dialog; });
  dialog.addEventListener('pointerup', e => { if (outside && e.target === dialog) close(); outside = false; });
}
/* Focus stays in a dialog: past its last control Tab goes back to the first. */
function trapTab(dialog, e) {
  const items = [...dialog.querySelectorAll('button:not(:disabled), input:not(:disabled), a[href], [tabindex="0"]')].filter(el => el.type !== 'radio' || el.checked);
  const first = items[0], last = items.at(-1);
  if (e.shiftKey ? document.activeElement === first : document.activeElement === last) { e.preventDefault(); (e.shiftKey ? last : first).focus(); }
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
  place(dlg, opener);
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
  dlg.querySelector('.target').innerHTML = targetHtml(t, M.cluster);
  dlg.querySelector('.effect').textContent = t.effect;
  dlg.querySelector('.until').textContent = t.until;
  form.querySelector('.primary').textContent = t.action;
  form.querySelector('.error').hidden = true;
}
dlg.addEventListener('change', () => { if (draft) syncExcept(); });
dlg.addEventListener('click', e => { if (e.target.closest('[data-cancel]') && !exceptBusy()) closeExcept(true); });
closeOnBackdrop(dlg, () => { if (!exceptBusy()) closeExcept(true); });
dlg.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    // the dialog's own: the page's Escape would unpin the panel
    e.preventDefault();
    e.stopPropagation();
    if (!exceptBusy()) closeExcept(true);
  } else if (e.key === 'Tab') trapTab(dlg, e);
});
dlg.addEventListener('cancel', e => { e.preventDefault(); if (!exceptBusy()) closeExcept(true); });
dlg.addEventListener('close', () => { if (draft) closeExcept(true); });
addEventListener('resize', () => {
  if (draft) place(dlg, draft.opener);
  if (planDlg.open) place(planDlg, planning.opener);
});

/* ---------- generate roles: the least-privilege plan for the pinned identity, at the threshold the panel shows ---------- */
const planDlg = $('#plan');
let planning = null; // the plan being fetched or shown: { opener, yaml, url }

async function openPlan(opener) {
  const node = M && M.byId.get(st.pin), subject = node && planSubject(node), { cluster } = st;
  if (!subject || planning) return;
  const label = opener.textContent;
  planning = { opener, yaml: '', url: '' };
  opener.setAttribute('aria-busy', 'true');
  opener.textContent = 'Generating…';
  let plan;
  try {
    plan = await loadPlan(subject, M.preset ? M.preset.name : '', cluster);
    plan.url = URL.createObjectURL(new Blob([plan.yaml], { type: 'text/yaml' }));
    Object.assign(planning, { yaml: plan.yaml, url: plan.url });
  } catch (err) {
    plan = { error: whyFailed(err), status: err.status };
  }
  opener.removeAttribute('aria-busy');
  opener.textContent = label;
  // the panel may show another identity by now
  const now = M && M.byId.get(st.pin);
  if (!now || now.skey !== node.skey || cluster !== st.cluster) {
    if (planning.url) URL.revokeObjectURL(planning.url);
    planning = null;
    return;
  }
  planDlg.innerHTML = planHtml(now, M, plan);
  opener.setAttribute('aria-expanded', 'true');
  planDlg.showModal();
  place(planDlg, opener);
  // a tall plan opens at its top, where the warnings are
  (planDlg.querySelector('a[download]') || planDlg.querySelector('footer [data-cancel]')).focus({ preventScroll: true });
}
function closePlan() {
  if (planDlg.open) planDlg.close();
  if (!planning) return;
  const { opener, url } = planning;
  planning = null;
  if (url) URL.revokeObjectURL(url);
  opener.removeAttribute('aria-expanded');
  const back = opener.isConnected ? opener : panel.querySelector('button[data-plan]');
  if (back) back.focus({ preventScroll: true });
}
planDlg.addEventListener('click', e => {
  if (e.target.closest('[data-cancel]')) return closePlan();
  const copy = e.target.closest('button[data-copy]');
  if (copy && planning) copyWith(copy, planning.yaml);
});
closeOnBackdrop(planDlg, closePlan);
planDlg.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    // the dialog's own: the page's Escape would unpin the panel
    e.preventDefault();
    e.stopPropagation();
    closePlan();
  } else if (e.key === 'Tab') trapTab(planDlg, e);
});
planDlg.addEventListener('cancel', e => { e.preventDefault(); closePlan(); });
planDlg.addEventListener('close', () => { if (planning) closePlan(); });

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
  const { target, node, origin } = draft, { cluster } = st, error = form.querySelector('.error'), primary = form.querySelector('.primary');
  const all = target.kind === 'subject' || (!!form.elements.scope && form.elements.scope.value === 'subject');
  const duration = form.elements.duration.value, reason = form.elements.reason.value.trim();
  // a verb of the chain may stand for several permissions: one exception each
  const bodies = (all ? [{ subject: target.bodies[0].subject, scope: { kind: 'subject' } }] : target.bodies).map(body => ({ ...body, duration, reason }));
  const label = primary.textContent;
  let created;
  busy(form, true);
  form.setAttribute('aria-busy', 'true');
  primary.textContent = 'Saving…';
  try {
    created = await saveExceptions(bodies, cluster);
  } catch (err) {
    // the server's own reason says how many of a list it saved, if any
    error.textContent = err.message || String(err);
    error.hidden = false;
    busy(form, false);
    form.removeAttribute('aria-busy');
    primary.textContent = label;
    return;
  }
  closeExcept(false);
  const ids = created.map(x => x.id);
  showToast(`Excepted ${all ? `all of ${node.name}` : target.short} ${untilText(created[0])}`,
    { run: () => removeExceptions(ids, cluster), done: 'Exception removed', origin });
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

/* Several exceptions in one request: the server checks all of them before it keeps any. */
const saveExceptions = (bodies, cluster) => changeException('POST', { body: bodies.length === 1 ? bodies[0] : bodies, cluster }).then(r => [].concat(r));
/* Removes exception e; the toast's Undo puts it back as it was: its scope, reason and end date. */
async function removeOne(e, origin) {
  const { cluster } = st;
  await changeException('DELETE', { id: e.id, cluster });
  const body = { subject: e.subject, scope: e.scope, reason: e.reason || '' };
  if (e.scope.kind !== 'subject') Object.assign(body, { binding: e.binding, role: e.role });
  if (e.until) body.until = e.until; else body.duration = 'never';
  showToast(`Removed the exception for ${scopeText(e.scope)} of ${e.subject.name}`,
    { run: () => changeException('POST', { body, cluster }), done: 'Exception restored', origin });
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
$('#up').addEventListener('click', () => { if (L && L.single) openNamespace(null); else openCluster(''); });
$('#sys').addEventListener('change', e => { if (M) { setHideSystem(e.target.checked); redraw(); } else st.hideSystem = e.target.checked; });
idleSel.addEventListener('change', () => {
  idleHints(false);
  switchIdle(idleSel.value === 'all' ? '' : idleSel.value);
});
/* idle is a preset's name, or '' for the whole window: the user's pick, kept in the link. */
async function switchIdle(idle) {
  // a pick still loading was never drawn
  const auto = st.idleAuto, was = raw ? rawIdle : st.idle;
  st.idle = idle;
  st.idleAuto = false;
  idleSel.value = idle || 'all';
  writeHash();
  $('#idleBox').classList.add('busy');
  const asked = idleSel.selectedOptions[0].dataset.short || 'never in the log';
  try {
    await load();
  } catch (err) {
    st.idle = was;
    st.idleAuto = auto;
    idleSel.value = was || 'all';
    writeHash();
    markStale(err, `Could not switch to unused means ${asked}.`);
  } finally {
    $('#idleBox').classList.remove('busy');
  }
}
/* In a narrow header the threshold, the switch and the theme wait behind a menu button. */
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
    : `<li class="none">Nothing named “${esc(term)}”. Try a workload, namespace, identity, role or resource.</li>`);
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
search.addEventListener('focus', () => { applySearch(); if (M) indexNodes(M.nodes); });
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
/* A list that opens under its button, one at a time, kept inside the window; the arrow keys move between its buttons.
   fill draws its content: when it opens, and when the data changes while it is open; a closed one waits to be opened.
   It ends where its button ends, or with left starts where that starts. */
function popover(btn, box, fill, left = false) {
  const p = {
    btn, box,
    show(open, focus = false) {
      if (open) for (const other of popovers) if (other !== p) other.show(false);
      if (open && box.hidden) fill(true);
      box.hidden = !open;
      btn.setAttribute('aria-expanded', String(open));
      if (open) {
        const at = btn.parentElement.getBoundingClientRect().left, b = btn.getBoundingClientRect();
        box.style.left = clamp(left ? b.left : b.right - box.offsetWidth, 16, innerWidth - box.offsetWidth - 16) - at + 'px';
      }
      if (open && focus) { const first = box.querySelector('[role="tab"][aria-selected="true"]') || box.querySelector('button:not(:disabled)'); if (first) first.focus(); }
    },
    update() {
      if (box.hidden) return;
      const back = keepState(box);
      fill(false);
      back();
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

/* A long list draws this many rows, and as many more each time the button under them is pressed; opened again, it has as
   many as it had. The counts and the filter go over every row, drawn or not. */
const PAGE = 200;
function countShown(button, shown, all) {
  if (shown >= all) button.parentElement.remove();
  else button.textContent = `${shown} of ${all} shown. Show ${Math.min(PAGE, all - shown)} more`;
}

/* The dangerous permissions: what to remove, what to narrow, and what nobody can tell from the audit log, by identity, each
   with the safe thing to do or why there is none; then those an exception keeps, with who excepted them and until when, so
   an exception never hides a danger. A pick flies to the identity and pins it. What is left out is always counted, so an
   empty list does not read as nothing dangerous. */
const riskBtn = $('#riskBtn'), riskList = $('#riskList'), riskQ = $('#riskQ'), risks = popover(riskBtn, riskList, fillDangers);
let dangers = null;            // the lists as the switch leaves them
let riskTab = '', riskTerm = ''; // the section shown, and the filter
let riskRows = [], riskShown = PAGE; // the section's rows in the order they are drawn, and how many of them are
const RISK_PARTS = [['remove', 'Remove'], ['narrow', 'Narrow'], ['review', 'Review'], ['kept', 'Excepted']];
function drawDangers() {
  const d = dangers = dangerLists(M, st.hideSystem);
  riskRows = []; // a closed list would keep the last view alive
  const who = new Set([...d.remove, ...d.narrow, ...d.review].map(r => r.node.id)).size, kept = d.kept.length;
  // an excepted grant is still dangerous: counted, apart from those to act on
  $('#riskN').innerHTML = d.n + (kept ? `<span class="kept"> + ${kept}<span class="count-label"> excepted</span></span>` : '');
  riskBtn.setAttribute('aria-label', `Dangerous: ${plural(d.n, 'grant')} on ${plural(who, 'identity', 'identities')} to remove, narrow or review${kept ? `, and ${kept} kept by exceptions` : ''}`);
  riskBtn.title = `Dangerous permissions to remove, narrow or review${kept ? `, and ${kept} kept by exceptions` : ''}`;
  $('#riskSum').textContent = [d.n && `${plural(d.n, 'grant')} on ${plural(who, 'identity', 'identities')}`, kept && `${kept} excepted`].filter(Boolean).join(', ');
  risks.update();
}
/* What a row is found by: the identity, its namespace, the permissions, the danger and its level, the binding and role.
   Kept on the row from the first filter on. */
const riskWords = r => r.words ||= [r.node.name, r.node.ns, r.subject.name, r.level, permissionsText(r.permissions, Infinity), dangerText(r.ids[0], M.report.risks.catalogue, r.names),
  r.binding.name, r.role.name].join('\n').toLowerCase();
/* opening: the list just opened, so it shows the first section with rows. */
function fillDangers(opening) {
  const d = dangers, term = riskTerm.trim().toLowerCase();
  const rows = Object.fromEntries(RISK_PARTS.map(([key]) => [key, term ? d[key].filter(r => riskWords(r).includes(term)) : d[key]]));
  if (opening || !RISK_PARTS.some(([key]) => key === riskTab)) {
    const [tab] = RISK_PARTS.find(([key]) => rows[key].length) || RISK_PARTS[0];
    if (tab !== riskTab) riskShown = PAGE;
    riskTab = tab;
  }
  $('#riskTabs').innerHTML = RISK_PARTS.map(([key, title]) => `<button type="button" role="tab" id="risk-${key}" data-tab="${key}" aria-controls="riskParts"`
    + ` aria-selected="${key === riskTab}" tabindex="${key === riskTab ? 0 : -1}">${title} <b class="n">${rows[key].length}</b></button>`).join('');
  $('#riskParts').setAttribute('aria-labelledby', 'risk-' + riskTab);
  // by identity, those with a Critical grant first
  const worst = g => g.some(r => r.level === 'Critical') ? 0 : 1;
  riskRows = byIdentity(rows[riskTab]).sort((a, b) => worst(a) - worst(b)).flat();
  $('#riskParts').innerHTML = dangerPart(riskTab, term);
  drawRisks(0, riskShown);
}
/* Draws the section's rows between two indexes, under those drawn before. */
function drawRisks(from, to) {
  const key = riskTab, { catalogue } = M.report.risks, stuck = blocked(), section = $('#riskParts section');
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
  // a threshold longer than the log puts every unused danger here for the same reason: said once, above the rows
  const why = r => {
    const rest = stuck ? r.why.split('; ').filter(x => !/idle threshold/.test(x)).join('; ') : r.why;
    return sentence(rest ? reasonsText(rest) : `unused in the ${M.observed} the log covers`);
  };
  const action = { remove: r => actionOf(r, false), narrow: r => actionOf(r, true), review: r => ({ text: why(r), note: '' }), kept: r => ({ text: keptText(r, M.exceptions), note: '' }) }[key];
  const before = riskRows[from - 1];
  for (const g of byIdentity(riskRows.slice(from, to))) {
    const items = g.map(r => row(r, action(r))).join('');
    if (before && before.node === g[0].node) section.lastElementChild.insertAdjacentHTML('beforeend', items);
    else section.insertAdjacentHTML('beforeend', `${identity(g)}<ol aria-label="${esc(g[0].node.name)}">${items}</ol>`);
  }
  riskShown = to;
  countShown($('#riskParts [data-more]'), to, riskRows.length);
}
/* One section of the list, for drawRisks to fill. */
function dangerPart(key, term) {
  const d = dangers, { managed } = M.report.risks, short = shortWindow(), stuck = blocked();
  const intro = {
    remove: short ? '' : M.unusedLabel, narrow: 'wildcards whose dangerous part is unused',
    review: M.held ? `${M.unjudged}, or the audit log cannot tell` : 'the audit log cannot tell, or everyone holds it', kept: 'still dangerous, kept by an exception',
  }[key];
  const left = managed ? `${managed} managed by Kubernetes` : '';
  const empty = term ? `Nothing here matches “${esc(term)}”.` : key === 'kept' ? 'No exception keeps a dangerous permission.'
    : M.held && key !== 'review' ? `What is unused is ${esc(M.unjudged)}.` : `None to ${key}.`;
  return (stuck ? `<p class="short">The audit log covers ${esc(M.observed)}, less than the ${esc(M.preset.label)} threshold, so nothing dangerous counts as unused yet.</p>`
    : short ? `<p class="short">Only ${esc(short)} of audit log so far. Collect 7 days before you remove anything.</p>` : '')
    + `<section>${intro ? `<h3><span>${esc(sentence(intro))}</span></h3>` : ''}`
    + (riskRows.length ? '' : `<p>${empty}</p>`)
    + '</section><div class="unhide"><button type="button" data-more></button></div>'
    + `<div class="foot-row"><span>${left ? `Not listed: ${left}. ` : ''}Deletes and custom resources are not checked.</span>`
    + (d.hidden ? `<button type="button" data-unhide>Show ${d.hidden} in system identities</button>` : '') + '</div>';
}
const FILTER_MS = 150; // a key typed within this of the last one waits for the next
let riskTimer = 0;
riskQ.addEventListener('input', () => {
  riskTerm = riskQ.value;
  riskShown = PAGE;
  clearTimeout(riskTimer);
  riskTimer = setTimeout(() => { if (!riskList.hidden) fillDangers(false); }, FILTER_MS);
});
$('#riskTabs').addEventListener('click', e => {
  const tab = e.target.closest('[data-tab]');
  if (!tab) return;
  riskTab = tab.dataset.tab;
  riskShown = PAGE;
  fillDangers(false);
  riskList.scrollTop = 0;
  riskList.querySelector(`[data-tab="${riskTab}"]`).focus();
});
// the arrow keys move between the tabs, as in any tab list
$('#riskTabs').addEventListener('keydown', e => {
  const tabs = [...riskList.querySelectorAll('[data-tab]')], at = tabs.indexOf(document.activeElement);
  const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
  if (at < 0 || !step) return;
  e.preventDefault();
  tabs[(at + step + tabs.length) % tabs.length].click();
});
riskList.addEventListener('click', e => {
  if (e.target.closest('[data-tab]')) return;
  const item = e.target.closest('button[data-id]');
  if (item) { risks.show(false); pin(item.dataset.id, true); }
  else if (e.target.closest('[data-more]')) {
    const from = riskShown;
    drawRisks(from, from + PAGE);
    riskList.querySelectorAll('#riskParts button[data-id]')[from].focus({ preventScroll: true });
  } else if (e.target.closest('[data-unhide]')) {
    showSystem();
    riskList.scrollTop = 0;
    const first = riskList.querySelector('#riskParts button');
    if (first) first.focus();
  }
});

/* The removal candidates, most to remove first, as the switch leaves them; a last row counts those it hides and shows
   them. A pick flies to it and pins it. */
const candsBtn = $('#candsBtn'), candList = $('#candList'), cands = popover(candsBtn, candList, fillCandidates);
let candidates = { ranked: [], hidden: 0 }, candsShown = PAGE;
function drawCandidates() {
  const all = rankCandidates(M.nodes), ranked = all.filter(shownBySwitch), hidden = all.length - ranked.length;
  candidates = { ranked, hidden };
  const label = plural(ranked.length, 'removal candidate'), more = hidden ? `${hidden} in system identities, which the switch hides` : '';
  // a held view and a threshold longer than the log call nothing unused: no count, rather than a 0 that reads as nothing
  // to remove
  $('#candsN').textContent = M.held ? 'Held' : blocked() ? '–' : ranked.length;
  $('.cands-label').textContent = M.held ? 'nothing proposed' : !ranked.length && hidden ? `removal candidates, ${hidden} hidden` : 'removal candidates';
  candsBtn.disabled = !all.length;
  candsBtn.setAttribute('aria-label', M.held ? `Removal candidates: held, ${M.unjudged}` : blocked() ? 'Removal candidates: none yet' : label + (more ? `, and ${more}` : ''));
  candsBtn.title = M.held ? `No removal candidates are proposed: what is unused is ${M.unjudged}` : blocked() ? `Nothing counts as unused yet: the log covers ${M.observed}, less than the ${M.preset.label} threshold`
    : ranked.length ? `${label}: identities with permissions ${M.unusedLabel}` + (more ? `; ${more}` : '')
    : more ? `None outside system identities; ${more}` : `No removal candidates${M.within}`;
  cands.update();
  if (!all.length) cands.show(false);
}
function fillCandidates() {
  const { hidden } = candidates;
  candList.querySelector('ol').innerHTML = '<li class="unhide"><button type="button" data-more></button></li>'
    + (hidden ? `<li class="unhide"><button type="button" data-unhide>${hidden} more in system identities</button></li>` : '');
  drawRanked(0, candsShown);
}
/* Draws the candidates between two indexes, under those drawn before. */
function drawRanked(from, to) {
  const { ranked } = candidates, more = candList.querySelector('[data-more]');
  more.parentElement.insertAdjacentHTML('beforebegin', ranked.slice(from, to).map(n => `<li><button type="button" data-id="${esc(n.id)}">${iconHtml(n.kind)}<span><b>${esc(n.name)}</b>`
    + `<small>${esc((n.ns === CLUSTER ? n.kind : n.ns) + ' · ' + candidateText(n, M.unusedLabel))}</small></span></button></li>`).join(''));
  candsShown = to;
  countShown(more, to, ranked.length);
}
candList.addEventListener('click', e => {
  const item = e.target.closest('button[data-id]');
  if (item) { cands.show(false); pin(item.dataset.id, true); }
  else if (e.target.closest('[data-more]')) {
    const from = candsShown;
    drawRanked(from, from + PAGE);
    candList.querySelectorAll('button[data-id]')[from].focus({ preventScroll: true });
  } else if (e.target.closest('[data-unhide]')) {
    showSystem();
    const first = candList.querySelector('button');
    if (first) first.focus();
  }
});

/* Every exception in force, newest first: whose, what it covers, why, who set it, when, and until when. A pick flies to
   the identity and pins it; Remove takes the exception away. */
const excBtn = $('#excBtn'), excList = $('#excList'), excs = popover(excBtn, excList, fillExceptions);
const nodeOfSubject = s => { const k = subjectKey(s); return M.nodes.find(n => n.skey === k) || null; };
function drawExceptions() {
  $('#excN').textContent = M.exceptions.size;
  excBtn.setAttribute('aria-label', `Exceptions: ${M.exceptions.size}`);
  excs.update();
}
function fillExceptions() {
  const list = [...M.exceptions.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  excList.querySelector('ol').innerHTML = list.length ? list.map(e => {
    const n = nodeOfSubject(e.subject), s = e.subject, identity = `${s.kind} ${s.namespace ? s.namespace + '/' : ''}${s.name}`;
    const what = e.scope.kind === 'subject' ? 'All findings, in every binding'
      : (e.scope.kind === 'binding' ? 'Everything unused in' : e.scope.kind === 'rule' ? `Rule ${e.scope.ruleIndex} of` : `${scopeText(e.scope)} in`)
        + ` ${e.role.kind} ${e.role.name}`;
    const when = [e.reason && `“${e.reason}”`, `by ${e.createdBy || 'unknown'}`, `created ${dateText(e.createdAt)}`, e.until ? `expires ${dateText(e.until)}` : 'never expires'];
    return `<li><button type="button" class="go"${n ? ` data-id="${esc(n.id)}"` : ' disabled'} title="${esc(grantText(e))}">${iconHtml(n ? n.kind : s.kind)}<span>`
      + `<b>${esc(n ? n.name : s.name)} <i>${esc(identity)}</i></b><small>${esc(what)}</small><small class="when">${esc(when.filter(Boolean).join(' · '))}</small></span></button>`
      + (M.readOnly ? '' : `<button class="mini" type="button" data-drop="${esc(e.id)}" aria-label="${esc(`Remove the exception for ${s.name}: ${what}`)}">Remove</button>`)
      + `<p class="error" role="alert" hidden></p></li>`;
  }).join('') : `<li class="none">No exceptions in force. ${M.readOnly ? 'This server is read-only: it shows exceptions but takes no new ones.'
    : 'Except an unused permission from the panel of a pinned identity.'}</li>`;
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
  // the dialogs answer their own keys
  if (dlg.open || planDlg.open) return;
  // keys typed into a field are text, not shortcuts
  const typing = !!active && active.matches('input:not([type="checkbox"]), select, textarea');
  const open = popovers.find(p => !p.box.hidden);
  if (e.key === 'Escape' && open) { open.show(false); open.btn.focus(); return; }
  if (e.key === 'Escape' && menuOpen()) { showMenu(false); menuBtn.focus(); return; }
  if (overview()) { fleet.key(e, typing); return; }
  if (e.key === '/' && !typing) { e.preventDefault(); search.focus(); }
  else if (e.key === 'Escape' && L && st.pin) pin(null, true);
  else if (e.key === 'Escape' && L && L.single) openNamespace(null);
  else if (ARROWS[e.key] && active && active.matches('#map .node, #map .bubble')) {
    e.preventDefault();
    const next = nextItem(active, e.key);
    if (next) next.focus({ preventScroll: true });
  }
  // with no item focused they move the map, unless what has the focus answers them itself
  else if (ARROWS[e.key] && !typing && !open && !e.metaKey && !e.ctrlKey && !e.altKey && (!active || active === document.body || active.closest('.bar, #crumb, #more, #foot'))) {
    e.preventDefault();
    slideBy(-ARROWS[e.key][0] * PAN, -ARROWS[e.key][1] * PAN);
  }
  else if ((e.key === 'Enter' || e.key === ' ') && active && (active.closest('#map') || active.matches('#chain [data-refs]'))) {
    e.preventDefault();
    active.dispatchEvent(new MouseEvent('click', { bubbles: true }));
  }
  else if (!typing && !e.metaKey && !e.ctrlKey && !e.altKey && ['+', '=', '-', '_', '0'].includes(e.key)) {
    e.preventDefault();
    if (e.key === '0') fitCamera(); else zoomBy(e.key === '+' || e.key === '=' ? STEP : 1 / STEP);
  }
});
let resizing = 0;
addEventListener('resize', () => { cancelAnimationFrame(resizing); resizing = requestAnimationFrame(() => { if (M) redraw(); }); });
addEventListener('hashchange', () => {
  const { cluster } = st;
  // the link names the camera now, not a move that was still on its way
  clearTimeout(settleTimer);
  settleTimer = 0;
  readHash();
  if (st.cluster !== cluster) showCluster(cluster);
  else if (raw && st.idle !== rawIdle) load().catch(() => {});
  else if (raw) render();
});

/* ---------- loading ---------- */
/* The view on screen could not be brought up to date: a strip says so, with when it is from, until a load succeeds. */
// fetch rejects with a TypeError when no answer came at all
const whyFailed = err => err instanceof TypeError ? 'The server did not answer.' : String(err.message || err).replace(/[^.!?]$/, '$&.');
function markStale(err, what = 'Not up to date.') {
  const at = raw && raw.generatedAt ? new Date(raw.generatedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
  const why = whyFailed(err);
  $('#staleText').innerHTML = `<b>${esc(what)}</b> ${esc(why)} ${at ? `This view is from ${esc(at)}; ` : ''}the page keeps trying.`;
  const shown = !$('#stale').hidden;
  $('#stale').hidden = false;
  if (!shown && M && L) redraw();
}
$('#staleRetry').addEventListener('click', () => { clearTimeout(pollTimer); refresh(); });

/* The overview of every cluster, the page that names none: the server's last list, null before the first. */
let fleet = null, fleetList = null;
const overview = () => document.body.classList.contains('fleet');
function showOverview(from) {
  loaded();
  nameCluster('All clusters');
  document.body.classList.add('fleet');
  fleet.show(fleetList.clusters, from);
}

/* Another cluster, or the overview, from its first request on: nothing of the last one, from, stays on the page. */
function showCluster(from) {
  closeExcept(false);
  // one still being generated is dropped when it comes
  if (planDlg.open) closePlan();
  hideToast();
  for (const p of popovers) p.show(false);
  raw = M = null;
  autoIdle = DEFAULT_IDLE;
  held = false;
  unknown = 0;
  if (st.idleAuto) st.idle = autoIdle;
  showStatus('waiting', 'Loading the cluster view…', 'Reading the audit data and the cluster\'s RBAC.');
  nameCluster(st.cluster);
  if (!st.cluster && fleetList) showOverview(from);
  refresh();
}
function openCluster(name) {
  const from = st.cluster;
  if (name === from) return;
  Object.assign(st, { cluster: name, hover: null, pin: null, ns: null, query: '', cam: null });
  // a card counts the default view, and opens it
  if (!name) Object.assign(st, { hideSystem: true, idleAuto: true });
  writeHash();
  showCluster(from);
}

let loads = 0;
const icons = loadIcons().catch(() => { /* without the sprite the map still works, its rings just stay empty */ });
/* force redraws even an unchanged view, after a change made here. */
async function load(force = false) {
  const seq = ++loads;
  if (ALL && !st.cluster) {
    const [{ mountFleet }, list] = await Promise.all([import('./fleet.js'), loadClusters()]).catch(err => { if (seq === loads) throw err; return [{}]; });
    if (seq !== loads) return;
    $('#signout').hidden = list.auth !== 'oidc';
    $('#stale').hidden = true;
    if (!list.clusters.length) { showStatus('waiting', 'Waiting for the collector', 'No collector has stored a cluster in this database yet; this page checks again every few seconds.'); return; }
    if (!fleet) fleet = mountFleet();
    fleetList = list;
    showOverview();
    return;
  }
  if (ALL && !raw) nameCluster(st.cluster);
  const { cluster } = st;
  let { idle } = st, next;
  // no threshold in the link and nothing drawn yet: the server picks it, the whole window for a log shorter than a week
  const auto = !M && (st.idleAuto || idle === 'auto');
  try {
    next = await loadView(auto ? 'auto' : idle, !force && raw && idle === rawIdle ? rawTag : '', cluster);
  } catch (err) {
    // a later load replaced this one, so its failure is not the page's
    if (seq === loads && cluster === st.cluster) throw err;
  }
  // a later load, for another threshold or cluster, has the newer answer
  if (seq !== loads) return;
  $('#signout').hidden = next.auth !== 'oidc';
  readOnly = next.readOnly;
  // up to date again: a new view is drawn anew, an unchanged one only makes room
  const stale = !$('#stale').hidden;
  $('#stale').hidden = true;
  ageTimes(panel);
  // a held view ages while its bytes stay the same
  if (!next.view) { if (stale && M && L) redraw(); else if (M && M.held) drawLoss(); return; }
  if (!isEmpty(next.view) && !next.view.unusable) autoIdle = next.view.defaultIdle;
  if (auto) {
    idle = autoIdle;
    // unless the link named one meanwhile
    if (st.idleAuto || st.idle === 'auto') Object.assign(st, { idle, idleAuto: true });
  }
  await icons;
  if (seq !== loads) return;
  rawTag = next.etag;
  raw = next.view;
  rawIdle = idle;
  // a pinned panel keeps what was open in it, where it was scrolled to and the focus; an open list does the same itself
  const pinned = st.pin, inPanel = keepState(panel);
  const inMap = mapEl.contains(document.activeElement) ? roveKey : '';
  render();
  if (pinned && st.pin === pinned) inPanel();
  if (inMap && document.activeElement === document.body) {
    const el = [...mapEl.querySelectorAll('.node, .bubble')].find(x => roveKeyOf(x) === inMap);
    if (el) focusQuietly(el);
  }
}
let unknown = 0; // answers in a row that the database has no such cluster
async function refresh() {
  try {
    // an open dialog is not swept away by a newer view
    if (!(raw || overview()) || (!document.hidden && !dlg.open && !planDlg.open)) await load();
    unknown = 0;
  } catch (err) {
    unknown = err.status === 404 ? unknown + 1 : 0;
    // a threshold from an old link that the server does not offer: the default, then the whole window
    if (err.status === 400 && st.idle && !raw) {
      st.idle = st.idle === DEFAULT_IDLE ? '' : DEFAULT_IDLE;
      st.idleAuto = true;
      writeHash();
      return refresh();
    }
    if (err.signIn) {
      M = null;
      showStatus('failed', 'Signed out', 'Your session has ended. Sign in again to see the cluster.', { label: 'Sign in', run: () => location.reload() });
      return;
    }
    if (overview()) fleetList.counting = false;
    if (!raw && !overview()) showStatus('failed', 'Could not load the cluster view', `${sentence(whyFailed(err))} The page ${unknown ? 'keeps trying, at most once a minute' : 'tries again every few seconds'}.`, { label: 'Try again', run: () => { clearTimeout(pollTimer); refresh(); } });
    else markStale(err);
  }
  schedule();
}
// a cluster the database does not have is asked for ever less often: 10 s, 20 s, 40 s, then every 60 s
function schedule() {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(refresh, overview() ? (fleetList.counting ? POLL_COUNTING_MS : POLL_MS) : M ? POLL_MS : Math.min(POLL_MS, POLL_WAITING_MS * 2 ** Math.max(0, unknown - 1)));
}
readHash();
if (ALL) import('./clusters.js').then(m => m.mountSwitcher(popover, () => st.cluster, openCluster));
// the icons load meanwhile; the first view waits for them
refresh().then(() => setTimeout(() => document.documentElement.classList.remove('booting'), 60));
