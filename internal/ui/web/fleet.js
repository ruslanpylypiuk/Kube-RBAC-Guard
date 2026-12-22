/* PROTOTYPE of roadmap step 6.15, throwaway: three layouts of the landing screen of `serve --all-clusters` behind one
   switcher, ?variant=cards|list|ring or the keys 1, 2 and 3. The numbers come from each cluster's own view through
   model.js, read one cluster at a time; the real build takes them from summaries the server computes. */
import { $, esc, f1, fmt, clamp, plural, markSvg, markHtml, textWidth, UI } from './util.js';
import { loadClusters, loadView } from './data.js';
import { buildModel, isEmpty, coveredOf, lengthOf, rankCandidates, dangerLists } from './model.js';
import { ring } from './map.js';
import { fitMiddle } from './layout.js';

const VARIANTS = [['cards', 'Cards'], ['list', 'List'], ['ring', 'One ring']];
const WEEK_MS = 7 * 864e5, POLL_MS = 60000;
// neither the log nor the RBAC has moved for this long: the collector is gone, not one of its two halves. The API does
// not say so; the page guesses
const STOPPED_MS = 36e5;

/* ---------- model ---------- */
const STATES = {
  stopped: { rank: 0, chip: 'Stopped reporting' },
  held: { rank: 1, chip: 'Nothing proposed' },
  none: { rank: 2, chip: 'No view' },
  act: { rank: 3, chip: 'To review' },
  clean: { rank: 4, chip: 'Nothing to remove' },
  loading: { rank: 5, chip: 'Loading' },
};
const counted = r => r.state === 'act' || r.state === 'clean';

function rowOf(c, sum) {
  const now = Date.now(), logMs = c.end ? now - new Date(c.end) : NaN, rbacMs = c.rbacAge == null ? NaN : c.rbacAge * 1000;
  const r = { name: c.name, rbacMs, lagMs: c.auditLag == null ? NaN : c.auditLag * 1000, why: '', short: '', age: '', ...sum };
  if (!c.rbacCheckedAt || (sum && sum.error)) {
    return Object.assign(r, { state: 'none', short: c.rbacCheckedAt ? 'Could not be read' : 'No RBAC is stored', why: (sum && sum.error) || c.held.reasons.join('. ') + '.', age: '?' });
  }
  if (c.held) {
    const stopped = Math.min(rbacMs, logMs) > STOPPED_MS, stale = /RBAC was last read|its age is not known/.test(c.held.reasons[0]);
    if (stopped) {
      const ms = Math.min(rbacMs, logMs);
      return Object.assign(r, { state: 'stopped', age: compact(ms), short: `Stopped reporting ${lengthOf(ms)} ago`, why: 'Neither its audit log nor its RBAC has moved since. Check its collector.' });
    }
    const ms = stale ? rbacMs : r.lagMs;
    return Object.assign(r, { state: 'held', age: compact(ms), short: stale ? `RBAC read ${lengthOf(ms)} ago` : `Log ends ${lengthOf(ms)} before the RBAC`,
      why: stale ? 'Nothing is proposed: its log still arrives, but its collector stores no RBAC, so the grants may have changed.' : 'Nothing is proposed: the grants and requests since then are not in the log.' });
  }
  if (!sum) return Object.assign(r, { state: 'loading' });
  return Object.assign(r, { state: sum.candidates || sum.dangerous ? 'act' : 'clean' });
}
const compact = ms => ms >= 864e5 ? Math.floor(ms / 864e5) + 'd' : ms >= 36e5 ? Math.floor(ms / 36e5) + 'h' : Math.max(1, Math.floor(ms / 6e4)) + 'm';

/* A cluster's numbers as its own header and map show them when it opens: system identities hidden, a week's idle threshold
   once the log covers it. */
async function summary(name) {
  let idle = '7d', { view } = await loadView(idle, '', name);
  if (!isEmpty(view) && coveredOf(view) < WEEK_MS) ({ view } = await loadView(idle = '', '', name));
  if (isEmpty(view) || view.unusable) return { error: view.unusable || 'No request is stored yet.' };
  const m = buildModel(view, idle), own = m.nodes.filter(n => n.lead && !n.system), d = dangerLists(m, true);
  const sum = key => own.reduce((n, x) => n + x.stats[key], 0);
  return {
    unused: sum('unused'), total: sum('total'), candidates: rankCandidates(own).length, dangerous: d.n,
    critical: [...d.remove, ...d.narrow, ...d.review].filter(x => x.level === 'Critical').length, unusedLabel: m.unusedLabel,
  };
}
const share = r => r.total ? r.unused / r.total * 100 : 0;
const pctText = r => { const p = share(r); return p > 0 && p < 1 ? '<1%' : Math.round(p) + '%'; };
const byAttention = (a, b) => STATES[a.state].rank - STATES[b.state].rank || (b.critical || 0) - (a.critical || 0) || (b.dangerous || 0) - (a.dangerous || 0)
  || (b.candidates || 0) - (a.candidates || 0) || a.name.localeCompare(b.name);
const rbacText = r => Number.isNaN(r.rbacMs) ? '–' : r.rbacMs < 60000 ? 'under a minute ago' : lengthOf(r.rbacMs) + ' ago';
const logText = r => Number.isNaN(r.lagMs) ? '–' : r.lagMs < 60000 ? 'as recent' : lengthOf(r.lagMs) + ' behind';

const spoken = r => `${r.name}: ` + (r.state === 'loading' ? 'loading' : counted(r)
  ? `${r.unused} of ${r.total} permissions unused, ${plural(r.candidates, 'removal candidate')}, ${plural(r.dangerous, 'dangerous grant')}`
  : `${r.short}. ${r.why}` + (r.dangerous ? ` ${plural(r.dangerous, 'dangerous grant')} to review.` : ''));
const link = name => `#cluster=${encodeURIComponent(name)}`;

/* ---------- the ring of a cluster ---------- */
/* Its share of granted permissions unused, with the share in it. One that proposes nothing has no share: its ring is dim,
   dashed once it has stopped reporting, and holds the age instead. */
function ringMarkup(r, R, width, text = Math.min(34, R * .5)) {
  const inside = r.state === 'loading' ? '' : counted(r) ? pctText(r) : r.age;
  return `<g class="fr ${r.state}">` + (r.state === 'loading' ? `<circle class="track" r="${f1(R)}" stroke-width="${f1(width)}"/><circle class="arc turn" r="${f1(R)}" stroke-width="${f1(width)}" pathLength="100" stroke-dasharray="24 100"/>`
    : ring(R, counted(r) ? share(r) : 0, width)) + (text >= 8.5 && inside ? `<text font-size="${f1(text)}" dy=".36em">${inside}</text>` : '') + '</g>';
}
const ringSvg = (r, size, width, text) => `<svg class="ring" width="${size}" height="${size}" viewBox="${-size / 2} ${-size / 2} ${size} ${size}" aria-hidden="true">${ringMarkup(r, size / 2 - width / 2 - 1, width, text)}</svg>`;

/* ---------- 1. cards ---------- */
function cards(rows) {
  return `<ul class="f-cards">${rows.map(r => `<li><a class="f-item ${r.state}" href="${link(r.name)}" data-name="${esc(r.name)}" aria-label="${esc(spoken(r))}">`
    + ringSvg(r, 92, 8, 20.5)
    + `<span class="f-body"><b>${esc(r.name)}</b>`
    + (counted(r)
      ? `<span class="n${r.candidates ? '' : ' zero'}">${markHtml('unused')}<b>${r.candidates}</b> removal ${r.candidates === 1 ? 'candidate' : 'candidates'}</span>`
        + `<span class="n${r.dangerous ? '' : ' zero'}">${markHtml('danger')}<b>${r.dangerous}</b> dangerous${r.critical ? `<em>${r.critical} critical</em>` : ''}</span>`
        + `<small>RBAC read ${rbacText(r)}${r.lagMs >= 60000 ? `, log ${logText(r)}` : ''}</small>`
      : r.state === 'loading' ? '<small>Loading…</small>'
      : `<strong>${esc(r.short)}</strong><small>${esc(r.why)}</small>` + (r.dangerous ? `<span class="n">${markHtml('danger')}<b>${r.dangerous}</b> dangerous to review</span>` : ''))
    + '</span></a></li>').join('')}</ul>`;
}

/* ---------- 2. list ---------- */
const COLUMNS = [
  ['name', 'Cluster', r => r.name], ['share', 'Unused', r => counted(r) ? share(r) : -1], ['candidates', 'Removal candidates', r => counted(r) ? r.candidates : -1],
  ['dangerous', 'Dangerous', r => r.dangerous ?? -1], ['rbac', 'RBAC read', r => Number.isNaN(r.rbacMs) ? Infinity : r.rbacMs], ['log', 'Audit log', r => Number.isNaN(r.lagMs) ? Infinity : r.lagMs],
];
let sort = null; // [column, 1 | -1], or null for the order of attention
function list(rows) {
  if (sort) {
    const key = COLUMNS.find(c => c[0] === sort[0])[2];
    rows = [...rows].sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -1 : x > y ? 1 : 0) * sort[1] || byAttention(a, b); });
  }
  const head = COLUMNS.map(([id, title]) => `<th scope="col" class="c-${id}" aria-sort="${sort && sort[0] === id ? (sort[1] > 0 ? 'ascending' : 'descending') : 'none'}"><button type="button" data-sort="${id}">${title}<i></i></button></th>`).join('');
  return `<table class="f-list"><thead><tr>${head}</tr></thead><tbody>${rows.map(r => {
    const num = (n, mark, more = '') => `<span class="n${n ? '' : ' zero'}">${n ? markHtml(mark) : ''}<b>${n}</b>${more}</span>`;
    const old = r.state === 'stopped' || r.state === 'held';
    return `<tr class="${r.state}"><th scope="row" class="c-name"><a class="f-item" href="${link(r.name)}" data-name="${esc(r.name)}" aria-label="${esc(spoken(r))}">${ringSvg(r, 28, 3.6, 0)}`
      + `<span><b>${esc(r.name)}</b>${r.short ? `<small class="why" title="${esc(r.why)}">${r.state === 'held' ? 'Nothing proposed: ' + esc(r.short[0] === 'L' ? 'l' + r.short.slice(1) : r.short) : esc(r.short)}</small>` : ''}</span></a></th>`
      + `<td class="c-share">${counted(r) ? `<b>${pctText(r)}</b><small>${fmt(r.unused)} of ${fmt(r.total)}</small>` : '–'}</td>`
      + `<td class="c-candidates">${counted(r) ? num(r.candidates, 'unused') : '–'}</td>`
      + `<td class="c-dangerous">${r.dangerous == null ? '–' : num(r.dangerous, 'danger', r.critical ? `<em>${r.critical} critical</em>` : !counted(r) && r.dangerous ? '<em class="quiet">to review</em>' : '')}</td>`
      + `<td class="c-rbac${old && r.age === compact(r.rbacMs) && r.rbacMs > STOPPED_MS ? ' old' : ''}">${rbacText(r)}</td>`
      + `<td class="c-log${r.state === 'held' && r.lagMs > STOPPED_MS ? ' old' : ''}">${r.state === 'stopped' ? 'ended then too' : logText(r)}</td></tr>`;
  }).join('') || '<tr><td colspan="6" class="empty">No cluster matches.</td></tr>'}</tbody></table>`;
}

/* ---------- 3. one ring ---------- */
/* The map's picture of a crowded namespace, one level up: the fleet is a disc, its ring the share of every counted cluster's
   permissions unused, and the clusters are the rings in it, their area by how much they grant. A cluster that proposes
   nothing is not in the share, so it stands outside. */
const NAME_FONT = `600 12.5px ${UI}`;
function pack(rows, R) {
  const biggest = Math.max(...rows.map(r => r.total), 1);
  for (let k = Math.min(R * .42, 110); k >= 9; k *= .94) {
    for (const named of [1, 0]) {
      if (!named && k > 14) continue;
      const items = rows.map((r, i) => {
        const rad = Math.max(k * Math.sqrt(r.total / biggest), Math.min(k, 13));
        const label = named ? fitMiddle(r.name, NAME_FONT, Math.max(rows.length > 12 || R < 200 ? 86 : 130, rad * 2)) : '';
        const a = i * 2.39996, d = R * .8 * Math.sqrt((i + .5) / rows.length);
        return { r, rad, label, hull: named ? Math.max(rad + 25, textWidth(label, NAME_FONT) / 2 + 5) : rad + 5, x: Math.cos(a) * d, y: Math.sin(a) * d };
      });
      if (items.reduce((s, p) => s + p.hull ** 2, 0) > R * R * .8) continue;
      let worst = 0;
      for (let step = 0; step < 260; step++) {
        worst = 0;
        for (const p of items) { p.x *= .995; p.y *= .995; }
        for (let i = 0; i < items.length; i++) for (let j = i + 1; j < items.length; j++) {
          const a = items[i], b = items[j], dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || .01, over = a.hull + b.hull - d;
          if (over <= 0) continue;
          worst = Math.max(worst, over);
          a.x -= dx / d * over / 2; a.y -= dy / d * over / 2; b.x += dx / d * over / 2; b.y += dy / d * over / 2;
        }
        for (const p of items) {
          const d = Math.hypot(p.x, p.y), over = d + p.hull - R;
          if (over > 0) { worst = Math.max(worst, over); p.x -= p.x / d * over; p.y -= p.y / d * over; }
        }
      }
      if (worst < 3) return items;
    }
  }
  return [];
}
function oneRing(rows, W, H) {
  const inside = rows.filter(r => counted(r) || r.state === 'loading').map(r => ({ total: 60, unused: 0, ...r })), outside = rows.filter(r => !counted(r) && r.state !== 'loading');
  const narrow = W < 760, R = clamp(narrow ? (W - 56) / 2 : Math.min((H - 74) / 2, (W - 520) / 2), 120, 420), size = R * 2 + 28;
  const all = inside.reduce((s, r) => ({ unused: s.unused + r.unused, total: s.total + (r.state === 'loading' ? 0 : r.total) }), { unused: 0, total: 0 });
  const count = key => inside.reduce((n, r) => n + (r[key] || 0), 0);
  const marks = r => {
    const parts = [[r.candidates, 'unused'], [r.dangerous, 'danger']].filter(p => p[0]), w = parts.map(p => 13 + textWidth(String(p[0]), `600 12px ${UI}`) + 9), at = -w.reduce((a, b) => a + b, -9) / 2;
    return parts.map((p, i) => { const x = at + (i ? w[0] : 0); return markSvg(p[1], x + 4, -4, 3.6) + `<text class="sub" x="${f1(x + 12)}">${p[0]}</text>`; }).join('');
  };
  return `<div class="f-ring${narrow ? ' narrow' : ''}"><svg class="f-disc" width="${f1(size)}" height="${f1(size)}" viewBox="${f1(-size / 2)} ${f1(-size / 2)} ${f1(size)} ${f1(size)}" role="group" aria-label="Clusters in the fleet's share">`
    + `<circle class="disc" r="${f1(R)}"/>${ring(R + 7, all.total ? all.unused / all.total * 100 : 0, 6)}<g class="f-in">`
    + pack(inside, R - 8).map(p => {
      const w = Math.max(2.6, p.rad * .15);
      return `<a class="f-item ${p.r.state}" href="${link(p.r.name)}" data-name="${esc(p.r.name)}" aria-label="${esc(spoken(p.r))}" transform="translate(${f1(p.x)},${f1(p.y - (p.label ? 16 : 0))})">`
        + `<circle class="hit" r="${f1(p.hull)}"/><circle class="halo" r="${f1(p.rad + 6)}"/><circle class="core" r="${f1(p.rad)}"/>${ringMarkup(p.r, p.rad, w)}`
        + (p.label ? `<text class="name" y="${f1(p.rad + 19)}">${esc(p.label)}</text><g transform="translate(0,${f1(p.rad + 35)})">${marks(p.r)}</g>` : '') + '</a>';
    }).join('') + '</g></svg>'
    + `<div class="f-side"><div class="f-detail" aria-live="polite"></div>`
    + (outside.length ? `<h2>Outside the ring<span>nothing is proposed, so nothing is counted</span></h2><ul>${outside.map(r => `<li><a class="f-item ${r.state}" href="${link(r.name)}" data-name="${esc(r.name)}" aria-label="${esc(spoken(r))}">${ringSvg(r, 48, 5, 13)}`
      + `<span class="f-body"><b>${esc(r.name)}${r.dangerous ? `<span class="n">${markHtml('danger')}<b>${r.dangerous}</b></span>` : ''}</b><strong>${esc(r.short)}</strong><small>${esc(r.why)}</small></span></a></li>`).join('')}</ul>` : '') + '</div></div>'
    + `<template>${all.total ? `<b class="big">${Math.round(all.unused / all.total * 100)}%</b><p>of the permissions granted in ${plural(inside.length, 'cluster')} are unused.</p>`
      + `<p class="n">${markHtml('unused')}<b>${count('candidates')}</b> removal candidates</p><p class="n">${markHtml('danger')}<b>${count('dangerous')}</b> dangerous${count('critical') ? `<em>${count('critical')} critical</em>` : ''}</p>` : inside.length ? '<p>Loading…</p>' : '<b class="big">–</b><p>No cluster proposes anything, so there is no share to show.</p>'}</template>`;
}
const detail = r => `<b class="big">${counted(r) ? pctText(r) : esc(r.age)}</b><p><b>${esc(r.name)}</b>${counted(r) ? `, ${r.unused} of ${r.total} permissions unused.` : '. ' + esc(r.short) + '.'}</p>`
  + (counted(r) ? `<p class="n">${markHtml('unused')}<b>${r.candidates}</b> removal ${r.candidates === 1 ? 'candidate' : 'candidates'}</p>` : '')
  + (r.dangerous == null ? '' : `<p class="n">${markHtml('danger')}<b>${r.dangerous}</b> dangerous${r.critical ? `<em>${r.critical} critical</em>` : counted(r) ? '' : ' to review'}</p>`);

/* ---------- the screen ---------- */
export function mountFleet() {
  const root = document.createElement('main');
  root.id = 'fleet';
  root.innerHTML = `<div class="f-top"><h1></h1><div class="f-chips" role="group" aria-label="Show only"></div>`
    + `<input id="fleetQ" type="search" placeholder="Filter clusters" aria-label="Filter clusters" autocomplete="off" spellcheck="false"></div><div class="f-view"></div>`
    + `<footer><div class="legend"><span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(7, 42, 2.6)}</svg>share of granted permissions unused in the last week</span>`
    + `<span>${markHtml('unused')}removal candidates</span><span>${markHtml('danger')}dangerous</span><span><svg class="dim" viewBox="-9 -9 18 18" aria-hidden="true"><circle class="track" r="7" stroke-width="2.6"/></svg>nothing proposed, and for how long</span></div>`
    + `<div class="f-switch" role="group" aria-label="Prototype variant">${VARIANTS.map(([id, title], i) => `<button type="button" data-variant="${id}"><kbd>${i + 1}</kbd>${title}</button>`).join('')}</div></footer>`;
  document.body.insertBefore(root, $('#panel'));
  const view = $('.f-view', root), chips = $('.f-chips', root), q = $('#fleetQ');
  let clusters = null, readAt = 0, variant = '', only = '', term = '', last = '', error = '';
  const sums = new Map();
  const pick = v => VARIANTS.some(([id]) => id === v) ? v : 'cards';

  function draw() {
    const had = root.contains(document.activeElement) && document.activeElement.dataset, back = had && (had.name ? `[data-name="${CSS.escape(had.name)}"]` : had.sort ? `[data-sort="${had.sort}"]` : had.only != null ? `[data-only="${had.only}"]` : '');
    variant = pick(new URLSearchParams(location.search).get('variant'));
    root.className = 'v-' + variant;
    for (const b of root.querySelectorAll('[data-variant]')) b.setAttribute('aria-pressed', String(b.dataset.variant === variant));
    const rows = (clusters || []).map(c => rowOf(c, sums.get(c.name))).sort(byAttention);
    $('h1', root).textContent = error || (clusters ? plural(rows.length, 'cluster') : 'Loading the clusters…');
    const n = {};
    for (const r of rows) n[r.state] = (n[r.state] || 0) + 1;
    if (only && !n[only]) only = '';
    chips.innerHTML = Object.entries(STATES).filter(([s]) => n[s]).map(([s, d]) => `<button type="button" class="${s}" data-only="${s}" aria-pressed="${s === only}"><i></i>${d.chip} <b>${n[s]}</b></button>`).join('');
    const match = r => (!only || r.state === only) && (!term || r.name.toLowerCase().includes(term)), shown = rows.filter(match);
    view.innerHTML = !clusters ? '' : !rows.length ? '<p class="empty">No collector has stored a cluster in this database yet.</p>'
      : variant === 'list' ? list(shown) : variant === 'ring' ? oneRing(rows, view.clientWidth, view.clientHeight) : cards(shown) + (shown.length ? '' : '<p class="empty">No cluster matches.</p>');
    if (variant === 'ring') {
      const missed = new Set(rows.filter(r => !match(r)).map(r => r.name)), byName = new Map(rows.map(r => [r.name, r])), box = $('.f-detail', view), idle = $('template', view);
      if (!box) return;
      for (const el of view.querySelectorAll('.f-item')) {
        el.classList.toggle('miss', missed.has(el.dataset.name));
        const on = () => { box.innerHTML = detail(byName.get(el.dataset.name)); }, off = () => { box.innerHTML = idle.innerHTML; };
        el.addEventListener('pointerenter', on); el.addEventListener('focus', on); el.addEventListener('pointerleave', off); el.addEventListener('blur', off);
      }
      box.innerHTML = idle.innerHTML;
    }
    const again = back && root.querySelector(back);
    if (again) again.focus({ preventScroll: true });
    // the cluster just left, once it is on the page
    const from = last && root.querySelector(`[data-name="${CSS.escape(last)}"]`);
    if (from) { last = ''; from.focus({ preventScroll: true }); from.scrollIntoView({ block: 'nearest' }); }
  }

  // the summaries one cluster at a time, so the server keeps no more than one more in memory for them
  async function read() {
    readAt = Date.now();
    try { ({ clusters } = await loadClusters()); error = ''; } catch (err) { error = String(err.message || err); }
    draw();
    for (const c of clusters || []) {
      if (!c.rbacCheckedAt) continue;
      try { sums.set(c.name, await summary(c.name)); } catch (err) { sums.set(c.name, { error: String(err.message || err) }); }
      if (!root.hidden) draw();
    }
    root.dataset.filled = '';
  }

  const setVariant = v => {
    const u = new URL(location.href);
    u.searchParams.set('variant', v);
    history.replaceState(null, '', u);
    draw();
  };
  root.addEventListener('click', e => {
    const b = e.target.closest('button, a.f-item');
    if (!b) return;
    if (b.dataset.variant) setVariant(b.dataset.variant);
    else if (b.dataset.only) { only = only === b.dataset.only ? '' : b.dataset.only; draw(); }
    else if (b.dataset.sort) { const id = b.dataset.sort, first = id === 'name' ? 1 : -1; sort = !sort || sort[0] !== id ? [id, first] : sort[1] === first ? [id, -first] : null; draw(); }
    else if (b.closest('.f-in') && !e.metaKey && !e.ctrlKey && e.button === 0 && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
      // the ring grows until it is the window, and its map opens
      e.preventDefault();
      const m = b.transform.baseVal.consolidate().matrix, svg = b.closest('svg');
      svg.classList.add('leaving');
      $('.f-in', svg).style.transform = `scale(7) translate(${-m.e}px, ${-m.f}px)`;
      setTimeout(() => { location.hash = link(b.dataset.name); }, 300);
    }
  });
  q.addEventListener('input', () => { term = q.value.trim().toLowerCase(); draw(); });
  addEventListener('keydown', e => {
    if (root.hidden || e.metaKey || e.ctrlKey || e.altKey) return;
    const typing = document.activeElement === q, active = document.activeElement;
    if (e.key === 'Escape' && (term || only)) { term = only = q.value = ''; q.blur(); draw(); return; }
    if (typing) return;
    if (e.key === '/') { e.preventDefault(); q.focus(); }
    else if (VARIANTS[+e.key - 1]) setVariant(VARIANTS[+e.key - 1][0]);
    else if (/^Arrow/.test(e.key)) {
      // the nearest cluster that way, or the first one from anywhere else
      const items = [...view.querySelectorAll('.f-item')], at = items.includes(active) && active.getBoundingClientRect();
      if (!at && active !== document.body) return;
      const [dx, dy] = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key], mid = b => [b.left + b.width / 2, b.top + b.height / 2];
      let best = at ? null : items[0], score = Infinity;
      if (at) for (const el of items) {
        const [x, y] = mid(el.getBoundingClientRect()), [ax, ay] = mid(at), along = (x - ax) * dx + (y - ay) * dy, off = Math.abs((x - ax) * dy) + Math.abs((y - ay) * dx);
        if (el !== active && along > 4 && along + off * 2 < score) { score = along + off * 2; best = el; }
      }
      e.preventDefault();
      if (best) { best.focus({ preventScroll: true }); best.scrollIntoView({ block: 'nearest' }); }
    }
  });
  let resizing = 0;
  addEventListener('resize', () => { cancelAnimationFrame(resizing); resizing = requestAnimationFrame(() => { if (!root.hidden && variant === 'ring') draw(); }); });

  return {
    /* from: the cluster just left, which gets the focus back. */
    show(from) {
      root.hidden = false;
      if (from) last = from;
      draw();
      if (Date.now() - readAt > POLL_MS) read();
    },
    hide() { root.hidden = true; },
  };
}
