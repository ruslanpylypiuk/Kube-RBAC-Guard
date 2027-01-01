/* The overview a page of every cluster opens on: each cluster as a card with its ring, the ones that need attention first.
   Its numbers are the server's summaries, which count each cluster's default view. A cluster that proposes nothing shows
   no number of anything to remove, only its age and why. */
import { $, esc, f1, plural, markHtml } from './util.js';
import { lengthOf } from './model.js';
import { ring } from './map.js';
import { ages } from './clusters.js';

/* The states in the order of attention, each with its chip. */
const STATES = {
  stopped: 'Stopped reporting', held: 'Nothing proposed', norbac: 'No RBAC stored', noview: 'No view',
  act: 'To review', clean: 'Nothing to remove', counting: 'Counting',
};
const RANK = Object.keys(STATES);
const compact = ms => ms >= 864e5 ? Math.floor(ms / 864e5) + 'd' : ms >= 36e5 ? Math.floor(ms / 36e5) + 'h' : Math.max(1, Math.floor(ms / 6e4)) + 'm';

/* A card's content from an entry of the server's list. removals is set only in the states act and clean. inside is what
   the ring holds: the share unused, or the age of a cluster that proposes nothing. */
export function rowOf(c) {
  const { dangerous = 0, critical = 0, excepted = 0, removals, idle, covered } = c.summary || {}, r = { name: c.name, dangerous, critical, excepted, note: ages(c).slice(0, c.auditLag < 60 ? 1 : 2).join(', ') };
  const as = (state, inside, short, why) => ({ ...r, state, inside, short, why });
  if (!c.rbacCheckedAt) return as('norbac', '?', 'No RBAC is stored', c.held.reasons[0] + '.');
  const rbac = c.rbacAge * 1000;
  if (c.stoppedAt) {
    // by the database's clock, as the age of the RBAC is
    const ms = rbac - (new Date(c.stoppedAt) - new Date(c.rbacCheckedAt));
    return as('stopped', compact(ms), `Stopped reporting ${lengthOf(ms)} ago`, 'Neither its audit log nor its RBAC has moved since. Check its collector.');
  }
  if (c.held) {
    if (c.rbacAge == null) return as('held', '?', 'RBAC of unknown age', 'Nothing is proposed: its RBAC is dated after the database\'s own time.');
    const lag = c.auditLag * 1000;
    return c.held.staleRBAC ? as('held', compact(rbac), `RBAC read ${lengthOf(rbac)} ago`, 'Nothing is proposed: the grants may have changed since.')
      : as('held', compact(lag), `Log ends ${lengthOf(lag)} before the RBAC`, 'Nothing is proposed: the grants and requests since then are not in the log.');
  }
  if (c.noView) return as('noview', '?', 'There is no view', c.noView);
  if (!removals) return as('counting', '', 'Counting…', '');
  const share = removals.total ? removals.unused / removals.total * 100 : 0;
  // a log shorter than the page's default threshold is counted whole, and says how short it is
  if (!idle) r.note = `Only ${covered < 60 ? 'seconds' : lengthOf(covered * 1000)} of audit log so far`;
  return { ...as(removals.candidates || dangerous ? 'act' : 'clean', share > 0 && share < 1 ? '<1%' : Math.round(share) + '%', '', ''), share, removals };
}

/* By attention: the state, then the most dangerous, then the most to remove. While a cluster is still counted those that
   propose something keep the places they had, by name at first, so that no card moves more than once. */
export function order(rows, places = new Map()) {
  const settled = !rows.some(r => r.state === 'counting'), counted = RANK.indexOf('act');
  const rank = r => settled ? RANK.indexOf(r.state) : Math.min(RANK.indexOf(r.state), counted);
  const place = r => settled ? 0 : places.get(r.name) ?? Infinity;
  const more = key => (a, b) => settled ? key(b) - key(a) : 0;
  const by = [(a, b) => rank(a) - rank(b), (a, b) => place(a) - place(b) || 0, more(r => r.critical), more(r => r.dangerous),
    more(r => r.removals ? r.removals.candidates : 0), (a, b) => a.name.localeCompare(b.name)];
  return [...rows].sort((a, b) => by.reduce((d, f) => d || f(a, b), 0));
}

const candidates = r => plural(r.removals.candidates, 'removal candidate');
// an excepted grant is still dangerous: counted, apart from those to act on
const keptToo = r => r.excepted ? `, and ${r.excepted} kept by exceptions` : '';
const spoken = r => `${r.name}: ` + (r.removals ? `${r.removals.unused} of ${r.removals.total} permissions unused, ${candidates(r)}, ${plural(r.dangerous, 'dangerous grant')}`
  + (r.critical ? `, ${r.critical} critical` : '') + `${keptToo(r)}. ${r.note}` : `${r.short}. ${r.why}` + (r.dangerous || r.excepted ? ` ${plural(r.dangerous, 'dangerous grant')} to review${keptToo(r)}.` : ''));

const SIZE = 92, WIDTH = 8, R = SIZE / 2 - WIDTH / 2 - 1;
const ringSvg = r => `<svg class="ring" viewBox="${-SIZE / 2} ${-SIZE / 2} ${SIZE} ${SIZE}" aria-hidden="true">`
  + (r.state === 'counting' ? `<circle class="track" r="${f1(R)}" stroke-width="${WIDTH}"/><circle class="arc" r="${f1(R)}" stroke-width="${WIDTH}" pathLength="100" stroke-dasharray="24 100"/>`
    : ring(R, r.share || 0, WIDTH)) + `<text dy=".36em">${esc(r.inside)}</text></svg>`;
const dangers = (r, text, critical) => number(r.dangerous, r.dangerous || !r.excepted ? 'danger' : 'danger-kept', text,
  (critical ? `<em>${critical} critical</em>` : '') + (r.excepted ? `<i>+ ${r.excepted} excepted</i>` : ''));
const number = (n, mark, text, more = '') => `<span class="n${n ? '' : ' zero'}">${markHtml(mark)}<b>${n}</b>${text}${more}</span>`;

/* theme: the one the page's link names, which the card's link keeps. */
const link = (name, theme) => `#cluster=${encodeURIComponent(name)}${theme ? '&theme=' + theme : ''}`;
export const cards = rows => rows.map(r => `<li><a class="${r.state}" href="${esc(link(r.name))}" data-name="${esc(r.name)}" aria-label="${esc(spoken(r))}">${ringSvg(r)}<span class="body"><b>${esc(r.name)}</b>`
  + (r.removals ? number(r.removals.candidates, 'unused', candidates(r).replace(/^\d+ /, '')) + dangers(r, 'dangerous', r.critical)
    + `<small>${esc(r.note)}</small>`
    : `<strong>${esc(r.short)}</strong>${r.why ? `<small title="${esc(r.why)}">${esc(r.why).replace(/--[\w-]+/, '<code>$&</code>')}</small>` : ''}` + (r.dangerous || r.excepted ? dangers(r, 'dangerous to review') : ''))
  + '</span></a></li>').join('');

export function mountFleet() {
  const root = document.createElement('main');
  root.id = 'fleet';
  root.innerHTML = '<div class="top"><h1></h1><div class="chips" role="group" aria-label="Show only"></div>'
    + '<input type="search" placeholder="Filter clusters" aria-label="Filter clusters" autocomplete="off" spellcheck="false"></div><ul></ul>'
    + `<footer class="legend"><span><svg viewBox="-9 -9 18 18" aria-hidden="true">${ring(7, 42, 2.6)}</svg>share of granted permissions unused in the last week, or in a shorter log</span>`
    + `<span>${markHtml('unused')}removal candidates</span><span>${markHtml('danger')}dangerous</span>`
    + '<span><svg class="dim" viewBox="-9 -9 18 18" aria-hidden="true"><circle class="track" r="7" stroke-width="2.6"/></svg>nothing proposed, and for how long</span></footer>';
  document.body.insertBefore(root, $('#panel'));
  const list = $('ul', root), chips = $('.chips', root), filter = $('input', root);
  let rows = [], places = new Map(), only = '', drawn = '';

  function draw() {
    const term = filter.value.trim().toLowerCase(), n = {};
    for (const r of rows) n[r.state] = (n[r.state] || 0) + 1;
    if (!n[only]) only = '';
    $('h1', root).textContent = plural(rows.length, 'cluster');
    const shown = rows.filter(r => (!only || r.state === only) && r.name.toLowerCase().includes(term));
    const parts = [RANK.filter(s => n[s]).map(s => `<button type="button" class="${s}" data-only="${s}" aria-pressed="${s === only}"><i></i>${STATES[s]} <b>${n[s]}</b></button>`).join(''),
      cards(shown) || '<li class="none">No cluster matches.</li>'];
    // the same cards are left alone, so that a click or the focus on one is not lost
    if (parts.join() === drawn) return;
    drawn = parts.join();
    const had = root.contains(document.activeElement) ? document.activeElement.dataset : {};
    [chips.innerHTML, list.innerHTML] = parts;
    if (had.name) focus(`[data-name="${CSS.escape(had.name)}"]`);
    else if (had.only) focus(`[data-only="${had.only}"]`);
  }
  function focus(selector) {
    const el = root.querySelector(selector);
    if (el) el.focus();
  }
  filter.addEventListener('input', draw);
  root.addEventListener('click', e => {
    const chip = e.target.closest('[data-only]'), card = e.target.closest('[data-name]');
    if (chip) { only = only === chip.dataset.only ? '' : chip.dataset.only; draw(); }
    if (card) card.href = link(card.dataset.name, new URLSearchParams(location.hash.slice(1)).get('theme'));
  });

  return {
    /* from: the cluster just left, whose card gets the focus. */
    show(clusters, from) {
      rows = order(clusters.map(rowOf), places);
      places = new Map(rows.map((r, i) => [r.name, i]));
      draw();
      if (from) focus(`[data-name="${CSS.escape(from)}"]`);
    },
    /* The keys of the overview: / goes to the filter, Escape shows every cluster again. */
    key(e, typing) {
      if (e.key === '/' && !typing) { e.preventDefault(); filter.focus(); }
      else if (e.key === 'Escape' && (filter.value || only)) { filter.value = only = ''; draw(); }
    },
  };
}
