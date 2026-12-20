/* The calm map: regions, one ring per workload with its Kubernetes icon inside, smaller rings for identities. */
import { CLUSTER } from './model.js';
import { PAD } from './layout.js';
import { esc, clamp, plural, f1, iconSvg, markSvg } from './util.js';

const MIN_ICON = 10;

/* r: radius, pct: share of permissions never used, drawn as the arc from twelve o'clock. */
export function ring(r, pct, width) {
  const track = `<circle class="track" r="${f1(r)}" stroke-width="${f1(width)}"/>`;
  if (!(pct > 0)) return track;
  return track + `<circle class="arc" r="${f1(r)}" stroke-width="${f1(width)}" pathLength="100" stroke-dasharray="${f1(Math.max(1.5, pct))} 100" transform="rotate(-90)"/>`;
}

/* A danger triangle on the ring's shoulder, on a disc of the page's colour so the ring does not run through it. */
const riskMark = (r, size) => `<g class="risk" transform="translate(${f1(r * .74)},${f1(-r * .74)})"><circle r="${f1(size * 1.45)}"/>${markSvg('danger', 0, size * .1, size)}</g>`;

function nodeMarkup(it, bx, by) {
  const n = it.n, c = n.stats, workload = n.type === 'workload';
  const pct = c.total ? c.unused / c.total * 100 : 0;
  const what = workload ? `${n.kind} ${n.name} in ${n.ns}` : `${n.kind} ${n.name}${n.ns === CLUSTER ? '' : ' in ' + n.ns}${n.podless ? ', no running pod' : ''}`;
  const aria = (c.total ? `${what}, ${c.unused} of ${c.total} permissions unused` : `${what}, no RBAC grants`) + (n.atRisk ? ', dangerous access' : '');
  const width = !workload ? 1.6 : it.compact ? 2.2 : Math.max(2.6, it.r * .15);
  const iconSize = (it.r - width / 2 - (it.compact || !workload ? 1.8 : 3.2)) * 2;
  // one map item at a time is in the tab order (app.js moves it); the arrow keys move between them
  return `<g class="node ${n.type}${c.total ? '' : ' empty'}" data-id="${esc(n.id)}" tabindex="-1" role="button" aria-label="${esc(aria)}" transform="translate(${f1(bx + it.x)},${f1(by + it.y)})">`
    + (it.label === n.name ? '' : `<title>${esc(n.name)}</title>`) + `<circle class="hit" r="${f1(it.r + 12)}"/><circle class="halo" r="${f1(it.r + 6)}"/><circle class="core" r="${f1(it.r)}"/>`
    + (c.total ? ring(it.r, pct, width) : `<circle class="bare" r="${f1(it.r)}" stroke-width="1.3"/>`)
    + (iconSize >= MIN_ICON ? iconSvg(n.kind, 0, 0, iconSize) : '')
    + (n.atRisk ? riskMark(it.r, Math.max(3.2, it.r * .26)) : '')
    + (it.label ? `<text y="${f1(it.r + (workload ? 18 : 15))}">${esc(it.label)}</text>` : '')
    + `</g>`;
}

/* A crowded namespace collapses to a disc with one dot per workload, or per identity where no workload runs; its ring is
   the share of the namespace's permissions never used. A namespace with nothing granted is a quieter, dashed disc. */
function bubbleMarkup(b) {
  const region = b.region, R = b.rad, cx = b.x + b.w / 2, cy = b.y + b.h - 58 - R;
  const k = (R - 9) / Math.sqrt(b.n), dot = clamp(k * .4, 1.1, 2.8);
  let dots = '';
  for (let i = 0; i < b.n; i++) {
    const angle = i * 2.39996, d = k * Math.sqrt(i + .5);
    dots += `<circle class="dot" cx="${f1(Math.cos(angle) * d)}" cy="${f1(Math.sin(angle) * d)}" r="${f1(dot)}"/>`;
  }
  const pct = region.stats.total ? region.stats.unused / region.stats.total * 100 : 0;
  const what = region.workloads.length ? plural(region.workloads.length, 'workload') : plural(region.identities.length, 'identity', 'identities');
  const found = region.stats.total ? `, ${region.stats.unused} of ${region.stats.total} permissions unused` : ', no RBAC grants';
  const risky = region.atRisk ? `, ${region.atRisk} with dangerous access` : '';
  return `<g class="bubble${region.stats.total ? '' : ' secondary'}" data-ns="${esc(region.ns)}" tabindex="-1" role="button" aria-label="Open ${esc(region.title)}, ${what}${found}${risky}" transform="translate(${f1(cx)},${f1(cy)})">`
    + (b.title === region.title ? '' : `<title>${esc(region.title)}</title>`)
    + `<circle class="disc" r="${f1(R)}"/>${dots}` + (region.stats.total ? ring(R + 6, pct, 3) : '') + (region.atRisk ? riskMark(R + 6, 5) : '')
    + `<text y="${f1(R + 28)}">${esc(b.title)}</text><text class="sub" y="${f1(R + 44)}">${esc(b.sub)}</text></g>`;
}

function regionMarkup(b) {
  const namespaced = b.region.ns !== CLUSTER, x = b.x + PAD - 6;
  return `<g class="region"><rect x="${f1(b.x)}" y="${f1(b.y)}" width="${f1(b.w)}" height="${f1(b.h)}" rx="22"/>`
    + (namespaced ? iconSvg('Namespace', x + 8, b.y + 23, 16) : '')
    + `<text x="${f1(x + (namespaced ? 22 : 0))}" y="${f1(b.y + 27)}">${b.region.titleText === b.region.title ? '' : `<title>${esc(b.region.title)}</title>`}`
    + `${esc(b.region.titleText)}<tspan class="sub" dx="10">${esc(b.region.sub)}</tspan></text>`
    + b.items.map(it => nodeMarkup(it, b.x, b.y)).join('') + `</g>`;
}

/* The map and the dot grid behind it follow the camera: the grid's dots keep their size, their pitch scales with the
   zoom (GRID px at fit), and they stay put on the map as it moves. The grid is the SVG's CSS background, which
   transitions with the map's transform (app.css). A drag or a wheel moves the camera many times a frame: it is applied
   once a frame, where it is by then. */
const GRID = 14;
let pending = null, frame = 0;
export function setCamera(mapEl, L) {
  if (!pending) frame = requestAnimationFrame(() => { const p = pending; pending = null; if (p) applyCamera(p.mapEl, p.L); });
  pending = { mapEl, L };
}
function applyCamera(mapEl, L) {
  const x = L.tx + L.shift.x, y = L.ty + L.shift.y, pitch = GRID * (L.fit ? L.s / L.fit.s : 1);
  mapEl.style.transform = `translate(${f1(x)}px, ${f1(y)}px) scale(${L.s.toFixed(4)})`;
  const bg = mapEl.ownerSVGElement.style;
  bg.backgroundSize = `${pitch.toFixed(3)}px ${pitch.toFixed(3)}px`;
  bg.backgroundPosition = `${f1(x - pitch / 2)}px ${f1(y - pitch / 2)}px`;
}

/* The map's room under the header changes with the notices over it, which wrap anew when a pinned panel narrows them or
   one is collapsed. The page draws the map again on a resize: a change of their height while nothing is pinned is one.
   While a panel is pinned only the offset of what sits under them follows, so the panel keeps its focus and scroll. */
let drawn = null;
const notices = document.getElementById('notices');
if (notices && typeof ResizeObserver === 'function') {
  new ResizeObserver(() => {
    const top = notices.offsetHeight;
    if (!drawn) return;
    document.body.style.setProperty('--notices-h', top + 'px');
    if (top !== drawn.top && !document.body.classList.contains('pinned')) dispatchEvent(new Event('resize'));
  }).observe(notices);
}

/* Draws the map anew. Keyboard focus on a map item stays on the item with its id, so a redraw does not drop it. */
export function drawMap(mapEl, L) {
  const svg = mapEl.ownerSVGElement;
  const had = mapEl.contains(document.activeElement) && document.activeElement.closest('.node, .bubble');
  const sel = had && (had.dataset.id ? `.node[data-id="${CSS.escape(had.dataset.id)}"]` : `.bubble[data-ns="${CSS.escape(had.dataset.ns)}"]`);
  mapEl.classList.add('snap');
  svg.classList.add('snap');
  mapEl.innerHTML = L.bubbles ? L.bubbles.map(bubbleMarkup).join('') : L.blocks.map(regionMarkup).join('');
  pending = null;
  cancelAnimationFrame(frame);
  applyCamera(mapEl, L);
  mapEl.getBoundingClientRect(); // flush, so a fresh layout does not animate in from the old camera
  mapEl.classList.remove('snap');
  svg.classList.remove('snap');
  for (const el of mapEl.querySelectorAll('.node')) L.pos.get(el.dataset.id).el = el;
  drawn = L;
  const again = sel && mapEl.querySelector(sel);
  if (again) again.focus({ preventScroll: true });
}
