export const $ = (sel, root = document) => root.querySelector(sel);

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = s => String(s).replace(/[&<>"']/g, c => ENTITIES[c]);
export const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
export const plural = (n, word, many = word + 's') => `${n} ${n === 1 ? word : many}`;
export const sentence = s => s[0].toUpperCase() + s.slice(1);
export const fmt = n => n >= 10000 ? Math.round(n / 1000) + 'k' : n >= 1000 ? (n / 1000).toFixed(1) + 'k' : String(n);
export const f1 = v => v.toFixed(1);

// The same stacks as --ui and --mono in app.css; SVG text is measured with them before it is drawn.
export const UI = '-apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, Roboto, "Helvetica Neue", sans-serif';
export const MONO = 'ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace';

const ruler = document.createElement('canvas').getContext('2d');
// measured once per font and text: hovering draws the same labels again and again
const widths = new Map();
let rulerFont = '';
export function textWidth(text, font) {
  const key = font + '\n' + text;
  let w = widths.get(key);
  if (w === undefined) {
    if (widths.size > 20000) widths.clear();
    if (rulerFont !== font) ruler.font = rulerFont = font;
    widths.set(key, w = ruler.measureText(text).width);
  }
  return w;
}
export function fit(text, font, max) {
  if (textWidth(text, font) <= max) return text;
  let s = text;
  while (s.length > 1 && textWidth(s + '…', font) > max) s = s.slice(0, -1);
  return s + '…';
}

/* Kubernetes community icons: one sprite, icons/k8s.svg, put into the page before the first render
   so that <use href="#k-deploy"> resolves without a request per icon. */
const ICON = {
  Deployment: 'deploy', DaemonSet: 'ds', StatefulSet: 'sts', Job: 'job', CronJob: 'cronjob', Pod: 'pod',
  ServiceAccount: 'sa', User: 'user', Group: 'group', Namespace: 'ns',
  Role: 'role', ClusterRole: 'c-role', RoleBinding: 'rb', ClusterRoleBinding: 'crb',
};
const iconRef = kind => `#k-${ICON[kind] || 'pod'}`;
export const iconHtml = kind => `<svg class="k" aria-hidden="true"><use href="${iconRef(kind)}"/></svg>`;
// The heptagon sits a little low in its box; the lift puts its centre on (cx, cy).
export const iconSvg = (kind, cx, cy, size) =>
  `<use href="${iconRef(kind)}" x="${f1(cx - size / 2)}" y="${f1(cy - size * .525)}" width="${f1(size)}" height="${f1(size)}"/>`;
export async function loadIcons() {
  const res = await fetch('icons/k8s.svg');
  if (!res.ok) throw new Error(`icons: ${res.status}`);
  const sprite = new DOMParser().parseFromString(await res.text(), 'image/svg+xml').documentElement;
  sprite.setAttribute('class', 'sprite');
  sprite.setAttribute('aria-hidden', 'true');
  document.body.prepend(document.importNode(sprite, true));
}

/* Verdict marks: filled for used, hollow for never used (amber, or grey when Kubernetes manages it), dashed for unobservable,
   a small clock for excepted, and a triangle for dangerous: filled when never used, hollow (danger-kept) when an exception
   keeps it. */
export const markSvg = (cls, cx, cy, r = 3.2) => cls === 'excepted'
  ? `<g class="mark excepted"><circle cx="${f1(cx)}" cy="${f1(cy)}" r="${r}"/><path d="M${f1(cx)},${f1(cy - r * .6)}V${f1(cy)}L${f1(cx + r * .45)},${f1(cy + r * .3)}"/></g>`
  : cls === 'danger' || cls === 'danger-kept' ? `<path class="mark ${cls}" d="M${f1(cx)},${f1(cy - r)}L${f1(cx + r * 1.1)},${f1(cy + r * .85)}H${f1(cx - r * 1.1)}Z"/>`
  : `<circle class="mark ${cls}" cx="${f1(cx)}" cy="${f1(cy)}" r="${r}"/>`;
export const markHtml = cls => `<svg class="mark-box" viewBox="-5 -5 10 10" aria-hidden="true">${markSvg(cls, 0, 0, 3.6)}</svg>`;
