/* The pinned panel: the chain in text, a resources by verbs grid per rule, and the narrowed rule as YAML. */
import { CLUSTER, bindingsOf, bindingKey, roleKey, staysInRole, verbOrder, observedWindow, verdictClass, roleManaged, managedBinding } from './model.js';
import { esc, plural, fmt, span, iconHtml, markHtml } from './util.js';

const GRID_ROWS = 12;

/* ---------- YAML ---------- */
const yamlList = list => list.length > 4 ? '\n' + list.map(v => `    - ${JSON.stringify(v)}`).join('\n') : ' [' + list.map(v => JSON.stringify(v)).join(', ') + ']';
function yamlRule(rule) {
  const lines = [];
  for (const key of ['apiGroups', 'resources', 'resourceNames', 'nonResourceURLs', 'verbs']) if (rule[key]) lines.push(`${key}:${yamlList(rule[key])}`);
  return '- ' + lines.join('\n  ');
}
/* The whole role with every suggestion applied: unused rules dropped, partly used rules narrowed. */
function narrowedRole(b) {
  const out = ['apiVersion: rbac.authorization.k8s.io/v1', `kind: ${b.role.kind}`, 'metadata:', `  name: ${b.role.name}`];
  const namespace = b.role.kind === 'Role' && (b.role.namespace || b.binding.namespace);
  if (namespace) out.push(`  namespace: ${namespace}`);
  const rules = [];
  for (const r of b.rules || []) {
    const action = !staysInRole(r) && r.suggestion && r.suggestion.action;
    if (action === 'RemoveRule') continue;
    for (const rule of action === 'NarrowRule' ? r.suggestion.rules : [r.rule]) rules.push(yamlRule(rule).replace(/^/gm, '  '));
  }
  out.push(rules.length ? 'rules:' : 'rules: []', ...rules);
  return out.join('\n');
}
const yamlBlock = yaml => `<pre class="yaml">${esc(yaml).replace(/^(\s*#.*)$/gm, '<span class="cm">$1</span>').replace(/^(\s*(?:- )?)(\w+):/gm, '$1<span class="key">$2</span>:')}</pre>`;

/* ---------- pieces ---------- */
const MANAGED_TIP = 'Unused, but in roles Kubernetes manages: the API server restores them on restart, so edits are reverted.';

function summary(node, within) {
  const t = node.stats, a = node.actions;
  const kept = t.managed ? ` ${plural(t.managed, 'unused permission')} ${t.managed === 1 ? 'is' : 'are'} managed by Kubernetes and ${t.managed === 1 ? 'stays' : 'stay'}.` : '';
  if (!t.used && !t.unobs && !t.managed) return `<b>Uses none of its ${plural(t.total, 'granted permission')}${within}.</b> Every binding below is a removal candidate.`;
  if (!t.unused) return `<b>Uses ${t.managed ? `${t.used} of ${t.total}` : `all ${t.total}`} granted permissions${t.unobs && !t.managed ? ' that can be observed' : ''}${within}.</b> Nothing to trim.${kept}`;
  const todo = [];
  if (a.remove) todo.push(`${plural(a.remove, 'rule')} can go`);
  if (a.narrow) todo.push(a.remove ? `${a.narrow} can be narrowed` : `${plural(a.narrow, 'rule')} can be narrowed`);
  return `<b>Uses ${t.used} of ${t.total} granted permissions${within}.</b>${todo.length ? ` ${todo.join(', ')}.` : ''}${kept}`;
}

function meter(t) {
  const parts = [['u', t.used], ['x', t.unused], ['m', t.managed], ['o', t.unobs]].filter(p => p[1]);
  const gap = 1.2, room = 100 - gap * (parts.length - 1);
  let x = 0, rects = '';
  for (const [cls, n] of parts) {
    const w = room * n / t.total;
    rects += `<rect class="${cls}" x="${x.toFixed(2)}" width="${w.toFixed(2)}" height="8"/>`;
    x += w + gap;
  }
  return `<svg class="meter" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">${rects}</svg>`;
}

function ruleGrid(rule, unusedLabel, managed) {
  const rows = [], verbs = [], cells = new Map();
  const manyGroups = (rule.rule.apiGroups || []).length > 1;
  for (const p of rule.permissions || []) {
    const name = p.nonResourceURL || p.resource, key = (p.apiGroup || '') + '|' + name;
    if (!cells.has(key)) { cells.set(key, new Map()); rows.push({ key, name, group: p.nonResourceURL ? '' : p.apiGroup || 'core' }); }
    if (!verbs.includes(p.verb)) verbs.push(p.verb);
    cells.get(key).set(p.verb, p);
  }
  verbs.sort((a, b) => verbOrder(a) - verbOrder(b));
  const shown = rows.slice(0, GRID_ROWS);
  const body = shown.map(row => `<tr><th scope="row">${esc(row.name)}${manyGroups ? ` <small>${esc(row.group)}</small>` : ''}</th>` + verbs.map(verb => {
    const p = cells.get(row.key).get(verb);
    if (!p) return '<td></td>';
    const cls = verdictClass(p.verdict, managed);
    const title = cls === 'used' ? plural(p.count, 'request') : cls === 'unused' ? sentence(unusedLabel)
      : cls === 'managed' ? `${sentence(unusedLabel)}, managed by Kubernetes: edits are reverted on restart` : `Cannot be observed${p.reason ? ': ' + p.reason.slice(0, 300) : ''}`;
    return `<td class="${cls}" title="${esc(title)}">${cls === 'used' ? fmt(p.count) : cls === 'unused' || cls === 'managed' ? '0' : '?'}</td>`;
  }).join('') + '</tr>').join('');
  return `<div class="grid-wrap"><table class="grid"><thead><tr><td></td>${verbs.map(v => `<th scope="col">${esc(v)}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`
    + (rows.length > shown.length ? `<p class="note">+${plural(rows.length - shown.length, 'more resource')} in this rule</p>` : '');
}

const sentence = s => s[0].toUpperCase() + s.slice(1);

/* A rule of a role Kubernetes manages gets no edit to make: the role section says why, once. */
function ruleSection(b, r, model) {
  const groups = r.rule.nonResourceURLs ? 'non-resource URLs' : (r.rule.apiGroups || []).map(g => g || 'core').join(', ');
  const managed = managedBinding(b), cls = verdictClass(r.verdict, managed), marked = r.verdict !== 'Redundant';
  let h = `<section class="rule"><div class="rule-head"><b>Rule ${r.ruleIndex}</b><span class="sep">·</span><span>${esc(groups)}</span><span class="sep">·</span><span>${plural(r.matchedCount || 0, 'request')}</span>`
    + `<span class="tag ${esc(cls === 'managed' ? 'managed' : r.verdict)}">${marked ? markHtml(cls) : ''}${esc(r.verdict === 'Unused' ? sentence(model.unusedLabel) : r.verdict)}</span></div>` + ruleGrid(r, model.unusedLabel, managed);
  const sg = r.suggestion, shared = staysInRole(r);
  if (r.coveredBy && r.coveredBy.length) h += `<p class="advice"><b>Redundant.</b> Covered by ${r.coveredBy.map(c => `${esc(c.role.name)} rules[${c.ruleIndex}]`).join(', ')}.</p>`;
  if (roleManaged(b)) return h + (r.reason ? `<p class="note">${esc(sentence(r.reason))}.</p>` : '') + `</section>`;
  if (shared) h += `<p class="advice"><b>Keep the rule.</b> Other identities use it through this role.</p>`;
  else if (sg && sg.action === 'NarrowRule') {
    h += `<p class="advice has-copy"><span><b>Narrow it</b> to what was observed:</span><button class="copy" type="button">Copy YAML</button></p>`
      + yamlBlock(`# ${b.role.kind} ${b.role.name}, rules[${r.ruleIndex}]\n` + sg.rules.map(yamlRule).join('\n'));
  } else if (sg && sg.action === 'RemoveRule') h += `<p class="advice"><b>Remove this rule.</b> No request matched it${model.within}.</p>`;
  else if (r.verdict === 'Unobservable') h += `<p class="advice"><b>Keep.</b> Its use never shows up in the audit log.</p>`;
  const why = [...new Set([r.reason, r.note, sg && sg.note].filter(Boolean))].map(s => sentence(s) + (s.endsWith('.') ? '' : '.')).join(' ');
  if (why) h += `<p class="note" title="${esc(why.slice(0, 1200))}">${esc(why.length > 230 ? why.slice(0, 228) + '…' : why)}</p>`;
  return h + `</section>`;
}

function roleSection(node, model, b, index) {
  const others = model.shares.get(roleKey(b)).size - 1;
  const canNarrow = !roleManaged(b) && (b.rules || []).some(r => r.suggestion && !staysInRole(r));
  const removable = model.removable.get(node.skey);
  const whole = removable && removable.has(bindingKey(b.binding)) && !managedBinding(b);
  let h = `<section class="role"><div class="role-head">${iconHtml(b.role.kind)}<h4>${esc(b.role.name)}</h4>${roleManaged(b) ? '<span class="badge">managed</span>' : ''}</div>`
    + `<p class="via">${esc(b.role.kind)} via ${esc(b.binding.kind)} ${esc(b.binding.name)}${others > 0 ? ` · also granted to ${plural(others, 'other identity', 'other identities')}` : ''}</p>`
    + (canNarrow ? `<p class="via"><button class="copy" type="button" data-binding="${index}">Copy narrowed ${esc(b.role.kind)}</button></p>` : '');
  if (managedBinding(b)) h += `<p class="advice"><b>Managed by Kubernetes.</b> The API server restores this role and its binding on restart, so edits are reverted. Their unused permissions are not removal candidates.</p>`;
  else if (roleManaged(b)) h += `<p class="advice"><b>${esc(b.role.name)} is managed by Kubernetes.</b> The API server restores it on restart, so it cannot be narrowed. The binding is yours: remove it, or bind a role of your own that grants only what was used.</p>`;
  if (roleManaged(b)) h += `<p class="note">To edit anyway, first set the annotation rbac.authorization.kubernetes.io/autoupdate to false.</p>`;
  if (whole) h += `<p class="advice"><b>The whole binding can go.</b> Nothing it grants was used${model.within}.</p>` + (removable.get(bindingKey(b.binding)) ? `<p class="note">${esc(removable.get(bindingKey(b.binding)))}</p>` : '');
  return h + (b.rules || []).map(r => ruleSection(b, r, model)).join('') + `</section>`;
}

function pathList(node) {
  const step = (kind, name, detail) => `<li>${iconHtml(kind)}<div><span>${esc(kind)}</span><code>${esc(name)}</code><small>${detail}</small></div></li>`;
  let h = '';
  if (node.type === 'workload') {
    const names = esc(node.pods.slice(0, 2).join(', ')) + (node.pods.length > 2 ? ` +${node.pods.length - 2}` : '');
    h += step(node.kind, node.name, node.kind === 'Pod' ? 'bare pod, no controller' : `${plural(node.pods.length, 'pod')} · ${names}`)
      + step('ServiceAccount', `${node.ns}/${node.sa}`, 'the identity its pods use against the API server');
  } else {
    h += step(node.kind, (node.ns === CLUSTER ? '' : node.ns + '/') + node.name, 'no running pod uses it');
  }
  for (const b of bindingsOf(node.subject)) {
    const scope = b.binding.kind === 'ClusterRoleBinding' ? 'cluster-wide' : `in namespace ${esc(b.binding.namespace || node.ns)}`;
    h += step(b.binding.kind, b.binding.name, `grants ${esc(b.role.kind)} ${esc(b.role.name)} ${scope}`);
  }
  return `<ol class="path">${h}</ol>`;
}

export function drawPanel(panel, node, model) {
  const t = node.stats, report = model.report;
  const where = node.type === 'workload' ? `${node.kind} in ${node.ns}` : `${node.kind}${node.ns === CLUSTER ? ', cluster-wide' : ' in ' + node.ns} · no running pod`;
  let h = `<button class="btn icon close" type="button" aria-label="Close details"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4 4 8 8M12 4l-8 8"/></svg></button>`
    + `<div class="head">${iconHtml(node.kind)}<div><p class="where">${esc(where)}</p><h2>${esc(node.name)}</h2></div></div>`;
  if (t.total) {
    const observed = span(observedWindow(report.window));
    h += `<p class="lede">${summary(node, model.within)}</p>`
      + `<p class="span">${model.idle ? `Counted as used only if used in the last ${esc(model.idle)} of ${observed}` : `Observed over ${observed}`} of audit log.</p>` + meter(t)
      + `<div class="counts"><span>${markHtml('used')}<b>${t.used}</b> used</span><span>${markHtml('unused')}<b>${t.unused}</b> ${esc(model.unusedLabel)}</span>`
      + (t.managed ? `<span title="${MANAGED_TIP}">${markHtml('managed')}<b>${t.managed}</b> managed by Kubernetes</span>` : '')
      + (t.unobs ? `<span>${markHtml('unobs')}<b>${t.unobs}</b> unobservable</span>` : '') + `</div>`;
  } else {
    h += `<p class="lede empty">No RBAC binding in this report names this identity, so there is nothing to trim.</p>`;
  }
  h += `<h3>Access chain</h3>` + pathList(node);
  const bindings = bindingsOf(node.subject);
  if (bindings.length) h += `<h3>Rules by role</h3>` + bindings.map((b, i) => roleSection(node, model, b, i)).join('');
  const caveat = (report.confidence || [])[0];
  if (caveat) h += `<p class="foot">${esc(caveat)}</p>`;
  panel.innerHTML = h;
  panel.scrollTop = 0;
}

/* ---------- copy buttons ---------- */
async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
  // plain http: the async clipboard is missing, a selected textarea still copies
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  document.body.append(area);
  area.select();
  try { document.execCommand('copy'); } finally { area.remove(); }
}

/* Answers a click on a copy button inside the panel; node is the one the panel shows. */
export function handleCopy(button, node) {
  const text = button.dataset.binding != null
    ? narrowedRole(bindingsOf(node.subject)[+button.dataset.binding])
    : button.closest('.advice').nextElementSibling.textContent;
  const label = button.textContent;
  const done = ok => { button.textContent = ok ? 'Copied' : 'Copy failed'; setTimeout(() => { button.textContent = label; }, 1300); };
  copyText(text).then(() => done(true), () => done(false));
}
