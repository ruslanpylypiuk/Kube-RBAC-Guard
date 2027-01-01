/* The pinned panel: the chain in text, a resources by verbs grid per rule, the narrowed rule as YAML, and the
   exceptions that keep never-used permissions, with the actions that add and remove them. */
import {
  CLUSTER, MANAGED_TIP, bindingsOf, roleKey, subjectKey, staysInRole, redundant, verbOrder, verdictClass, roleManaged,
  managedBinding, exceptedTip, untilText, scopeText, dateText, permName, dangerOf, dangerTip, dangerText, namesOf,
  actionOf, reasonsText, keptText, permissionsText, useKey, covers, lastSeen, newOf, newText, byLatest, agoText, timeText, plainTimes,
} from './model.js';
import { esc, plural, sentence, fmt, iconHtml, markHtml } from './util.js';

const GRID_ROWS = 12;

/* ---------- YAML ---------- */
/* Kubernetes takes an RBAC name with quotes, $( ), ; and spaces, and these names go into commands an admin pastes into a
   shell: each is single-quoted there, written as kind/name so that a name such as --all is no flag, and double-quoted as
   a YAML value. A line break, which YAML also reads in U+0085, U+2028 and U+2029, would start a command or a YAML line
   of its own, so with a control character there is nothing to copy. */
const sh = s => /^[\w.:@+,\/-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
const unsafe = (...names) => names.some(s => /[\p{Cc}\u2028\u2029]/u.test(s || ''));
const NO_COPY = '<p class="note">Nothing to copy: a name here has control characters, such as a line break.</p>';
/* An advice with a copy button and the block it copies, or without them when one of names is unsafe. */
const withCopy = (advice, label, block, names) => unsafe(...names) ? `<p class="advice">${advice}</p>${NO_COPY}`
  : `<p class="advice has-copy"><span>${advice}</span><button class="copy" type="button">${label}</button></p>${block}`;
const yamlList = list => list.length > 4 ? '\n' + list.map(v => `    - ${JSON.stringify(v)}`).join('\n') : ' [' + list.map(v => JSON.stringify(v)).join(', ') + ']';
function yamlRule(rule) {
  const lines = [];
  for (const key of ['apiGroups', 'resources', 'resourceNames', 'nonResourceURLs', 'verbs']) if (rule[key]) lines.push(`${key}:${yamlList(rule[key])}`);
  return '- ' + lines.join('\n  ');
}
/* The edit a rule's suggestion makes to its role, if any. A redundant rule goes whole or not at all: its advice says so,
   and no edit narrows it. */
const editOf = r => !staysInRole(r) && !redundant(r) && r.suggestion ? r.suggestion.action : '';
/* The role's rules with every suggestion applied: unused rules dropped, partly used rules narrowed. Only the rules, as a
   merge patch, so that applying it keeps the role's labels, annotations and the rest of its metadata. */
function keptRules(b) {
  const rules = [];
  for (const r of b.rules || []) {
    const action = editOf(r);
    if (action !== 'RemoveRule') rules.push(...(action === 'NarrowRule' ? r.suggestion.rules : [r.rule]));
  }
  return rules;
}
function narrowedRules(b) {
  const namespace = b.role.kind === 'Role' ? b.role.namespace || b.binding.namespace : '', twice = (b.rules || []).filter(redundant).map(r => r.ruleIndex);
  const rules = keptRules(b).map(rule => yamlRule(rule).replace(/^/gm, '  '));
  return [`# ${b.role.kind} ${namespace ? namespace + '/' : ''}${b.role.name} with every suggestion applied. Only its rules change: save this`,
    '# as narrowed.yaml and patch the role, which keeps its labels, annotations and the rest of its metadata:',
    `#   kubectl patch ${sh(b.role.kind.toLowerCase() + '/' + b.role.name)}${namespace ? ' -n ' + sh(namespace) : ''} --type merge --patch-file narrowed.yaml`,
    ...(twice.length ? [`# Redundant, and kept here as ${twice.length > 1 ? 'they are: rules' : 'it is: rule'} ${andList(twice)}.`] : []),
    rules.length ? 'rules:' : 'rules: []', ...rules].join('\n');
}
/* Where a rule's edit goes: the rule itself, or for a rule an aggregated ClusterRole copies, the roles it copies it from. */
const sameRule = (t, b, r) => t.ruleIndex === r.ruleIndex && t.role.kind === b.role.kind && t.role.name === b.role.name
  && (t.role.namespace || '') === (b.role.kind === 'Role' ? b.role.namespace || b.binding.namespace || '' : '');
const elsewhere = (b, r) => r.suggestion.targets.some(t => !sameRule(t, b, r));
const targetsText = sg => sg.targets.map(t => `${t.role.kind} ${t.role.namespace ? t.role.namespace + '/' : ''}${t.role.name}, rules[${t.ruleIndex}]`).join('; ');
// the aggregation controller rebuilds such a role's rules from the roles it selects, overwriting any edit
const aggregated = b => (b.rules || []).some(r => (r.aggregatedFrom || []).length);
const yamlBlock = (yaml, attrs = '') => `<pre class="yaml"${attrs}>${esc(yaml).replace(/^(\s*#.*)$/gm, '<span class="cm">$1</span>').replace(/^(\s*(?:- )?)(\w+):/gm, '$1<span class="key">$2</span>:')}</pre>`;

/* ---------- pieces ---------- */
// a rule that grants every verb, resource, API group or URL: a request it allowed says little of what else it gives
const wildcard = r => ['verbs', 'resources', 'apiGroups', 'nonResourceURLs'].some(k => (r.rule[k] || []).includes('*'));
const usedBy = (node, model, b, r) => model.used.get(useKey(node.subject.subject, b.binding, r.ruleIndex)) || [];
const usedBefore = (node, model, b, r) => model.earlier.get(useKey(node.subject.subject, b.binding, r.ruleIndex)) || [];
/* What went through some rules: in the window; else, with an idle threshold, when they were last used before it. */
function usesText(seen, earlier, model, what, max = 3) {
  if (seen.length) return `It used only ${esc(permissionsText(seen, max))} of what ${what}.`;
  if (earlier.length) return `It used none of what ${what}${model.within}; last on ${esc(dateText(lastSeen(earlier)))}, ${esc(permissionsText(earlier, max))}.`;
  return `The audit log shows no request of what ${what}${model.within}.`;
}
const andList = all => all.length > 1 ? `${all.slice(0, -1).join(', ')} and ${all.at(-1)}` : all[0];

/* An identity that used none of its permissions: which of its bindings can go. Kubernetes restores one it manages. */
function goneText(node, bindings) {
  const gone = node.removals.length, kept = bindings.filter(b => !node.removals.some(r => r.binding === b)), one = kept.length === 1;
  if (!kept.length) return 'Every binding below is a removal candidate.';
  const rules = kept.filter(b => !roleManaged(b)).flatMap(b => b.rules || []).filter(r => editOf(r) === 'RemoveRule').length;
  return (gone ? `${gone} of its ${bindings.length} bindings ${gone === 1 ? 'is a removal candidate' : 'are removal candidates'}. ` : '')
    + `Kubernetes manages ${gone ? (one ? 'the other' : 'the others') : one ? 'its binding' : `its ${kept.length} bindings`} and restores ${one ? 'it, so it stays' : 'them, so they stay'}`
    + (rules ? `, and ${plural(rules, 'rule')} can go from ${one ? 'its role' : 'their roles'} instead.` : '.');
}
/* " Its cluster-wide grant can be narrowed to 1 namespace, payments: see Generate roles." Or part of it, when the plan keeps
   the rest cluster-wide. */
function confinedText(node, bindings) {
  const n = node.confined.length, all = [...new Set(node.confined.flatMap(c => c.namespaces))].sort();
  if (!n) return '';
  const wide = bindings.filter(b => b.binding.kind === 'ClusterRoleBinding').length;
  const grants = wide > n ? `${n} of its ${wide} cluster-wide grants` : n === 1 ? 'its cluster-wide grant' : `its ${n} cluster-wide grants`;
  return ` ${node.confined.some(c => c.partly) ? 'Part of ' + grants : sentence(grants)} can be narrowed to ${plural(all.length, 'namespace')}${all.length <= 3 ? `, ${esc(andList(all))}` : ''}: see Generate roles.`;
}
/* " 2 dangerous grants to remove, 1 to review and 1 excepted: see Dangerous below." */
function dangerNote(d) {
  const act = d.narrow.length ? (d.remove.length ? 'to remove or narrow' : 'to narrow') : 'to remove';
  const parts = [[d.remove.length + d.narrow.length, act], [d.review.length, 'to review'], [d.kept.length, 'excepted']].filter(([n]) => n)
    .map(([n, what], i) => `${i ? n : plural(n, 'dangerous grant')} ${what}`);
  return parts.length ? ` ${andList(parts)}: see Dangerous below.` : '';
}

/* What the identity uses, and what to do about it. A wildcard used for a few requests, or dangerous access the log cannot
   show, is never "nothing to trim". */
function summary(node, model) {
  const t = node.stats, a = node.actions, d = node.dangers, within = model.within, bindings = bindingsOf(node.subject);
  const stays = (n, what) => `${plural(n, 'unused permission')} ${n === 1 ? 'is' : 'are'} ${what} and ${n === 1 ? 'stays' : 'stay'}.`;
  const kept = (t.managed ? ' ' + stays(t.managed, 'managed by Kubernetes') : '') + (t.excepted ? ' ' + stays(t.excepted, 'excepted') : '');
  if (!t.used && !t.unobs && !t.managed && !t.excepted) return `<b>Uses none of its ${plural(t.total, 'granted permission')}${within}.</b> ${goneText(node, bindings)}${dangerNote(d)}`;
  // the wildcards it used in part, the dangerous ones first
  const rowRule = row => { const b = bindings.find(x => x.binding.kind === row.binding.kind && x.binding.name === row.binding.name && (x.binding.namespace || '') === (row.binding.namespace || ''));
    return b && { b, r: (b.rules || []).find(r => r.ruleIndex === row.ruleIndex) }; };
  const narrow = d.narrow.map(rowRule).filter(x => x && x.r);
  const wild = narrow.length ? narrow : bindings.flatMap(b => (b.rules || []).filter(r => wildcard(r) && r.verdict === 'Used').map(r => ({ b, r })));
  const seen = wild.flatMap(({ b, r }) => usedBy(node, model, b, r)), roles = [...new Set(wild.map(w => w.b.role.name))];
  const uses = usesText(seen, wild.flatMap(({ b, r }) => usedBefore(node, model, b, r)), model, `${esc(andList(roles))} ${roles.length > 1 ? 'grant' : 'grants'}`);
  const partly = `<b>Uses only part of what ${wild.length > 1 ? 'its wildcards grant' : 'a wildcard grants it'}${within}.</b> ${uses}`;
  // nothing was judged, here or for anyone: the view says why, and it is no finding about this identity
  if (model.held || (model.blocked && (t.unobs || wild.length))) {
    const nothing = model.unjudged.replace('not judged', 'Nothing is proposed');
    const rest = !t.unobs ? (wild.length ? `What else it holds is ${model.unjudged}.` : nothing + '.')
      : `${t.unobs < t.total ? `The other ${t.unobs}` : 'They'} ${t.unobs === 1 && t.total > 1 ? 'is' : 'are'} ${model.unjudged}${model.held ? ', and nothing is proposed' : ''}.`;
    const used = `<b>Uses ${t.unobs || t.excepted ? `${t.used} of ${t.total}` : `all ${t.total}`} granted permissions${within}.</b>${wild.length ? ' ' + uses : ''}`;
    return `${wild.length && !t.unobs ? partly : used} ${rest}${dangerNote(d)}${kept}`;
  }
  const them = narrow.length > 1 ? 'them' : 'it', confined = confinedText(node, bindings);
  const are = a.redundant === 1 ? 'is redundant' : 'are redundant', twice = a.redundant ? `${plural(a.redundant, 'rule')} ${are}` : '', also = `${twice && ` ${twice}.`}${confined}`;
  if (!t.unused && narrow.length) return `<b>Holds dangerous access it did not use${within}.</b> ${uses} Narrow ${them} to ${seen.length ? 'that' : 'what it needs'}.${also}${dangerNote({ ...d, narrow: [] })}${kept}`;
  if (!t.unused && wild.length) return `${partly} List only that in its own role.${also}${dangerNote(d)}${kept}`;
  if (!t.unused) {
    const other = t.fresh === t.unobs ? `, with the other ${t.unobs} too new to judge` : `; the audit log cannot show the other ${t.unobs}${t.fresh ? `, ${t.fresh} of them too new to judge` : ''}`;
    const uses = t.unobs ? `${t.used} of ${t.total} granted permissions${within}${other}` : t.managed || t.excepted ? `${t.used} of ${t.total} granted permissions${within}` : `all ${t.total} granted permissions${within}`;
    const review = d.review.length ? ` Nothing the log shows to trim, but ${plural(d.review.length, 'dangerous grant')} ${d.review.length === 1 ? 'needs' : 'need'} a review: see Dangerous below.` : ` Nothing to trim.${dangerNote(d)}`;
    const found = twice || confined ? ` ${t.unobs ? 'Nothing the log shows is unused' : 'Nothing unused'}${twice ? `, but ${twice}` : ''}.${confined}${dangerNote(d)}` : review;
    return `<b>Uses ${uses}.</b>${found}${kept}`;
  }
  const todo = [];
  if (a.remove) todo.push(`${plural(a.remove, 'rule')} can go`);
  if (a.narrow) todo.push(a.remove ? `${a.narrow} can be narrowed` : `${plural(a.narrow, 'rule')} can be narrowed`);
  if (twice) todo.push(todo.length ? `${a.redundant} ${are}` : twice);
  return `<b>Uses ${t.used} of ${t.total} granted permissions${within}.</b>${todo.length ? ` ${todo.join(', ')}.` : ''}${confined}${dangerNote(d)}${kept}`;
}

/* The identity's rows of the Dangerous list: what each gives, the safe thing to do and, for a wildcard, what it used. */
const DANGER_PARTS = [['remove', 'Remove'], ['narrow', 'Narrow'], ['review', 'Review'], ['kept', 'Excepted']];
function dangerSection(node, model) {
  const d = node.dangers, catalogue = model.report.risks.catalogue;
  if (!DANGER_PARTS.some(([k]) => d[k].length)) return '';
  const bindings = bindingsOf(node.subject);
  const item = (row, kind, label) => {
    const act = kind === 'remove' || kind === 'narrow' ? actionOf(row, kind === 'narrow')
      : kind === 'review' ? { text: sentence(reasonsText(row.why)), note: '' } : { text: keptText(row, model.exceptions), note: '' };
    const b = bindings.find(x => x.binding.kind === row.binding.kind && x.binding.name === row.binding.name && (x.binding.namespace || '') === (row.binding.namespace || ''));
    const r = { ruleIndex: row.ruleIndex }, seen = kind === 'narrow' && b ? usedBy(node, model, b, r) : [], earlier = kind === 'narrow' && b ? usedBefore(node, model, b, r) : [];
    return `<li><p class="what"><code>${esc(permissionsText(row.permissions))}</code><em class="level ${esc(row.level)}">${esc(row.level)}</em></p>`
      + `<p>${esc(dangerText(row.ids[0], catalogue, row.names))}</p>`
      + (kind === 'narrow' ? `<p class="uses">${usesText(seen, earlier, model, 'it grants', 6)}</p>` : '')
      + `<p class="do"><b>${label}.</b> ${esc(act.text)}.</p>${act.note ? `<p class="note">${esc(act.note)}</p>` : ''}`
      + `<p class="from">${esc(`${row.role.kind} ${row.role.name}, rule ${row.ruleIndex}, via ${row.binding.kind} ${row.binding.name}`)}</p></li>`;
  };
  return `<h3 class="danger-head">${markHtml('danger')}Dangerous</h3><ul class="dangers">`
    + DANGER_PARTS.flatMap(([k, label]) => d[k].map(row => item(row, k, label))).join('') + `</ul>`;
}

function meter(t) {
  const parts = [['u', t.used], ['x', t.unused], ['e', t.excepted], ['m', t.managed], ['o', t.unobs]].filter(p => p[1]);
  const gap = 1.2, room = 100 - gap * (parts.length - 1);
  let x = 0, rects = '';
  for (const [cls, n] of parts) {
    const w = room * n / t.total;
    rects += `<rect class="${cls}" x="${x.toFixed(2)}" width="${w.toFixed(2)}" height="8"/>`;
    x += w + gap;
  }
  return `<svg class="meter" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">${rects}</svg>`;
}

/* bi and ri locate the rule in the node's bindings, so a never-used cell can name the permission to except. */
function ruleGrid(rule, model, managed, bi, ri, earlier) {
  const unusedLabel = model.unusedLabel, offer = !model.readOnly && !managed, names = namesOf(rule);
  const unseen = model.unjudged ? 'not judged' : 'unobservable';
  // with an idle threshold: when a permission it calls unused was last used before it
  const last = p => { const at = lastSeen(earlier.filter(o => covers(p, o))); return at ? ` Last used ${dateText(at)}.` : ''; };
  const rows = [], verbs = [], cells = new Map();
  const manyGroups = (rule.rule.apiGroups || []).length > 1;
  (rule.permissions || []).forEach((p, pi) => {
    const name = p.nonResourceURL || p.resource, key = (p.apiGroup || '') + '|' + name;
    if (!cells.has(key)) { cells.set(key, new Map()); rows.push({ key, name, group: p.nonResourceURL ? '' : p.apiGroup || 'core' }); }
    if (!verbs.includes(p.verb)) verbs.push(p.verb);
    cells.get(key).set(p.verb, { ...p, pi });
  });
  verbs.sort((a, b) => verbOrder(a) - verbOrder(b));
  const tr = row => `<tr><th scope="row">${esc(row.name)}${manyGroups ? ` <small>${esc(row.group)}</small>` : ''}</th>` + verbs.map(verb => {
    const p = cells.get(row.key).get(verb);
    if (!p) return '<td></td>';
    const cls = verdictClass(p.verdict, managed), what = `${p.verb} ${row.name}: `;
    const tipE = cls === 'excepted' && exceptedTip(model.exceptions.get(p.exception));
    if (cls === 'excepted') return `<td class="excepted" title="${esc(tipE)}">${markHtml('excepted')}<span class="sr-only">${esc(what + 'excepted. ' + tipE)}</span></td>`;
    const fresh = newOf(p);
    if (fresh) {
      const tip = `Too new to judge. ${newText(fresh, model, timeText)}`;
      return `<td class="unobs" title="${esc(tip)}"><span aria-hidden="true">new</span><span class="sr-only">${esc(what + tip)}</span></td>`;
    }
    const danger = dangerOf(p, managed, names), mark = danger ? markHtml('danger') : '';
    const tip = (cls === 'unused' || cls === 'managed' ? last(p) : '') + (danger ? ` ${dangerTip(danger, model.report.risks.catalogue)}` : '');
    if (cls === 'unused' && offer) {
      return `<td class="unused"><button class="cell" type="button" data-except="permission" data-b="${bi}" data-r="${ri}" data-p="${p.pi}"`
        + ` title="${esc(sentence(unusedLabel) + '.' + tip)} Except it…" aria-label="${esc(`${p.verb} ${row.name}: ${unusedLabel}.${tip} Except it`)}">`
        + `<span class="z">${mark}0</span><span class="ex">Except</span></button></td>`;
    }
    const why = p.reason ? ': ' + plainTimes(p.reason).slice(0, 300) : '';
    const title = cls === 'used' ? plural(p.count, 'request') : cls === 'unused' ? sentence(unusedLabel) + '.' + tip
      : cls === 'managed' ? `${sentence(unusedLabel)}, managed by Kubernetes: edits are reverted on restart` : model.unjudged ? 'Not judged' + why : 'Unobservable: the audit log cannot tell' + why;
    const said = cls === 'used' ? `used, ${plural(p.count, 'request')}` : cls === 'unused' ? unusedLabel + '.' + tip
      : cls === 'managed' ? `${unusedLabel}, managed by Kubernetes` : unseen + why;
    // a cell's words are inside it: screen readers skip a plain cell's aria-label
    return `<td class="${cls}" title="${esc(title)}"><span aria-hidden="true">${cls === 'used' ? fmt(p.count) : cls === 'unused' || cls === 'managed' ? mark + '0' : '?'}</span><span class="sr-only">${esc(what + said)}</span></td>`;
  }).join('') + '</tr>';
  // the rows past the first few wait in a hidden body, for a wildcard rule that lists every resource
  const more = rows.length > GRID_ROWS ? `<tbody class="more" hidden>${rows.slice(GRID_ROWS).map(tr).join('')}</tbody>` : '';
  return `<div class="grid-wrap"><table class="grid"><thead><tr><th scope="col" class="corner">Resource</th>${verbs.map(v => `<th scope="col">${esc(v)}</th>`).join('')}</tr></thead>`
    + `<tbody>${rows.slice(0, GRID_ROWS).map(tr).join('')}</tbody>${more}</table></div>`
    + (more ? `<p class="note"><button class="link" type="button" data-grid-more="${rows.length}" aria-expanded="false">${showAll(rows.length)}</button></p>` : '');
}
export const showAll = n => `Show all ${n} resources`;

/* A rule a wildcard grants gets a reason per verb or resource the audit log cannot see: a line, and the list on request. */
const manyReasons = r => !!r.reason && r.reason.split('; ').length > 2;
function reasonsHtml(reason, model) {
  const parts = plainTimes(reason).split('; ');
  return `<details class="reasons"><summary>Why parts of it are ${model.unjudged ? 'not judged' : 'unobservable'}: ${parts.length} reasons</summary>`
    + `<ul>${parts.map(p => `<li>${esc(sentence(p))}.</li>`).join('')}</ul></details>`;
}

const unusedIn = r => (r.permissions || []).filter(p => p.verdict === 'Unused').length;
const exceptedIn = r => (r.permissions || []).some(p => p.verdict === 'Excepted');
const newIn = r => (r.permissions || []).filter(newOf);

/* What of a binding is too new to judge, a line per date, as its rules are folded. */
function newLines(b, model) {
  const byDate = new Map(), when = at => `<time datetime="${esc(at)}">${esc(agoText(at))}</time>`;
  for (const p of (b.rules || []).flatMap(newIn).sort((x, y) => byLatest(x.heldSince, y.heldSince))) {
    const k = p.heldSince.by + p.heldSince.at;
    byDate.set(k, [...(byDate.get(k) || []), p]);
  }
  return [...byDate.values()].map(list => `<p class="advice new"><b>Too new to judge:</b> ${esc(permissionsText(list))}. ${newText(list[0].heldSince, model, when)}</p>`).join('');
}
/* Brings the ages in an open panel up to date. */
export function ageTimes(panel) {
  for (const t of panel.querySelectorAll('time')) t.textContent = agoText(t.dateTime);
}

/* A rule of a role Kubernetes manages gets no edit to make: the role section says why, once.
   A rule with more than one never-used permission can be excepted whole; one cell at a time otherwise. */
function ruleSection(node, b, r, model, bi, ri) {
  const groups = r.rule.nonResourceURLs ? 'non-resource URLs' : (r.rule.apiGroups || []).map(g => g || 'core').join(', ');
  const managed = managedBinding(b), cls = verdictClass(r.verdict, managed), marked = r.verdict !== 'Redundant';
  const seen = usedBy(node, model, b, r), earlier = usedBefore(node, model, b, r);
  // a rule with nothing to do folds to its head line
  const fold = !(r.suggestion && r.suggestion.action) && !(r.coveredBy && r.coveredBy.length) && (r.verdict === 'Used' || r.verdict === 'Unobservable' || cls === 'managed');
  const headTag = fold ? 'summary' : 'div';
  let h = `<section class="rule" data-r="${ri}">${fold ? '<details>' : ''}<${headTag} class="rule-head"><b>Rule ${r.ruleIndex}</b><span class="sep">·</span><span>${esc(groups)}</span><span class="sep">·</span><span>${plural(r.matchedCount || 0, 'request')}</span>`
    + `<span class="tag ${esc(cls === 'managed' ? 'managed' : r.verdict)}"${r.verdict === 'Unused' ? ` title="${esc(sentence(model.unusedLabel))}"` : ''}>${marked ? markHtml(cls) : ''}`
    + `${esc(r.verdict === 'Unused' ? (model.preset ? 'Not used' : 'Never used') : r.verdict === 'Unobservable' && model.unjudged ? 'Not judged' : r.verdict)}</span></${headTag}>` + ruleGrid(r, model, managed, bi, ri, earlier);
  // a wildcard's grid shows one cell for everything: say what it was used for
  if (seen.length && wildcard(r)) h += `<p class="uses"><b>Used for</b> ${esc(permissionsText(seen, 6))}${model.within}, last ${esc(dateText(lastSeen(seen)))}.</p>`;
  if (!seen.length && earlier.length) h += `<p class="uses"><b>Last used ${esc(dateText(lastSeen(earlier)))}</b>, before ${esc(model.preset.last)}: ${esc(permissionsText(earlier, 4))}.</p>`;
  if (!model.readOnly && !managed && unusedIn(r) > 1) {
    h += `<p class="actions"><button class="link" type="button" data-except="rule" data-b="${bi}" data-r="${ri}">Except the ${unusedIn(r)} unused permissions of this rule…</button></p>`;
  }
  const sg = r.suggestion, shared = staysInRole(r);
  const covered = !!(r.coveredBy && r.coveredBy.length);
  if (covered) {
    const by = r.coveredBy.map(c => `${esc(c.binding.kind)} ${esc(c.binding.name)} → ${esc(c.role.kind)} ${esc(c.role.name)} rule ${c.ruleIndex}`);
    h += `<p class="advice"><b>Redundant.</b> Every request it allowed, ${andList(by)} also allowed. It can go while ${by.length > 1 ? 'those stay' : 'that stays'}.</p>`;
  }
  const end = (fold ? '</details>' : '') + '</section>';
  if (roleManaged(b)) return h + (manyReasons(r) ? reasonsHtml(r.reason, model) : r.reason ? `<p class="note">${esc(sentence(plainTimes(r.reason)))}.</p>` : '') + end;
  if (shared) h += `<p class="advice"><b>Keep the rule.</b> Other identities use it through this role.</p>`;
  else if (covered) { /* the advice above is the whole of it */ }
  else if (sg && sg.action === 'NarrowRule') {
    const head = elsewhere(b, r) ? `# Replace ${targetsText(sg)} with:` : `# ${b.role.kind} ${b.role.name}, rules[${r.ruleIndex}]`;
    h += withCopy(`<b>Narrow it</b> to what was observed${exceptedIn(r) ? ' and what is excepted' : ''}${newIn(r).length ? ' and what is too new to judge' : ''}:`, 'Copy YAML',
      yamlBlock(head + '\n' + sg.rules.map(yamlRule).join('\n')), [b.role.name, ...sg.targets.flatMap(t => [t.role.name, t.role.namespace])]);
  } else if (sg && sg.action === 'RemoveRule') {
    h += `<p class="advice"><b>Remove this rule${elsewhere(b, r) ? ` from ${esc(targetsText(sg))}` : ''}.</b> No request matched it${model.within}.</p>`;
  }
  else if (r.verdict === 'Unobservable') h += `<p class="advice"><b>Keep.</b> ${(r.permissions || []).every(newOf) ? 'It is too new to judge.' : model.unjudged ? `It is ${esc(model.unjudged)}.` : 'The audit log cannot show whether it is needed.'}</p>`;
  else if (r.verdict === 'Excepted') {
    const ids = [...new Set((r.permissions || []).map(p => p.exception).filter(Boolean))];
    h += `<p class="advice"><b>Keep.</b> ${esc(ids.map(id => exceptedTip(model.exceptions.get(id))).join('; '))}.</p>`;
  }
  const why = [...new Set([manyReasons(r) ? '' : r.reason, covered ? '' : r.note, !covered && sg && sg.note].filter(Boolean))].map(s => sentence(plainTimes(s)) + (s.endsWith('.') ? '' : '.')).join(' ');
  if (why) h += why.length > 230 ? `<details class="note"><summary>${esc(why.slice(0, 200))}…</summary>${esc(why.slice(200))}</details>` : `<p class="note">${esc(why)}</p>`;
  if (manyReasons(r)) h += reasonsHtml(r.reason, model);
  return h + end;
}

/* A binding nothing of which this identity used: delete it when no subject used it, or take the identity out of it. */
function removalAdvice(node, removal, within) {
  const b = removal.binding.binding, kind = b.kind.toLowerCase(), where = b.namespace ? ` -n ${sh(b.namespace)}` : '';
  if (removal.whole) {
    return withCopy(`<b>Delete ${esc(b.kind)} ${esc(b.name)}.</b> Nothing it grants was used${within}.`, 'Copy command',
      `<pre class="yaml">${esc(`kubectl delete ${sh(kind + '/' + b.name)}${where}`)}</pre>`, [b.name, b.namespace]);
  }
  const s = node.subject.subject;
  const entry = [`- kind: ${s.kind}`, ...(s.kind === 'ServiceAccount' ? [] : ['  apiGroup: rbac.authorization.k8s.io']), `  name: ${JSON.stringify(s.name)}`, ...(s.namespace ? [`  namespace: ${JSON.stringify(s.namespace)}`] : [])];
  return withCopy(`<b>Take ${esc(s.kind === 'ServiceAccount' ? s.namespace + '/' + s.name : s.name)} out of ${esc(b.kind)} ${esc(b.name)}.</b> It used nothing the binding grants${within}; other subjects of it did.`,
    'Copy', yamlBlock([`# kubectl edit ${sh(kind + '/' + b.name)}${where}`, '# then delete this entry from its subjects:', ...entry].join('\n')),
    [b.name, b.namespace, s.name, s.namespace]);
}

function roleSection(node, model, b, index) {
  const rules = b.rules || [];
  const offer = !model.readOnly && !managedBinding(b) && rules.filter(r => unusedIn(r)).length > 1;
  // workloads that run as one ServiceAccount hold the role once
  const holders = new Set([...model.shares.get(roleKey(b))].map(id => model.byId.get(id).skey));
  holders.delete(node.skey);
  const others = holders.size;
  // when every rule goes there is nothing to patch the role with: the binding goes instead
  const canNarrow = !roleManaged(b) && !aggregated(b) && rules.some(editOf) && keptRules(b).length > 0;
  let h = `<section class="role" data-b="${index}"><div class="role-head">${iconHtml(b.role.kind)}<h4>${esc(b.role.name)}</h4>${roleManaged(b) ? '<span class="badge">managed</span>' : ''}</div>`
    + `<p class="via">${esc(b.role.kind)} via ${esc(b.binding.kind)} ${esc(b.binding.name)}${others > 0 ? ` · also granted to ${plural(others, 'other identity', 'other identities')}` : ''}</p>`
    + (!canNarrow ? '' : unsafe(b.role.name, b.role.namespace, b.binding.namespace) ? NO_COPY
      : `<p class="via"><button class="copy" type="button" data-binding="${index}">Copy narrowed rules</button></p>`);
  if (aggregated(b) && !roleManaged(b)) h += `<p class="advice"><b>Aggregated ClusterRole.</b> Kubernetes rebuilds its rules from the roles it selects and overwrites any edit, so each rule below names the role to edit instead.</p>`;
  if (managedBinding(b)) h += `<p class="advice"><b>Managed by Kubernetes.</b> The API server restores this role and its binding on restart, so edits are reverted. Their unused permissions are not removal candidates.</p>`;
  else if (roleManaged(b)) h += `<p class="advice"><b>${esc(b.role.name)} is managed by Kubernetes.</b> The API server restores it on restart, so it cannot be narrowed. The binding is yours: remove it, or bind a role of your own that grants only what was used.</p>`;
  else if (b.managed && b.managed.binding) h += `<p class="advice"><b>${esc(b.binding.kind)} ${esc(b.binding.name)} is managed by Kubernetes.</b> The API server restores it on restart, so it stays. The role is yours: edit its rules.</p>`;
  h += newLines(b, model);
  if (offer) h += `<p class="actions"><button class="link" type="button" data-except="binding" data-b="${index}">Except everything unused in ${esc(b.role.name)}…</button></p>`;
  return h + rules.map((r, ri) => ruleSection(node, b, r, model, index, ri)).join('') + `</section>`;
}

/* "Role traefik via ClusterRoleBinding traefik", or for all findings of an identity, every binding of it. */
export const grantText = e => e.scope.kind === 'subject' ? 'every binding of this identity' : `${e.role.kind} ${e.role.name} via ${e.binding.kind} ${e.binding.name}`;

/* The exceptions in force for this identity, each with what it covers, until when, who set it and why. */
function exceptionsSection(node, model) {
  const mine = [...model.exceptions.values()].filter(e => subjectKey(e.subject) === node.skey);
  if (!mine.length) return '';
  return `<h3>Exceptions</h3><ul class="exceptions">` + mine.map(e => `<li>${markHtml('excepted')}<div>`
    + `<b>${esc(sentence(scopeText(e.scope)))}</b><span>${esc(grantText(e))}</span>`
    + `<small>${esc([sentence(untilText(e)), e.createdBy && 'by ' + e.createdBy, e.reason].filter(Boolean).join(' · '))}</small></div>`
    + (model.readOnly ? '' : `<button class="mini" type="button" data-remove="${esc(e.id)}" aria-label="${esc(`Remove the exception for ${scopeText(e.scope)}`)}">Remove</button>`)
    + `</li>`).join('') + `</ul>`;
}

/* ---------- except: what a clicked action covers, and the dialog that asks for how long and why ---------- */
// labels for the server's exception durations; a month is the default, long enough for a monthly job to show up
const DURATION_LABELS = { '7d': '1 week', '30d': '1 month', never: 'Forever' };
const DEFAULT_DURATION = '30d';

const identityOf = node => node.type === 'workload' ? `${node.ns}/${node.sa}` : node.ns === CLUSTER ? node.name : `${node.ns}/${node.name}`;
const unusedOf = b => (b.rules || []).reduce((n, r) => n + unusedIn(r), 0);

/* What an except action in the panel of node covers: the request bodies (without duration and reason), how many findings
   they hide, and names for it: label for the scope switch, what for the dialog's head, short for the toast. el is a button
   of the panel with data-except, or a never-used verb in the pinned chain with data-refs: [rule, permission] indexes into
   binding b. */
export function exceptTarget(el, node) {
  const d = el.dataset, subject = node.subject.subject;
  if (d.except === 'subject') return { kind: 'subject', bodies: [{ subject, scope: { kind: 'subject' } }], count: node.stats.unused };
  const bi = +d.b, b = bindingsOf(node.subject)[bi], body = { subject, binding: b.binding, role: b.role };
  if (d.except === 'binding') {
    const what = `everything unused in ${b.role.name}`;
    return { kind: 'binding', bodies: [{ ...body, scope: { kind: 'binding' } }], count: unusedOf(b), label: 'This role', what, short: what };
  }
  if (d.except === 'rule') {
    const r = b.rules[+d.r], what = `rule ${r.ruleIndex} of ${b.role.name}`;
    return { kind: 'rule', bodies: [{ ...body, scope: { kind: 'rule', ruleIndex: r.ruleIndex } }], count: unusedIn(r), label: 'This rule', what, short: what };
  }
  // one permission, or the several a verb in the chain stands for: one verb of a row of resources, maybe from several rules
  const refs = d.refs ? d.refs.split(' ').map(ref => ref.split('.').map(Number)) : [[+d.r, +d.p]];
  const perms = refs.map(([ri, pi]) => ({ r: b.rules[ri], p: b.rules[ri].permissions[pi] }));
  const bodies = perms.map(({ r, p }) => ({ ...body, scope: p.nonResourceURL
    ? { kind: 'permission', ruleIndex: r.ruleIndex, verb: p.verb, nonResourceURL: p.nonResourceURL }
    : { kind: 'permission', ruleIndex: r.ruleIndex, verb: p.verb, apiGroup: p.apiGroup || '', resource: p.resource } }));
  const names = [...new Set(perms.map(x => permName(x.p)))], rules = [...new Set(perms.map(x => x.r.ruleIndex))];
  const verb = perms[0].p.verb, n = bodies.length;
  return {
    kind: 'permission', bodies, count: n, label: n === 1 ? 'This permission' : `These ${n} permissions`,
    what: `${verb} ${names.length > 3 ? names.slice(0, 3).join(', ') + ` +${names.length - 3}` : names.join(', ')} · ${rules.length === 1 ? 'rule' : 'rules'} ${rules.join(', ')} of ${b.role.name}`,
    short: n === 1 ? `${verb} ${names[0]}` : `${n} permissions`,
  };
}

/* The dialog's words for a scope (all: every finding of the identity) and a duration: the target in its head, the effect
   under the scope switch, the date under the durations, and the submit button. */
export function exceptText(target, node, all, duration) {
  const who = identityOf(node), total = node.stats.unused, rest = Math.max(0, total - target.count);
  const effect = all
    ? (total === 1 ? `Hides the 1 unused permission of ${who}, and any that appear later.` : `Hides all ${total} unused permissions of ${who}, including ones that appear later.`)
    : `Hides ${plural(target.count, 'finding')}.` + (rest ? ` ${rest} other${rest === 1 ? '' : 's'} of ${who} stay${rest === 1 ? 's' : ''} flagged.` : '');
  return {
    what: all ? 'every unused permission' : target.what, who, effect,
    until: duration && duration.ms ? `Warns again on ${dateText(new Date(Date.now() + duration.ms).toISOString())}.` : 'Never warns again.',
    action: all ? `Except all of ${node.siblings > 0 ? node.sa : node.name}` : `Except ${plural(target.count, 'permission')}`,
  };
}

const segment = (name, value, label, checked, disabled = false) => `<label title="${esc(label)}"><input type="radio" name="${name}" value="${esc(value)}"${checked ? ' checked' : ''}${disabled ? ' disabled' : ''}>`
  + `<span>${esc(label)}</span></label>`;
/* The dialog's subtitle: what is excepted, then whose, a name that wraps only if it is wider than the dialog. */
export const targetHtml = (t, cluster) => `${esc(t.what)} · <span class="who">${esc(t.who)}</span>${inCluster(cluster)}`;
// on a page of every cluster, a dialog names the one it is about
const inCluster = cluster => cluster ? ` in cluster <b>${esc(cluster)}</b>` : '';
// why a duration that never lapses is not offered for all findings of an identity
export const NEVER_WHY = 'Forever is not offered for all findings: anything granted to it later would stay hidden for good.';

/* The except dialog: for a finding, a switch between it and all findings of the identity; for all findings, no switch,
   and no duration that never lapses. A month is chosen; Enter in the reason saves. The words that follow the choices come from exceptText. */
export function exceptForm(target, node, model) {
  const durations = model.exceptionDurations, chosen = (durations.find(d => d.name === DEFAULT_DURATION) || durations[0]).name;
  const all = target.kind === 'subject', t = exceptText(target, node, all, durations.find(d => d.name === chosen));
  const scope = all ? `<p class="hint effect">${esc(t.effect)}</p>`
    : `<fieldset class="field"><legend>Scope</legend><div class="seg">${segment('scope', 'target', target.label, true)}${segment('scope', 'subject', node.siblings > 0 ? 'All of its ServiceAccount' : `All of this ${node.type === 'workload' ? 'workload' : 'identity'}`, false)}</div>`
      + `<p class="hint effect">${esc(t.effect)}</p></fieldset>`;
  return `<form class="except" novalidate><header><div><h2 id="exceptTitle">Add exception</h2><p id="exceptTarget" class="target">${targetHtml(t, model.cluster)}</p></div>`
    + `<button class="btn icon" type="button" data-cancel aria-label="Close"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4.5 4.5 7 7M11.5 4.5l-7 7"/></svg></button></header>`
    + `<div class="body">${scope}`
    + `<fieldset class="field"><legend>Duration</legend><div class="seg">${durations.map(d => segment('duration', d.name, DURATION_LABELS[d.name] || (d.ms ? d.label : 'Forever'), d.name === chosen, all && !d.ms)).join('')}</div>`
    + `<p class="hint until">${esc(t.until)}</p><p class="hint never-why"${all ? '' : ' hidden'}>${esc(NEVER_WHY)}</p></fieldset>`
    + `<div class="field"><label for="exceptReason">Reason <span>(optional)</span></label>`
    + `<input id="exceptReason" name="reason" type="text" maxlength="200" autocomplete="off" spellcheck="false" placeholder="e.g. monthly backup job"></div>`
    + `<p class="error" role="alert" hidden></p></div>`
    + `<footer><p>Visible to everyone using this page. Nothing changes in the cluster.</p>`
    + `<div class="buttons"><button class="btn" type="button" data-cancel>Cancel</button><button class="btn primary" type="submit">${esc(t.action)}</button></div></footer></form>`;
}

function pathList(node) {
  const step = (kind, name, detail) => `<li>${iconHtml(kind)}<div><span>${esc(kind)}</span><code>${esc(name)}</code><small>${detail}</small></div></li>`;
  let h = '';
  if (node.type === 'workload') {
    const names = esc(node.pods.slice(0, 2).join(', ')) + (node.pods.length > 2 ? ` +${node.pods.length - 2}` : '');
    h += step(node.kind, node.name, node.kind === 'Pod' ? 'bare pod, no controller' : `${plural(node.pods.length, 'pod')} · ${names}`)
      + step('ServiceAccount', `${node.ns}/${node.sa}`, 'the identity its pods use against the API server');
  } else {
    h += step(node.kind, (node.ns === CLUSTER ? '' : node.ns + '/') + node.name, node.podless ? 'no running pod uses it' : node.kind === 'ServiceAccount' ? 'workloads were not read' : node.twin ? 'the username of a ServiceAccount' : 'a user or group, not a pod');
  }
  for (const b of bindingsOf(node.subject)) {
    const scope = b.binding.kind === 'ClusterRoleBinding' ? 'cluster-wide' : `in namespace ${esc(b.binding.namespace || node.ns)}`;
    h += step(b.binding.kind, b.binding.name, `grants ${esc(b.role.kind)} ${esc(b.role.name)} ${scope}`);
  }
  return `<ol class="path">${h}</ol>`;
}

/* A ServiceAccount that some bindings name by its username is two subjects of the report, and each panel shows half. */
function twinText(node, model) {
  const twin = node.twin && model.byId.get(node.twin);
  if (!twin) return '';
  const go = label => `<button class="link" type="button" data-id="${esc(twin.id)}">${label}</button>`;
  if (node.kind === 'User') return `<p class="advice"><b>This is a ServiceAccount.</b> These bindings name it by its username. ${go(`Show ${twin.type === 'workload' ? esc(twin.name) : 'the ServiceAccount'}`)}</p>`;
  return `<p class="advice"><b>It holds more.</b> Other bindings name this ServiceAccount by its username, and what they grant is not counted here. ${go('Show it')}</p>`;
}

export function drawPanel(panel, node, model) {
  const t = node.stats;
  const where = node.type === 'workload' ? `${node.kind} in ${node.ns}` : `${node.kind}${node.ns === CLUSTER ? ', cluster-wide' : ' in ' + node.ns}${node.podless ? ' · no running pod' : ''}`;
  let h = `<button class="btn icon close" type="button" aria-label="Close details"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4 4 8 8M12 4l-8 8"/></svg></button>`
    + `<div class="head">${iconHtml(node.kind)}<div><p class="where">${esc(where)}</p><h2 tabindex="-1">${esc(node.name)}</h2></div></div>`;
  h += twinText(node, model);
  if (t.total) {
    const observed = model.observed, preset = model.preset;
    h += `<p class="lede">${summary(node, model)}</p>`
      + `<p class="span">${model.idle ? `Counted as used only if used in ${esc(preset.last)} of ${observed} of audit log.`
        : `Observed over ${observed} of audit log${!preset ? '.' : model.blocked ? `, less than the ${esc(preset.label)} threshold: unused permissions are held until the log covers it.`
          : `, as long as the ${esc(preset.label)} threshold, so any request in it counts as use.`}`}</p>` + meter(t)
      + `<div class="counts"><span>${markHtml('used')}<b>${t.used}</b> used</span>${model.unjudged ? '' : `<span>${markHtml('unused')}<b>${t.unused}</b> ${esc(model.unusedLabel)}</span>`}`
      + (t.excepted ? `<span title="Unused, kept on purpose by an exception">${markHtml('excepted')}<b>${t.excepted}</b> excepted</span>` : '')
      + (t.managed ? `<span title="${esc(MANAGED_TIP)}">${markHtml('managed')}<b>${t.managed}</b> managed by Kubernetes</span>` : '')
      + (t.unobs ? `<span>${markHtml('unobs')}<b>${t.unobs}</b> ${model.unjudged ? 'not judged' : 'unobservable'}${t.fresh ? `, ${t.fresh} too new to judge` : ''}</span>` : '') + `</div>`;
    const except = t.unused && !model.readOnly
      ? `<button class="btn" type="button" data-except="subject">${markHtml('excepted')}Except all for ${node.siblings > 0 ? `ServiceAccount ${esc(node.sa)}` : `this ${node.type === 'workload' ? 'workload' : 'identity'}`}…</button>` : '';
    const plan = planSubject(node) ? `<button class="btn" type="button" data-plan aria-haspopup="dialog"${model.held ? ` disabled title="${esc(`No roles to generate: what it did not use is ${model.unjudged}`)}"` : ''}>Generate roles</button>` : '';
    if (except || plan) h += `<p class="identity-actions">${except}${plan}</p>`;
  } else {
    h += `<p class="lede empty">No RBAC binding in this report names this ${node.twin ? 'ServiceAccount as one' : 'identity'}, so there is nothing to trim${node.twin ? ' here' : ''}.</p>`;
  }
  // what to do first, then the dangerous rows, then the rules that explain them, then how the identity gets them
  if (node.removals.length) h += `<h3>What to do</h3>` + node.removals.map(r => removalAdvice(node, r, model.within)).join('');
  h += dangerSection(node, model);
  const bindings = bindingsOf(node.subject);
  if (bindings.length) h += `<h3>Rules by role</h3>` + bindings.map((b, i) => roleSection(node, model, b, i)).join('');
  h += `<h3>Access chain</h3>` + pathList(node) + exceptionsSection(node, model);
  panel.innerHTML = h;
  panel.scrollTop = 0;
}

/* ---------- generate roles: the plan generate writes for the identity, in a dialog ---------- */
/* The identity as the plan API names it, ServiceAccount:<namespace>/<name> or User:<name>; '' for a group, which gets none. */
export function planSubject(node) {
  const s = node.subject && node.subject.subject;
  if (!s || (s.kind !== 'User' && s.kind !== 'ServiceAccount')) return '';
  return s.kind === 'ServiceAccount' ? `ServiceAccount:${s.namespace}/${s.name}` : `User:${s.name}`;
}

/* What a plan does, read from its YAML: the roles it creates, each a document of its own, and the bindings its comments
   list under Leaves. */
function planText(yaml) {
  const lines = yaml.split('\n'), at = lines.indexOf('# Leaves:');
  const roles = lines.filter(l => /^kind: "(Cluster)?Role"$/.test(l)).length;
  let leaves = 0;
  while (at >= 0 && (lines[at + 1 + leaves] || '').startsWith('#   ')) leaves++;
  const create = `${plural(roles, 'role')} of its own, each with a binding`, leave = plural(leaves, 'binding');
  if (roles && leaves) return `Creates ${create}, and takes it out of ${leave}.`;
  if (roles) return `Creates ${create}.`;
  if (leaves) return `Takes it out of ${leave}: it needs nothing they grant.`;
  return 'Changes nothing: the comments say why.';
}
/* What to check before the plan is applied, from the Notes of its comments: access it takes away that the audit log could
   not show, such as the other namespaces of a cluster-wide grant. */
function planNotes(yaml) {
  const lines = yaml.split('\n'), notes = [];
  for (let i = lines.indexOf('# Notes:') + 1; i > 0 && (lines[i] || '').startsWith('#   '); i++) notes.push(lines[i].slice(4));
  const list = notes.filter(n => n !== 'nothing to change').map(n => esc(sentence(n).replace(/[^.]$/, '$&.')));
  if (!list.length) return '';
  return `<div class="warn"><b>Check before you apply it</b>${list.length > 1 ? `<ul>${list.map(n => `<li>${n}</li>`).join('')}</ul>` : `<p>${list[0]}</p>`}</div>`;
}

const CLOSE = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4.5 4.5 7 7M11.5 4.5l-7 7"/></svg>';
/* The dialog for plan: { yaml, file, url } to show, copy and download, or { error, status } from the server, 422 when the
   identity gets no plan. It follows the threshold the panel shows. */
export function planHtml(node, model, plan) {
  const s = node.subject.subject, prefix = planSubject(node) + ': no plan: ';
  const idle = model.preset ? `unused means idle ${model.preset.label}` : 'unused means never in the log';
  let body, footer;
  if (plan.yaml != null) {
    body = `<p id="planWhat" class="what">${esc(planText(plan.yaml))}</p>${planNotes(plan.yaml)}${yamlBlock(plan.yaml, ' tabindex="0" aria-label="The plan as YAML"')}`;
    footer = `<p>Nothing changes in the cluster until you apply it. The comments list what it drops and the steps, in order; they read it as <code>${esc(plan.file)}</code>.</p>`
      + `<div class="buttons"><button class="btn" type="button" data-copy>Copy</button>`
      + `<a class="btn primary" href="${esc(plan.url)}" download="${esc(plan.file)}">Download ${esc(plan.file)}</a></div>`;
  } else {
    body = plan.status === 422 && plan.error.startsWith(prefix)
      ? `<p id="planWhat" class="advice"><b>No plan.</b> ${esc(sentence(plan.error.slice(prefix.length)))}</p>`
      : `<p id="planWhat" class="error" role="alert">${esc(plan.error)}</p>`;
    footer = `<div class="buttons"><button class="btn" type="button" data-cancel>Close</button></div>`;
  }
  return `<div class="plan"><header><div><h2 id="planTitle">Least-privilege roles for <span class="who">${esc(identityOf(node))}</span></h2>`
    + `<p class="target">${esc(s.kind)}${inCluster(model.cluster)} · ${esc(idle)}</p></div>`
    + `<button class="btn icon" type="button" data-cancel aria-label="Close">${CLOSE}</button></header>`
    + `<div class="body">${body}</div><footer>${footer}</footer></div>`;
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
  try { if (!document.execCommand('copy')) throw new Error('copy refused'); } finally { area.remove(); }
}

/* Answers a click on a copy button inside the panel; node is the one the panel shows. */
export function handleCopy(button, node) {
  const text = button.dataset.binding != null
    ? narrowedRules(bindingsOf(node.subject)[+button.dataset.binding])
    : button.closest('.advice').nextElementSibling.textContent;
  copyWith(button, text);
}

/* Copies text, and says on button whether it did. */
export function copyWith(button, text) {
  const label = button.textContent;
  const done = ok => { button.textContent = ok ? 'Copied' : 'Copy failed'; setTimeout(() => { button.textContent = label; }, 1300); };
  copyText(text).then(() => done(true), () => done(false));
}
