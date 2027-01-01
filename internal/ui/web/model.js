/* The view from GET /api/v1/view, joined into map nodes: one per workload, one per identity that no workload runs as. */

export const CLUSTER = '*';
// The server marks the identities that count as system. A workload whose account is granted nothing is in no report, so
// it goes by its namespace.
const SYSTEM_NS = 'kube-system';

export const subjectKey = s => s.kind === 'ServiceAccount' ? `sa:${s.namespace}/${s.name}` : `${s.kind.toLowerCase()}:${s.name}`;
/* A binding may name a ServiceAccount as a User, by its username. The report has a subject for each spelling: this is the
   key of the other one, or null. */
const SA_USER = 'user:system:serviceaccount:';
function otherKey(skey) {
  if (skey.startsWith('sa:')) return SA_USER + skey.slice(3).replace('/', ':');
  const m = skey.startsWith(SA_USER) && /^([^:]+):([^:]+)$/.exec(skey.slice(SA_USER.length));
  return m ? `sa:${m[1]}/${m[2]}` : null;
}
export const bindingKey = b => `${b.kind}/${b.namespace || ''}/${b.name}`;
export const roleKey = b => `${b.role.kind}/${b.role.kind === 'Role' ? b.role.namespace || b.binding.namespace || '' : ''}/${b.role.name}`;

const VERBS = ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete', 'deletecollection'];
export const verbOrder = verb => { const i = VERBS.indexOf(verb); return i < 0 ? VERBS.length : i; };

export const bindingsOf = subject => (subject && subject.bindings) || [];

// What the collector saw; with an idle threshold the report's window starts at the threshold instead.
export const observedWindow = (w = {}) => ({ start: w.observedFrom || w.start, end: w.end });

/* "45m", "1h 30m", "2 days 14h": how long ms is. Never rounded up, so a log a little short of a threshold does not read
   as long as it. */
export function lengthOf(ms) {
  const mins = Math.floor(ms / 60000);
  if (!(mins > 0)) return 'no time';
  if (mins < 60) return `${mins}m`;
  if (mins < 48 * 60) return `${Math.floor(mins / 60)}h ${mins % 60}m`;
  const days = Math.floor(mins / 1440), hours = Math.floor(mins % 1440 / 60);
  return `${days} days` + (hours ? ` ${hours}h` : '');
}
/* How long a window is, from its start to its end. */
export const span = window => lengthOf(new Date(window.end) - new Date(window.start));
/* How long the audit log covered, in ms: the server's coverage, which leaves out the stretches it was not read or held
   nothing, else the whole span. NaN without a window. */
export function coveredOf(view) {
  const c = view && view.coverage;
  if (c && Number.isFinite(c.covered)) return c.covered * 1000;
  const w = observedWindow((view && view.report && view.report.window) || {});
  return new Date(w.end) - new Date(w.start);
}

/* "2h 14m ago" */
export function agoText(iso, now = Date.now()) {
  const ms = now - new Date(iso);
  return `${ms < 60000 ? 'under a minute' : lengthOf(ms)} ago`;
}
/* The head of the warnings of a view that proposes nothing, the first of which say why: how long ago RBAC was read.
   The server names only times, so that a held view keeps its bytes while it ages. */
export const heldHead = (held, now = Date.now()) => `Nothing is proposed. RBAC was read ${agoText(held.rbacReadAt, now)}.`;

/* A length in words, for a threshold: { label: '1 week', last: 'the last week' }. */
export function lengthText(ms) {
  const days = ms / 864e5;
  for (const [n, unit] of [[30, 'month'], [7, 'week'], [1, 'day']]) {
    const k = days / n;
    if (Number.isInteger(k) && k > 0) return { label: `${k} ${unit}${k === 1 ? '' : 's'}`, last: k === 1 ? `the last ${unit}` : `the last ${k} ${unit}s` };
  }
  const h = Math.round(ms / 36e5);
  return { label: `${h} hour${h === 1 ? '' : 's'}`, last: h === 1 ? 'the last hour' : `the last ${h} hours` };
}

/* Kubernetes manages its built-in roles and bindings, labelled kubernetes.io/bootstrapping=rbac-defaults or annotated
   rbac.authorization.kubernetes.io/autoupdate=true: it relies on them, and the API server restores the annotated ones on
   restart. When it manages both the binding and its role, the binding's unused permissions are not removal candidates. A
   binding of the operator's own to such a role still is one: it can be removed, or pointed at a narrower role. And of a
   binding it manages alone, the permissions are candidates, by an edit of the role, though the binding itself stays. */
export const roleManaged = b => !!(b.managed && b.managed.role);
export const managedBinding = b => !!(b.managed && b.managed.role && b.managed.binding);
export const MANAGED_TIP = 'Managed by Kubernetes: a built-in role (label kubernetes.io/bootstrapping=rbac-defaults or annotation rbac.authorization.kubernetes.io/autoupdate=true). Kubernetes relies on it and restores it on restart, so edits are reverted.';

/* The class of a permission's mark: used, unused (a removal candidate), managed (unused, but Kubernetes restores it),
   excepted (unused, kept on purpose by an exception) or unobs. */
export const verdictClass = (verdict, managed = false) => verdict === 'Used' ? 'used' : verdict === 'Unused' ? (managed ? 'managed' : 'unused')
  : verdict === 'Excepted' ? 'excepted' : 'unobs';

/* The heldSince, { by, at }, of a permission that waiting lets the log judge, else null: a second reason would stay. A log
   shorter than the threshold grows in the same wait. */
export function newOf(p) {
  const since = p.verdict === 'Unobservable' && p.heldSince;
  return since && since.by !== 'none' && (p.reason || '').split('; ').filter(why => !why.endsWith(' idle threshold')).length < 2 ? since : null;
}
/* Latest first; no time is later than any. */
export const byLatest = (a, b) => (a.at || '~') < (b.at || '~') ? 1 : -1;

/* When the log covers ms after at, so that a threshold of ms can judge what is held since: the stretches it lacks do not count. */
export function judgedFrom(at, ms, window) {
  const time = (iso, none) => iso ? +new Date(iso) : none, since = time(at), end = time(window.end);
  let day = since + ms, upTo = since;
  const holes = (window.gaps || []).filter(g => !g.class).map(g => [time(g.from, since), Math.min(time(g.to, end), end)]);
  for (const [from, to] of holes.sort((a, b) => a[0] - b[0])) if (to > upTo) { day += to - Math.max(from, upTo); upTo = to; }
  return day;
}

const SINCE = {
  read: 'First read',
  unread: 'Changed, or may have, while no collector ran, and read again',
  own: 'Its role or binding was created or changed',
  log: 'Its ServiceAccount was created',
};
/* "First read 2h ago. Can be judged from 30 Dec at the earliest." The whole window never judges what was added in it, so
   there the default threshold is named. */
export function newText({ by, at }, model, when, now = Date.now()) {
  if (!at) return 'Added or changed after the collector\'s last read, so not dated yet.';
  const judge = model.preset || model.idlePresets.find(p => p.name === '7d');
  const day = dateText(Math.max(judgedFrom(at, judge.ms, model.report.window), now));
  return `${SINCE[by]} ${when(at)}. Can be judged from ${day} at the earliest${model.preset ? '' : `, with the ${judge.label} threshold`}.`;
}

/* What marks a permission as dangerous: its High or Critical risk, when nobody uses it and the operator can remove it. */
export const dangerOf = (p, managed = false, names = null) => p.risk && p.risk.level !== 'Medium' && verdictClass(p.verdict, managed) === 'unused'
  ? (names ? { ...p.risk, names } : p.risk) : null;
/* Whether it is as dangerous, but not to remove: the log cannot tell, or an exception keeps it. */
const stillDangerous = p => !!p.risk && p.risk.level !== 'Medium' && (p.verdict === 'Unobservable' || p.verdict === 'Excepted');
/* What a danger gives, from the catalogue; a rule that names its objects (resourceNames) reaches only those. */
export function dangerText(id, catalogue, names) {
  if (!(names && names.length)) return catalogue[id];
  const list = names.length > 3 ? `${names.slice(0, 3).join(', ')} and ${names.length - 3} more` : names.join(', ');
  return id === 'read-secrets' ? `Reads the credentials in the Secrets it names: ${list}.` : `${catalogue[id]} Only for the objects it names: ${list}.`;
}
export const dangerTip = (risk, catalogue) => `${risk.level}: ${dangerText(risk.id, catalogue, risk.names)}`;

/* unused counts only the unused permissions the operator can remove; managed and excepted count the rest. danger counts
   the unused ones marked as dangerous, and fresh those too new to judge. */
export function countPerms(subject) {
  const c = { used: 0, unused: 0, managed: 0, excepted: 0, unobs: 0, total: 0, danger: 0, fresh: 0 };
  for (const b of bindingsOf(subject)) for (const r of b.rules || []) for (const p of r.permissions || []) {
    c.total++;
    c[verdictClass(p.verdict, managedBinding(b))]++;
    if (dangerOf(p, managedBinding(b))) c.danger++;
    if (newOf(p)) c.fresh++;
  }
  return c;
}

// A rule that other subjects still use through the same role stays in the role, whatever this subject did with it.
export const staysInRole = rule => !!rule.staysInRole;
// Another rule of this subject allowed every request it allowed: it can go whole, so it is not one to narrow.
export const redundant = rule => rule.verdict === 'Redundant';

/* The rules of its roles that the operator can edit, by what to do with each. */
function countActions(subject) {
  const a = { remove: 0, narrow: 0, redundant: 0 };
  for (const b of bindingsOf(subject)) for (const r of b.rules || []) {
    const action = r.suggestion && r.suggestion.action;
    if (staysInRole(r) || roleManaged(b)) continue;
    if (redundant(r)) a.redundant++; else if (action === 'RemoveRule') a.remove++; else if (action === 'NarrowRule') a.narrow++;
  }
  return a;
}

/* Removal candidates, most to remove first: identities with a binding nobody used, which can be deleted whole, then by
   the never-used permissions they can remove. */
export function rankCandidates(nodes) {
  const whole = n => n.removals.some(r => r.whole);
  return nodes.filter(n => n.lead && n.stats.unused > 0)
    .sort((a, b) => whole(b) - whole(a) || b.stats.unused - a.stats.unused || a.name.localeCompare(b.name));
}
/* "delete 2 bindings · 27 never used" */
export function candidateText(n, unusedLabel = 'never used') {
  const whole = n.removals.filter(r => r.whole).length, leave = n.removals.length - whole;
  return [whole && `delete ${whole === 1 ? 'a binding' : whole + ' bindings'}`, leave && `leave ${leave === 1 ? 'a binding' : leave + ' bindings'}`,
    `${n.stats.unused} ${unusedLabel}`, n.siblings && `shared with ${n.siblings} other workload${n.siblings === 1 ? '' : 's'}`].filter(Boolean).join(' · ');
}

/* The dangerous permissions as the switch leaves them, each row with the node of its identity. A broad group, such as
   system:authenticated, is never hidden: everyone holds what it holds. hidden counts the rows the switch hides, n the
   ones to remove, narrow or review: every row but those an exception keeps. */
export function dangerLists(model, hideSystem) {
  let hidden = 0;
  const pick = rows => rows.filter(row => {
    const shown = row.everyone || !hideSystem || !row.node.system;
    if (!shown) hidden++;
    return shown;
  });
  const d = model.dangers, remove = pick(d.remove), narrow = pick(d.narrow), review = pick(d.review);
  return { remove, narrow, review, kept: pick(d.kept), hidden, n: remove.length + narrow.length + review.length };
}
/* Who keeps a row of the excepted dangers and until when, once per exception: "Excepted until 21 Dec by ruslan: monthly backup". */
export function keptText(row, exceptions) {
  return [...new Set(row.permissions.map(p => p.exception))].map(id => exceptedTip(exceptions.get(id))).join('; ');
}
/* "a; b; +3 more": the first of the reasons the audit log cannot show something. */
export function reasonsText(why, max = 2) {
  const all = plainTimes(why).split('; ');
  return all.slice(0, max).join('; ') + (all.length > max ? `; +${all.length - max} more` : '');
}
/* The safe action of a row: what to do, and the note that explains it. A wildcard is partly in use: only its dangers go,
   once the uses the log cannot show are ruled out. */
export function actionOf(row, wildcard) {
  const ref = o => `${o.kind} ${o.namespace ? o.namespace + '/' : ''}${o.name}`;
  if (row.action === 'RemoveSubject') {
    // nothing the binding grants was used by any of its subjects: it goes whole
    return row.whole ? { text: `Delete ${ref(row.binding)}`, note: '' } : { text: `Take it out of ${ref(row.binding)}`, note: 'Delete the binding if it has no other subject.' };
  }
  const check = row.why ? ', after checking for uses the log misses' : '', missed = row.why ? ` The log cannot show: ${reasonsText(row.why, 1)}.` : '';
  if (row.action === 'EditRole') {
    const where = row.targets.map(t => `${ref(t.role)}, rule ${t.ruleIndex}`).join('; ');
    return { text: (wildcard ? `Replace the wildcard in ${where}` : `Remove from ${where}`) + check,
      note: (wildcard ? 'List only what the identity uses. ' : '') + 'No other identity needs it there.' + missed };
  }
  return { text: `Give it its own role ${wildcard ? 'with only what it uses' : 'without this'}` + check,
    note: `${ref(row.role)} stays as it is: others need it, or an edit would not last.${missed}` };
}
/* The rows of each identity together, identities in the order of their first row. */
export function byIdentity(rows) {
  const groups = new Map();
  for (const r of rows) {
    const group = groups.get(r.node.id);
    if (group) group.push(r); else groups.set(r.node.id, [r]);
  }
  return [...groups.values()];
}
export const permName = p => p.nonResourceURL || p.resource + (p.apiGroup ? '.' + p.apiGroup : '');
/* What a risk row names of its identity's report: binding key -> { b, rules: rule index -> rule }. */
const grantsOf = subject => new Map(bindingsOf(subject).map(b => [bindingKey(b.binding), { b, rules: new Map((b.rules || []).map(r => [r.ruleIndex, r])) }]));
export const namesOf = rule => (rule && rule.rule && rule.rule.resourceNames) || null;
/* "get, list secrets, configmaps; create pods; +2 more": resources that share their verbs go together, max of them shown. */
export function permissionsText(permissions, max = 3) {
  const verbs = new Map(), names = new Map();
  for (const p of permissions) verbs.set(permName(p), [...new Set([...(verbs.get(permName(p)) || []), p.verb])]);
  for (const [name, list] of verbs) { const k = list.join(', '); names.set(k, [...(names.get(k) || []), name]); }
  let room = max;
  const shown = [...names].flatMap(([list, of]) => { const take = of.slice(0, room); room -= take.length; return take.length ? [`${list} ${take.join(', ')}`] : []; });
  return [...shown, ...(verbs.size > max ? [`+${verbs.size - max} more`] : [])].join('; ');
}

/* One row per set of resources that share an API group, the object names that limit them (only, null for every object) and
   the same verdict and danger for every verb. A verb that several rules grant with different verdicts puts its resource in
   more than one row, so that no verdict hides another. Each verb keeps refs, [rule, permission] indexes into the binding of
   its never-used permissions, which are what excepting it covers, its newOf, and risky: whether it is stillDangerous. */
export function groupRows(binding) {
  const managed = managedBinding(binding);
  const resources = new Map();
  (binding.rules || []).forEach((rule, ri) => (rule.permissions || []).forEach((p, pi) => {
    const name = p.nonResourceURL || p.resource, group = p.nonResourceURL ? 'url' : (p.apiGroup || ''), objects = namesOf(rule);
    const only = objects && [...new Set(objects)].sort(), key = JSON.stringify([group, name, only]);
    if (!resources.has(key)) resources.set(key, []);
    const parts = resources.get(key), fits = part => !part.verbs.has(p.verb) || part.verbs.get(p.verb).verdict === p.verdict;
    let part = parts.find(fits);
    if (!part) parts.push(part = { group, name, only, verbs: new Map() });
    const seen = part.verbs.get(p.verb), refs = p.verdict === 'Unused' ? [[ri, pi]] : [];
    const danger = dangerOf(p, managed, objects), fresh = newOf(p), risky = stillDangerous(p);
    if (!seen) part.verbs.set(p.verb, { verb: p.verb, verdict: p.verdict, count: p.count || 0, exception: p.exception, refs, danger, fresh, risky });
    else {
      seen.count += p.count || 0;
      seen.refs = seen.refs.concat(refs);
      seen.risky = seen.risky || risky;
      seen.fresh = seen.fresh && fresh && [seen.fresh, fresh].sort(byLatest)[0];
      if (danger && (!seen.danger || danger.level === 'Critical')) seen.danger = danger;
    }
  }));
  const rows = new Map();
  for (const res of [...resources.values()].flat()) {
    const verbs = [...res.verbs.values()].sort((a, b) => verbOrder(a.verb) - verbOrder(b.verb));
    const signature = JSON.stringify([res.group, res.only, ...verbs.map(v => [v.verb, v.verdict, v.danger && v.danger.level, v.danger && v.danger.id, v.fresh])]);
    const row = rows.get(signature);
    if (!row) rows.set(signature, { group: res.group, names: [res.name], only: res.only, managed, verbs: verbs.map(v => ({ ...v })) });
    else { row.names.push(res.name); row.verbs.forEach((v, i) => { v.count += verbs[i].count; v.refs = v.refs.concat(verbs[i].refs); v.risky = v.risky || verbs[i].risky; }); }
  }
  return [...rows.values()];
}

/* What search finds a node by: its own names (name, namespace, ServiceAccount), then the roles, bindings and resources
   its identity holds. */
function searchIndex(n) {
  const roles = new Set(), bindings = new Set(), resources = new Set();
  for (const b of bindingsOf(n.subject)) {
    roles.add(b.role.name);
    bindings.add(b.binding.name);
    for (const r of b.rules || []) for (const p of r.permissions || []) if (p.resource !== '*') resources.add(p.nonResourceURL || p.resource);
  }
  const lower = set => [...set].map(v => [v, v.toLowerCase()]);
  return { name: n.name.toLowerCase(), own: [n.ns === CLUSTER ? '' : n.ns, n.sa || ''].join('\n').toLowerCase(),
    roles: lower(roles), bindings: lower(bindings), resources: lower(resources) };
}

/* Gives each node its search index, once: most views are never searched, so it is not part of building the model. */
export function indexNodes(nodes) { for (const n of nodes) n.find ||= searchIndex(n); }

/* Nodes matching query, best first: by name (a prefix first), namespace or ServiceAccount, then by a role, binding or
   resource they hold, which via names. */
export function search(nodes, query) {
  const term = query.trim().toLowerCase();
  if (!term) return [];
  indexNodes(nodes);
  const hits = [];
  for (const node of nodes) {
    const f = node.find, held = (list, what) => { const m = list.find(([, v]) => v.includes(term)); return m && `${what} ${m[0]}`; };
    let rank = f.name.startsWith(term) ? 0 : f.name.includes(term) ? 1 : f.own.includes(term) ? 2 : -1, via = '';
    if (rank < 0) {
      via = held(f.roles, 'role') || held(f.bindings, 'binding') || held(f.resources, 'holds');
      if (!via) continue;
      rank = via.startsWith('role') ? 3 : via.startsWith('binding') ? 4 : 5;
    }
    hits.push({ node, via, rank });
  }
  return hits.sort((a, b) => a.rank - b.rank || (b.node.type === 'workload') - (a.node.type === 'workload') || a.node.name.localeCompare(b.node.name));
}

/* Where a subject's requests are kept: per binding and rule, as the server folded them. */
export const useKey = (subject, binding, ruleIndex) => `${subjectKey(subject)}|${bindingKey(binding)}|${ruleIndex}`;
const usesBy = list => new Map((list || []).map(u => [useKey(u.subject, u.binding, u.ruleIndex), u.observed]));
/* Whether permission p, as a rule grants it, allowed the request o, as RBAC matches: pods/* is no pattern to it. */
export function covers(p, o) {
  if (p.verb !== '*' && p.verb !== o.verb) return false;
  if (p.nonResourceURL || o.nonResourceURL) {
    const url = p.nonResourceURL || '';
    return !!o.nonResourceURL && (url === '*' || url === o.nonResourceURL || (url.endsWith('*') && o.nonResourceURL.startsWith(url.replace(/\*+$/, ''))));
  }
  if (p.apiGroup !== '*' && p.apiGroup !== o.apiGroup) return false;
  const sub = o.resource.split('/')[1];
  return p.resource === '*' || p.resource === o.resource || (!!sub && p.resource === '*/' + sub);
}
/* The latest of when the requests were last seen, or null. */
export const lastSeen = list => (list || []).reduce((at, o) => !at || o.lastSeen > at ? o.lastSeen : at, null);

/* "21 Dec", or with the year when it is not this one. */
export function dateText(iso) {
  const d = new Date(iso), opts = { day: 'numeric', month: 'short' };
  if (d.getFullYear() !== new Date().getFullYear()) opts.year = 'numeric';
  return d.toLocaleDateString('en-GB', opts);
}
/* "21 Dec, 09:14" */
export const timeText = iso => `${dateText(iso)}, ${new Date(iso).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`;
/* A reason as the server writes it, with its times and lengths in the page's words: 2026-12-30T16:23:26Z as timeText, and
   312h57m as "13 days". A length counts only after a word the server puts before one, as a name may look like it. */
const STAMP = /\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ/g;
const LENGTH = /(?<=\b(?:a|covers|for|is|only|than|the|to) )(?=\d)(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?![\w/-]|[.:]\w)( (?:idle threshold|span|window)\b)?/g;
export const plainTimes = text => text.replace(STAMP, timeText).replace(LENGTH, (_, d = 0, h = 0, m = 0, of = '') => {
  const ms = ((+d * 24 + +h) * 60 + +m) * 60000, words = +m ? lengthOf(ms) : lengthText(ms).label;
  return (of ? words.replace(/^(\d+) (\w+)s$/, '$1-$2') : words) + of;
});
/* "until 21 Dec"; "with no end date" for an exception that never lapses. */
export const untilText = e => e.until ? 'until ' + dateText(e.until) : 'with no end date';
/* "Excepted until 21 Dec by ruslan: monthly backup" */
export const exceptedTip = e => e ? `Excepted ${untilText(e)}${e.createdBy ? ' by ' + e.createdBy : ''}${e.reason ? ': ' + e.reason : ''}` : 'Excepted';

/* What an exception covers, in words: "get secrets", "rule 2", "everything this binding grants" or "all findings". */
export function scopeText(scope) {
  if (scope.kind === 'subject') return 'all findings';
  if (scope.kind === 'binding') return 'everything this binding grants';
  if (scope.kind === 'rule') return `rule ${scope.ruleIndex}`;
  const what = scope.nonResourceURL || scope.resource + (scope.apiGroup ? '.' + scope.apiGroup : '');
  return `${scope.verb} ${what}`;
}

/* What the RBAC history lacks of the window, while anything unused goes by it, else null. key names the latest gap. */
export function datingText({ dating: d, window }) {
  if (!d || !d.weak) return null;
  const { at, by } = d.unbroken, parts = new Date(d.from.at) < new Date(window.start) ? [] : [`starts ${timeText(d.from.at)}`];
  if (at !== d.from.at) parts.push(at ? `has a gap that ended ${timeText(at)}` : 'ends at the collector\'s last read');
  return { key: at || by, text: `The RBAC history of this cluster ${parts.join(' and ')}` };
}

/* Nothing to draw until the collector has stored events and the report has subjects. */
export function isEmpty(view) {
  const r = view && view.report;
  if (!r || !(r.subjects || []).length) return true;
  const w = r.window || {};
  return !(w.eventsSeen || w.eventsCounted);
}

/* idle is the threshold the view was fetched with. It applies only when the server moved the window for it: a threshold
   as long as the window or longer covers the whole of it, and the labels say how long that was instead. */
export function buildModel(view, idle) {
  const report = view.report;
  const subjects = report.subjects || [];
  const subjectBy = new Map(subjects.map(s => [subjectKey(s.subject), s]));
  // subject -> binding -> { whole }: a binding nothing of which the subject used. Whole: no subject used it,
  // so it can be deleted; otherwise only the subject leaves it.
  const removable = new Map();
  for (const r of report.removableBindings || []) {
    for (const s of r.subjects || []) {
      const k = subjectKey(s);
      if (!removable.has(k)) removable.set(k, new Map());
      removable.get(k).set(bindingKey(r.binding), { whole: !!r.wholeBinding });
    }
  }
  // the rows of the Dangerous button's lists, and subject -> its own; names: the objects the row's rule names, which limit
  // the danger; whole: the row's binding can be deleted, as the identity's removals say, the ones Kubernetes maintains
  // aside; node: the one that leads the identity, set once the nodes are there
  const parts = () => ({ remove: [], narrow: [], review: [], kept: [] });
  const risks = report.risks || {}, listed = parts(), dangers = new Map(), grants = new Map();
  for (const part of Object.keys(listed)) for (const row of risks[part] || []) {
    const k = subjectKey(row.subject), bk = bindingKey(row.binding);
    if (!dangers.has(k)) { dangers.set(k, parts()); grants.set(k, grantsOf(subjectBy.get(k))); }
    const grant = grants.get(k).get(bk), r = removable.get(k) && removable.get(k).get(bk);
    const full = { ...row, node: null, names: namesOf(grant && grant.rules.get(row.ruleIndex)), whole: !!(r && r.whole && grant && !managedBinding(grant.b)) };
    listed[part].push(full);
    dangers.get(k)[part].push(full);
  }
  // subject -> the cluster-wide bindings it used in only some namespaces, which a plan narrows to those
  const confined = new Map();
  for (const c of view.confined || []) {
    const k = subjectKey(c.subject);
    confined.set(k, [...(confined.get(k) || []), c]);
  }
  // running: ServiceAccount -> how many workloads run as it
  const nodes = [], byId = new Map(), running = new Map();
  const add = (node, ...ids) => {
    node.id = ids.find(id => !byId.has(id)) || `${ids[0]}~${nodes.length}`;
    node.stats = countPerms(node.subject);
    node.actions = countActions(node.subject);
    node.dangers = dangers.get(node.skey) || parts();
    // dangerous access to remove, narrow or review: the map marks it
    node.atRisk = node.dangers.remove.length + node.dangers.narrow.length + node.dangers.review.length > 0;
    // all of its dangerous access is kept by exceptions: still dangerous, so the map has a mark for it too
    node.riskKept = !node.atRisk && node.dangers.kept.length > 0;
    node.confined = confined.get(node.skey) || [];
    // the bindings to delete or leave, those Kubernetes maintains along with their role aside: it restores them
    const mine = removable.get(node.skey);
    node.removals = bindingsOf(node.subject).flatMap(b => {
      const r = mine && mine.get(bindingKey(b.binding));
      return r && !managedBinding(b) ? [{ ...r, binding: b }] : [];
    });
    byId.set(node.id, node);
    nodes.push(node);
  };

  // Workloads that run as one ServiceAccount share its permissions: the first by name leads them, and only the lead
  // counts in totals and lists, and carries the account's dangerous rows. siblings: how many others run as it.
  const workloads = [...(view.workloads || [])].sort((a, b) => a.name.localeCompare(b.name));
  for (const w of workloads) {
    const skey = `sa:${w.namespace}/${w.serviceAccount}`, subject = subjectBy.get(skey) || null;
    add({
      type: 'workload', kind: w.kind, name: w.name, ns: w.namespace, sa: w.serviceAccount, pods: w.pods || [],
      subject, skey, system: subject ? !!subject.system : w.namespace === SYSTEM_NS, lead: !running.has(skey), siblings: 0,
    }, `${w.namespace}/${w.name}`, `${w.namespace}/${w.kind.toLowerCase()}:${w.name}`);
    running.set(skey, (running.get(skey) || 0) + 1);
  }
  for (const n of nodes) n.siblings = running.get(n.skey) - 1;
  // without the workloads (a snapshot file, or listing them failed) nobody can tell which account no pod runs as
  const workloadsRead = view.workloadsRead !== false;
  for (const s of subjects) {
    const skey = subjectKey(s.subject);
    if (running.has(skey)) continue;
    const { kind, name, namespace } = s.subject;
    const isSA = kind === 'ServiceAccount';
    add({
      type: 'identity', kind, name, ns: isSA ? namespace : CLUSTER, pods: [], podless: isSA && workloadsRead,
      subject: s, skey, system: !!s.system, lead: true, siblings: 0,
    }, isSA ? `${namespace}/${name}` : `${kind.toLowerCase()}/${name}`, isSA ? `${namespace}/sa:${name}` : `${kind.toLowerCase()}:${name}`);
  }

  // the node of the same identity under its other spelling
  const leads = new Map(nodes.filter(n => n.lead).map(n => [n.skey, n.id]));
  for (const n of nodes) n.twin = leads.get(otherKey(n.skey)) || null;
  for (const n of nodes) if (n.lead) for (const rows of Object.values(n.dangers)) for (const row of rows) row.node = n;

  // role -> ids of the nodes that hold it
  const shares = new Map();
  for (const n of nodes) for (const b of bindingsOf(n.subject)) {
    const k = roleKey(b);
    if (!shares.has(k)) shares.set(k, new Set());
    shares.get(k).add(n.id);
  }
  const seconds = list => (list || []).map(p => ({ name: p.name, ms: p.seconds * 1000, ...lengthText(p.seconds * 1000) }));
  const idlePresets = seconds(view.idlePresets), preset = idlePresets.find(p => p.name === idle) || null;
  const applied = !!(preset && report.window && report.window.observedFrom), coveredMs = coveredOf(view), observed = lengthOf(coveredMs);
  const within = applied ? ` in ${preset.last}` : preset ? ` in the ${observed} observed` : '';
  // a threshold longer than the time the log covered: the server calls nothing unused. One exactly as long leaves the
  // window as it was too, but counts it whole
  const blocked = !!preset && !applied && !(coveredMs >= preset.ms), held = view.held || null;
  return {
    report, nodes, byId, shares, dangers: listed, systemCount: nodes.filter(n => n.system).length,
    // the requests each rule allowed: in the view's window, and before an idle threshold
    used: usesBy(view.used), earlier: usesBy(view.earlier),
    idlePresets, exceptionDurations: seconds(view.exceptionDurations), dataLoss: view.dataLoss || [],
    exceptions: new Map((report.exceptions || []).map(e => [e.id, e])),
    // preset: the threshold asked for; idle: its name when it applies. observed is the time the log covered, which a
    // threshold is measured against, not its span
    preset, idle: applied ? idle : '', coveredMs, observed, within, unusedLabel: 'unused' + within, blocked,
    // false when the server did not list the workloads: an identity without one may still run in a pod
    workloadsRead: view.workloadsRead !== false,
    // set when nothing is proposed: the report's first warnings say why
    held,
    // why what was not seen used is not called unused, for the whole view, else '': a 0 would read as nothing to remove
    unjudged: held ? `not judged while ${held.staleRBAC ? 'RBAC is stale' : 'the audit log lags'}` : blocked ? `not judged until the log covers ${preset.label}` : '',
  };
}
