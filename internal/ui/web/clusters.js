/* The cluster switcher of a page that serves every cluster in a database: the cluster's name in the header becomes a
   button, and under it the list of them. A page of one cluster never loads this. */
import { $, esc } from './util.js';
import { lengthOf } from './model.js';
import { loadClusters } from './data.js';

/* A cluster's two ages in words: its stored RBAC's, and how far its log ends before that. */
export function ages(c) {
  if (!c.rbacCheckedAt) return ['No view: no RBAC is stored'];
  const rbac = c.rbacAge == null ? 'RBAC of unknown age' : `RBAC read ${c.rbacAge < 60 ? 'under a minute' : lengthOf(c.rbacAge * 1000)} ago`;
  const log = c.auditLag == null ? 'no log yet' : c.auditLag < 60 ? 'log as recent' : `log ${lengthOf(c.auditLag * 1000)} behind`;
  return [rbac, log];
}
/* The overview first, then the clusters. */
export const clusterRows = (list, current) => !list.length ? '<li class="none">No collector has stored a cluster in this database yet.</li>'
  : `<li><button type="button" data-cluster=""${current ? '' : ' aria-current="true"'}><i></i><span><b>All clusters</b><small>Which need attention</small></span></button></li>` + list.map(c =>
  `<li><button type="button" data-cluster="${esc(c.name)}"${c.name === current ? ' aria-current="true"' : ''}${c.held ? ` title="${esc(c.held.reasons.join('. '))}"` : ''}>`
  + `<i class="${c.held ? 'held' : ''}"></i><span><b>${esc(c.name)}</b><small>${esc((c.held && c.rbacCheckedAt ? 'Nothing proposed: ' : '') + ages(c).join(', '))}</small></span></button></li>`).join('');

/* popover is the page's own. current() is the cluster shown, '' for the overview of them all, and open(name) shows another. */
export function mountSwitcher(popover, current, open) {
  const name = $('#cluster'), root = document.createElement('div');
  root.className = 'clusters';
  root.innerHTML = '<button id="clusterBtn" class="btn" type="button" title="Switch cluster" aria-expanded="false" aria-controls="clusterList">'
    + '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4.5 6.5 3.5 3.5 3.5-3.5"/></svg></button>'
    + '<div id="clusterList" class="popover" hidden><p class="popover-head">Clusters in this database</p><ol></ol></div>';
  name.replaceWith(root);
  const [btn, box] = root.children;
  btn.prepend(name);
  let rows = () => '<li class="none">Loading…</li>';
  const list = popover(btn, box, opening => {
    box.querySelector('ol').innerHTML = rows();
    if (opening) refresh();
  }, true);
  // read again on every opening: the ages are as old as the answer
  async function refresh() {
    try {
      const { clusters } = await loadClusters();
      rows = () => clusterRows(clusters, current());
    } catch (err) {
      rows = () => `<li class="none">${esc(err.message || err)}</li>`;
    }
    list.update();
  }
  refresh();
  box.addEventListener('click', e => {
    const item = e.target.closest('[data-cluster]');
    if (!item) return;
    list.show(false);
    btn.focus();
    open(item.dataset.cluster);
  });
}
