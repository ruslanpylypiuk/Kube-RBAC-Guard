/* What the page needs before its modules run: the theme before the first paint (the link's, else the one picked here
   before, else the system's; app.js keeps it after), and the first view asked for while the modules load, for the
   threshold the link names or the one the server picks. A page of every cluster asks for the cluster the link names, or
   for the overview's list when it names none, and has the overview's styles. */
(() => {
  const hash = new URLSearchParams(location.hash.slice(1));
  let stored = null;
  try { stored = localStorage.getItem('krg-theme'); } catch { /* private mode */ }
  document.documentElement.dataset.theme = [hash.get('theme'), stored].find(t => t === 'dark' || t === 'light')
    || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  const idle = hash.get('idle') || 'auto', add = link => document.head.append(Object.assign(document.createElement('link'), link));
  const all = 'allClusters' in document.documentElement.dataset, cluster = all && hash.get('cluster');
  // the query as data.js builds it, or the answer is fetched twice
  const query = [idle !== 'all' && 'idle=' + encodeURIComponent(idle), cluster && 'cluster=' + encodeURIComponent(cluster)].filter(Boolean).join('&');
  if (all) add({ rel: 'stylesheet', href: 'fleet.css', blocking: 'render' });
  if (all && !cluster) add({ rel: 'modulepreload', href: 'fleet.js' });
  add({ rel: 'preload', as: 'fetch', crossOrigin: 'anonymous', href: all && !cluster ? 'api/v1/clusters' : 'api/v1/view' + (query && '?' + query) });
})();
