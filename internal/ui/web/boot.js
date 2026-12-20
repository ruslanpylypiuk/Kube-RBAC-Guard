/* What the page needs before its modules run: the theme before the first paint (the link's, else the one picked here
   before, else the system's; app.js keeps it after), and the first view asked for while the modules load, for the
   threshold the link names or the default one. */
(() => {
  const hash = new URLSearchParams(location.hash.slice(1));
  let stored = null;
  try { stored = localStorage.getItem('krg-theme'); } catch { /* private mode */ }
  document.documentElement.dataset.theme = [hash.get('theme'), stored].find(t => t === 'dark' || t === 'light')
    || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  const idle = hash.get('idle') || '7d', link = document.createElement('link');
  Object.assign(link, { rel: 'preload', as: 'fetch', crossOrigin: 'anonymous', href: 'api/v1/view' + (idle === 'all' ? '' : '?idle=' + encodeURIComponent(idle)) });
  document.head.append(link);
})();
