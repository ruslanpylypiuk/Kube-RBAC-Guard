const VIEW_URL = 'api/v1/view';
const RELOAD_KEY = 'krg-signin-reload';

/* The server answers 401 once the session is gone and redirects a page load to sign-in.
   One reload per ten seconds, so a server that keeps answering 401 cannot spin the page. */
function reloadForSignIn() {
  const last = +sessionStorage.getItem(RELOAD_KEY) || 0;
  if (Date.now() - last < 10000) throw Object.assign(new Error('Your session has ended.'), { signIn: true });
  sessionStorage.setItem(RELOAD_KEY, String(Date.now()));
  location.reload();
  return new Promise(() => {});
}

/* Resolves to { view, auth }. idle is one of the server's presets, or '' for the whole window. */
export async function loadView(idle) {
  const res = await fetch(VIEW_URL + (idle ? '?idle=' + encodeURIComponent(idle) : ''), { headers: { Accept: 'application/json' }, cache: 'no-store', credentials: 'same-origin' });
  const json = (res.headers.get('Content-Type') || '').includes('json');
  if (res.status === 401 || (res.redirected && !json)) return reloadForSignIn();
  if (!res.ok || !json) throw new Error(`The server answered ${res.status} ${res.statusText}`.trim() + '.');
  return { view: await res.json(), auth: res.headers.get('X-KRG-Auth') || 'none' };
}
