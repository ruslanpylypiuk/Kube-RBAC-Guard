const VIEW_URL = 'api/v1/view', EXCEPTIONS_URL = 'api/v1/exceptions', PLAN_URL = 'api/v1/plan';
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

/* Resolves to { view, sig, etag, auth, readOnly }. idle is one of the server's presets, or '' for the whole window. Given
   the entity tag of the view the page holds, view is null while the server's view is still that one (304, nothing to
   parse). sig is the view without the times it was made at: the same for the same data made again. */
export async function loadView(idle, etag = '') {
  const headers = { Accept: 'application/json' };
  if (etag) headers['If-None-Match'] = etag;
  const res = await fetch(VIEW_URL + (idle ? '?idle=' + encodeURIComponent(idle) : ''), { headers, cache: 'no-store', credentials: 'same-origin' });
  const meta = { auth: res.headers.get('X-KRG-Auth') || 'none', readOnly: res.headers.get('X-KRG-Read-Only') === 'true' };
  if (res.status === 304) return { view: null, etag, ...meta };
  const json = (res.headers.get('Content-Type') || '').includes('json');
  if (res.status === 401 || (res.redirected && !json)) return reloadForSignIn();
  if (!res.ok || !json) {
    let reason = '';
    if (json) try { reason = (await res.json()).error || ''; } catch { /* not JSON after all */ }
    throw Object.assign(new Error(reason || `The server answered ${res.status} ${res.statusText}`.trim() + '.'), { status: res.status });
  }
  const text = await res.text();
  return { view: JSON.parse(text), sig: text.replace(/"generatedAt":"[^"]*"/g, ''), etag: res.headers.get('ETag') || '', ...meta };
}

/* Adds an exception (POST with its body), or several (a list of bodies), or removes one (DELETE with its id) or several
   (with ids). Resolves to the server's answer; rejects with the server's reason and its status. */
export async function changeException(method, { body, id, ids } = {}) {
  const query = ids ? '?' + ids.map(x => 'id=' + encodeURIComponent(x)).join('&') : '';
  const res = await fetch(EXCEPTIONS_URL + (id ? '/' + encodeURIComponent(id) : query), {
    method, credentials: 'same-origin', cache: 'no-store',
    headers: body ? { 'Content-Type': 'application/json', Accept: 'application/json' } : { Accept: 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.ok) return res.status === 204 ? null : res.json();
  throw await refusal(res);
}

/* The least-privilege plan for subject, ServiceAccount:<namespace>/<name> or User:<name>, at the idle threshold idle ('' for
   the whole window): the YAML to apply, and the file its steps read it from. Rejects with the server's reason and its
   status, 422 when the identity gets no plan. */
export async function loadPlan(subject, idle) {
  const query = 'subject=' + encodeURIComponent(subject) + (idle ? '&idle=' + encodeURIComponent(idle) : '');
  const res = await fetch(PLAN_URL + '?' + query, { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'text/yaml, application/json' } });
  if (!res.ok) throw await refusal(res);
  const file = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '');
  return { yaml: await res.text(), file: file ? file[1] : 'plan.yaml' };
}

/* The error for a refused request: the server's reason as a sentence, and its status. */
async function refusal(res) {
  if (res.status === 401) return new Error('Your session has ended. Reload the page to sign in again.');
  let reason = '';
  try { reason = (await res.json()).error || ''; } catch { /* not JSON */ }
  return Object.assign(new Error(reason ? reason[0].toUpperCase() + reason.slice(1) + (reason.endsWith('.') ? '' : '.') : `The server answered ${res.status}.`), { status: res.status });
}
