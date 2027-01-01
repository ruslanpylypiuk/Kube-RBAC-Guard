const VIEW_URL = 'api/v1/view', EXCEPTIONS_URL = 'api/v1/exceptions', PLAN_URL = 'api/v1/plan', CLUSTERS_URL = 'api/v1/clusters';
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

/* The query of the [name, value] pairs that have a value. */
const query = (...pairs) => {
  const q = pairs.filter(([, value]) => value).map(([name, value]) => name + '=' + encodeURIComponent(value)).join('&');
  return q && '?' + q;
};

/* The server's JSON answer, or its 304. */
async function get(url, etag = '') {
  const headers = { Accept: 'application/json' };
  if (etag) headers['If-None-Match'] = etag;
  const res = await fetch(url, { headers, cache: 'no-store', credentials: 'same-origin' });
  if (res.status === 304) return res;
  const json = (res.headers.get('Content-Type') || '').includes('json');
  if (res.status === 401 || (res.redirected && !json)) return reloadForSignIn();
  if (!res.ok || !json) {
    let reason = '';
    if (json) try { reason = (await res.json()).error || ''; } catch { /* not JSON after all */ }
    throw Object.assign(new Error(reason || `The server answered ${res.status} ${res.statusText}`.trim() + '.'), { status: res.status });
  }
  return res;
}

/* Resolves to { clusters, all, counting, auth }: what the server serves, with how old each cluster's data is and, on a page
   of every cluster, its summary. counting is set while the server still counts one. Without summaries it counts none. */
export async function loadClusters(summaries = true) {
  const res = await get(CLUSTERS_URL + query(['summaries', !summaries && 'false']));
  return { ...await res.json(), auth: res.headers.get('X-KRG-Auth') || 'none' };
}

/* Resolves to { view, sig, etag, auth, readOnly }. idle is one of the server's presets, 'auto' for the one that
   view.defaultIdle names, or '' for the whole window; cluster is '' on a page of one cluster, here and below. Given the
   entity tag of the view the page holds, view is null while the server's view is still that one (304, nothing to parse).
   sig is the view without the times it was made at: the same for the same data made again. */
export async function loadView(idle, etag, cluster) {
  const res = await get(VIEW_URL + query(['idle', idle], ['cluster', cluster]), etag);
  const meta = { auth: res.headers.get('X-KRG-Auth') || 'none', readOnly: res.headers.get('X-KRG-Read-Only') === 'true' };
  if (res.status === 304) return { view: null, etag, ...meta };
  const text = await res.text();
  return { view: JSON.parse(text), sig: text.replace(/"generatedAt":"[^"]*"/g, ''), etag: res.headers.get('ETag') || '', ...meta };
}

/* Adds an exception (POST with its body), or several (a list of bodies), or removes one (DELETE with its id) or several
   (with ids). Resolves to the server's answer; rejects with the server's reason and its status. */
export async function changeException(method, { body, id, ids = [], cluster }) {
  const res = await fetch(EXCEPTIONS_URL + (id ? '/' + encodeURIComponent(id) : '') + query(...ids.map(x => ['id', x]), ['cluster', cluster]), {
    method, credentials: 'same-origin', cache: 'no-store',
    headers: body ? { 'Content-Type': 'application/json', Accept: 'application/json' } : { Accept: 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.ok) return res.status === 204 ? null : res.json();
  throw await refusal(res);
}

/* Removes the exceptions with ids. The server removes none when some are missing: gone is as good as removed, so it is asked
   for the rest. */
export async function removeExceptions(ids, cluster) {
  while (ids.length) {
    try {
      return await changeException('DELETE', { ids, cluster });
    } catch (err) {
      if (!err.missing) throw err;
      ids = ids.filter(id => !err.missing.includes(id));
    }
  }
}

/* The least-privilege plan for subject, ServiceAccount:<namespace>/<name> or User:<name>, at the idle threshold idle ('' for
   the whole window): the YAML to apply, and the file its steps read it from. Rejects with the server's reason and its
   status, 422 when the identity gets no plan. */
export async function loadPlan(subject, idle, cluster) {
  const res = await fetch(PLAN_URL + query(['subject', subject], ['idle', idle], ['cluster', cluster]), { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'text/yaml, application/json' } });
  if (!res.ok) throw await refusal(res);
  const file = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '');
  return { yaml: await res.text(), file: file ? file[1] : 'plan.yaml' };
}

/* The error for a refused request: the server's reason as a sentence, its status, and the ids of the exceptions a removal
   found missing. */
async function refusal(res) {
  if (res.status === 401) return new Error('Your session has ended. Reload the page to sign in again.');
  let reason = '', missing;
  try { ({ error: reason = '', missing } = await res.json()); } catch { /* not JSON */ }
  return Object.assign(new Error(reason ? reason[0].toUpperCase() + reason.slice(1) + (reason.endsWith('.') ? '' : '.') : `The server answered ${res.status}.`), { status: res.status, missing });
}
