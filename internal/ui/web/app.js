// Placeholder front end: a plain summary of GET /api/v1/view. The map UI
// replaces this directory.

const app = document.getElementById("app");

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function show(...nodes) {
  app.replaceChildren(...nodes);
}

function verdicts(subject) {
  const n = { Used: 0, Unused: 0, Unobservable: 0, Redundant: 0 };
  for (const b of subject.bindings) for (const r of b.rules) n[r.verdict] = (n[r.verdict] || 0) + 1;
  return n;
}

async function main() {
  const res = await fetch("/api/v1/view", { credentials: "same-origin" });
  const mode = res.headers.get("X-KRG-Auth");
  if (mode === "oidc") document.getElementById("logout").hidden = false;
  if (res.status === 401 && mode === "oidc") {
    location.assign("/auth/login?rd=" + encodeURIComponent(location.pathname + location.search));
    return;
  }
  if (!res.ok) {
    show(el("p", `The view is not available (${res.status}). It is retried every few seconds.`, "error"));
    setTimeout(main, 10000);
    return;
  }
  const view = await res.json();
  const r = view.report;
  if (r.window.eventsSeen === 0) {
    show(el("p", "Waiting for the collector: no audit events recorded yet.", "muted"));
    setTimeout(main, 10000);
    return;
  }

  const head = el("p", `Cluster ${r.cluster}, window ${r.window.start} to ${r.window.end}. ` +
    `${r.summary.grants} grants: ${r.summary.used} used, ${r.summary.unused} unused, ` +
    `${r.summary.unobservable} unobservable, ${r.summary.redundant} redundant.`);

  const bySA = new Map();
  for (const s of r.subjects) {
    if (s.subject.kind === "ServiceAccount") bySA.set(`${s.subject.namespace}/${s.subject.name}`, s);
  }
  const table = el("table");
  const hr = el("tr");
  for (const h of ["Namespace", "Workload", "ServiceAccount", "Pods", "Used", "Unused", "Unobservable", "Redundant"]) hr.append(el("th", h));
  table.append(hr);
  for (const w of view.workloads) {
    const s = bySA.get(`${w.namespace}/${w.serviceAccount}`);
    const n = s ? verdicts(s) : {};
    const tr = el("tr");
    if (s && s.system) tr.className = "system";
    for (const v of [w.namespace, `${w.kind} ${w.name}`, w.serviceAccount, w.pods.length,
      n.Used ?? "", n.Unused ?? "", n.Unobservable ?? "", n.Redundant ?? ""]) tr.append(el("td", String(v)));
    table.append(tr);
  }
  show(head, el("h2", "Workloads"), table, el("p", `Generated ${view.generatedAt}.`, "muted"));
}

main().catch((e) => show(el("p", String(e), "error")));
