# KubeRBACGuard architecture

## Goal

Record which RBAC permissions each Kubernetes subject actually uses, from the API server audit log, and report granted-but-unused permissions as removal candidates. This document describes phases 1, 2 and the server of 2b as built (the pipeline, in-cluster collection from the log file or the audit webhook, and the read-only web UI's server) and the seams that later phases plug into. The design rationale and the adversarial review record live in [plan.md](plan.md).

## System context

```mermaid
flowchart LR
  subgraph cluster[Kubernetes cluster]
    api[kube-apiserver] -- audit events --> log[(audit.log)]
    api -- RBAC objects --> rbacapi[RBAC API]
  end
  log -- tail, cursor --> collect[kuberbacguard collect]
  api -- webhook EventList, 200 after commit --> collect
  rbacapi -. resourceNames hints, every 5m .-> collect
  collect -- Flush: counts + window + cursor, one tx --> db[(SQLite)]
  db --> report[kuberbacguard report]
  rbacapi -- snapshot --> report
  report --> out[JSON / Markdown]
  collect -- /metrics, /healthz --> prom[Prometheus]
  db -- read-only --> serve[kuberbacguard serve]
  rbacapi -- snapshot, pods, ReplicaSets, Jobs --> serve
  serve -- page, /api/v1/view --> browser[browser]
```

The tool is read-only toward the cluster. It needs only `list` on `roles`, `clusterroles`, `rolebindings` and `clusterrolebindings`, and read access to the audit log. The UI also lists `pods`, `replicasets` and `jobs`.

## Module map

Every package depends only on `rbac`, the domain core, except that `collect` and `source` use the pure `audit` package (`source` only for `audit.RequestID`), `analyze` looks permissions up in the pure `risk` catalogue, and `ui` assembles the view from `store`, `kube`, `analyze` and `report` behind an `auth` mode. Otherwise only `cmd/kuberbacguard` wires packages together.

```mermaid
flowchart TB
  cmd[cmd/kuberbacguard<br/>flags, wiring] --> collect & source & store & kube & analyze & report & metrics & ui
  ui[internal/ui<br/>view cache, headers,<br/>embedded front end] --> auth[internal/auth<br/>none, basic, oidc, proxy]
  ui --> store & kube & analyze & report
  collect[internal/collect<br/>aggregation loop, flush timer] --> audit[internal/audit<br/>normalize: event to AccessKeys]
  source[internal/source<br/>file tail, rotation-safe<br/>webhook, ack after commit] --> rbac
  source --> audit
  metrics[internal/metrics<br/>Prometheus, /healthz]
  store[internal/store<br/>SQLite, one-tx Flush] --> rbac
  kube[internal/kube<br/>snapshot loader] --> rbac
  analyze[internal/analyze<br/>grants x usage to Findings<br/>tables.go: data tables] --> rbac
  analyze --> risk[internal/risk<br/>catalogue of dangerous<br/>permissions] --> rbac
  report[internal/report<br/>JSON, Markdown] --> analyze
  collect --> rbac
  audit --> rbac[internal/rbac<br/>types, vendored RuleAllows,<br/>grant expansion, aggregation]
```

| Package | Owns | Pure |
|---|---|---|
| `rbac` | Domain types (`Subject`, `AccessKey`, `Usage`, `Window`, `Cursor`, `Grant`, `Finding`, `Verdict`), the vendored API server matcher, grant expansion, aggregated ClusterRole tracing | yes |
| `audit` | Audit event to `AccessKey`s: stage dedupe, allow-only, impersonation split, implied checks, query stripping, subject parsing | yes |
| `analyze` | `Analyze(Snapshot, []Usage, Window, Options) Result`, plus the data tables: unobservable verbs and resources, implied checks, subject exclusions; the lists of dangerous permissions and the safe action for each (`risks.go`) | yes |
| `risk` | The catalogue of dangerous permissions, and which of its entries a permission reaches or a request exercised | yes |
| `report` | Rendering a `Result` | yes |
| `collect` | The in-memory aggregate between flushes, the flush schedule, and the commit a push source waits on | shell |
| `source` | Reading a log, or receiving webhook batches, and producing `(event, cursor)` | shell |
| `metrics` | Prometheus counters fed through `collect.Observer`, `/healthz` | shell |
| `store` | Persisted counts, windows and cursors | shell |
| `kube` | Reading RBAC objects from the API or a file; resolving pods to their top-owner workloads (`ResolveWorkloads` is pure) | shell |
| `ui` | `serve`: the view (report with system subjects flagged, workloads), built once per refresh and cached gzipped; security headers; the embedded front end | shell |
| `auth` | The UI's sign-in modes: loopback-only `none`, bcrypt `basic` with a verified-credential cache, `oidc` with PKCE and sealed cookies, `proxy` with trusted sources | shell |

## State ownership

Each piece of state has one owner. This is what makes restarts exact.

| State | Owner | Lifetime |
|---|---|---|
| Aggregated counts not yet flushed | `collect.Collector` | until the next `Flush` |
| Persisted counts and the observation window | `Store` | the window |
| Resume position | `Store`, written in the same transaction as the counts it covers | the window |
| Which resources keep object names | `collect`, refreshed from the snapshot | process |
| RBAC state | the cluster, read fresh by `report` | never cached |
| Webhook batches not yet acknowledged | the API server, which retries any batch not answered `200` | until acknowledged or its retries run out (about two minutes) |
| Recently delivered `(request, stage)` pairs | `source.Webhook`, a bounded set | process |
| The first store error | `collect.Collector`; no flush commits after it and the run stops | process |
| The UI's view, as gzipped JSON | `ui.Server`, rebuilt by one computation at a time; a failed rebuild keeps the last good view | `--refresh` (10 seconds while empty or failing) |
| Verified basic credentials, by SHA-256 | `auth.Basic` | 5 minutes |
| Signed-in UI sessions | the browser: an AES-GCM sealed cookie with subject, email and expiry | `--session-ttl` |

A source never persists its own position. It only reports the cursor after each event. Because counts and cursor commit together, a crash rereads exactly the unflushed tail.

The webhook has no position to save, because the sender keeps what was not acknowledged. Its handler emits a batch's events, then calls `Collector.Flush` and answers `200` only if that flush, which started after the emits, committed. Flush holds the collector's lock for the whole transaction, so concurrent batches share a commit. A failed flush is permanent for the process: every waiting and later batch gets `500`, the run stops, Kubernetes restarts the pod, and the API server's retries land in a fresh collector, so nothing acknowledged was lost and nothing failed was counted. A request is identified by `audit.RequestID`: its auditID plus requestReceivedTimestamp, user, impersonated user, verb and requestURI, because the API server takes auditID verbatim from a client's `Audit-ID` header and distinct requests can share one. The normalizer pairs a request's stages by this identity in both modes. A redelivered event whose `(request, stage)` is still in the delivered set is dropped; it is acknowledged only after a flush, which also commits the original. The set lives in memory, so a batch committed just before a crash and redelivered after it counts twice. That only raises a count; it cannot create an `Unused`.

## Seams

The two interfaces in `internal/collect` are the extension points. Everything later is a new implementation of one of them, not a change to the pipeline.

```go
type Source interface {
    Run(ctx context.Context, from rbac.Cursor, emit func(ev *auditv1.Event, cursor rbac.Cursor) error) error
}
type Store interface {
    Flush(ctx context.Context, deltas []rbac.Usage, w rbac.Window, c rbac.Cursor) error // one transaction
    Cursor(ctx context.Context, cluster, source string) (rbac.Cursor, error)
    Usage(ctx context.Context, cluster string) ([]rbac.Usage, rbac.Window, error)
}
```

| Later need | Implementation | Cursor |
|---|---|---|
| Webhook audit backend (phase 2, built) | `source.Webhook`: HTTPS receiver of `EventList` batches, acknowledged after `Flush` commits | none (push). Redeliveries dedupe by `(request, stage)` |
| EKS (phase 3, built) | `source.Cloud`, a two-pass reader for logs that arrive late, over `source.CloudWatch` (`FilterLogEvents`) | head and late positions `{t, ids}`, the saved lateness and the silence detector, versioned |
| AKS (later) | storage-account blobs of `kube-audit`, read by offset | blob names and byte offsets |
| GKE (later) | Cloud Logging `entries.list` and a `LogEntry` to Event mapper | receive time and insert ID |
| Multi-cluster (phase 6, planned) | `store.Postgres`: the same columns, with a hashed usage key | unchanged |
| Central service (later, cut from phase 6) | `store.Remote`: `Flush` over HTTP to a server that wraps `store.Postgres` | unchanged |
| Another dangerous permission | an entry in `risk/catalogue.go`, and its row in the table of `docs/plan.md` | n/a |

## Topology: two shapes considered

**Shape A, one binary in two modes (chosen).** `collect` runs next to the log and owns a store. `report` runs anywhere that can read the store and the API. On a multi-server control plane (k3s HA, kubeadm HA), each API server writes its own log, so one collector per server runs with a distinct source ID into the same store. Each request hits exactly one API server, so counts add up correctly.

**Shape B, agents and a central service.** Thin per-cluster agents ship deltas to a central server that owns storage, analysis, an API and a UI.

A is chosen because it has the fewest moving parts that work today, and B is A plus `store.Remote`. The agent is the same collector with a different `Store`. No module changes owner, and the cursor still commits with its counts, now on the server. Going to B is a deployment change, not a rewrite.

## Deployment shapes per cluster type

| Cluster | Collector runs as | Log access |
|---|---|---|
| kind, k3d (local) | host process | bind-mounted audit directory (`.kind-audit/`, `.k3s-audit/`) |
| k3s, kubeadm, one API server | DaemonSet on control-plane nodes (Helm chart, `mode: file`) | `hostPath` `/var/log/kubernetes`, read-only |
| Any self-managed, including several API servers | single-replica Deployment and NodePort Service (Helm chart, `mode: webhook`) | API server `--audit-webhook-config-file` pointing at `https://127.0.0.1:<nodePort>/` |
| EKS | single-replica Deployment (Helm chart, `mode: eks`), or a process on a laptop | CloudWatch Logs with `logs:FilterLogEvents` on the cluster's log group, through IRSA, Pod Identity or a profile |
| AKS, GKE (later) | the same, per cloud | cloud log API with read-only IAM |

Installation, the webhook kubeconfig, the EKS IAM policy and metrics are in [deploy.md](deploy.md).

## Local testing on k3s

Yes. k3s runs the standard API server with the same RBAC authorizer and audit backend, so the tool works unchanged. k3s is Linux-only, so on macOS it runs in Docker through k3d. Verified on 14 Dec 2026 with k3d v5.9.0 and k3s v1.35.5+k3s1: `make e2e-k3s` passes the same pass predicate as kind (11 of 11 checks).

```bash
make k3s-up             # k3d cluster krg-k3s: audit log in .k3s-audit/, and the audit webhook
                        # posting to 127.0.0.1:30443 with certificates from .k3s-webhook/
make e2e-k3s            # phase 1: the collector as a host process
make e2e-k3s-incluster  # phase 2: the chart in file mode (with a collector restart) and webhook mode
make k3s-down
```

`make e2e-k3s-incluster` builds the image, loads it with `k3d image import`, and for each mode installs the chart, runs the demo/excess scenario, runs `report` inside the collector pod and asserts the same pass predicate as phase 1. In file mode it stops the collector pod mid-run and issues the watch while no collector runs, so `watch pods` Used proves the restarted pod resumed from its cursor. Verified on 14 Dec 2026 with k3d v5.9.0 and k3s v1.35.5+k3s1: both modes pass.

On a Linux host or VM with plain k3s, set the same flags in `/etc/rancher/k3s/config.yaml`:

```yaml
kube-apiserver-arg:
  - audit-policy-file=/etc/rancher/k3s/audit-policy.yaml
  - audit-log-path=/var/log/kubernetes/audit.log
  - audit-log-maxsize=100
  - audit-log-maxbackup=3
```

What differs on k3s:

- k3s has its own control-plane users (`system:k3s-controller`, `k3s-cloud-controller-manager`, `kube-apiserver`). These are in the default exclusion table.
- k3s bundles CoreDNS, Traefik, local-path-provisioner and metrics-server as ServiceAccounts in `kube-system`, which the default exclusions already hide. `--include-system` shows them.
- k3s ships a `system:monitoring` group binding. It appears in reports like any other group grant.

kind remains the CI default because `helm/kind-action` is one step. k3s is the closer match to the Geniusee `g-tooling` cluster, so use it before testing there.
