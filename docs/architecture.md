# KubeRBACGuard architecture

## Goal

Record which RBAC permissions each Kubernetes subject actually uses, from the API server audit log, and report granted-but-unused permissions as removal candidates. This document describes the phase 1 foundation as built and the seams that later phases plug into. The design rationale and the adversarial review record live in [plan.md](plan.md).

## System context

```mermaid
flowchart LR
  subgraph cluster[Kubernetes cluster]
    api[kube-apiserver] -- audit events --> log[(audit.log)]
    api -- RBAC objects --> rbacapi[RBAC API]
  end
  log -- tail, cursor --> collect[kuberbacguard collect]
  rbacapi -. resourceNames hints, every 5m .-> collect
  collect -- Flush: counts + window + cursor, one tx --> db[(SQLite)]
  db --> report[kuberbacguard report]
  rbacapi -- snapshot --> report
  report --> out[JSON / Markdown]
```

The tool is read-only toward the cluster. It needs `get, list, watch` on `roles`, `clusterroles`, `rolebindings` and `clusterrolebindings`, and read access to the audit log.

## Module map

Every package depends only on `rbac`, the domain core. Only `cmd/kuberbacguard` wires packages together.

```mermaid
flowchart TB
  cmd[cmd/kuberbacguard<br/>flags, wiring] --> collect & source & store & kube & analyze & report
  collect[internal/collect<br/>aggregation loop, flush timer] --> audit[internal/audit<br/>normalize: event to AccessKeys]
  source[internal/source<br/>file tail, rotation-safe] --> rbac
  store[internal/store<br/>SQLite, one-tx Flush] --> rbac
  kube[internal/kube<br/>snapshot loader] --> rbac
  analyze[internal/analyze<br/>grants x usage to Findings<br/>tables.go: data tables] --> rbac
  report[internal/report<br/>JSON, Markdown] --> analyze
  collect --> rbac
  audit --> rbac[internal/rbac<br/>types, vendored RuleAllows,<br/>grant expansion, aggregation]
```

| Package | Owns | Pure |
|---|---|---|
| `rbac` | Domain types (`Subject`, `AccessKey`, `Usage`, `Window`, `Cursor`, `Grant`, `Finding`, `Verdict`), the vendored API server matcher, grant expansion, aggregated ClusterRole tracing | yes |
| `audit` | Audit event to `AccessKey`s: stage dedupe, allow-only, impersonation split, implied checks, query stripping, subject parsing | yes |
| `analyze` | `Analyze(Snapshot, []Usage, Window, Options) Result`, plus the data tables: unobservable verbs and resources, implied checks, subject exclusions | yes |
| `report` | Rendering a `Result` | yes |
| `collect` | The in-memory aggregate between flushes and the flush schedule | shell |
| `source` | Reading a log and producing `(event, cursor)` | shell |
| `store` | Persisted counts, windows and cursors | shell |
| `kube` | Reading RBAC objects from the API or a file | shell |

## State ownership

Each piece of state has one owner. This is what makes restarts exact.

| State | Owner | Lifetime |
|---|---|---|
| Aggregated counts not yet flushed | `collect.Collector` | until the next `Flush` |
| Persisted counts and the observation window | `Store` | the window |
| Resume position | `Store`, written in the same transaction as the counts it covers | the window |
| Which resources keep object names | `collect`, refreshed from the snapshot | process |
| RBAC state | the cluster, read fresh by `report` | never cached |

A source never persists its own position. It only reports the cursor after each event. Because counts and cursor commit together, a crash rereads exactly the unflushed tail.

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
| Webhook audit backend (phase 2) | `source.Webhook`: HTTP receiver of `EventList` batches | none (push). Duplicate deliveries dedupe by `auditID` |
| EKS (phase 3) | `source.CloudWatch` | log stream token and timestamp |
| AKS (phase 3) | `source.EventHub` or Log Analytics query on `AKSAudit` | partition offset or timestamp |
| GKE (phase 3) | `source.CloudLogging` | timestamp and insert ID |
| Multi-cluster (phase 5) | `store.Postgres`, same schema | unchanged |
| Central service (phase 5) | `store.Remote`: `Flush` over HTTP to a server that wraps `store.Postgres` | unchanged |
| Dangerous permissions (phase 4) | a risk table in `analyze/tables.go` and a `Risk` field on `Finding` | n/a |

## Topology: two shapes considered

**Shape A, one binary in two modes (chosen).** `collect` runs next to the log and owns a store. `report` runs anywhere that can read the store and the API. On a multi-server control plane (k3s HA, kubeadm HA), each API server writes its own log, so one collector per server runs with a distinct source ID into the same store. Each request hits exactly one API server, so counts add up correctly.

**Shape B, agents and a central service.** Thin per-cluster agents ship deltas to a central server that owns storage, analysis, an API and a UI.

A is chosen because it has the fewest moving parts that work today, and B is A plus `store.Remote`. The agent is the same collector with a different `Store`. No module changes owner, and the cursor still commits with its counts, now on the server. Going to B is a deployment change, not a rewrite.

## Deployment shapes per cluster type

| Cluster | Collector runs as | Log access |
|---|---|---|
| kind, k3d (local) | host process | bind-mounted audit directory (`.kind-audit/`, `.k3s-audit/`) |
| k3s, kubeadm | DaemonSet on server nodes (phase 2) | `hostPath` `/var/log/kubernetes`, read-only |
| Any self-managed | Deployment (phase 2) | API server `--audit-webhook-config-file` |
| EKS, AKS, GKE | Deployment or job outside the cluster (phase 3) | cloud log API with read-only IAM |

## Local testing on k3s

Yes. k3s runs the standard API server with the same RBAC authorizer and audit backend, so the tool works unchanged. k3s is Linux-only, so on macOS it runs in Docker through k3d. Verified on 14 Dec 2026 with k3d v5.9.0 and k3s v1.35.5+k3s1: `make e2e-k3s` passes the same pass predicate as kind (11 of 11 checks).

```bash
make k3s-up      # k3d cluster krg-k3s with the audit policy, log in .k3s-audit/
make e2e-k3s     # the same e2e script against context k3d-krg-k3s
make k3s-down
```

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
