<p align="center">
  <img src="assets/icon.svg" width="96" height="96" alt="KubeRBACGuard">
</p>

<h1 align="center">KubeRBACGuard</h1>

<p align="center">
  Find the Kubernetes RBAC permissions nobody uses, from what your cluster actually did.
</p>

<p align="center">
  <a href="https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/actions/workflows/ci.yaml"><img src="https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/kubernetes-1.35%2B-326CE5?logo=kubernetes&logoColor=white" alt="Kubernetes 1.35+">
</p>

---

Roles accumulate permissions. Nobody removes them, because nobody knows which ones are in use. KubeRBACGuard records every request the API server authorizes over an observation window, then compares that usage with every Role, ClusterRole and binding in the cluster. For each rule it tells you whether it was used, and for partly used rules it suggests the narrower rule that still allows everything observed.

```
### ServiceAccount:demo/excess

#### RoleBinding demo/excess → Role demo/excess

| # | Rule                                  | Verdict | Requests | Observed verbs  | Suggestion                                         |
|---|---------------------------------------|---------|----------|-----------------|----------------------------------------------------|
| 0 | get,list,watch,create,delete on pods  | Used    | 5        | get, list, watch | Replace Role demo/excess rule 0 with get,list,watch on pods |
| 1 | get on secrets                        | Unused  | 0        |                 | Remove Role demo/excess rule 1                     |
| 2 | get,create on pods/exec               | Used    | 2        | create, get     |                                                    |
```

## How it works

```mermaid
flowchart LR
  api[kube-apiserver] -- audit log file<br/>or audit webhook --> collect[collect]
  collect -- counts + cursor<br/>one transaction --> db[(SQLite)]
  db --> report[report]
  api -- RBAC snapshot<br/>read-only --> report
  report --> out[Markdown / JSON]
```

1. **Collect.** The API server's audit log, at `Metadata` level, says who did what and whether RBAC allowed it. `collect` reads it from the log file or receives it as an audit webhook, and keeps one counter per subject, verb and resource, not one row per event.
2. **Report.** `report` reads the current RBAC objects, expands every binding into the rules it grants, and matches each recorded request against them with the API server's own rule-matching code.

Each rule gets one of four verdicts:

| Verdict | Meaning |
|---|---|
| **Used** | At least one request in the window needed it |
| **Unused** | No request needed it. A removal candidate |
| **Unobservable** | The audit log cannot show this permission being used, so absence proves nothing. Never suggested for removal |
| **Redundant** | Everything it allowed was also allowed by another grant the subject holds |

### Not telling you to delete what you use

A false "Unused" is the worst bug this tool can have, so the design treats these cases explicitly. Each one was reproduced on a real cluster during review:

- `kubectl exec` logs only `get pods/exec`, but the API server also checks `create`. The implied check counts as used.
- Impersonated requests are credited to the impersonated user, and the impersonator's `impersonate` grant is credited separately.
- `bind`, `escalate`, `approve`, `sign`, `use` and kubelet subresources such as `nodes/metrics` never appear as audit requests, so they are reported as Unobservable.
- Rules with `resourceNames` are matched by object name. If names were not recorded for the whole window, the rule is Unobservable.
- Watches and exec sessions log two stages, and webhook batches are retried. Each request is counted once, keyed on more than its client-supplied `Audit-ID`.
- A permission used less often than your window (a monthly CronJob, a disaster-recovery runbook) still shows as Unused. Pick a window that covers your slowest cycle.

## Quick start

You need Go 1.27, Docker and either [kind](https://kind.sigs.k8s.io/) or [k3d](https://k3d.io/).

```bash
make k3s-up          # local k3s cluster with audit logging, log in .k3s-audit/
make build

bin/kuberbacguard collect --audit-log .k3s-audit/audit.log --context k3d-krg-k3s --db rbac.db --cluster dev
# ...use the cluster, then stop collect with Ctrl-C...
bin/kuberbacguard report  --db rbac.db --cluster dev --context k3d-krg-k3s --format markdown
```

`make kind-up` gives the same setup on kind. The collector only needs read access to the audit log, plus `get, list, watch` on the four RBAC resources.

## Running in a cluster

The Helm chart in [`charts/kuberbacguard`](charts/kuberbacguard) runs the collector in one of two modes:

| Mode | Runs as | Use when |
|---|---|---|
| `file` | DaemonSet on control-plane nodes, reading the audit log through a read-only `hostPath` | You control the API server flags and run a single API server (k3s, kubeadm) |
| `webhook` | Deployment behind a Service. The API server's audit webhook backend posts to it over TLS, and a batch is acknowledged only after it is committed | Several API servers, or no access to the log files |

Both expose `/metrics` and `/healthz`. Setup, TLS, NetworkPolicy and measured memory limits are in [docs/deploy.md](docs/deploy.md).

## Supported clusters

| Cluster | Audit source | Status |
|---|---|---|
| kind, k3s / k3d, kubeadm | log file or webhook | Tested |
| EKS | CloudWatch Logs | Planned |
| AKS | Diagnostic setting `kube-audit` (not `kube-audit-admin`, which omits reads) | Planned |
| GKE | Cloud Logging | Planned |

## Roadmap

- [x] **Phase 1.** Audit log collection, rule matching, verdicts, narrowing suggestions, JSON and Markdown reports
- [x] **Phase 2.** In-cluster collection (file and webhook modes), Helm chart, Prometheus metrics
- [ ] **Phase 3.** EKS, AKS and GKE log sources, HTML report
- [ ] **Phase 4.** Dangerous-permission catalogue, so risky and unused grants are listed first
- [ ] **Phase 5.** Generated least-privilege Roles, Postgres store and multi-cluster view

## Development

```bash
make test            # unit tests
make chart-check     # helm lint and template assertions
make e2e-k3s         # end to end on k3s: grant, use some, collect, assert the report
make e2e-k3s-incluster   # the same, with the chart installed in file and webhook mode
```

Design documents: [architecture](docs/architecture.md), [plan and review record](docs/plan.md), [deployment](docs/deploy.md).

## License

Apache-2.0. The RBAC rule matcher is adapted from [Kubernetes](https://github.com/kubernetes/kubernetes) (Apache-2.0), with attribution in the source.
