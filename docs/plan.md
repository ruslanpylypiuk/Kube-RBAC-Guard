# KubeRBACGuard plan

## Goal

Record what each Kubernetes RBAC subject actually does over an observation window, then report which granted permissions were never exercised and are candidates for removal. Later phases add dangerous-permission scoring, more log sources and generated least-privilege roles. Phase 1 builds the smallest foundation those later phases plug into without a rewrite.

## Source of truth: the API server audit log

Usage can only be observed from the API server's audit log. Polling RBAC objects shows what is granted, never what is used. Every audit event carries the subject (`user.username`, `user.groups`), the request (`verb`, `objectRef.apiGroup`, `resource`, `subresource`, `namespace`, `name`, or `requestURI` for non-resource URLs), and the authorizer decision annotations (`authorization.k8s.io/decision`, `authorization.k8s.io/reason`).

The required audit policy is `level: Metadata` with `omitStages: [RequestReceived]`. It records no request or response bodies, so it captures no secrets.

Where the log comes from depends on the cluster:

| Cluster | How to get the log | Phase |
|---|---|---|
| kind, k3s, kubeadm | `--audit-log-path` file, tailed | 1 |
| Any self-managed cluster | `--audit-webhook-config-file` pointing at our receiver | 2 |
| EKS | CloudWatch Logs `/aws/eks/<cluster>/cluster`, stream `kube-apiserver-audit-*` | 3 |
| AKS | Diagnostic setting `kube-audit-admin` to Log Analytics or Event Hub | 3 |
| GKE | Cloud Logging `cloudaudit.googleapis.com/activity` and `data_access` | 3 |

## Data shapes (decided before any logic)

```
AccessKey   = {cluster, subject, verb, apiGroup, resource, subresource, namespace, nonResourceURL}
              subject = {kind: User|Group|ServiceAccount, name, namespace}
              (object name is not part of the key: resourceNames rules are rare, so we keep a bounded sample instead)
Usage       = AccessKey + {count, firstSeen, lastSeen, groups[], sampleNames[<=5], decision}
Window      = {cluster, start, end, eventsSeen, eventsDropped, sources[]}   -- what was actually observed
Snapshot    = Roles, ClusterRoles, RoleBindings, ClusterRoleBindings as read from the API at report time
Grant       = one PolicyRule, reached through one binding, for one subject
              {subject, binding(kind, ns, name), role(kind, ns, name), ruleIndex, rule}
Finding     = {grant, verdict, matchedUsage[], suggestion}
Verdict     = Used | Unused | Unobservable | Redundant
```

`Verdict` is a closed enum, not a set of booleans. `Unobservable` exists because some verbs never appear as audit request verbs. `bind`, `escalate` and `use` are checked inside other requests. `impersonate` shows up only as `impersonatedUser` on the impersonated request. Calling those unused would recommend deleting permissions we cannot see. `Redundant` means every request this grant allowed was also allowed by another grant the subject holds.

## Architecture

```
 sources (pluggable)          pipeline (pure)                 storage               analysis (pure)            output
 ┌──────────────┐   raw    ┌──────────────────┐ AccessKey ┌──────────────┐  Usage  ┌──────────────────┐ Finding ┌──────────┐
 │ file tail    │ ───────▶ │ parse + filter + │ ────────▶ │ Store        │ ──────▶ │ expand grants,   │ ──────▶ │ JSON     │
 │ webhook (P2) │  audit   │ normalize        │  + delta  │ (SQLite now, │         │ match rules,     │         │ Markdown │
 │ cloud (P3)   │  events  │ in-memory        │  flush    │  Postgres    │         │ classify verdict │         │ HTML (P3)│
 └──────────────┘          │ aggregation      │           │  later)      │         └────────▲─────────┘         └──────────┘
                           └──────────────────┘           └──────────────┘                  │ Snapshot
                                                                               kube API ────┘ (read-only)
```

Two commands share one binary:

- `kuberbacguard collect` runs for the observation window. It reads a source, aggregates events in memory keyed by `AccessKey`, and flushes additive deltas to the store every N seconds. A restart loses at most one flush interval of counts. The source records its read offset in the store with the flush, in one transaction, so a restart neither drops nor double-counts.
- `kuberbacguard report` reads the store and a live RBAC snapshot, runs the analysis, and writes the report. It is a pure function of `(Snapshot, []Usage, Window, Options)`, so it is testable with fixtures and no cluster.

Why this scales without a rewrite:

- Volume is bounded by distinct `AccessKey`s, not by event count. A busy cluster emits millions of events a day but a few thousand distinct keys.
- Sources implement one interface, `Source.Run(ctx, emit func(audit.Event)) error`. New log backends add a file, not a branch.
- Rules, both the "unobservable verbs" table and the later dangerous-permission catalogue, live in data tables, not in conditionals.
- Store is an interface with two methods used by the pipeline (`ApplyDeltas`, `Checkpoint`) and one used by the report (`Usage(window)`). SQLite first, with a schema that ports directly to Postgres.

## Rule matching

Matching an observed request against a `PolicyRule` reuses `k8s.io/component-helpers/auth/rbac/validation.RuleAllows`, which is the same matcher the API server's RBAC authorizer uses (wildcards, `resource/subresource`, `resourceNames`, `nonResourceURLs` with trailing `*`). We do not write our own.

A subject's grants come from bindings that name it directly, by any of its groups (including `system:authenticated`, `system:serviceaccounts`, `system:serviceaccounts:<ns>`), or both. The groups come from the observed events, because group membership for users lives outside the cluster.

The audit `reason` annotation names only the first binding the authorizer matched, so it is not used for attribution. It is kept as evidence in the report.

## Report

Per subject, per binding, per role, per rule:

- verdict and matched request count
- for a partially used rule, the narrower rule that would still allow every observed request (unused verbs and resources dropped, wildcards expanded to what was seen)
- whole roles and bindings with zero `Used` grants, listed first because they are the cheapest removals
- a header with the window, event counts, dropped events and source list, and a confidence note: a permission used less often than the window (monthly CronJobs, disaster recovery runbooks) will show as unused

Defaults exclude `system:` subjects and the built-in `system:` roles. A flag includes them.

## Phase 1: foundation (this build)

| PR | Change | Depends on | Files |
|---|---|---|---|
| 1 | Scaffold: Go module, layout, Makefile, CI workflow, kind cluster with audit policy | none | `go.mod`, `Makefile`, `.github/`, `hack/kind/` |
| 2 | Domain types and grant expansion plus rule matching, pure, with table tests | 1 | `internal/rbac/` |
| 3 | Audit parsing, normalization, aggregation, SQLite store, file-tail source, `collect` command | 2 | `internal/audit/`, `internal/store/`, `internal/source/`, `cmd/` |
| 4 | Snapshot loader, analysis, JSON and Markdown report, `report` command | 2, 3 | `internal/analyze/`, `internal/report/`, `cmd/` |
| 5 | End-to-end script on kind: create a ServiceAccount with excess grants, drive some of them, collect, report, assert the verdicts | 3, 4 | `hack/e2e.sh`, `test/e2e/` |

Verification for each PR:

- [ ] PR 2: table tests cover wildcards, subresources, resourceNames, nonResourceURLs, group subjects, aggregated ClusterRoles, RoleBinding to a ClusterRole (namespace scoping).
- [ ] PR 3: a recorded audit log fixture produces the expected `Usage` rows. Killing `collect` mid-file and restarting gives identical counts (idempotent checkpoint).
- [ ] PR 4: golden-file tests for the JSON report from fixture snapshot and usage.
- [ ] PR 5, live: on kind, SA `demo/excess` is granted `get,list,watch,create,delete` on `pods` and `get` on `secrets`. The script runs `kubectl get pods` and `kubectl get pods -w` as that SA. Pass when the report marks `get,list,watch pods` Used, `create,delete pods` and `get secrets` Unused, and suggests a rule with exactly `get,list,watch` on `pods`.

## Later phases

- Phase 2: webhook source and in-cluster deployment (Deployment, Service, TLS, the API server webhook config), Helm chart, Prometheus metrics for events per second and dropped events.
- Phase 3: EKS CloudWatch, AKS and GKE sources. HTML report.
- Phase 4: dangerous-permission catalogue as a data table (`secrets get/list/watch`, `pods/exec`, `pods/attach`, `nodes/proxy`, `escalate`, `bind`, `impersonate`, `serviceaccounts/token create`, `*` on `*`, workload create in `kube-system`, webhook configuration write, CSR approve). Each finding gets a risk score. Risky and unused is the first thing to remove.
- Phase 5: generate least-privilege Role YAML and a diff against the current role. Multi-cluster store in Postgres.

## Out of scope for phase 1

Denied requests (missing permissions), Pod Security, network policy, cloud IAM mapping (IRSA, Workload Identity), and any write to the cluster.
