# KubeRBACGuard plan

## Goal

Record what each Kubernetes RBAC subject actually does over an observation window, then report which granted permissions were never exercised and are candidates for removal. Later phases add dangerous-permission scoring, more log sources, generated least-privilege roles ([phase 5](#phase-5-generated-least-privilege-roles)), a Postgres store with a multi-cluster view ([phase 6](#phase-6-postgres-store-and-multi-cluster-view)), a date for every rule and binding subject ([phase 7](#phase-7-date-rules-and-binding-subjects)), a check of RBAC changes before they are merged ([phase 8](#phase-8-a-gate-for-rbac-changes)) and, designed and not built, a record of denied requests with numbers for how a cluster's RBAC drifts ([phase 9](#phase-9-denied-requests-and-drift)). Phase 1 builds the smallest foundation those later phases plug into without a rewrite.

The worst failure is a false `Unused`: it tells someone to delete a permission that is in use. Every design choice below prefers `Unobservable` over a guess.

## Source of truth: the API server audit log

Usage can only be observed from the API server's audit log. Polling RBAC objects shows what is granted, never what is used. Every audit event carries the subject (`user`, `impersonatedUser`), the request (`verb`, `objectRef.apiGroup`, `resource`, `subresource`, `namespace`, `name`, or `requestURI` for non-resource URLs) and the authorizer decision (`authorization.k8s.io/decision`, `authorization.k8s.io/reason`).

The required audit policy is `level: Metadata` with `omitStages: [RequestReceived]`. It records no request or response bodies, so it captures no secrets.

| Cluster | How to get the log | Phase |
|---|---|---|
| kind, k3s, kubeadm | `--audit-log-path` file, tailed across rotation | 1 |
| Any self-managed cluster | `--audit-webhook-config-file` pointing at our receiver | 2 |
| EKS | CloudWatch Logs `/aws/eks/<cluster>/cluster`, stream `kube-apiserver-audit-*` | 3 |
| AKS | Diagnostic setting `kube-audit` to a storage account. Not `kube-audit-admin`, which drops `get` and `list`, and not the `AKSAudit` table, which has no impersonated user | later |
| GKE | Cloud Logging `cloudaudit.googleapis.com/activity` and `data_access`. Data Access logs must be turned on | later |

On a managed cluster the provider sets the audit policy. [Phase 3](#phase-3-eks-audit-log-from-cloudwatch-logs) lists what EKS's policy leaves out.

## Data shapes (decided before any logic)

```
Subject     = {kind: User|Group|ServiceAccount, name, namespace}
AccessKey   = {cluster, subject, verb, apiGroup, resource, subresource, namespace, name, nonResourceURL}
              name is "" unless (apiGroup, resource) is named in some resourceNames rule (see "Object names")
              nonResourceURL is the requestURI path with the query string removed
Usage       = AccessKey + {count, firstSeen, lastSeen, groups[]}
Window      = {cluster, start, end, eventsSeen, eventsCounted, eventsDenied, sources[]}
Cursor      = opaque per-source resume position (file source: {inode, offset})
Snapshot    = Roles, ClusterRoles, RoleBindings, ClusterRoleBindings read from the API at report time
Grant       = one PolicyRule, reached through one binding, for one subject
              {subject, binding(kind, ns, name), role(kind, ns, name), ruleIndex, rule, aggregatedFrom}
Finding     = {grant, verdict, matchedCount, observedVerbs, suggestion}
Verdict     = Used | Unused | Unobservable | Redundant
```

`Verdict` is a closed enum, not a set of booleans. `Unobservable` means absence from the log proves nothing for this grant (see the observability table). `Redundant` means every request this grant allowed was also allowed by another grant the subject holds. A Group binding counts only for request shapes whose requester was in the group on every request, so usage keeps, per shape, the groups seen on any request and those seen on every one.

## Event normalization (pure, table-driven)

One audit event becomes zero or more `AccessKey`s. Each rule below comes from a run during review.

1. **Count each request once.** Watch, exec, log and proxy emit `ResponseStarted` and `ResponseComplete` with the same `auditID`. Open watches emit only `ResponseStarted`. Count `ResponseStarted` and `Panic`, plus a `ResponseComplete` whose `auditID` was not seen as `ResponseStarted` (bounded LRU of recent IDs).
2. **Count only `decision=allow`.** A denied request did not use a grant. Denied events go into `Window.eventsDenied`, and [phase 9](#phase-9-denied-requests-and-drift) plans to keep them by shape, apart from usage. A `403` with `decision=allow` (admission rejected it later) still counts, because the authorizer needed the grant.
3. **Impersonation.** When `impersonatedUser` is present, the request was authorized as that user, so it is the subject, with its groups. The impersonator gets one extra access per impersonated attribute: `impersonate` on `users`, `groups`, `serviceaccounts` (with namespace and name) or `userextras/<key>`.
4. **Implied checks.** Some requests pass a second authorization that is never logged when it succeeds. A data table adds the implied access:

   | Observed | Also counts as |
   |---|---|
   | `get pods/exec`, `pods/attach`, `pods/portforward` | `create` on the same subresource |
   | `patch` or `update` answered `201` | `create` on the same resource. Server-side apply (Argo CD, Flux) creates a missing object this way, and the event names only the `patch` |

5. **Non-resource URLs.** Strip the query string (`/healthz?verbose=` becomes `/healthz`). This also bounds key cardinality (`/openapi/v3/...?hash=`).
6. **Subjects.** `system:serviceaccount:<ns>:<name>` parses to a ServiceAccount. Anything else is a User. Groups come from the event, because user group membership lives outside the cluster.

## Observability table

A grant is `Unobservable` when its verb or resource can be exercised without leaving an event credited to the subject, or when the log did not cover the time the grant existed. It is reported, with the reason, but never proposed for removal. This is a data table so later phases can extend it.

| Match | Why |
|---|---|
| verbs `bind`, `escalate`, `use`, `approve`, `sign`, `attest`, `request-serviceaccounts-token-audience`, `impersonate-on:*`, and any other verb but `get`, `list`, `watch`, `create`, `update`, `patch`, `delete`, `deletecollection`, `impersonate` (such as Rancher's `updatepsa`) | Checked inside another request or by another server, never logged as a request verb |
| non-resource URLs, when not seen | A server that delegates authorization (kube-rbac-proxy, controller-runtime metrics, kube-scheduler, kube-controller-manager) checks its own paths with a SubjectAccessReview, which the log credits to that server without the path |
| every permission of a grant whose binding or role was created after the window's start | It existed for only part of the window; the reason says how long |
| every permission of a grant whose subject was first read in its binding at or after the window's start, or whose binding or role was first read, was read again after an unread stretch in which it changed, or last changed by its own time, at or after it | The subject held the grant for only part of the window. The reason says how long |
| a permission first read in its role at or after the window's start | It was held for only part of the window. The other permissions of the rule keep their verdicts |
| every permission, when the whole log went unread for more than half of the window | Unused would rest more on what was not read than on what was. A shorter whole-log gap stays a Confidence line |
| resources `nodes/metrics`, `nodes/stats`, `nodes/log`, `nodes/spec`, `nodes/checkpoint`, `nodes/pods`, `nodes/configz`, `nodes/healthz` | The kubelet checks them with a SubjectAccessReview that has no body at Metadata level. `nodes/proxy` is partly observable (through the API server) and is treated as Unobservable when not seen |
| `list` on a resource the same subject watched, when no such `list` was seen | Clients list before they watch, at startup and when a watch expires, so a window without a restart shows the watch alone. Seen on k3s: Traefik watched Secrets 886 times and never listed them. The `list` may be in another rule than the `watch`. Narrowing a wildcard keeps `list` for each watched resource, and a grant that holds such a `list` is not Redundant |
| a `resourceNames` rule when the collector ran without an RBAC snapshot, or learned the rule's pattern at or after the window's first event | Object names were not recorded for the whole window |
| every permission of a grant whose subject, namespace or rule holds a NUL or bytes that are not UTF-8 | Usage keys hold text only (`audit.Text` escapes each such byte as `%XX`), so its requests cannot be matched to it |
| every permission that would read `Unused`, when RBAC was last read with success more than `serve --max-rbac-age` (15m) before the request | The grant may have changed since, so nothing is proposed. Grants that read `Used`, `Excepted` or `Unobservable` for their own reasons keep their verdicts |
| every permission that would read `Unused`, when the audit log ends more than `--max-audit-lag` (15m) before RBAC was read, in `report`, `generate` and `serve` | A grant added or first used after the log's end is not in it, so nothing is proposed. Not checked for `--snapshot-file`, which has no time it was read at |

## Object names

Most rules have no `resourceNames`, and keying every object name would explode cardinality on churny resources such as pods. Stock kind still has 16 of 92 roles with `resourceNames`, so dropping names is not an option either. The collector loads the RBAC snapshot at start and refreshes it every 5 minutes. It keeps `objectRef.name` in the key only for `(apiGroup, resource)` pairs named in some `resourceNames` rule. Without API access it keeps no names, and `resourceNames` grants report `Unobservable`.

## Architecture

```
 sources (pluggable)         normalize (pure)               storage              analysis (pure)           output
 ┌──────────────┐  event,  ┌──────────────────┐ AccessKey ┌──────────────┐ Usage  ┌──────────────────┐Finding┌──────────┐
 │ file tail    │  cursor  │ dedupe, filter,  │ + cursor  │ Store        │ ─────▶ │ expand grants,   │ ────▶ │ JSON     │
 │ webhook (P2) │ ───────▶ │ impersonation,   │ ────────▶ │ Flush(deltas,│        │ match rules,     │       │ Markdown │
 │ cloud (P3)   │          │ implied checks   │  batched  │ window,      │        │ classify verdict │       │ web UI   │
 └──────────────┘          └──────────────────┘           │ cursor) 1 tx │        └────────▲─────────┘       └──────────┘
                                                          └──────────────┘                 │ Snapshot
                                                                              kube API ────┘ (read-only)
```

Two commands share one binary:

- `kuberbacguard collect` runs for the observation window. It reads a source, aggregates in memory by `AccessKey`, and every N seconds calls `Store.Flush(deltas, window, cursor)`. That one transaction adds the counts and saves the cursor. A crash loses only the unflushed batch, which the source rereads from the saved cursor, so counts are never dropped or doubled.
- `kuberbacguard report` reads the store and a live RBAC snapshot, analyzes them, and writes the report. The analysis is a pure function of `(Snapshot, []Usage, Window, Options)`, testable with fixtures and no cluster.

Interfaces:

```go
type Source interface {
    // Run emits events in order. cursor is the position after ev. Resume starts after from.
    Run(ctx context.Context, from Cursor, emit func(ev *auditv1.Event, cursor Cursor) error) error
}
type Store interface {
    Flush(ctx context.Context, deltas []Usage, w Window, c Cursor) error // one transaction
    Cursor(ctx context.Context, cluster, source string) (Cursor, error)
    Usage(ctx context.Context, cluster string) ([]Usage, Window, error)
}
```

File source: the API server rotates its log by renaming it (lumberjack). The cursor holds `{inode, offset}`. On resume, if `audit.log` has a different inode, the source finds the rotated `audit-*.log` with the saved inode, reads it to the end, then continues with `audit.log` from 0.

Why this scales without a rewrite:

- Volume is bounded by distinct keys, not event count. During review, 2,571 events on an idle kind cluster became 385 keys.
- New log backends add one `Source`. New verb quirks add a table row.
- SQLite first, with a schema that ports directly to Postgres for multi-cluster.

## Rule matching

The API server's matcher, `RuleAllows` and its helpers in `k8s.io/kubernetes/pkg/apis/rbac/v1/evaluation_helpers.go`, is not importable as a library. We copy those ~60 lines with Apache-2.0 attribution and the source version, and test them against upstream's cases.

A subject's grants come from bindings that name it directly, by any of its observed groups (`system:authenticated`, `system:serviceaccounts`, `system:serviceaccounts:<ns>` included), or both. A RoleBinding to a ClusterRole scopes the rules to the binding's namespace.

The `reason` annotation names only the first binding the authorizer matched, so it is not used for attribution. Phase 9 measured that, and plans to check the matcher against it ([the second opinion](#the-second-opinion)).

## Aggregated ClusterRoles

The aggregation controller copies child ClusterRoles' rules into the parent (`view`, `edit`, `admin`), and the children are usually unbound. The report never proposes removing a child role for having no bindings. Each parent rule is traced to the child whose rule it equals (`aggregatedFrom`), and any suggestion for that rule names the child, because the controller overwrites edits to the parent.

## Report

Per subject, per binding, per role, per rule:

- verdict and matched request count
- for a partially used rule, the narrower rule that still allows every observed request (unused verbs and resources dropped, wildcards replaced with what was seen)
- bindings whose grants are all `Unused`, listed first because they are the cheapest removals
- a header with the window, event counts, denied events and sources, and a confidence note: a permission used less often than the window (monthly CronJobs, disaster recovery runbooks) shows as unused

Defaults exclude control-plane subjects by list, not by the `system:` prefix, because every ServiceAccount is `system:serviceaccount:...`. Excluded: `system:kube-*`, `system:node:*`, `system:apiserver`, `system:anonymous`, `system:masters` members, and ServiceAccounts in `kube-system`. A flag includes them.

## Phase 1: foundation (this build)

| PR | Change | Depends on | Files |
|---|---|---|---|
| 1 | Scaffold: Go module, Makefile, CI, kind cluster with audit policy | none | `go.mod`, `Makefile`, `.github/`, `hack/kind/` (done) |
| 2 | Domain types, vendored rule matcher, grant expansion, aggregation tracing, pure, with table tests | 1 | `internal/rbac/` |
| 3 | Audit normalization (all six rules), SQLite store, rotation-safe file source, `collect` | 2 | `internal/audit/`, `internal/store/`, `internal/source/`, `cmd/` |
| 4 | Snapshot loader, analysis with the observability table, JSON and Markdown report, `report` | 2, 3 | `internal/analyze/`, `internal/report/`, `cmd/` |
| 5 | End-to-end script on kind | 3, 4 | `hack/e2e.sh` |

Verification:

- [ ] PR 2: table tests cover wildcards, subresources, resourceNames, nonResourceURLs with `*`, group subjects, RoleBinding to a ClusterRole, and aggregated parent rules traced to children.
- [ ] PR 3: fixture tests for each normalization rule (double-stage watch counted once, denied dropped, impersonation split, exec implies create, query stripped, SA parsing). Rotation test: write, checkpoint, rename the file, keep writing, resume. Counts equal a single uninterrupted run.
- [ ] PR 4: golden-file test of the JSON report from a fixture snapshot and usage.
- [ ] PR 5, live on kind. SA `demo/excess` is granted `get,list,watch,create,delete` on `pods`, `get` on `secrets`, and `get,create` on `pods/exec`. As that SA the script runs `kubectl get pods`, `kubectl get pod <p>`, `kubectl get pods -w` (briefly) and `kubectl exec <p> -- true`. Pass when the report marks `get,list,watch pods` and `get,create pods/exec` Used, `create,delete pods` and `get secrets` Unused, and suggests `get,list,watch` on `pods`.

## Phase 2: in-cluster collection

Goal: run the collector inside a cluster in either of two modes, ship it as an image and a Helm chart, and expose its health as metrics. Phase 1's pipeline is unchanged. Phase 2 adds one `Source`, one flush trigger, and packaging. Tested on local k3s (k3d).

Data shapes added:

```
Webhook source   receives audit.k8s.io/v1 EventList over HTTP(S), POST only, body size capped
                 Ack contract: the HTTP 200 is sent only after the batch's counts are committed by Store.Flush.
                 The API server retries non-2xx responses, so no batch is acked and then lost.
                 Duplicate deliveries of the same request are counted once (the existing bounded LRU).
                 Cursor: none. The window records webhook batches received, rejected and failed.
Mode             file | webhook, one per collector process (flag), never both
Metrics          kuberbacguard_events_total{result=counted|denied|skipped|malformed}
                 kuberbacguard_flush_total{result=ok|error}, kuberbacguard_flush_duration_seconds,
                 kuberbacguard_last_flush_timestamp_seconds, kuberbacguard_pending_keys,
                 kuberbacguard_webhook_batches_total{code}
```

| PR | Change | Depends on | Files |
|---|---|---|---|
| 6 | Webhook source with ack-after-commit, TLS from cert files or plain HTTP behind an explicit `--insecure-http` flag, `collect --mode webhook --listen` | phase 1 | `internal/source/webhook.go`, `internal/collect/`, `cmd/` |
| 7 | `/metrics` and `/healthz` on a separate listen address, in both modes | 6 | `internal/metrics/`, `internal/collect/`, `cmd/` |
| 8 | Container image (multi-stage, distroless nonroot, static binary) and Helm chart `charts/kuberbacguard`: `mode: file` DaemonSet on control-plane nodes with read-only `hostPath`, `mode: webhook` single-replica Deployment plus Service; read-only ClusterRole for the snapshot; PVC for SQLite; `kubectl exec ... report` documented | 6, 7 | `Dockerfile`, `charts/`, `docs/` |
| 9 | k3s in-cluster e2e: build image, `k3d image import`, install the chart in each mode, drive the same `demo/excess` scenario, run `report` inside the pod, assert the phase 1 pass predicate | 8 | `hack/e2e-incluster.sh`, `Makefile` |

Verification:

- [x] PR 6: tests send a recorded EventList, kill the store mid-flush (Flush returns an error) and assert the response is non-2xx and nothing was counted. A redelivered batch counts once. A body over the cap gets 413. A malformed body gets 400. (`internal/collect/webhook_test.go`, `internal/source/webhook_test.go`; every 200 is also checked to follow its commit, and webhook counts equal the file source's on the same events.)
- [x] PR 7: test scrapes `/metrics` after a fixture run and asserts the counters equal the window's counts. (`internal/metrics/metrics_test.go`, file and webhook runs, plus `/healthz` 503 after a failed flush.)
- [x] PR 8: `helm lint` and `helm template` for both modes pass. The rendered ClusterRole has only `list` on the four RBAC resources (`get, list, watch` until phase 2b found nothing gets or watches). (`make chart-check`.)
- [x] PR 9, live on k3s. File mode: the DaemonSet pod tails `/var/log/kubernetes/audit.log` on the server node. Webhook mode: k3s is started with `--audit-webhook-config-file` pointing at the chart's NodePort on `127.0.0.1`. Both modes pass the same predicate as phase 1 (`make e2e-k3s`). Restarting the collector pod mid-run in file mode leaves the verdicts unchanged. (`make e2e-k3s-incluster`: the file-mode collector is stopped, the scenario's watch runs while none is up, and the restarted pod must count it from its cursor.)

Built as planned, with these differences:

- Redeliveries are dropped by a separate bounded set of `(request, stage)` in `source.Webhook`, not the normalizer's LRU. That LRU pairs a request's stages, so it would count a redelivered single-stage event again.
- A request is identified by auditID plus requestReceivedTimestamp, user, impersonated user, verb and requestURI (`audit.RequestID`), in both the webhook set and the normalizer's stage pairing. The API server takes auditID verbatim from a client's `Audit-ID` header, so auditID alone let one request hide another and report a used grant as `Unused`.
- A failed flush stops the collector for good (it answers `500` to every waiting batch and exits), so a later flush can never commit a batch that was refused. Batches answered `500` therefore appear in `kuberbacguard_webhook_batches_total{code="500"}` only; the window records batches received and rejected.
- Rejected batches (`400`, `413`) are retried by the API server like any error (its webhook backend retries every error, five attempts over about 90 seconds) and then dropped, so the report lists the distinct rejected batches under Confidence; the webhook remembers recently rejected bodies so retries of one batch count once. A webhook collector that starts more than a minute after its last stored event records a gap, because the API server stops retrying after about 90 seconds.
- The webhook reads at most 4 batches at once (others wait 5s, then get `429`, which the API server retries), caps a body at 2 MiB, and decodes one event at a time, so memory is bounded by cap times concurrency, not by events per batch. Refusals are recorded in the window and listed under Confidence. Measured peaks are in [deploy.md](deploy.md#memory).
- File mode keeps the store on one ReadWriteOnce volume, so it supports a single API server. Several API servers use webhook mode.

Out of scope for phase 2: high availability for webhook mode (needs `store.Postgres`, [phase 6](#phase-6-postgres-store-and-multi-cluster-view)), and authentication of webhook callers beyond TLS and a NetworkPolicy example.

## Phase 2b: web UI

Goal: an operator opens a page and sees every Role and ClusterRole in the cluster, which of its permissions were used in the window and which were not, and drills from the cluster down to a single binding and rule. Read-only toward the cluster: the UI's one write is an [exception](#exceptions-keeping-a-rarely-used-permission), kept in the tool's own database. Sign-in with the common schemes. Collection is never affected by the UI.

### Interaction: calm map, detail on focus

Chosen after three prototype rounds (tables and lists, then a node-link graph and a zoomable treemap, all rejected by the operator as tables or as overloaded). The default screen is a dark map: namespaces as soft regions, one ring per workload with the Kubernetes resource icon inside (Deployment, DaemonSet, StatefulSet, Job, CronJob, Pod), the ring's arc the share of its granted permissions never used. ServiceAccounts with no running pod, users and groups are smaller secondary nodes. No edges, roles or permissions are drawn until the operator hovers a node: then everything else dims and that node's chain appears beside it, workload, ServiceAccount, binding, role, and one row per rule with a chip per verb (used with its request count, never used, unobservable). Click pins it and opens a panel with the chain in text, a resources by verbs grid per rule, and the narrowed rule as copyable YAML. Icons: the Kubernetes community icon set (Apache-2.0).

Changed after the operator used it on k3s:

- Never used is amber everywhere and never struck through: a marker highlight behind the verb in the chain and the legend, with the hollow dot kept as the shape cue, and the same amber for the ring arcs, the meter, the counts, the tags and the grid cells. Used stays a green dot with its count, unobservable a grey dashed dot in italics.
- "Unused if idle for" in the header: whole window, 3 days, 1 week or 1 month, all three always offered, 1 week by default ([round 6](#round-6-operator-feedback)). The choice is in the hash (`idle=3d`, `idle=all` for the whole window, nothing for the default), refetches the view, and the chain, panel, legend and footer say "not used in the last 3 days" instead of "never used", or "not used in the 4h 13m observed" while the window is shorter than the threshold.
- "Hide system identities" (on by default) hides every system identity: control-plane subjects, `system:` users and groups, and the workloads and ServiceAccounts in `kube-system`, and counts them. The removal candidates follow it ([round 6](#round-6-operator-feedback), which reverses [the fix round](#fix-round-after-the-ux-and-code-review)).
- The map pans and zooms: drag with the mouse or one finger, zoom with the wheel or a pinch around the pointer, or with the footer's zoom out, zoom level, zoom in and fit buttons, and the keys `+`, `-` and `0`. Zoom stays between half the fit scale and 3x, and part of the map always stays on screen. A drag never counts as a click. The focused chain moves with its node while the camera moves and is redrawn at the new scale once it settles. The camera is in the hash (`zoom=1.60&at=x,y`, the map point at the window's centre), survives data refreshes and resizes, and resets on fit and on opening or leaving a namespace. Pinning or picking a search hit still slides the map so the node and its chain are in view. The page opens fitted.
- The header and the footer (legend, status line, zoom controls) are opaque bars, so the map moves under them.
- The never-used marker wraps its hollow dot and the verb, with the same room on both sides, in the chain and the legend.
- Roles Kubernetes manages are not removal candidates. On k3s 782 of the 1,095 granted permissions sat in roles annotated `rbac.authorization.kubernetes.io/autoupdate=true`, which the API server restores on restart, so editing them is reverted. When Kubernetes manages both a binding and its role, their never-used verbs get a grey marker with the hollow dot (tooltip and legend: managed by Kubernetes, edits are reverted on restart) and count as "managed by Kubernetes": the ring arcs, the meter, the amber counts, the chain's header and "Uses X of Y" count only the never-used permissions the operator can remove, and name the managed ones apart. A managed role's pill and panel card carry a `managed` badge; the panel explains it and offers no narrowed copy or rule edit, only the note on the annotation. A binding of the operator's own to a managed role (on k3s `helm-kube-system-traefik` grants `cluster-admin` to `kube-system/helm-traefik`) stays amber: the binding can be removed, or pointed at a narrower role, and muting it would hide the widest grants. Its role still offers no narrowed copy.
- While the observed window (`observedFrom`, or `start`, to `end`) is under 7 days, a quiet strip under the header says "Observed for 4h 13m. Permissions used less often, such as by daily jobs or weekly backups, show as never used. Collect for at least 7 days before removing anything." The map fits below it. Dismissing it is remembered per cluster and window start, so it returns when the collector starts a new window.

### Data shape: `GET /api/v1/view`

Each node is one subject, so the existing subject-centric report already holds every chain with per-subject verdicts, and no role-level rollup is needed.

```
View        report     report.Report, built with IncludeSystem: true; each subjects[] entry gains
                       system bool (the default exclusion list matched it), so the "hide system" toggle
                       is a per-node filter and never changes a verdict
            workloads  [] {namespace, kind, name, serviceAccount, pods []string}
                       pods resolved to their top owner: Pod -> ReplicaSet -> Deployment, Pod -> Job -> CronJob,
                       DaemonSet, StatefulSet; a pod without an owner is its own workload
            generatedAt
            report.subjects[].bindings[].managed  {binding, role}: which of the two carry
                       rbac.authorization.kubernetes.io/autoupdate=true; omitted when neither does, so the
                       default JSON report changes by the bootstrap bindings alone and Markdown not at all
            report.subjects[].bindings[].rules[].staysInRole  true when an unused rule stays because other
                       identities use it through the role, or an exception keeps it; omitted when false
            idlePresets         [{name, seconds}]  the thresholds the server accepts, in order
            exceptionDurations  [{name, seconds}]  the exception lengths it accepts (0: never lapses)
            dataLoss   []string, omitted when empty: the confidence lines that mean activity is missing
                       (object names not recorded, log gaps, webhook batches rejected or throttled,
                       malformed lines), in that order

GET /api/v1/view?idle=3d|7d|30d           absent or empty: the whole window; any other value: 400
            a permission counts as used only if its last use is within idle before window.end
            (the end, not the clock, so a stopped collector still gives a meaningful view): usage
            is filtered before analyze, so verdicts, narrowed rules, removable bindings and the
            summary agree. report.window.start becomes max(start, end - idle), window.observedFrom
            keeps the collector's start, and confidence[0] names the threshold. Request counts
            still include earlier requests of the same kind.
```

The client joins workloads to report subjects by `system:serviceaccount:<namespace>:<serviceAccount>`. A ServiceAccount used by several workloads shows its chain on each. The server reads pods, ReplicaSets and Jobs with `list` (added to the chart's read-only ClusterRole; still no write verbs).

### Server: `kuberbacguard serve`

- New subcommand. `store.OpenReadOnly` (no schema or migrations, `query_only`, `Usage` read in one transaction so a read never tears across a flush). Until the database exists, or while it has no events, the API returns an empty state and the page says "waiting for the collector"; `serve` never crash-loops on a missing file.
- RBAC snapshot from the API (or `--snapshot-file`), refreshed every `--refresh` (default 5m, matching the collector). The inputs (usage and window, exceptions, RBAC snapshot, workloads) are read once per refresh, behind one in-flight read. Each idle preset's view (and the whole window's) is derived from them in memory when first asked for, behind one in-flight derivation per preset, and cached as gzipped JSON bytes with an entity tag; requests serve the bytes, and `If-None-Match` answers `304`. All cached views go stale together at each refresh, so at most six are held. An exception write rereads only the exceptions.
- Static files are gzipped once at start (kept only when smaller) and served with an entity tag and `Cache-Control: no-cache`, so a browser revalidates each and picks up a new build. No directory listings.
- Routes on `--listen`: `GET /` (embedded UI), `GET /api/v1/view`, `/auth/*`. `GET /healthz` on a separate `--health-listen` address, so kubelet probes work when the UI listens on loopback.
- Front end embedded with `go:embed`, vanilla ES modules and CSS, no build step and no CDN (air-gapped clusters, strict CSP).
- Chart: a second container in the collector's pod, `ui.enabled: false` by default. It shares the PVC and ServiceAccount (read-only RBAC is enough). It has a liveness probe and no readiness probe, discovers the OIDC issuer lazily, and has its own `ui.resources` and `GOMEMLIMIT`, so an unready or OOM-killed UI never takes the pod out of the webhook Service. It runs as non-root even in file mode: the pod sets `fsGroup`, and the collector creates the database group-writable (umask `0007`), so the UI can write the `-shm` file and the `exceptions` table. A `ui` Service and `networkPolicy.uiFrom` admit the Ingress controller.

### Authentication: `--auth`

| Mode | How | When |
|---|---|---|
| `none` | No sign-in. Refused unless `--listen` is a loopback address. The Host header must be `localhost` or a loopback IP (DNS rebinding). | Default. `kubectl port-forward` reaches the pod's loopback, so Kubernetes RBAC on `pods/portforward` is the gate. Also local use. |
| `basic` | HTTP Basic against an htpasswd file of bcrypt hashes only (other hash types refused at start). A verified credential is cached for 5 minutes by its HMAC-SHA-256 under a random key made at start, so bcrypt runs once per user, not per request. At most two bcrypt checks run at once; others wait, so failed logins cost CPU only one core's worth and lock nobody out. | Small teams behind an Ingress with TLS. |
| `oidc` | Authorization Code with PKCE. `state`, `nonce` and the verifier live in a 10-minute sealed cookie. The ID token is verified against the issuer's JWKS. `--external-url` is required and builds the redirect URI, never the Host header. Response mode `query`. Allow lists `--oidc-allowed-emails` (requires `email_verified`) and `--oidc-allowed-groups` with a configurable `--oidc-groups-claim`. Both empty refuses to start unless `--oidc-allow-any`. Works with Dex, Keycloak, Google (no groups claim: use emails), Entra ID (groups are object IDs; overage not supported), Okta. | SSO. |
| `proxy` | Reads the user from a configurable header (`--proxy-user-header`, default `X-Forwarded-Email`) only from `--proxy-trusted-cidrs`, default loopback, which fits oauth2-proxy run as a sidecar. | Behind oauth2-proxy, Pomerium, Envoy ext-authz. |

Sessions (oidc): an AES-GCM sealed cookie with subject, email and expiry only (the allow decision is made at login, so groups never bloat the cookie past 4 KB). Key from a Secret, `HttpOnly; Secure; SameSite=Lax`, `--session-ttl` default 8h. Sessions are stateless, so a stolen cookie stays valid until expiry after logout; the TTL is the bound. Logout is a `POST` with an Origin check, and post-login redirects accept relative paths only.

Headers on every response: `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*` and `/auth/*`. Every signed-in user sees everything: the page is a map of who can do what, so the allow lists decide who may see it.

Out of scope: Kubernetes token sign-in (TokenReview needs `create` rights the read-only ClusterRole does not have), per-viewer filtering, report downloads (the CLI writes them), and any write to the cluster (applying a suggested rule).

### Exceptions: keeping a rarely used permission

The operator asked to except a never-used permission for 1 week, 1 month or for good, so that a monthly backup's `get secrets` stops reading as a removal candidate. This is the UI's first write. It writes the tool's own database only, never the cluster.

```
Exception   id          random text (crypto/rand), portable to another store
            cluster
            subject     {kind, namespace, name}
            binding     {kind, namespace, name}   a grant is subject + binding + role + rule,
            role        {kind, namespace, name}   so the exception names the binding too
            scope       {kind: subject}                                         every grant of the subject, in every
                                                                                binding, now and later; no binding or role
                        {kind: binding}                                         every rule through this binding
                        {kind: rule, ruleIndex}                                 one rule
                        {kind: permission, ruleIndex, verb, apiGroup, resource} one permission, in any rule of
                                                                                the role: ruleIndex is where it was
                        {kind: permission, ruleIndex, verb, nonResourceURL}
                        closed: unexported fields and constructors; the JSON refuses unknown fields
                        and impossible combinations (resource and URL, neither, an apiGroup with a URL)
            until       absent: never lapses
            reason      optional, at most 200 characters, no control characters
            createdBy   the signed-in user: "local" with auth none, the basic user, the OIDC email
                        (or subject), the proxy header
            createdAt
```

Semantics:

- A permission that reads Unused and is covered by an active exception reads Excepted, a new value of the closed `Verdict` enum. Used and Unobservable are never excepted, and matching, request counts and Redundant do not change. A grant reads Used, then Unobservable, then Excepted, then Unused, so an Unused grant still means the whole grant can go.
- The narrowed rule keeps excepted permissions. A binding whose only never-used grants are excepted is not removable. A rule excepted through one binding of a role it shares with other bindings stays in the role, and those bindings are told to drop the subject instead.
- Expired rows are ignored when read, never deleted. Excepting the same target and scope again replaces the earlier exception.
- `report` honours exceptions: "Excepted until 2026-12-21 by alice (monthly backup)" in the rule details, an Exceptions table, "N excepted" in the summary, and `summary.excepted` and `exceptions` in JSON. `report --ignore-exceptions` sets them aside.

Storage: an `exceptions` table in the same SQLite database, created by the collector's schema (`store.Open`). `serve` reads it in the read-only transaction that reads usage and treats a missing table as empty. Writes go through a separate one-connection writer (`busy_timeout` 10s) that never creates schema: until the collector has added the table, writes answer `503`.

```
GET    /api/v1/exceptions          {"exceptions": [...]}, the active ones
POST   /api/v1/exceptions          {subject, binding, role, scope, duration: 7d|30d|never, reason}
                                   a subject scope names no binding or role
                                   201 with the exception
DELETE /api/v1/exceptions/{id}     204, or 404
```

Writes need a signed-in user (`401`), an `Origin` equal to the request's host, a missing one refused (`403`), `Content-Type: application/json` (`415`), a body under 8 KiB (`413`) with no unknown fields and a valid target, duration and reason (`400`). With `--read-only` (chart `ui.readOnly`, default false) writes answer `405` with `Allow: GET`. Every response carries `X-KRG-Read-Only`, so the page hides its actions. A write makes every cached view stale at once through a generation counter, and a view built across a write is not kept.

UI: each never-used cell in the panel's grid is a button that opens the except form (a dialog since [round 7](#round-7-the-except-dialog)) with an optional reason and a duration of 1 week, 1 month or for good. A rule with two or more never-used permissions, and a role with never-used permissions in more than one rule, offer the same for all of them. In a pinned chain a never-used chip opens the same form ([round 6](#round-6-operator-feedback)). Excepted verbs are grey with a clock, titled "Excepted until 21 Dec by alice: monthly backup", left out of the ring arcs, the amber counts and "Uses X of Y", and counted as "N excepted". The panel lists the subject's exceptions with Remove. Roles Kubernetes manages offer no action. Enter on a cell opens the form with focus in the reason; Escape closes it and returns focus to the cell.

Built as designed, except that exceptions enter `analyze` (`Options.Exceptions`) instead of being laid over its result. The narrowed rule needs the observed request shapes and the shared-rule grouping, which the result does not hold. The caller passes only the active exceptions, so `analyze` stays pure and expiry is tested with an injected clock.

### Fix round after the UX and code review

A review of the built UI by Gemini 4 Neon and Claude Fable 5.2 measured that "Hide system identities" hid 82 of the 88 never-used permissions that could be removed on k3s, `cluster-admin` bound to `kube-system/helm-traefik` among them, and that each idle preset reread the database and relisted the cluster. Done:

- The switch hides only system identities with nothing to remove. On k3s the default map now shows 17 identities instead of 7, `helm-traefik` and `traefik` among them, and still hides 49, the `kube-system` controllers whose roles Kubernetes manages. The review also asked for "N removal candidates hidden" beside the switch; under this rule that count is always 0, so the switch counts the hidden identities instead.
- Advice that applies as written. "Copy narrowed rules" gives only the `rules` as a merge patch for `kubectl patch`, which keeps the role's labels and annotations. An aggregated ClusterRole gets no whole-role copy, since the aggregation controller would overwrite it; each of its rules names the role it comes from. A binding none of whose grants was used gets `kubectl delete rolebinding|clusterrolebinding <name> [-n ns]`. A binding that other subjects did use gets "Take X out of the binding" with the subject entry to delete.
- Every confidence line that means activity is missing (`dataLoss`) shows in an amber strip above the short-window notice, which now wraps instead of clipping.
- "N removal candidates" in the header opens a list ranked by bindings that can go whole, then by never-used permissions that can be removed; picking one flies to it and pins it. An empty search lists the same ranking. Search also finds identities by the roles, bindings and resources they hold (`cluster-admin`, `secrets`), and a row "N hidden matches: show system identities" turns the switch off.
- Narrow windows: beside a pinned panel with no room for the chain, the chain is left out and only the node slides clear. The switch and the idle select keep an accessible name when their labels hide.
- A rule granted through a wildcard shows its reasons as one line that opens the list (17 for `cluster-admin`'s first rule, which used to be a paragraph cut at 230 characters), and a grid past 12 rows has "Show all N resources".
- Keyboard: pinning moves focus to the panel's heading, and Escape or the close button returns it to the node. The map is one tab stop with a roving tabindex, and the arrow keys move to the nearest item in that direction. The focus listeners sit on the document, because Chrome made the map's SVG group, which had them, a tab stop of its own. Verdict cells have names such as "get pods: never used". Labels cut to fit carry the full name as a title.
- Server: inputs once per refresh and presets in memory; entity tags on the view and the static files; the gzip reader is closed.
- Front end: text widths memoized, a binding's chain rows grouped once per view, chain plans computed only until one fits, no forced reflow unless the chain moved with the camera, and resize redraws once per frame. The rule's "stays in the role" flag, the idle presets, the exception durations and the managed tooltip each come from one place, and the panel width is read from CSS.

Measured against a copy of the k3s database, before and after, median of 5 runs:

| | Before | After |
|---|---|---|
| First request for a preset (1h, 6h, 24h, 7d) | 45, 113, 790, 761 ms | 5, 4, 4, 5 ms |
| Cold page load | 187,364 bytes | 71,978 bytes |
| A poll with nothing new | 200, 18,094 bytes | 304, no body |
| Revalidating `app.js` | 200, 27,917 bytes | 304, no body |

The first view after a start is dominated by listing the cluster, and stays within the same range: 43 to 665 ms before, 63 to 812 ms after.

### Round 6: operator feedback

After using the map on k3s the operator asked for six changes. Decided:

- Idle thresholds are 3 days, 1 week and 1 month (`idle=3d|7d|30d`; anything else, the old `1h`, `6h` and `24h` included, answers 400), and the page opens on 1 week. A week is the longest common regular cadence (weekly jobs, backups, reports): a shorter default calls a weekly job's permissions unused, a longer one keeps permissions dropped weeks ago. All three are always offered. A threshold at least as long as the observed window changes nothing, and the page says so: the counts read "not used in the 1h 30m observed", the open picker adds "(longer than the 1h 30m observed)" to those options, and the short-window strip stays. An old `idle=24h` link falls back to the default; the whole window is `idle=all`.
- "Hide system identities" hides every system identity again, `kube-system` workloads included, and `system:` users and groups (`system:authenticated`) count as system. This reverses the fix round's "only those with nothing to remove": the operator wants the switch to mean what it says. The risk the review found, `cluster-admin` of `helm-traefik` hidden, is answered by the removal candidates: the list and its count follow the switch and end with "N more in system identities", which turns it off. Pinning a hidden identity (search, a link) turns it off too.
- The pinned chain card names its columns between the counts and the first row, in the muted small caps of "Removal candidates": "Resource" and one name per verb column when the chips line up in columns (`alignVerbs`), otherwise "Verbs" and a legend of the chip kinds. The panel grid's corner reads "Resource".
- A never-used chip in the pinned chain shows an amber "Except" tag on hover or keyboard focus; a click or Enter opens the except form beside the rule, filled in for the chip's permissions. A chip can stand for several permissions (one verb over a group of resources or rules), and each is excepted. The form offers that or "All findings for <workload>"; the panel head offers "Except all for this workload…" whenever something is unused and writes are allowed.
- "All findings" is a new exception scope, `{"kind": "subject"}` with no binding or role: every never-used permission of the identity, in every binding, now and later. It has the same durations and the same same-origin and read-only rules. `analyze` looks exceptions up by subject, binding and role and by subject alone; `report` lists it as "every binding", "all findings of the subject". It also covers bindings Kubernetes manages, which then read Excepted rather than managed. Chosen over excepting each current grant, which would miss grants added later and fill the list.
- "Exceptions (N)" in the header lists the active exceptions, newest first: the identity, what is excepted, the reason, who created it and when, and when it lapses or "never expires", with Remove (hidden when read-only). A row flies to its identity and pins it. Lapsed ones are not listed: the server returns only active ones.
- The map is #0f0f11 with 1 px #222226 dots 14 px apart, a CSS background of the map whose size and offset follow the camera, so the grid pans and zooms with the map and stays out of the opaque header and footer; the light theme has #d6dbe3 dots.

### Round 7: the except dialog

The operator found the inline except form unattractive and unclear: its duration buttons saved at once, nothing read as the main action, and two large radio cards repeated the explanation under them. Decided:

- The form is a modal `<dialog>` titled "Add exception", with the target in mono ("get secrets · rule 1 of excess · demo/excess") and a close button. It opens next to the cell, chip or link that opened it (under it, over it, or beside it, whichever has room), and centred below 640 px wide. Escape, the close button and a click outside close it and return focus to the opener; Tab stays inside it. Escape no longer reaches the page, where it would unpin the panel.
- Scope and duration are segmented controls (radio buttons): "This permission" (or "This rule", "This role", "These N permissions") | "All of <workload>", and 1 week | 1 month | Forever, a month chosen. A line under each says the effect, counted from the model ("Hides 1 finding. 2 others of demo/excess stay flagged." / "Hides all 3 unused permissions of demo/excess, including ones that appear later.") and the date ("Warns again on 13 Jan 2027." / "Never warns again."). "Except all for this workload…" opens it without the scope switch.
- The reason is labelled "Reason (optional)"; Enter saves. The one amber button names what it does ("Except 1 permission", "Except all of excess"), beside Cancel, under "Visible to everyone using this page. Nothing changes in the cluster." The server does not tell the page who is signed in before a save, so the dialog does not name the user.
- A refused save shows the server's reason inside the dialog. A save closes it and shows a toast, "Excepted get secrets until 13 Jan 2027 · Undo", for 8 seconds, kept while hovered or focused; Undo deletes what the save created (a 404 counts as done) and returns focus to the opener. API and exception semantics are unchanged.
- Measured AA contrast of every text in the dialog and toast, both themes: lowest 4.59:1 (the small-caps labels, dark). The amber button keeps dark text in both themes (10:1) and gets a darker outline in the light one.

### Verification (2b server)

- [x] Report: `subjects[].system` is set only with `IncludeSystem`; the default JSON report changes by that field alone (the golden diff is ten `"system": false` lines, Markdown unchanged), and in a report with system subjects every other subject is byte-identical to the default report. (`internal/analyze`, `internal/report` `TestIncludeSystemFlagsSubjectsOnly`.)
- [x] Store: `OpenReadOnly` creates no file, schema or column and refuses writes; `Usage` reads window and rows in one transaction, tested against a writer flushing in another connection (the test fails without the transaction). (`internal/store`.)
- [x] Workloads: table tests for ReplicaSet to Deployment, Job to CronJob, DaemonSet, StatefulSet, ownerless and static pods, missing owners, and one owner with two ServiceAccounts. (`internal/kube`.)
- [x] Server: the headers on every response, 401s and 404s included; content types; gzip negotiation; one computation for concurrent requests and one per refresh; a canceled request does not cancel it; empty states for a missing database and one without events; the last good view survives a failure. (`internal/ui`.)
- [x] Auth, each mode with the attacks above: `none` refuses non-loopback listeners and foreign `Host` headers; `basic` refuses SHA, MD5, crypt, SHA-512 and plain hashes, caches only verified credentials for 5 minutes and runs at most two bcrypt checks; `oidc` against an in-process issuer: PKCE verified by the token endpoint, redirect URI from `--external-url` whatever the `Host`, missing or wrong state, missing, tampered, expired or swapped login cookie, wrong nonce, `email_verified` false, allow lists by email and by group, tampered and expired sessions, open redirects, logout without or with a foreign `Origin`, lazy discovery; `proxy` refuses a forged header from an untrusted address. (`internal/auth`.)
- [x] Chart: `make chart-check` renders every auth mode, asserts the UI has a liveness probe and no readiness probe, runs as 65532 in group 65532, gets a Service and a `uiFrom` rule only when not `none`, and that no rendering grants a verb other than `list`.
- [x] Live on k3s: `make e2e-k3s-ui` serves the collected database on the host with `none` and then `basic` (401 without and with a wrong password, 200 with it): `kube-system/traefik` is a Deployment and `demo/excess` reads exactly as `report` has it and passes the phase 1 predicate. `make e2e-k3s-incluster` (file mode) runs the UI container next to the collector, the collection predicate still holds, and the view fetched through a port-forward passes the same checks. UI container peak memory: 16 MiB ([deploy.md](deploy.md#ui-memory)).
- [x] Idle threshold: a permission last used before end minus the threshold reads Unused with it and Used without; the narrowed rule and the removable bindings follow, the window starts at the threshold with `observedFrom` set, and a threshold longer than the window changes nothing (`TestLoaderIdleThreshold`). Other values answer 400 without building a view; each preset is built once, and one first asked for late in a refresh goes stale with the others (`TestViewPerIdlePreset`).
- [x] Managed roles: `managed.binding` and `managed.role` are set from the annotation on each and omitted for a binding with neither (`TestManagedBindings`); the golden JSON gains them on the fixture's bootstrap binding only. The front end's counts, run with node on a view built by analyze and report, count a managed binding's unused permission as managed, a binding of the operator's own to a managed role as unused, and offer no rule edit for a managed role (`TestModelCountsManagedPermissionsApart`, which fails on the previous `model.js`).
- [x] The map front end, checked in headless Chrome against the k3s database: screenshots of the overview, hover, pinned panel, `idle=1h`, light theme and a zoomed and panned camera; and, driven over the DevTools protocol, a drag from a node pans without pinning while the chain stays under the node, a click still pins, the wheel zooms around the pointer, ctrl+wheel (pinch), `+`, `-`, `0` and the buttons, a drag on empty map keeps the pin and a click there unpins, a search hit is brought into view after zooming away, the hash restores camera and pin, and a drag on a namespace bubble does not open it while a click does.
- [x] Exceptions: the scope JSON accepts its four shapes and refuses the rest, targets no grant could have are refused, and an exception lapses at `until` (`internal/rbac`). The store round-trips them, replaces by target, deletes per cluster, reads none from a database without the table and refuses to write there without changing its schema (`internal/store`). In `analyze`, an exception turns Unused into Excepted and never Used or Unobservable, keeps the permission in the narrowed rule, leaves a binding with only excepted grants unremovable, and the longest-lasting one wins (`TestExceptionsKeepNeverUsedPermissions`, `TestExceptionKeepsASharedRule`). `report` with a 7-day exception reads Excepted on day 1, Unused on day 7, and Unused with `--ignore-exceptions` (`TestReportHonoursExceptions`).
- [x] Exceptions API: create, list, lapse after 7 days on the injected clock, delete; `401` without a user, `createdBy` the basic user, `403` cross-origin and without `Origin`, `415`, `400` for a bad duration, scope or reason, `413`, `405` read-only, `503` without the database or table (`TestExceptionsThroughTheAPI`, `TestExceptionWritesAreGuarded`). A write makes cached views stale, including one being built across it (`TestWriteInvalidatesCachedViews`, which fails without the generation check). The front end, run with node, counts an excepted permission apart (`TestModelCountsManagedPermissionsApart`). `make chart-check` asserts `ui.readOnly` renders `--read-only` and the data mount stays writable.
- [x] In headless Chrome against a copy of the k3s database, over the DevTools protocol: `get secrets` of `demo/excess` excepted for a week from the keyboard; the cell, the chain and the Exceptions list read "Excepted until 21 Dec by local: monthly backup", the ring goes from 3 to 2 of 8 never used, and Remove brings the warning back.
- [x] Fix round: the five presets share one read of the inputs and a refresh rereads once (`TestPresetsShareOneRead`); a write rereads only the exceptions, and one landing during a read is not lost (`TestWriteInvalidatesCachedViews`); `304` for a matching entity tag on the view (`TestViewNotModified`) and on gzipped static files (`TestStaticFilesGzipAndRevalidate`); `dataLoss` lists only the lines that mean missing activity (`TestViewListsDataLoss`); the view carries a partial removal and an aggregated rule's child targets (`TestViewCarriesRemovalsAndEditTargets`); `staysInRole` is set for a rule shared through the role or kept by an exception (`internal/analyze`). The front end, run with node: a shared rule stays without the English note (`TestModelKeepsSharedRules`, which fails on the previous regex), only quiet system identities hide (`TestModelHidesOnlyQuietSystemIdentities`), partial and whole removals (`TestModelRemovals`), the candidate ranking (`TestModelRanksCandidates`) and search by role, binding and resource (`TestModelSearch`).
- [x] Fix round in headless Chrome against a copy of the k3s database: the default map shows `helm-traefik` with its `cluster-admin` chain and "Hide system identities (49)"; the candidates list opens, closes on Escape and returns focus to its button; searches for `cluster-admin` and `traefik` find the helm identities through the role and offer the one hidden match; pinned at 1024 px wide there is no chain and the node is clear of the panel, while at 1280 px the chain fits; Tab reaches the map once, the arrows move between items, Enter pins with focus on the heading and Escape returns it; polls answer `304`. A view with a wide rule, a partial removal and data loss added shows the amber strip, the "Take demo/excess out of the binding" advice and "Show all 16 resources". Live on k3s after `helm upgrade` to the new image: the pod is 2/2 with both containers on it, and through a port-forward the view carries `idlePresets` and `exceptionDurations`, the static files come gzipped with an entity tag and `no-cache`, and a poll with the view's tag answers `304` with no body.
- [x] Round 6: `idle` takes only `3d`, `7d` and `30d`, four presets share one read (`TestPresetsShareOneRead`, `TestViewGzip`). The subject scope: its JSON shape and that it names no binding or role (`internal/rbac`), it excepts every never-used permission of the subject and only those (`TestSubjectExceptionKeepsAllItsFindings`), store round trip and replace (`internal/store`), `report` (`TestReportHonoursSubjectExceptions`), the API with its guards (`TestSubjectExceptionThroughTheAPI`, `TestExceptionWritesAreGuarded`). With node: the switch hides every system identity, `system:` groups included (`TestModelHidesAllSystemIdentities`, which replaces `TestModelHidesOnlyQuietSystemIdentities`), and the threshold labels on a short and a long window (`TestModelIdleLabels`). In headless Chrome against a copy of the k3s database, 25 checks over the DevTools protocol: 1 week by default and not in the hash; the switch hides `kube-system`; the open picker adds the hints at the same width; the dots scale with the zoom; "10 more in system identities" turns the switch off; the chain's column names sit over their chips (within 0.001 px); hover and focus show Except, which opens the form with both scopes; a grid cell and the panel head except; the Exceptions list shows target, reason, author and dates, a row pins and Remove removes; `idle=all` and an old `idle=24h` link.
- [x] Live on k3s (k3d, file mode): after `helm upgrade` to the new image the pod is 2/2 and the UI logs "exceptions writable". Through a port-forward, a write without `Origin` answers `403`; `get secrets` of `demo/excess` excepted for 7 days answers `201` with `createdBy` `local`, reads Excepted in `/api/v1/view` at once, and after `DELETE` (`204`) reads Unused again.

Built as planned, with these differences:

- The database is group-writable because `store.Open` creates it with mode `0660`, not because of a umask: SQLite creates the file `0644`, a umask only removes bits, and SQLite gives `-wal` and `-shm` the database's mode. The file-mode pod runs the collector with primary group 65532 (`runAsGroup`), shared with the UI.
- The ClusterRole gains `list` on pods, ReplicaSets and Jobs only when `ui.enabled`. Every verb it grants is `list`: the code calls only `List` (`internal/kube`), so `get` and `watch`, which it granted at first, showed as never used on the tool's own workload.
- The empty state is the contract's shape with `report.window.eventsSeen` 0, and it is rebuilt within 10 seconds rather than after a whole `--refresh`. A failed rebuild keeps serving the last good view; with none, `/api/v1/view` answers `503` with `{"error": ...}` for 10 seconds before trying again. A failure to list workloads gives a view without workloads, logged; a failure to read the RBAC snapshot is an error.
- A workload is one top owner and one ServiceAccount, so a rollout that changes the ServiceAccount shows two. A static pod (owned by its Node) is its own workload, and a ReplicaSet owned by another controller (an Argo Rollout) resolves to that controller.
- The `ui` Service and `uiFrom` exist only for auth modes other than `none`, whose listener is the pod's loopback. `ui.extraContainers` and `ui.service.targetPort` carry the oauth2-proxy sidecar, and the pod names `collect` as kubectl's default container.
- `--external-url` must be an origin (no path), over https except for a loopback host. Cookies use the `__Host-` prefix. An unknown basic user still costs one bcrypt check at the file's highest cost, so timing does not reveal which users exist.

### Review record (2b)

Interrogated by Claude Fable 5.2, Claude Opus 5.5 and Gemini 4 Neon at medium effort. Folded in: system-subject filtering must not change verdicts (now a per-subject flag on a subject-centric view, which also removed the role rollup the reviewers found underspecified: per-binding verdicts, aggregated children, `usedBy`), read-only store open (the existing `Open` migrates), empty-database state, readiness of the UI container gating the webhook Service, non-root UI with a root collector sharing `-shm`, healthz off loopback, OIDC fail-closed, cookie size, `email_verified`, configured redirect URI, sealed `state`/PKCE cookie, DNS rebinding in `none`, bcrypt cost per request, proxy header names and trusted sources, CSP directives, `uiFrom` in the NetworkPolicy. Rejected: cutting `basic` (all three proposed it; kept because the operator asked for basic auth, with the cost and lockout problems fixed by caching and a bcrypt concurrency cap instead of per-IP limits) and cutting `proxy` (kept, trusting loopback by default). Kubernetes token sign-in deferred.

The built UI was reviewed for UX and code by Gemini 4 Neon and Claude Fable 5.2; see [the fix round](#fix-round-after-the-ux-and-code-review) for what changed. Deferred to later phases: last-use time per permission (a schema change), interning repeated strings in the view JSON, and allocations in the analyze hot loop together with listing Kubernetes resources in parallel.

## Phase 3: EKS audit log from CloudWatch Logs

Goal: collect on EKS, where the operator can neither read the API server's audit file nor set an audit webhook. EKS ships the audit log to CloudWatch Logs, so one `Source` reads it with one read-only AWS permission. Normalization, storage and analysis stay as built, with three additions: gaps in event time that analysis uses, per-class coverage (`seen`), and observability rows for the requests EKS's own audit policy drops. AKS and GKE are designed but deferred to [later phases](#later-phases).

Status: built and tested against in-process fakes (an in-memory log with a fake clock, and an `httptest` CloudWatch Logs endpoint driving the real AWS SDK client), and run once from a laptop against a real EKS cluster ([first real run](#first-real-run-14-dec-2026-eks-135-a-busy-dev-cluster-laptop-collector)). Not yet run in-cluster with IRSA: [what a real capture must settle](#what-a-real-capture-must-settle) lists what is unproven, and [docs/deploy.md](deploy.md#manual-capture-and-end-to-end-check) gives the manual procedure. Facts below come from AWS documentation ([sources](#sources-phase-3)) unless marked inferred.

### What EKS delivers

| | |
|---|---|
| The operator must turn on | Control-plane logging, type `audit`. Off by default |
| Where the log lands | Log group `/aws/eks/<cluster>/cluster`, streams `kube-apiserver-audit-<id>`, rotated as they grow |
| One record | The Event JSON as the message, with `timestamp` (the record's time) and `ingestionTime` |
| Audit policy | Fixed by AWS, published. Many requests at `Request` or `RequestResponse` level, some at `None` |
| Delivery | "Within a few minutes", "best effort" |
| Search | `FilterLogEvents`: `startTime` and `endTime` both included; sorted by time, then ingestion time; a page is 1 MB or 10,000 events and may be empty with a token; a token lasts 24 hours |
| Request quota | `FilterLogEvents` per account: 25 a second in us-east-1; 5 in ap-northeast-3, ap-southeast-3, ca-west-1, eu-central-1, il-central-1; 10 elsewhere. Not adjustable |
| Largest event | 1,024 KB; longer lines arrive cut (Falco's EKS plugin reports truncated lines) |
| Heartbeat | Kubelet node-lease updates are not in the policy's `None` rules, so each node writes one every 10 seconds (inferred from the policy) |
| Cost | Ingestion and storage of the audit log. `FilterLogEvents` is not billed per GB scanned (Logs Insights is) |

### Read path

| Chosen | Why | Rejected |
|---|---|---|
| `FilterLogEvents` on the log group, `logStreamNamePrefix=kube-apiserver-audit-` | One call spans every stream, rotated ones included. No extra AWS resource. It reads history, so a first run reports on past days | `GetLogEvents`: one stream per call. Logs Insights: billed per GB scanned. A subscription filter (Kinesis, Firehose, Lambda): pushes in arrival order and scales further, but the operator builds and pays for it |

The collector spaces requests 500ms apart (2 a second), below the smallest quota, which every reader in the account shares. At 1 MB a page and two passes that carries about 1 MB of audit log a second (inferred). A cluster that writes more needs a push path, which is out of scope.

### Data shapes added

```
Mode            file | webhook | eks, one per collector process
Source ID       eks:<region>/<log group>     the prefix up to ":" is the platform; analysis reads platforms from Window.sources
Record          {id, time, arrived, message}
                id       eventId; sha256(stream, message) when absent
                time     the record's timestamp, the only time FilterLogEvents filters and sorts on
                arrived  ingestionTime
Lateness        {settle 5m, late 1h, margin 2m}   saved in the cursor at the first start
Position        {t, ids[]}    every record dated before t was read, and these ids dated t
Cursor (eks)    {v: 1, lateness, lateFrom, head: Position, late: Position, quiet}
                lateFrom = first start - late
quiet           {next, heard{class: [minute]}, state{class: {since, live, open}}}   the silence detector, resumed with the cursor
Gap             {from, to, class, msg}   in event time. class "" is the whole log; verb:get, verb:list, verb:watch one class
                A gap stored as a string by earlier versions decodes as {msg}
Window          += eventsTruncated
                += seen{class: {first, last}}   any subject, any decision
                += settled    every record dated before it was read (eks)
Store           columns events_truncated, seen (JSON), settled_at, added by migration
                MergeWindow joins touching gaps of the same class and msg, so a silence recorded in segments is one gap
Metrics         kuberbacguard_source_requests_total{code}   ok, a throttling or server error code, transport, error
                kuberbacguard_source_lag_seconds            the log's clock minus the head position
Flags           --mode eks --eks-cluster <name> [--region] [--log-group /aws/eks/<name>/cluster]
                --since 168h --settle 5m --late 1h --margin 2m --reset-cursor
                --quiet-gap 10m --class-quiet-gap 6h --follow --poll-interval 30s
                --cluster defaults to --eks-cluster
```

`--since` defaults to a week because the UI's default idle threshold is a week, so a cluster that already had audit logging on shows a week of usage at once. The flag names follow the existing ones: `--mode` rather than `--source`, and `--eks-cluster` because `--cluster` is already the name recorded with every access.

### Reading a log that arrives late

CloudWatch Logs sorts and filters by the record's own time, and a record can arrive after later records were read. A cursor that is one timestamp would pass it and never see it: a silent false `Unused`. Each record carries its lateness, `arrived - time`. Two passes read the same time order, and each record belongs to exactly one of them.

| Pass | Reads up to | Emits a record when |
|---|---|---|
| head | `now - settle` | lateness ≤ `settle - margin`, or `time < lateFrom` |
| late | `min(now - late, head.t - 1)` | every other record |

| Property | How |
|---|---|
| Exactly once | Ownership depends only on the record and the saved lateness, so no record is in both passes. A record the head pass owns was searchable `margin` before the head pass read its range |
| Bound | A record up to `late - margin` (58m) late is read. A later one may be missed; one past `late` never is read. The collector logs each new largest lateness past half the bound |
| History once | Every record older than `lateFrom` had arrived before the first start, so the head pass takes all of them |
| Resume | A pass resumes at its `Position`: it asks from `t` on and skips the saved `ids`. A retryable error asks for the same page again with the same token, so records sharing one timestamp across pages are never fetched in a loop |
| `now` | The provider's clock: a probe search at start, then each page's HTTP `Date`, plus local time elapsed since. Local skew over 30s refuses to run |
| Saved lateness | A start whose `--settle`, `--late` or `--margin` differ from the cursor's is refused. `--reset-cursor` switches: both passes restart at the older position, so up to `late` of requests may count twice, and none is skipped |
| `--follow=false` | One round of both passes, then exit. Records that arrive late for the last `late` are read by the next run; until then `Window.settled` is before `Window.end` and the report says records after it may still arrive |
| Order | The passes interleave, so events are not in global order. Nothing downstream needs order |
| Errors | Throttling, 429, 5xx and transport errors, a request unanswered after a minute included, back off (1s doubling to 1m) and move no cursor. A denied call, a missing log group or a bad parameter stops the collector |

Rejected: an overlap window deduplicated by record ID (rereads every record once a poll, and an exact restart needs every ID of the overlap saved with each flush); one pass trailing by an hour (a new install shows nothing for an hour); for `--follow=false`, `lateFrom = upper bound` (Gemini #1): the head pass would own records it already passed, and those arriving later would be lost for good.

### Gaps, coverage and confidence

| Signal | Recorded when | Effect |
|---|---|---|
| Whole-log silence | No record emitted for `--quiet-gap` (10m), checked over minute buckets once both passes have read past them (`settled = min(head.t, late.t)`) | A Confidence line when the gap overlaps the analysed window |
| Class silence | No `get`, `list` or `watch` for `--class-quiet-gap` (6h) of minutes in which the log had records | That verb's grants, and `*`, read `Unobservable` while the gap overlaps the analysed window |
| `seen` | Per class, first and last event time | On EKS, a class never seen in the analysed window (absent, or last before its start) makes that verb `Unobservable` |
| Truncated lines | Salvaged lines | Counted; a Confidence line gives the number |
| `settled` | After each page | A Confidence line when before the window's end |

- A silence of at least its threshold plus a minute is always found, one shorter than the threshold never. An ongoing silence is recorded in segments as both passes advance, and the store joins them.
- Class silence counts only live minutes, so an outage of the whole log is one whole-log gap, not one per class.
- A whole-log gap stays a Confidence line, as file mode's gaps do, until it covers more than half of the analysed window (see the observability table). Making every unused grant `Unobservable` after any hole would make the report useless on the first restart; the operator reads the line and widens the window. Class gaps change verdicts because they mean a kind of request is not delivered while the rest is (a policy or setting change), which no window widening fixes.
- No idle gap at start (`IdleGap = 0`): the log keeps the records of the downtime, and the restart reads them. Only a silent log is a gap.
- In the report, gaps are filtered to the analysed window, so the UI's idle threshold shows only the holes that matter to it.

### Truncated lines

The decoder skips `requestObject` and `responseObject` while it reads (a shadowing type), so a body is never held or stored. When CloudWatch cut a line, every whole top-level field before the cut is kept. If `user.username`, `verb` and `objectRef.resource` parse, the request counts as allowed, with annotation `kuberbacguard.io/truncated`, at the CloudWatch record's time when the cut took the timestamps. Truncated lines are the large ones (configmap, secret and CRD writes), so dropping them would make the same grants read `Unused` every run. The inference can credit a request the authorizer refused, which errs toward `Used`. A line that does not settle those three fields is malformed.

### Observability on EKS

The phase 1 table gains a platform. A row applies when the window has a source of that platform. The EKS rows are the `None` rules of the published policy.

| Match | Why |
|---|---|
| Core `events`, every verb | `level: None` |
| Non-resource URLs `/healthz*`, `/version`, `/swagger*`, also through a wildcard | `level: None` |
| `system:kube-proxy` watch `endpoints`, `services`, `services/status` | `level: None` |
| `kubelet` get `nodes`, `nodes/status`; `system:node:*` or group `system:nodes` the same | `level: None` |
| `system:kube-controller-manager`, `system:kube-scheduler`, `system:serviceaccount:kube-system:endpoint-controller` get, update `endpoints` in `kube-system` | `level: None` |
| `system:apiserver` get `namespaces`, `namespaces/status`, `namespaces/finalize` | `level: None` |
| `system:kube-controller-manager` get, list in `metrics.k8s.io` | `level: None` |
| Verb `get`, `list` or `watch` (or `*`) during a class gap, or never seen in the window | That class is not delivered |

Users named `eks:*`, a prefix EKS reserves, join the system-identity exclusions.

### Identity

Subject names are stored as the API server authenticated them, because that is the name a binding must use. No AWS API is called to resolve a name.

- The username comes from the access entry or `aws-auth`. Default for an IAM role: `arn:aws:sts::<account>:assumed-role/<role>/<session>`; for an IAM user `arn:aws:iam::<account>:user/<name>`. Groups are the entry's Kubernetes groups, so grants match through them.
- A role's sessions are separate subjects. Folding sessions into their role is deferred, because it discards who did what.
- EKS access policies allow requests without any RBAC grant. The rule stays "count `decision=allow`": a request an access policy allowed that an RBAC grant also covers reads `Used`, which errs toward keeping the grant.

### Credentials, permissions and chart

| In the cluster | On a laptop | Permission |
|---|---|---|
| EKS Pod Identity, or IRSA with the ServiceAccount annotation `eks.amazonaws.com/role-arn` | `AWS_PROFILE`, SSO profiles included | `logs:FilterLogEvents` on `arn:aws:logs:<region>:<account>:log-group:/aws/eks/<cluster>/cluster` (and its `:*` form) |

The Kubernetes ClusterRole does not change. The AWS SDK runs with its retryer off; the source does its own backoff and request budget.

```yaml
mode: eks
eks: {clusterName: "", region: "", logGroup: "", since: 168h, settle: 5m, late: 1h, margin: 2m,
      quietGap: 10m, classQuietGap: 6h, pollInterval: 30s, affinity: {}, tolerations: [], nodeSelector: {}}
serviceAccount: {name: "", annotations: {}}     # eks.amazonaws.com/role-arn for IRSA
```

`mode: eks` renders webhook mode's single-replica Recreate Deployment without the webhook port, Service and TLS Secret: non-root 65532, no `hostPath`, mounts only the PVC and `/tmp`, keeps the metrics Service and the optional UI. The chart refuses `mode: eks` without `eks.clusterName` and `eks.region`; the schema checks the durations.

### Dependencies

Measured on 14 Dec 2026, `linux/amd64`, `CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`, Go 1.27.1.

| Variant | Binary | Added |
|---|---|---|
| Before phase 3 | 33.17 MiB | |
| Estimate: `aws-sdk-go-v2/config` and its SigV4 signer, REST by hand | 35.44 MiB | 2.27 MiB |
| Estimate: `aws-sdk-go-v2/config` and `service/cloudwatchlogs` | 35.72 MiB | 2.55 MiB |
| Built (15 Dec 2026): `config` v1.34.0, `cloudwatchlogs` v1.94.0, and the phase 3 code | 35.85 MiB | 2.68 MiB (8.1%) |

Chosen: the SDK's CloudWatch Logs client, since it costs 0.3 MiB over signing by hand and the credential chain (SSO, IRSA, Pod Identity) is the part worth having. Memory is bounded by one page (1 MB) and the decoder never holds a body; not measured.

### The HTML report and the SubjectAccessReview follow-up

The HTML report is dropped: the UI covers reading and drilling down, and Markdown covers the file for a ticket or pull request. The SubjectAccessReview follow-up stays under [later phases](#later-phases).

### Verification

- [x] Shared parts, against an in-memory log with a fake clock (`internal/source/cloud_test.go`): records at lateness 0, 1s, 3m−1ms, 3m, 3m+1ms, 10m, 57m and 58m, five sharing one timestamp across pages, and history older than `lateFrom`, each emitted once, one page or pages of two with empty pages between, searchable two minutes after arrival, throttled every other call (`TestCloudEmitsEachRecordOnce`). A record later than `late` is not. A restart from every commit point of the uninterrupted run gives the same counts, no drop, no double (`TestCloudRestartAtEveryCommit`). `--follow=false` leaves the last hour's late records to the next run, which reads them once (`TestCloudOneShotLeavesLateRecordsToTheNextRun`). A changed lateness is refused, `--reset-cursor` switches (`TestCloudRefusesAChangedLateness`). Skew over 30s is refused and the provider's clock is used (`TestCloudRefusesClockSkew`, `TestCloudUsesTheProvidersClock`). Fatal errors stop, the request budget holds, gaps are found at the threshold, an ongoing silence is recorded in segments, the cursor is versioned, lateness near the bound is logged.
- [x] Store: legacy string gaps decode; the new columns migrate; touching gaps join (`internal/store/sqlite_test.go`).
- [x] Decoder: a whole line, cuts at every point, malformed lines, the record time when the cut took the timestamps (`internal/audit/decode_test.go`).
- [x] Analysis: a class gap mid-window makes unused `get` grants `Unobservable`, a gap before the analysed window does not, a class never seen or last seen before the window does; a file window is unaffected; the EKS `None` rows; `eks:*` hidden (`internal/analyze/eks_test.go`). Existing golden reports unchanged.
- [x] CloudWatch Logs client against an `httptest` endpoint speaking the real protocol (`X-Amz-Target`, SigV4, `Date`): request shape, paging, error classes, throttling every third call, a missing log group (`internal/source/eks_test.go`).
- [x] Through the collector and store: the `kind` fixture in CloudWatch envelopes, some late enough for the late pass, over two runs, gives the file source's usage and counts; a truncated line counts at the record's time (`internal/source/eks_collect_test.go`).
- [x] The command: misplaced flags refused, no region refused, two one-shot runs through the real flags and AWS configuration with no gap and no idle gap (`cmd/kuberbacguard/collect_test.go`). Metrics (`TestSourceMetrics`).
- [x] `make chart-check`: `mode: eks` is one non-root replica, mounts only the database and `/tmp`, serves only metrics, has no webhook Service, passes the flags, carries the IRSA annotation, keeps the list-only ClusterRole; no cluster name or region, or a bad duration, is refused.
- [ ] Manual, on a real cluster: [docs/deploy.md](deploy.md#manual-capture-and-end-to-end-check). `demo/excess` passes the phase 1 predicate from the laptop and from the chart with only the permission above. Record the lateness (median, 99th percentile, maximum), the heartbeat, truncation, the requests made and the cost here.

### What a real capture must settle

- The lateness distribution, and so whether the late pass ever fires and whether `settle` 5m and `margin` 2m are right.
- That a record is searchable within `margin` of its `ingestionTime`, and that the HTTP `Date` header reaches the SDK's response metadata.
- That every record has an `eventId`, unique across pages.
- That an idle cluster with nodes writes a lease update every minute, so `--quiet-gap` 10m does not fire falsely.
- How many lines arrive cut, where the cut falls, and that the shipper keeps the Event's field order.
- Which IAM resource form `FilterLogEvents` is evaluated against.
- The usernames EKS writes for IAM principals, and the `eks:*` identities to hide.
- That the published `None` rules match the cluster's platform version.

#### First real run (14 Dec 2026, EKS 1.35, a busy dev cluster, laptop collector)

Audit logging was turned on for about 20 minutes, the demo/excess scenario ran in a throwaway namespace, then logging was turned off and the namespace deleted.

| Check | Result |
|---|---|
| demo predicate (`demo_check`) | 11 of 11 pass |
| Collector | 460,949 events in 4m39s, 80,872 counted, 261 denied, 0 malformed, 0 truncated, peak RSS 96 MiB |
| `ingestionTime − timestamp` over 452,833 records | p50 0.07 s, p99 4.8 s, max 5.1 s: well inside `settle` 5m |
| `eventId` | present on every record, no duplicates |
| Whole JSON lines | all 452,833 parse |
| Lease updates | about 122 a minute, so `--quiet-gap` 10m holds |
| Backfill on enable | records stamped up to 76 minutes before logging was turned on arrived right after it (window began 19:56 for a 22:05 enable). The CloudWatch `timestamp` was ingestion time, not event time, so the passes still own them correctly; the window start reflects the Event times |
| Unauthenticated traffic | 81% of records were `401` with an empty `user` from one misconfigured client; they are skipped, never counted |

Still open: IAM resource form (the run used an admin profile), in-cluster run with IRSA, line truncation (none seen).

### Out of scope for phase 3

- AKS and GKE (deferred, see later phases), and push paths (subscription filter, Pub/Sub, Event Hubs).
- Analysis of access granted on the cloud side (EKS access policies).
- Turning on audit logging or creating the IAM role. The deploy docs give the commands.
- Several clusters in one collector or one database, until [phase 6](#phase-6-postgres-store-and-multi-cluster-view).

### Review record (3)

Two reviews of the draft (Claude Opus 5.5, Gemini 4 Neon). The user scoped phase 3 to EKS; findings about AKS and GKE are carried to later phases.

| Finding | Disposition |
|---|---|
| Opus 1: a changed `--settle` or `--late` silently drops or doubles records | Fixed. Lateness saved in a versioned cursor; a change is refused; `--reset-cursor` restarts both passes at the older position (doubles, never drops) |
| Opus 2: `seen` records presence, not coverage | Fixed. `seen` is `{first, last}` per class; per-class silences are gaps in event time; both checked inside the analysed window |
| Opus 3, Gemini 1 (clock): the local clock decides the head bound | Fixed. `now` is the provider's `Date` header; skew over 30s is refused |
| Opus 4, Gemini 1 (margin): the 1-minute margin has no source | Fixed. `--margin` 2m, saved; the bound is stated as `late - margin`; the capture measures it |
| Opus 5: every loss becomes a wall-clock string that analysis ignores | Fixed. Gaps are `{from, to, class, msg}` in event time; class gaps change verdicts; whole-log gaps stay Confidence lines, filtered to the analysed window (reason above) |
| Opus 6: quiet gap per pass; leader leases are not logged | Fixed. Checked over the union of both passes once both passed; heartbeat is node leases (verified absent from the `None` rules); "no gap on an idle cluster" is a capture criterion |
| Opus 8: truncation is biased toward large objects | Fixed. Counted when user, verb and resource parse |
| Gemini 3: a truncated line loses its timestamps | Fixed. The CloudWatch record's time |
| Opus 10: the idle gap fires on every cloud restart | Fixed. `IdleGap = 0` in eks mode; the integration and command tests assert no idle gap |
| Opus 11: `--follow=false` misses the last hour's late records | Fixed. They stay in the cursor for the next run; `Window.settled` and a Confidence line say so |
| Gemini 1 (follow): set `lateFrom = upper bound` for one-shot runs | Rejected. Records are not lost across one-shot runs, since the cursor keeps the late pass's position; the proposed fix would make the head pass own records it had already passed, losing the late ones for good |
| Opus 13, Gemini 7: trim scope; drop the lateness histogram and provisional GKE classes | Accepted. No histogram (the capture measures lateness; the collector logs lateness near the bound); classes are `verb:get`, `verb:list`, `verb:watch` only |
| Opus 14: cursor version, `--reset-cursor`, platform lookup, migration test, missing tests, `margin` value | Done, all listed tests exist |
| Gemini 6 (EKS part): `FilterLogEvents` has no per-GB scan charge | Accepted. Open item dropped |
| Draft: a late-pass record over half of `late` is a gap | Dropped. A record that was read proves no loss; it is a log line instead |
| Opus 7, 9, 12; Gemini 2, 4, 5, 6 (GKE part) | AKS and GKE only. Carried to [later phases](#later-phases) |

### Sources (phase 3)

- EKS: [control plane logs](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html), [the audit policy](https://docs.aws.amazon.com/eks/latest/best-practices/auditing-and-logging.html), [access entries](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html), [access policies](https://docs.aws.amazon.com/eks/latest/userguide/access-policies.html)
- CloudWatch Logs: [FilterLogEvents](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html), [FilteredLogEvent](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilteredLogEvent.html), [GetLogEvents](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_GetLogEvents.html), [quotas](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch_limits_cwl.html), [throttling](https://aws.amazon.com/premiumsupport/knowledge-center/cloudwatch-logs-throttling/), [actions, resources and condition keys](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html)
- Falco's [k8saudit-eks](https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit-eks/README.md) plugin reads the same log

## Phase 4: dangerous permissions

Goal: of all the permissions nobody uses, show first the ones that would hurt most if the subject were compromised, and say what to do about each without breaking anyone else.

### Principles

- **Risk never changes a verdict.** It is computed after the verdicts, from them.
- **Doubt still never becomes a removal.** Only a permission that reads `Unused` can be listed for removal.
- **Levels, not scores.** `Critical`, `High`, `Medium` or none. A number such as 73 claims a precision the catalogue does not have. Each risky permission names its catalogue entry and one sentence on what an attacker gains.
- **The catalogue covers escalation and credential access**: become another identity, read credentials, run code, reach the host. Deleting things is out of scope, and so are custom resources that run code (such as an Argo CD `Application`). The report says both.

### Three lists

A permission is one tuple of a rule, and may hold `*`. A catalogue entry is *reached* by a permission that allows any of the entry's requests, and *exercised* when a request the subject made through that permission is one of them.

| List | A permission is here when | The row says |
|---|---|---|
| `remove` "Remove first" | it reaches an entry and reads `Unused` | the safe action, below |
| `narrow` "Narrow first" | it holds `*`, reads `Used` or `Unobservable`, and reaches an entry it never exercised, whose requests the log would have shown | which dangers were never used, the safe action, and what the log cannot show of the wildcard, to rule out first |
| `review` "Review by hand" | it reaches an entry some of whose requests the log cannot show (`bind`, `escalate`, `nodes/proxy`, a silent class), so use is unknown; or a broad group holds it, whatever the verdict | why the log cannot tell. Never an action |

Whether the log would have shown an entry is asked of each of the entry's requests that the permission allows, never of the wildcard itself. One that would not show sends the entry to "Review by hand": `*` on `pods/exec` while `get` is silent may have been used through `get`. A wildcard can so be in two lists, with different entries, and a broad group's unused permission is both under "Remove first", with its action, and under "Review by hand".

So an idle `cluster-admin`, which reads `Unobservable` because `*` includes `bind`, is under "Narrow first", and so is one that made a single `get pods`. A permission reaching `full-control` is reported as that entry alone, not as all of them, and is under "Narrow first" while any entry inside it was never exercised and would have shown. Lists work per permission, so an unused `get secrets` inside a Used or Redundant rule is listed.

One row per grant and list: the permissions it covers, the highest level, the entry IDs. Rows sort by level, then subject, then the catalogue's order, so an unused `get secrets` comes before an unused `create pods` of the same subject.

### The safe action

Decided per permission over every grant that shares the rule, through aggregation too, never from the subject's own grant alone. A row has one action, safe for all its permissions:

| Action | When |
|---|---|
| `RemoveSubject`: take the subject out of the binding, or delete the binding when it is the only subject | every permission the binding gives the subject reads `Unused`, and Kubernetes does not manage the binding, which it would restore |
| `EditRole`: edit the role, or the child roles an aggregated role copies from | no other grant of that rule uses, excepts or cannot vouch for the permission, and Kubernetes does not manage the target. Under "Narrow first" that goes for every permission of the rule, because replacing a wildcard rewrites all of it |
| `SeparateRole`: give this subject its own role without it | otherwise |

### Data shape

`internal/rbac` gains the closed enum `RiskLevel` and the plain types. New package `internal/risk` holds the catalogue and its matching and imports only `internal/rbac`. `internal/analyze` builds the rows, since only it knows the requests seen per permission and who shares a rule. `report` and the UI print them.

```
entry  {ID, Why, KeepNamed bool, Rows []row}
row    {Verbs[], APIGroup, Resources[], Cluster, KubeSystem, Namespace Level}

Permission  gains risk {level, id}              omitted when none
Report      gains risks {
  remove[], narrow[], review[]   {subject, binding, role, ruleIndex, level, ids[], permissions[], action?, targets[]?, everyone?, why?}
  hidden, managed, excepted      counts of rows left out, by reason
  catalogue {id: why}            only the IDs used, in the lists and on permissions
}
```

Levels: a ClusterRoleBinding uses `Cluster`, a RoleBinding in `kube-system` `KubeSystem`, any other RoleBinding `Namespace`. With `resourceNames` the level drops by one, except for entries marked `KeepNamed`, where the name is the danger (`bind` on `cluster-admin`, `aws-auth`), and `full-control`, which includes them. Matching ignores the names: a request built without a name matches no named rule.

### Catalogue

Levels are cluster-wide / `kube-system` / one other namespace; `-` is none. The order of the table breaks ties between entries of one level.

| ID | Permission | Levels | What it gives |
|---|---|---|---|
| `full-control` | `*` on `*.*` | C / C / H | Everything in reach |
| `read-secrets` | get, list, watch `secrets` | C / C / H | Every stored credential |
| | patch `secrets` | H / H / M | An empty patch returns the Secret, if its name is known |
| `mint-tokens` | create `serviceaccounts/token` | C / C / H | A token for any ServiceAccount in reach |
| `impersonate` (named) | impersonate `users`, `groups` | C / - / - | Act as anyone, `system:masters` included |
| | impersonate `serviceaccounts` | C / C / H | Act as any ServiceAccount in reach |
| | impersonate `uids`, `userextras/<any key>` (`authentication.k8s.io`) | M / - / - | Needed beside the others |
| | `impersonate:user-info` on `users`, `groups`; `impersonate:arbitrary-node` on `nodes` (`authentication.k8s.io`) | H / - / - | Constrained impersonation, limited by `impersonate-on:*`: one level lower, so on `uids` and `userextras` it is none. The API server checks it in `authentication.k8s.io`, not in the core group as the plain verb |
| | `impersonate:serviceaccount` on `serviceaccounts` (`authentication.k8s.io`) | H / H / M | |
| `escalate-roles` (named) | escalate `clusterroles` | C / - / - | Write a role with more than one holds |
| | escalate `roles` | C / C / H | |
| `bind-roles` (named) | bind `clusterroles` | C / C / H | Bind a role one does not hold. In one namespace it gives `cluster-admin` there |
| | bind `roles` | C / C / H | |
| `kubelet-api` | any verb on `nodes/proxy` that a proxied request can have: get, create, update, patch, delete | C / - / - | Run commands in any pod through the kubelet, skipping admission and audit |
| `exec-pods` | create, get `pods/exec`, `pods/attach` | C / C / H | Run commands in running pods. From 1.35 `get` alone is not enough by default |
| | update, patch `pods/ephemeralcontainers` | C / C / H | |
| `create-workloads` | create `pods`; create, update, patch `deployments`, `daemonsets`, `statefulsets`, `replicasets` (`apps`), `replicationcontrollers`, `jobs`, `cronjobs` (`batch`) | C / C / H | Run code as any ServiceAccount of the namespace and mount its Secrets |
| `patch-pods` | update, patch `pods` | H / H / M | Swap the image of a running pod |
| `admission` | create, update, patch `mutatingwebhookconfigurations`, `mutatingadmissionpolicies`, `mutatingadmissionpolicybindings` | C / - / - | Change every object as it is written |
| | the same on `validatingwebhookconfigurations` | H / - / - | See every object written, Secrets included |
| `aggregated-apis` | create, update, patch `apiservices` | H / - / - | Receive the requests of an API group |
| `sign-certificates` (named) | update, patch `certificatesigningrequests/approval`, `/status`; approve, sign `signers` | H / - / - | With its counterpart, a client certificate for another user |
| `persistent-volumes` | create `persistentvolumes` | H / - / - | Mount a node's files through hostPath |
| `steer-pods` | update, patch `nodes` | M / - / - | Draw pods to a chosen node by labels and taints |
| `pod-security-labels` | update, patch `namespaces` | M / M / M | Turn Pod Security off |
| `reach-pods` | create, get `pods/portforward`; the same verbs on `pods/proxy`, `services/proxy` | M / M / M | Reach unauthenticated endpoints past network policy |
| `cluster-config` (named) | update, patch `configmaps` | H / H / - | `aws-auth` on EKS maps cloud identities to cluster groups; also CoreDNS |

Left out on purpose: writing bindings (the API server only lets one spread what one holds), and `create secrets` (useless without a read, which is listed).

### Who holds it

`system:anonymous`, `system:unauthenticated`, `system:authenticated`, `system:serviceaccounts` and `system:serviceaccounts:<namespace>` are broad groups: a risky permission given to one is tagged `everyone`, is never hidden with the control plane, and is listed under "Review by hand" even when used.

A row is left out, and counted, when its subject is a hidden control-plane identity, when Kubernetes manages both the binding and the role, or when an exception covers it. A permission an exception covers reads `Excepted`; a grant with one or more of them counts once, whether or not other permissions of it are listed. The counts are always printed, also when the lists are empty, so an empty list is not read as "nothing dangerous".

### Output

- Markdown: the lists come right after the summary, each with the window they rest on, then the counts and what the catalogue does not cover.
- UI: "Dangerous (N)" in the header opens a list like "Exceptions (N)", in the same three parts, N being remove plus narrow, and the rows of one identity together. A row flies to its identity and pins it. It follows "Hide system identities", except for broad groups, and repeats "not used in the last 7 days", with the short-window warning when it applies. In the chain and the rule grid a never-used High or Critical permission gets a small filled triangle, and its tooltip says what it gives. No new colour or mark on the map, which was rejected twice as overloaded.

### Review record (4)

Claude Opus 5.5 and Gemini 4 Neon, medium effort, on the draft.

| Finding | Answer |
|---|---|
| Both: idle `cluster-admin` reads `Unobservable`, and one `get pods` makes it `Used`; neither was listed | Fixed: "Narrow first", with exercised entries told from reached ones |
| Both: a row could tell an operator to edit a role others use, an aggregated parent or a managed role | Fixed: the safe action, per permission |
| Both: the entry shape could not hold its own catalogue | Fixed: rows with three levels |
| Both: `resourceNames` lowered `bind cluster-admin` and `aws-auth`; Gemini: matching would find no named rule at all | Fixed: `KeepNamed`, matching without names |
| Both: "who holds it" misdescribed the exclusion list, and used broad grants were lost | Fixed: own rule, no raised level |
| Opus: server-side apply checks `create` but logs `patch`, a false `Unused` today | Fixed on its own, before this phase |
| Opus: hidden `kube-system` add-ons give false comfort. Gemini: a subject-wide exception swallows a later Critical grant | Counts of what was left out |
| Gemini: `bind clusterroles` in a RoleBinding is none | Rejected: the check uses the namespace of the RoleBinding being written, so it allows binding `cluster-admin` in that namespace |
| Gemini: constrained impersonation, `nodes/proxy` verbs, proxies. Opus: `patch secrets`, `nodes`, `namespaces` per namespace | Added |
| Gemini: conversion webhooks of CRDs, overwriting Secrets | Not added: reach is narrow or indirect |
| Opus: cut `write-bindings`, `create-token-secrets`, the verdict property test, summary counts | Cut. Mutating admission policies stay: they change pods as webhooks do |

Gemini 4 Neon, medium effort, on the built code. Each finding came with a failing test.

| Finding | Answer |
|---|---|
| "Narrow first" said to edit a shared role while another subject used a different resource of the same rule | Fixed: every permission of the rule counts |
| Opening a broad group from "Dangerous" failed when the map had only system identities | Fixed: the map is drawn first |
| `*` on `*.*` with `resourceNames` ranked below the named `bind` it includes | Fixed: it keeps its level |
| `*/scopes` was missed as impersonation, and `userextras/*`, no wildcard to RBAC, was listed | Fixed: matched as the API server does |
| The chain merged a High and a Critical resource of one entry under the first one's level | Fixed: a row holds one level |

### Verification

- [x] Catalogue table test: every row cluster-wide, in `kube-system`, in one namespace and named, and through `*` as verb, resource and group and `*/sub`. Near misses have none: `pods/log`, `pods/*`, `secrets` in another group.
- [x] Analysis: idle and barely used `cluster-admin`; `*` on `secrets` used only for `create`; a rule two subjects share; aggregated and managed roles; Redundant, Excepted, hidden and broad subjects; a silent class.
- [x] e2e: the demo's unused `get secrets` heads "Remove first" with the action `EditRole`.
- [x] UI: the list, the markers and a keyboard-only pass in headless Chrome.

## Phase 5: generated least-privilege roles

Goal: for one identity, the end state. Roles and bindings of its own that grant what it needs and nothing it does not hold now, what changes against what it holds, and the steps that move it there without a moment in which it lacks a permission it uses. Phases 1 and 4 say what can go, rule by rule. This phase says what is left when all of it has gone.

An identity is a User or a ServiceAccount, the subjects the audit log credits. A Group makes no request of its own, so it gets no plan.

### Two shapes

| | A: post-processor | B: a second fold of the analysis |
|---|---|---|
| Where | new package `internal/generate`, reading `analyze.Result`, the usage and the snapshot | `analyze.Generate`, over the same pass as `Analyze`, with the same inputs |
| What crosses the boundary | each permission's blind spots as rules, and whether its whole grant is in doubt: new exported fields on `Permission` | only the plan |
| Matching requests to grants | again, with `Grant.Allows`, a second copy of the analysis' matching | the pass already knows which grants allowed each request |
| Why a rule is kept | from the exported fields | from the same table entry that writes the reason, so the reason and the rule cannot drift |
| Callers | `Analyze`, then `generate.Plan` with the usage and snapshot again | `Generate(snapshot, usage, window, options, subjects)` |

Chosen: **B**. Each piece of state keeps one owner: what the log cannot show is decided in one place, `tables.go`, which now gives with each reason the part of the permission it is about. Nothing new is exported but the plan. `report` renders the plan as YAML and JSON, as it renders the report.

### Data shape

```
Plan        {subject, skipped?, name,
             roles[]    {namespace?, rules[] {rule, verdict: Used|Unobservable|Excepted, reason?}}
             leave[]    {binding, role, entries[] {index, subject}, delete}
             keep[]     {binding, role, subject, why}
             dropped[], narrowed[]   {binding, role, ruleIndex, permission}
             notes[]}
```

`roles` are created with a binding of the same name for the identity: the ClusterRole (no namespace) first, then one Role per namespace. The window is the output's, not each plan's. `leave` are the bindings it is taken out of, each entry as the binding spells it and at which index; `delete` when it binds no one else. `keep` are the bindings that still grant it something afterwards, and why. `dropped` and `narrowed` are the diff: the permissions of the bindings it leaves that nothing grants it in full afterwards, never used, or kept only in part. `skipped` says why there is no plan.

### What the new rules hold

Every recorded request of the identity that a binding it leaves allowed, as its verb, group and resource or URL, never a wildcard. A request in a namespace goes in the Role of that namespace, whatever bound it before, so a ClusterRoleBinding used in two namespaces becomes two Roles. A request with no namespace, a cluster-scoped resource or a URL goes in the ClusterRole. A rule with `resourceNames` keeps its names.

Then, per permission of a binding it leaves, in that binding's scope:

| Permission | Kept as |
|---|---|
| `Used`, `Unused` with no blind spot | only the requests above, or nothing |
| `Excepted` | as it is: a person decided to keep it |
| with a blind spot (`Unobservable`, or `Used` through a wildcard that has one) | the blind spots alone, each as narrow as its reason |
| a `list` that a seen `watch` implies | that `list` on the watched resource |

The blind spot of a wildcard is never the wildcard. Each reason names the requests it is about, and only those are kept:

- `*` reaching `bind`, `escalate`, `use`, `approve`, `sign`, `attest`: that verb on the resources where it is checked (`bind` on `rbac.authorization.k8s.io` `roles`, `clusterroles`). `impersonate:` constrained verbs are written out (`impersonate:user-info`, `impersonate:serviceaccount`, `impersonate:arbitrary-node`, `impersonate:associated-node`).
- A kubelet resource (`nodes/metrics`, `nodes/proxy`, ...): the resource itself, and for `*` the verbs the kubelet checks: get, create, update, patch, delete.
- A provider policy row (EKS `events`, `/healthz*`): that row's verbs and resources.
- A verb class the window did not deliver: that verb on the permission's resources. A silent `get` keeps `get` on `*` where the permission was `*`, because the log can rule out none of it.
- A literal verb the log never shows, and a non-resource URL a delegating server may check: the permission as it is, since the reason is about all of it.

So an idle `cluster-admin` becomes a list of narrow rules, each with the reason it stays, not `*` on `*`. The property test below checks each is inside what the identity holds.

A reason about the whole grant (a binding or role created inside the window, object names not recorded for the whole window) names no part. The plan does not replace such a binding: the identity stays in it, under `keep`, and generating again after a full window replaces it. A window whose log went unread for more than half of it gets no plan.

### What is never replaced

- A hidden control-plane identity (`system:kube-*`, nodes, `kube-system` ServiceAccounts, ...): Kubernetes or the provider owns its RBAC. `skipped` says so, and `--all` leaves it out.
- A binding Kubernetes manages (`kubernetes.io/bootstrapping=rbac-defaults`, `rbac.authorization.kubernetes.io/autoupdate=true`): the API server restores it. It stays, under `keep`. A binding of one's own to a managed role is replaced: the identity moves, the role is untouched.
- A grant through a Group: membership is the identity provider's, not RBAC. It stays, under `keep`. A request it allows on every request of its kind is not copied into the new roles.
- No existing role is ever edited, so a role other identities use is never touched. The identity is taken out of its bindings; other subjects stay.

### Names

Every object is named after the identity: `kbg-sa-<namespace>.<name>` for a ServiceAccount, `kbg-user-<name>` for a User, and labelled `kuberbacguard.io/plan=<that name>`, so one plan's objects are applied, listed and taken back together. The dot is unambiguous because a namespace has none, where a dash would make `team-a/bot` and `team/a-bot` one name. A name that is not already lowercase letters, digits, `-` and `.` is folded to them and gets 8 hex characters of the SHA-256 of the identity, and so does one longer than 63 characters, cut to fit. Names are valid DNS subdomains and label values.

Generating again gives the same names, so applying again updates the objects in place, and a binding of that name already bound to the identity is a target, not a binding to leave. An object of that name that grants anyone else stops the plan: `skipped` names it.

### Steps

1. Create the new roles and bindings: `kubectl apply -f plan.yaml -l kuberbacguard.io/plan=<name>`, so that one plan of an `--all` file is applied alone.
2. Check the new bindings exist and name the identity: `kubectl get clusterrolebindings,rolebindings -A -l ... -o wide`.
3. Take the identity out of each binding in `leave` with a JSON patch that first tests every entry at its index, then removes them from the last, so a binding changed since the snapshot is refused, not edited blind.
4. Check what the identity can do now: `kubectl auth can-i --list --as=<identity> -n <namespace>` for each namespace of the plan.
5. If a request it needs is refused, put it back: the inverse `add` patches.
6. Delete the bindings in `leave` marked `delete`, which now bind no one.

Every name in a command is single-quoted when it holds anything but letters, digits and `_.:@+,/-`, and written as `kind/name` so a name such as `--all` is no flag. Every YAML value is double-quoted with everything but printable ASCII escaped, as YAML folds U+0085, U+2028 and U+2029 inside quotes. With a control character or a line separator in a name a step prints no command, only what to do by hand, and a comment shows the name escaped.

### Output

`kuberbacguard generate --subject ServiceAccount:demo/excess` (or `User:alice`), or `--all` for every User and ServiceAccount whose plan takes a permission away, with the input flags of `report`: `--db`, `--cluster`, `--snapshot-file`, `--kubeconfig`, `--context`, `--ignore-exceptions`, and `--out`. The default YAML is appliable as it is, `kubectl apply -f plan.yaml`: per plan, the diff and the steps are comments ahead of its documents, and each rule follows a comment with its verdict and reason. The steps read the YAML as the `--out` file, or `plan.yaml` when it goes to stdout. `--format json` gives the window, the file the steps read, and per plan the plan and its steps. `--subject` for an identity with no plan exits with the reason; `--all` lists such identities with theirs.

### The lever

A property test over the clusters the phase 1 safety test generates, with literal unobservable verbs, URLs, cluster-admin-like rules and exceptions added (`TestFollowingAPlanKeepsUseAndGrantsNothingNew`, 500 clusters). For every identity, after following its plan as an operator would (apply, leave, delete):

1. every recorded request of the identity is still allowed, and so is every recorded request of everyone else;
2. the created roles allow nothing the identity's current grants do not: every request a created rule allows, over all the values the cluster names and one it does not, is allowed now;
3. the identity holds nothing through its own old bindings, except those under `keep`;
4. every request a created rule allows is needed: recorded, a list a recorded watch implies, inside a blind spot, or kept by an exception;
5. every permission the analysis reads `Excepted`, or `Unobservable` without a wildcard, is still allowed.

It was committed failing against a stub. Mutants that keep a wildcard whole, scope used requests cluster-wide, trust a group the identity was not always seen in, ignore exceptions, drop implied lists or delete shared bindings each fail it or a focused test.

### Out of scope for phase 5

The Postgres store and the multi-cluster view, which are [phase 6](#phase-6-postgres-store-and-multi-cluster-view). Checking that a namespace still exists before creating a Role in it. A button in the web UI was out of scope too; it came after the phase (done: "Generate roles", see Later phases).

## Phase 6: Postgres store and multi-cluster view

Goal: several collectors write one database, and one page shows every cluster in it. A second store, Postgres, sits behind the interface the SQLite store already implements. The audit pipeline does not change. The analysis gains one rule, the hold, which a one-cluster page needs today. One cluster on SQLite stays the default and gets no new step.

Status: planned, not built. Three models reviewed the first draft on 20 Dec 2026, and this revision answers every finding that a run confirmed ([review record](#review-record-6)). Six of the findings are faults of trunk that a one-cluster user can hit today. PRs 6.1 to 6.6 fix those first, and none of them needs Postgres.

This is its own phase and not the rest of phase 5, because phase 5 is a finished design about generated roles and shares nothing with a store but its number.

### What Postgres is for

| Need | SQLite today | With Postgres | Kept |
|---|---|---|---|
| Webhook mode that survives a pod or node loss | One replica on one ReadWriteOnce volume. While the pod moves, the API server retries for about 90 seconds and then drops batches, which leaves a gap | Two or more replicas behind the Service, each committing to the same database | Yes. Phase 2 left it for this store |
| One page for a fleet | One database file per cluster, on a volume in that cluster | Every cluster's collector writes one database, and one `serve` reads it | Yes |
| A webhook or eks collector with no volume | The PVC pins the pod to a zone and needs a storage class | The pod is stateless | Yes, it comes free |
| The UI outside the collector's pod | A second container that shares the volume, the group and the `-shm` file | Its own Deployment | Yes, the central page needs it |
| File mode on Postgres | n/a | Refused, by the chart and by the binary | No |
| A collector that cannot reach or may not hold a database login (`store.Remote`) | n/a | n/a | No, later |

Cut, and why:

- **File mode on Postgres.** The chart's file mode is a DaemonSet on every control-plane node, and every pod has the source ID `file:/var/log/kubernetes/audit.log`. On trunk the ReadWriteOnce volume is the only thing that holds it to one running pod. Without the volume, pods on three nodes share one cursor row. The probe gave one cursor row for two logs, false gaps, and 14 events seen of 8 written. A source ID per node would stop that and start a second fault. A collector that falls behind lets the cluster's window move on with the others, and a client pinned to the lagging server reads as idle with no gap recorded. That is a false `Unused`. So `collect --mode file` refuses a `postgres://` target, the chart refuses `mode=file` with `database.url`, and file mode stays one API server on SQLite. Webhook mode already takes every API server's events in one place, and this phase makes it highly available.
- **`store.Remote`.** Postgres over TLS is the store reachable over the network. An HTTP agent adds an API, a token scheme and a server role for one case, a cluster that must not hold a database login. Nothing here blocks it: it would implement the same interface.
- **Several kube contexts in `serve`.** See [where a central view gets RBAC](#where-a-central-view-gets-rbac).

If you run one cluster, or several and one page per cluster is enough, you need none of this. SQLite stays the store to recommend for one cluster.

### Measured before deciding

Run on 20 Dec 2026 on the laptop, Go 1.27.5, trunk at `7a8bc5f`. Docker was not running and was not started, so the Postgres was a local 18.7 binary in a scratch directory, on loopback, with `fsync` on. It was stopped and deleted afterwards. The driver was `lib/pq` v1.12.3. The prototype is throwaway and is not in the tree. Each row is one run.

What the SQLite schema and statements do on Postgres:

| Probe | Result |
|---|---|
| The schema as written | Fails on `position BLOB`. With `BYTEA` it loads. No column name is a reserved word (`pg_get_keywords()`) |
| A usage key with a 3,008-byte non-resource URL | `index row size 3040 exceeds btree version 4 maximum 2704 for index "usage_pkey"`. SQLite stores it. A failed flush stops the collector for good, and the restart reads the same event again |
| A NUL byte in a name | `null character not permitted`. SQLite stores it |
| `ORDER BY` on the key | An ICU `en-US` collation gives `_x a A b B System system:node`. Byte order, which SQLite uses, gives `A B System _x a b system:node` |

Four collectors of one cluster, 150 flushes each of 50 keys, flushing as fast as they can. "Shared" draws every collector's keys from the same 100. "Own" gives each collector its own 100.

| Variant | Counts | Window |
|---|---|---|
| The SQLite code as it is, read committed, no lock | Shared: 1,934 of 90,062 requests lost, in 18 of 100 keys | Own: 17,788 of 90,062 events and 118 of 600 gaps lost |
| Counts merged in SQL (`count = usage.count + excluded.count`), no lock | Exact | Own: 14,366 events and 96 gaps lost |
| Advisory lock taken inside the statement that reads the window | Exact | 67,105 of 90,062 events and 447 of 600 gaps lost. The statement's snapshot is older than its lock |
| Advisory lock as a statement of its own | Exact | Exact |
| Serializable, retried | Exact | Exact, after 1,528 retries for 600 flushes, p99 387 ms |
| Row lock on the cluster's `windows` row | Exact | Exact. Eight collectors racing the first flush of an empty database, 5 runs: exact |
| Trunk SQLite, four handles on one file | Exact | Exact |

One flush into 20,000 stored rows, one collector, median of 30 flushes at 400 keys and of 10 at 5,000. The delay is a local proxy. The round trip in each row is the measured time of `SELECT 1` through it.

| Store | Round trip | 400 keys | 5,000 keys |
|---|---|---|---|
| Trunk SQLite | none | 11.6 ms | 124.7 ms |
| Postgres, two statements a key | 0.03 ms | 57.2 ms | 698 ms |
| | 1.3 ms | 2.1 s (3 flushes) | not run |
| | 11.3 ms | 18.2 s (2 flushes) | not run |
| Postgres, seven statements a flush | 0.03 ms | 5.2 ms | 53.7 ms |
| | 1.3 ms | 23.2 ms | 72.1 ms |
| | 11.3 ms | 156 ms | 231 ms |
| | 52 ms | 686 ms | not run |

Round trips bound every Postgres row. Four collectors of one cluster queue on the lock: 76 ms a flush at 1.3 ms, 508 ms at 11.3 ms. `lib/pq` sends parse and bind apart, so a statement with parameters costs two round trips. With `binary_parameters=yes` the 156 ms flush took 99 ms.

Binary size, `linux/amd64`, `CGO_ENABLED=0`, `-trimpath -ldflags="-s -w"`:

| Variant | Binary | Added |
|---|---|---|
| Trunk | 36.57 MiB | |
| `github.com/lib/pq` v1.12.3 | 36.93 MiB | 0.36 MiB (1.0%), no module besides itself |
| `github.com/jackc/pgx/v5` v5.13.0 through `database/sql` | 39.90 MiB | 3.32 MiB (9.1%), three modules besides itself |
| `pgx` native, pool and batches | 39.93 MiB | 3.36 MiB (9.2%) |

The review's second round, on the same Postgres and on trunk. Each row is the run that confirmed a finding. The letters are the review's.

| | Probe | Result |
|---|---|---|
| A | Requests for `/api/%ff`, `/api/%00` and `/openapi/%c3%28`, which `system:discovery` allows to every signed-in user | The keys hold a byte that is not UTF-8, a NUL, and `\xc3(`. SQLite stores them. Postgres refuses the flush with `22021` |
| B | Two clusters, both left at `--cluster default`, in one database | One window. A cluster observed for 55 minutes read `Unused` at the 7d preset, not `Unobservable` |
| C1 | Two file collectors with the chart's path, on two logs, in one database | `1 cursor row(s) for 2 logs`, false gaps, `events seen 14 of 8 written` |
| D | The first draft's live check for two collectors, run on trunk | It passes on trunk. As written it never ends, because `--follow=false` is missing, and the second process cannot bind `:9090` |
| E | Two `collect` processes started together on a new SQLite file, trunk | One dies with `create schema: database is locked (5) (SQLITE_BUSY)` in 3 to 8 of 20 runs |
| G | The export read of `copy` under read committed, while a collector flushes | `copyCursorAheadOfUsage=147`. Under repeatable read: 0 |
| H | `serve` on trunk, one request 2h24m after the last one | `Unused`, and a `200` plan, from inputs read 2h24m before |
| I | The first draft's stale rule, applied as a reason of the whole window | `except()` skips a permission that has a reason, so every `Excepted` permission read `Unobservable` |
| J | `pg_terminate_backend` 1s and 3s before a flush, `lib/pq` | 20 of 20 flushes fail with `*net.OpError`. `database/sql` retries `driver.ErrBadConn` only. The statement after the failed one connected again each time, with the rotated password |
| K | `ORDER BY` on `cursors.source` and on `windows.cluster` under ICU `en-US` | Not SQLite's order. The usage key columns, declared `COLLATE "C"`, match byte order |
| L | Statements of one flush with `SET LOCAL lock_timeout` | 8, not 7, and more for a cluster's first flush |
| M | Trunk: RBAC read now, a window that ended 24h ago, a role edited since | `Unused`, a High removal, and the edit under `Dropped` in the plan |
| N | `MergeWindow` on two gaps with one `From`, one of them with no `To`, in both orders | Two different gap lists |

Run for this revision on trunk at `7a8bc5f`, macOS, with no cluster and no Postgres. One run each, unless the row says more:

| Probe | Result |
|---|---|
| Two processes call `store.Open` on one new file, their starts aligned to one instant, 60 rounds | Trunk: 45 rounds lose a process. With the schema inside one immediate transaction: 28, now at `begin`, so the busy timeout does not cover it. With the schema step run again while SQLite answers busy: 0 |
| `url.ParseRequestURI` and `encoding/json` on the paths of A | `/api/%76%31` decodes to `/api/v1`. `/api/\xff` and `/api/\xfe` both print as `"/api/\ufffd"` |
| The live scenario of 6.2, with the trunk binary: two file collectors record a truncation gap each, and the later gap is flushed first | The report lists the later gap first. Flushed in the other order, the earlier gap is first |
| The live scenario of 6.9, with the trunk binary, 3 runs: 60 events over 60s to collector A, and 2 events 60s apart to collector B | A quiet gap of 60s in 3 of 3 runs, over a minute in which the window has an event every second |
| The same, both collectors started in the same instant | One of them died at start with `create schema: database is locked`, which is E |

### Data shapes added

```
--db            a path: SQLite, as today, default kuberbacguard.db
                postgres://user@host:5432/name?...  or postgresql://: Postgres, for webhook and eks mode
                a URL that holds a password is refused at start
password        --db-password-file <file>, read again at every new connection, or PGPASSWORD
TLS             no sslmode in the URL means verify-full. A weaker mode must be written out

store.Writer    Flush, Cursor, Cursors, MoveCursor, Window, PutSnapshot, Close        collect
store.Reader    Usage, Clusters, Exceptions, Snapshot, Close                          report, generate, serve
store.ExceptionWriter   Put, Delete, Close                                            serve
store.Open(target) Writer            creates and migrates the schema
store.OpenReadOnly(target) Reader    never creates or migrates; the connection refuses writes
store.OpenExceptionWriter(target)    never creates or migrates
MergeUsage(stored, delta Usage) Usage     pure, beside MergeWindow: the only merge code

audit.Text(s) string    s, when s is valid UTF-8 and holds no NUL. Otherwise each NUL and each byte
                        that is not UTF-8 becomes %XX. Applied to every string of every AccessKey and
                        to every group, where the normalizer returns them

rbac.Window     += clusterUID   the cluster that owns the window
windows         += cluster_uid  '' on a row written before the column, and while no collector knew one
collect         --cluster-uid <id>   the identity, for a collector that reads no RBAC.
                                     Default: the UID of ClusterRole cluster-admin in the RBAC it lists

RBAC age        the time of the request, less the time RBAC was last read with success    --max-rbac-age 15m
audit lag       the time RBAC was read, less the window's end                             --max-audit-lag 15m
analyze.Options += Hold []string    why nothing may be proposed now. The caller has the clock and sets it,
                                    so Analyze still needs none
analyze.Result  += Held []string
View            += held {rbacReadAt, windowEnd, reasons[]}   only on a held view. A view that is not held
                                    has trunk's bytes and ETag

StoredSnapshot  {cluster, takenAt, checkedAt, rbac Snapshot, workloads []Workload, workloadsRead}
                takenAt     when this body was first stored
                checkedAt   when a collector last read the API and found this body still true
                both are the database's clock, and readers ask the database for the age
ClusterInfo     {name, uid, start, end, sources[], rbacCheckedAt, rbacAge, auditLag}   one cheap query, no analysis

table snapshots cluster PK, taken_at, checked_at, sha256, rbac (gzipped JSON), workloads (gzipped JSON), workloads_read
table meta      min_version     a binary that knows less refuses to open the store. Postgres only
usage, Postgres key_hash BYTEA = SHA-256 of the length-prefixed key fields, computed in Go
                PRIMARY KEY (cluster, key_hash); every key column kept
Postgres        every TEXT column is COLLATE "C". Columns that hold JSON stay TEXT: jsonb refuses \u0000
cursors         position BYTEA where SQLite has BLOB

collect         --publish-snapshot      also list workloads, and store both at every --snapshot-refresh
report, generate  --rbac live|stored    stored: refuse a snapshot older than --max-rbac-age
                  --max-audit-lag 15m   a longer lag holds the report
serve           --max-rbac-age 15m      three refreshes. --refresh above it is refused
                --max-audit-lag 15m
                --all-clusters          every cluster in the store, RBAC from stored snapshots
                --clusters-in-memory 3  whole inputs and views held for this many clusters
copy            --from <db> --to <db> --cluster <name>

GET /api/v1/clusters        {clusters: [ClusterInfo + held + summary?], all: bool}
                            summary {identities, removable, critical, high, excepted} of the default view,
                            absent until it was computed
?cluster=<name>             on /api/v1/view, /api/v1/plan and /api/v1/exceptions. With --all-clusters it is
                            required. Without, it may be left out and must name the served cluster
```

### Store boundary

`collect`, `report`, `generate` and `serve` name `*store.SQLite` today, and `internal/ui` reads a missing table from an error string. They move to three interfaces, one per capability, which is the split the SQLite store already has: the collector's handle, the read-only handle and the exception writer. On Postgres each capability is also a database role, so the UI's login cannot change a count. SQLite could only promise that with a Go type.

The merge is the part that must not differ. `MergeUsage` is cut out of the SQLite `flush` and joins `MergeWindow`. Both are pure. One `flush` in shared code runs the same steps for both stores:

1. Begin, and lock the cluster.
2. Read the window. Refuse a flush from [another cluster](#who-may-write-a-clusters-rows).
3. Read the stored rows of the delta's keys.
4. `MergeUsage` each, and write them.
5. `MergeWindow`, and write the window.
6. Write the cursor, and commit.

A store supplies statements, never merge logic. SQLite keeps one read and one write per key, which costs 11.6 ms in process. Postgres reads all keys in one statement and writes all rows in one, by `key_hash`. One conformance suite (`internal/store/storetest`) runs every behaviour test against both, and a differential test applies random flush sequences to both and compares `Usage`, the window, the cursors, the cluster list and the exceptions.

Limits the probes found, and the rule for each:

| Limit | Rule |
|---|---|
| The key is too long for a Postgres index | `key_hash` is the primary key on Postgres. Rejected: a cap on the URL in the normalizer, which would change keys for SQLite users too |
| Postgres text refuses a NUL and bytes that are not UTF-8 | [Keys are text](#keys-are-text) before either store sees them. The first draft counted an event with a NUL in three of its fields as malformed, which missed the URL and dropped a real request |
| Order depends on the database's collation | Every `TEXT` column of the Postgres schema is `COLLATE "C"`, so `Usage`, `Clusters`, `Cursors` and `Exceptions` return rows in SQLite's order. A schema test finds any text column with another collation. The first draft pinned the usage key alone |
| A read of several statements can see two flushes | Each such read is one `REPEATABLE READ, READ ONLY` transaction: `Usage`, the cluster list, and the export of `copy` |

### Keys are text

`audit.NonResourcePath` percent-decodes the request URI, and it must. RBAC matches the decoded path, so `/api/%76%31` is a use of `/api/v1`. The decoded path of `/api/%ff` holds a byte that is not UTF-8, and the decoded path of `/api/%00` holds a NUL. Every signed-in user may send both, because `system:discovery` allows `/api/*`. SQLite stores such a key. Postgres refuses the flush, the collector stops, and the restart reads the same event again. JSON cannot carry the byte either. On trunk `/api/\xff` and `/api/\xfe` are two rows in the store and one line, printed twice, in the report.

The rule sits where keys are made, so both stores and every report get the same key:

- `audit.Text` leaves text that is valid UTF-8 with no NUL as it is, byte for byte. No key that prints correctly today changes.
- In any other string each NUL and each byte that is not UTF-8 becomes `%XX`. The normalizer applies it to every string of every key it returns and to every group: the subject, the verb, the API group, the resource, the subresource, the namespace, the object name and the URL.
- No event is dropped for its bytes.
- Two requests share a key only when one path holds the literal `%XX` that the other was escaped to. Their counts add, which errs toward `Used`.
- A grant whose own subject, namespace or rule holds such bytes cannot be matched to an escaped key, so it reads `Unobservable`. No RBAC object like that is known. The observability table gains the row.

Rejected:

| Option | Why not |
|---|---|
| Keep the escaped request path as the key | `/api/%76%31` would stop counting for a rule on `/api/v1`. That is a false `Unused` |
| Count the event as malformed | It loses the request's real use |
| Escape in the Postgres store alone | The two stores would hold different bytes for one key, and the reports would still print two keys as one |

What else reaches a text column:

- The cluster's name and the source ID come from flags. A value that is not text is refused at start.
- Exception fields come from the UI's JSON. A field with a NUL is answered `400`.
- Group lists, sources, gaps and the cursor's `pending` are stored as JSON text, in which a NUL is the six characters `\u0000`. Those columns stay `TEXT`.

The fuzz target that holds the rule: random bytes in every string field of an audit event go through the normalizer and one flush into each store. No flush fails, and both stores return equal rows. It covers the `Extra` keys of impersonation, which become subresource names and which the review did not probe.

If Postgres still refuses a flush for its data (SQLSTATE class `22`), the error is permanent and names the key. The pod restarts on the same event, the window stops moving, and after `--max-audit-lag` the page [holds](#two-ages-behind-every-view) the cluster. That is loud, and it cannot make an `Unused`.

### Who may write a cluster's rows

On trunk a store has no writer identity. The cluster's name is a flag whose default is `default`, and the webhook source ID is always `webhook`. Two clusters left at the default merge into one window, and the second looks like a replica of the first. In the probe a cluster observed for 55 minutes read `Unused` at the 7d preset, because the other cluster's weeks stood in for its own. Two clusters collected into one SQLite file under one name do the same on trunk.

**A window belongs to one cluster.**

- `windows.cluster_uid` names the cluster that owns the row. The collector takes the identity from the RBAC it already lists: the UID of ClusterRole `cluster-admin`. That costs no permission and no request. A collector that reads no RBAC passes `--cluster-uid`.
- Every flush checks it in its transaction, under the cluster's lock. An empty stored identity is claimed. An equal one passes. A different one fails the flush for good, before any row is written: `cluster "default" in this database belongs to another cluster (UID 3f2a...); this one is 9c41...: pass --cluster a name of its own`.
- On Postgres a flush that carries no identity is refused, and `collect --no-snapshot` without `--cluster-uid` does not start. On SQLite such a collector runs as today and claims nothing, so a one-shot run with `--no-snapshot` keeps working.
- A cluster rebuilt under its old name is a new cluster, and is refused. Otherwise the old cluster's weeks of observation would vouch for grants the new one has held for minutes. It takes a new name. If the cluster is the same and only `cluster-admin` was recreated, `--cluster-uid` with the stored UID keeps the window.

**A pull source has one collector.** The store does not enforce that. For `eks` the chart keeps one replica and `Recreate`, and a second collector on one log counts every record twice and skips none, which errs toward `Used`. File mode is [refused on Postgres](#what-postgres-is-for).

Rejected:

| Option | Why not |
|---|---|
| The UID of the `kube-system` Namespace | The usual cluster ID, and the namespace cannot be deleted. It needs `get` on one namespace, and today the chart's role grants `list` on RBAC and nothing else. An open question below |
| Refuse `--cluster default` on Postgres | It stops the default-name accident only. Two values files with `cluster: prod` still merge |
| A claim on the cursor row, so the store holds a pull source to one collector | Two columns, a claim at start and a check in every flush. The failures it stops err toward `Used` or toward a gap, and the chart refuses the one setup that reaches them. It is the first thing to build if file mode on Postgres returns |

### Concurrent flushes

Chosen: every Flush first takes a row lock on its cluster's `windows` row, `SELECT ... FROM windows WHERE cluster = $1 FOR UPDATE`. A cluster's first flush finds no row, inserts an empty one with `ON CONFLICT DO NOTHING`, and selects again. Flushes of one cluster then run one at a time, and flushes of different clusters never wait for each other. The lock and the window read are one round trip. Postgres rereads a row it waited for, which an advisory lock in the same statement does not do.

Rejected:

| Option | Why not |
|---|---|
| No lock | Loses counts and window updates, measured above |
| Merge in SQL, no lock | Counts are exact, the window is not. It is also a second implementation of the group union and intersection |
| Advisory lock | Exact as its own statement, with one more round trip. Fused with a read it loses updates silently, which is a trap for the next edit |
| Serializable with retries | Exact, but 2.5 retries a flush under contention |
| A row per source, merged when read | The share-nothing answer. Webhook replicas share one source, so they would still share rows unless every pod were a source, and pod names change at each restart. Rows and `sources[]` would grow without bound. One count per key and cluster is the invariant, so the writers are serialized |

Every merge is a sum, a minimum, a maximum, a union or an intersection, so any serial order gives the same rows. The lock orders nothing. It only stops two flushes from reading the same row before either writes. One part of trunk's merge breaks that: `joinGaps` orders its result by `From` alone, so two gaps with one `From` come out in the order they went in. 6.2 fixes it.

A Postgres flush is 8 statements, whatever the number of keys: `BEGIN`, `SET LOCAL lock_timeout`, the lock with the window read, the read of the delta's keys, the write of all rows, the window, the cursor, `COMMIT`. A cluster's first flush is 10, for the insert and the second lock. `SET LOCAL` is a statement of its own because a session setting does not hold through PgBouncer in transaction mode. The prototype's 7 had no timeout.

A flush runs at read committed, since the row lock orders its reads. A read of several statements runs in one `REPEATABLE READ, READ ONLY` transaction. Under read committed the export of `copy` gave 147 cursors ahead of their counts, and such a cursor skips requests for good on the target. `Usage` reads the window before the rows, which errs toward `Used`, and it is pinned all the same, so a reordered statement cannot change that.

The cursor is written in the same transaction as before. A webhook batch whose flush failed was not acknowledged and is sent again. If the commit had landed it counts twice, which is today's rule for a crash after a commit.

Errors:

| Error | Class | Why |
|---|---|---|
| Serialization failure, deadlock, lock timeout (`40001`, `40P01`, `55P03`) | `Temporary` | The collector's rule of three busy tries applies. `lock_timeout` is 10s, the same wait as SQLite's `busy_timeout` |
| The connection fails before `COMMIT` is sent: `driver.ErrBadConn`, `*net.OpError`, `io.EOF`, SQLSTATE class `08`, `57P01` to `57P03` | Retried once in the store on a new connection, then `Temporary` | Nothing was committed, so the flush can run again from `BEGIN`. The new connection reads the password file again. `lib/pq` reports a connection that ended just before the flush as `*net.OpError`, which `database/sql` does not retry |
| `COMMIT` fails, or its answer is lost | Permanent | The outcome is unknown. The restart reads the cursor from the store and so learns whether the commit landed |
| Another cluster's identity, SQLSTATE class `22`, a `min_version` above the binary's | Permanent | The next try would fail the same way |

A database outage longer than three tries stops the collector, as any failed flush does. The pod restarts, and the sender sends again or the source reads again from the cursor.

### What several writers of one cluster share

Webhook replicas are the writers of one cluster in this phase. Each has its own memory, and three things in it assumed one writer.

| State | Today | With two writers | Rule |
|---|---|---|---|
| Window start, end, counters, sources, gaps, seen | min, max, sum, union | Right in any order, once 6.2 gives gaps one order. A gap one replica records stands for the cluster, which errs toward doubt | Unchanged |
| `namedResources` | The newest flush's list wins | Replica A learns a `resourceNames` pattern up to one refresh (5m) before B. B still keys requests without names. If A's `since` stands, a named grant used only through B in that stretch reads `Unused` | A pattern's `since` is the latest of the `since` every flush reported for it and the `end` of every flush that came without it. A pattern new to the window starts no earlier than the stored `end`. A pattern is never dropped. One collector gets today's result |
| The quiet-gap clock (`lastEvent`) | Process memory, started from the stored `end` | An API server keeps one connection, so a replica can get nothing for 10 minutes while the other is busy, and would record a silence that did not happen | Before it records a quiet gap, the collector reads the cluster's window again and measures the silence from the later `end` |
| Stage pairs and the redelivery set | Process memory, saved as the cursor's `pending` | A request whose two stages reach different replicas, or a batch sent again to the other replica, counts twice | Accepted and documented. It raises a count and cannot make an `Unused` |

Both rules live in `MergeWindow` and the collector, so they also hold for two collectors on one SQLite file. That is where their live checks run. A property test merges random deltas in every order and expects one window.

`Collector.Run` reads the whole usage table at start to learn the window, and drops the rows. It reads the window alone through the new `Window`, and `Usage` leaves the collector's interface.

### Selecting the backend

| Option | Verdict |
|---|---|
| `--db` takes a path or a `postgres://` URL | Chosen. One flag, the default is unchanged, and nothing new to forget for SQLite |
| `--store postgres` with a flag per part | Rejected. Six flags, and a password flag someone will ask for |
| `DATABASE_URL` only | Rejected. It invites the password into the URL |

The password never rides on a command line. A URL with one is refused, with a message that names `--db-password-file` and `PGPASSWORD`. The file is read at every new connection, so a rotated Secret needs no restart. Other `PG*` variables, such as `PGSSLROOTCERT`, work as the driver reads them. The tool sets `sslmode=verify-full` when the URL names none. `lib/pq` defaults to `require`, which encrypts without checking the certificate, and its changelog says the default may weaken to `prefer`.

Driver: `lib/pq`. It costs a tenth of `pgx` in the binary and brings no module of its own. Both stores then go through `database/sql`, which is what lets them share `flush`. `pgx` would save one round trip a statement and add pipelining. A flush is eight statements every 10 seconds, so that is not worth 3 MiB. The choice is cheap to reverse: the driver is named in one file, with its error classes and its array helper.

Each collector holds one connection, and `serve` at most four. A fleet near `max_connections` puts PgBouncer in transaction mode in front, which works because the lock and the timeout live in a transaction and the store keeps no session state.

Migrations:

- One schema text for both stores, rendered per dialect: `BYTEA`, the collation and the usage key differ. The list of added columns is shared. The suite compares the columns both stores end up with.
- Postgres migrates in one transaction under an advisory lock taken as its own statement, because many collectors start at once.
- SQLite has no such lock, and two processes that start together on a new file lose one of them on trunk. 6.1 runs the schema step again while SQLite answers busy. A transaction around the schema does not help: it failed 28 of 60 rounds in the probe.
- Migrations only add tables and columns with defaults, and every writer names its columns. A collector one version behind keeps working on a newer schema, which a fleet upgraded cluster by cluster needs.
- `meta.min_version` fences the rest. No migration raises it in this phase. The check ships now, because a fence added later cannot stop binaries released before it.
- The collector migrates, as today. `serve` and `report` never do, and read a store an older collector wrote with the missing columns at their defaults.

### Where a central view gets RBAC

The analysis needs each cluster's roles and bindings, and the map needs its workloads.

| Option | For | Against |
|---|---|---|
| A. `serve` holds a kube context per cluster | RBAC stays fresh | The central pod needs a login to every API server and a route into every cluster, private endpoints included. A tool for least privilege would hold the widest read login in the fleet |
| B. Each cluster's collector stores its RBAC and workloads | The collector reads RBAC every 5 minutes already, with a list-only role. Data only leaves the cluster, on the connection the counts use. The central pod needs no Kubernetes permission at all | RBAC is now stored, so its age must be handled |
| C. One `serve` per cluster and a page of links | No store change, no Postgres | The browser must reach and sign in to every cluster's UI, and there are no fleet numbers |
| D. Agents push over HTTP | | Deferred with `store.Remote` |

Chosen: **B**. C stays valid and needs no code: if every cluster already serves its own page, bookmarks are enough.

`collect --publish-snapshot` lists workloads as `serve` does today and stores them with the RBAC snapshot at every refresh. It rewrites the body only when its hash changes and otherwise moves `checkedAt`. Replicas of one cluster read the same API, so the later `checkedAt` wins. The chart grants `list` on pods, ReplicaSets and Jobs when it is on.

Stored RBAC has an age, and a collector can keep it fresh while its log stands still. [Two ages behind every view](#two-ages-behind-every-view) covers both. `report` and `generate` read RBAC fresh by default, as today. With `--rbac stored` they refuse a snapshot older than `--max-rbac-age` and exit. The state-ownership row becomes: the cluster owns RBAC, a collector may store a copy with the time the database saw it, and a reader of the copy checks its age before it trusts it.

### Two ages behind every view

A view compares RBAC with a log. Each was read at some time, and trunk checks neither time.

| Age | Measured as | Past its limit |
|---|---|---|
| RBAC age | The time of the request, less the time RBAC was last read with success | The grants on the page may have changed. A removal, a narrowed rule or a plan would be built from roles and bindings that may no longer be the cluster's |
| Audit lag | The time RBAC was read, less the window's `end` | A grant added after the log's end, or first used after it, has no request in the log, so it reads `Unused` |

What trunk does:

- `serve` answers from its cached inputs before it refreshes them, at any age. A request 2h24m after the last one got `Unused` and a plan from inputs read 2h24m before.
- Its warning dates a failure by the first failed read, not by the last good one.
- A read that finds nothing changed keeps the inputs and their date. So the date of the inputs is not the time of the last good read, and an age counted from it would call a healthy, unchanged cluster stale.
- Nothing compares the window's `end` with a clock. With RBAC read now and a window that ended 24h ago, a role edited since reads `Unused`, becomes a High removal, and lands under `Dropped` in the plan. `report` and `generate` have the same hole. A stored snapshot that a collector keeps fresh would make such a cluster look current on the central page.

**The hold.** Past either limit the caller sets `Options.Hold` to the reason, and `Analyze` proposes nothing:

- A permission that would read `Unused` reads `Unobservable`, with the hold's reason.
- `Used` stays. `Excepted` stays, because an exception is the operator's decision about a grant and not a reading of the log. A permission that was `Unobservable` keeps its own reason.
- `Redundant` is not computed, so such a grant reads `Used`.
- There is no removal, no narrowed rule, no "Remove first" or "Narrow first" row and no plan. `/api/v1/plan` answers `409` with the reason, and `generate` skips every subject with it.

The order per permission is `Used`, then `Unobservable` for its own reasons, then `Excepted`, then the hold, then `Unused`. The hold is checked last and is not one more reason of the whole window. `except()` skips a permission that has a reason, so as a whole-window reason the hold would turn every `Excepted` into `Unobservable`.

Both ages end in the same hold, because in both a proposal would rest on something nobody read. They keep their own clock, their own limit and their own reason:

- `RBAC was last read at 09:58 UTC, and reads have failed since: the grants may have changed`
- `The audit log ends at 10 Dec 10:00 UTC, 24h before RBAC was read: grants and requests since then are not in it`

Where each reader gets the two times:

| Reader | RBAC read at | Checked |
|---|---|---|
| `serve`, live RBAC | Each read that succeeds, kept apart from the date of the inputs | At every request |
| `serve --all-clusters`, and `report` and `generate` with `--rbac stored` | `checked_at`. The database gives the age at each read, and `serve` adds the time since that read | At every request. `report` and `generate` refuse stale RBAC |
| `report` and `generate`, live RBAC | Now | Once, for the lag |
| `--snapshot-file` | Unknown | Neither age. The report gains a Confidence line: `RBAC was read from a file, so a grant changed after the log's end (10 Dec 10:00 UTC) reads Unused` |

`serve` changes in three places:

1. Its inputs keep `readAt`, the time of the last read that succeeded. A read that finds nothing changed keeps the inputs, their date and their ETags, as today, and moves `readAt`.
2. Every request compares the clock with `readAt`. Within `--refresh` the inputs are served. Past `--refresh` they are served while a read runs behind them, as today. Past `--max-rbac-age` the request waits for that read, as the first request does.
3. When that read fails, the request gets the held view, and the reason names `readAt`.

A held view is cached apart from the view of the same preset that is not held. Its reasons hold times, not ages, so its bytes change only when the inputs do. The page computes the age.

Limits of the rule:

- The window's `end` is the API server's clock, and the read's time is the reader's, or the database's for stored RBAC. A reader whose clock is ahead holds a view early, which errs toward doubt. A clock that is x behind hides x of lag.
- In eks mode the window ends `--settle` (5m) behind the log, so the lag is 5 to 6 minutes when all is well. Raise `--max-audit-lag` with `--settle`.
- A one-shot `collect --follow=false` and a `report` minutes later are inside the limit. A report of yesterday's capture against today's RBAC is held, and its message names `--max-audit-lag`. That is the one change to the one-cluster path, and trunk prints `Unused` there for a rule added after the capture.

The observability table gains three rows:

| Match | Why |
|---|---|
| every permission that would read `Unused`, when RBAC was last read more than `--max-rbac-age` before the request | The grant may have changed since, so nothing is proposed |
| every permission that would read `Unused`, when the log ends more than `--max-audit-lag` before RBAC was read | A grant added or first used after the log's end is not in it |
| every permission of a grant whose subject, namespace or rule holds a NUL or bytes that are not UTF-8 | Usage keys hold text only, so its requests cannot be matched to it |

### What the operator sees

- **One cluster.** The page is the same as today, with no switcher. When a hold applies, the amber strip gives the reason and the age, the map stays, and no permission is a removal candidate.
- **`serve --all-clusters`, a switcher.** The cluster's name in the header opens the list of clusters, each with a dot for a held one. The choice is in the hash (`cluster=prod-eu`) beside the idle threshold and the camera.
- **`serve --all-clusters`, a fleet overview.** The landing screen, in the map's own language and not a table. The operator rejected tables in phase 2b. One ring per cluster, its arc the share of never-used permissions that can go, a small triangle when a Critical or High one is among them, dimmed when held. Hover shows the card: observed since, last event, sources, RBAC age, audit lag, removal candidates, dangerous, excepted. A click opens that cluster's map.

Freshness comes from `ClusterInfo` at once. The counts need an analysis per cluster, so they are computed in the background, one cluster at a time, and kept as a summary of a few hundred bytes. Whole inputs and views are held for `--clusters-in-memory` clusters, the least recently opened dropped first, so memory follows that number and not the fleet.

Both are built, the switcher first because it makes the central page usable, then the overview, which starts with a prototype round on real data.

### Exceptions

An exception already names its cluster, and stays per cluster. On the central page it belongs to the cluster in view, and the dialog's target line names that cluster. A write for one cluster makes only that cluster's cached views stale. `--read-only` covers every cluster. Every signed-in user may except in every cluster. That is today's rule, in which the allow lists decide who gets in.

On Postgres the UI's role gets `SELECT` on every table and `INSERT` and `DELETE` on `exceptions` alone. `copy` keeps exception ids, which were made random for that.

`serve` runs as one replica. Two would each cache views, and one would show the other's exception write up to a refresh late.

### Chart and deployment

```yaml
database:
  url: ""                                # postgres://krg@db.example:5432/krg. Empty: SQLite on the PVC, as today
  passwordSecret: {name: "", key: password}   # mounted as a file. The chart never holds the password
  caSecret: {name: "", key: ca.crt}           # mounted, PGSSLROOTCERT
publishSnapshot: false                   # store RBAC and workloads for a central page
webhook: {replicas: 1}                   # above 1 needs database.url
central: {enabled: false}                # a UI-only install: serve --all-clusters
```

| Install | Renders |
|---|---|
| Default values | What the merge base renders. `hack/chart-diff.sh` renders the chart at the merge base and at the head, for the default values of each mode with and without the UI, and compares the bytes, leaving out comment lines that start at column 0, which no cluster sees. There is no stored rendering: `helm.sh/chart` and `app.kubernetes.io/version` change at every release, and `hack/release-version.sh` ties the chart's version to the tag |
| `database.url` set | No PVC. The UI, if enabled, is its own one-replica Deployment. `eks` keeps one replica and `Recreate`. `mode=file` is refused, with a message that names webhook mode |
| `webhook.replicas` 2 or more | A rolling update, a PodDisruptionBudget and a spread over nodes. Refused without `database.url` |
| `central.enabled` | Only the UI Deployment, its Service and NetworkPolicy. No collector, no ClusterRole, no ServiceAccount token |

`docs/deploy.md` gains Postgres (the database, the two roles and their grants, the URL, the password, TLS, PgBouncer), webhook HA, the central page, and moving a cluster from SQLite.

Capacity, inferred from the measured flush times: a cluster's flushes run one at a time, so at 11 ms a round trip a cluster commits about 6 flushes a second. Up to `maxConcurrentBatches` (4) batches share a commit, which is about 25 batches a second. An API server sends at most 10 a second by default. Keep the database within about 2 ms of a webhook collector.

Trust: every collector login can write every cluster's rows, and so could turn another cluster's used grant into `Unused`. One database is one trust domain. The identity check stops an accident, not an attacker.

What stays as it is for one cluster on SQLite:

- No new flag is required, and every default is today's.
- The PVC, the second container and live RBAC stay.
- The binary grows 0.36 MiB.
- `go test ./...` needs no Postgres. The Postgres half of the suite runs when `KRG_TEST_POSTGRES` is set, as it is in CI.
- The SQLite flush keeps its statements. Its benchmark guards the time.

What changes for it, each in a PR that waits for the operator's review:

- A database that holds another cluster's window under the same name is refused (6.3).
- A page whose RBAC is older than 15 minutes, and a report or page whose log ends more than 15 minutes before its RBAC, propose nothing (6.5, 6.6).

### PRs

Landing order: 6.1 to 6.16, by number.

- 6.1 to 6.6 fix trunk. None needs Postgres, and each fixes a fault a one-cluster user can hit today.
- 6.7 to 6.12 build the Postgres store and webhook HA.
- 6.13 to 6.16 build the central page.

```mermaid
flowchart LR
  trunk --> p1[6.1] -.-> p2[6.2] -.-> p3[6.3]
  trunk --> p4[6.4] -.-> p5[6.5] --> p6[6.6]
  p3 & p6 -.-> p7[6.7]
  p7 --> p8[6.8] & p9[6.9] & p10[6.10]
  p8 & p9 & p10 --> p11[6.11]
  p10 --> p12[6.12] & p13[6.13]
  p11 -.-> p12 -.-> p13
  p9 -.-> p13
  p13 --> p14[6.14] --> p15[6.15]
  p11 & p14 --> p16[6.16]
```

A solid arrow means the later PR needs the earlier change. A dotted arrow means the two edit the same file, so the later one branches from the earlier and needs nothing else from it. Two PRs with no path between them touch no common file and may be built at the same time:

- The chain 6.1, 6.2, 6.3 and the chain 6.4, 6.5, 6.6. Both branch from trunk.
- 6.8, 6.9 and 6.10, which all branch from 6.7.
- 6.11 and 6.13, when 6.12 is cut.
- 6.15 and 6.16.

| PR | Change | Needs | After, for files | Files it may touch |
|---|---|---|---|---|
| 6.1 | SQLite schema creation survives a simultaneous start | none | none | `internal/store/sqlite.go`, `internal/store/open_test.go`, `hack/e2e-start.sh` |
| 6.2 | Gap merge gives one result in any order | none | 6.1 | `internal/store/sqlite.go`, `internal/store/gaps_test.go`, `hack/e2e-gaps.sh` |
| 6.3 | A window belongs to one cluster | none | 6.2 | `internal/store/sqlite.go` and new test files beside it, `internal/rbac/types.go`, `internal/collect/`, `internal/kube/identity.go`, `cmd/kuberbacguard/collect.go`, `hack/e2e-identity.sh`, `docs/deploy.md` |
| 6.4 | Keys are text | none | none | `internal/audit/`, `internal/analyze/{analyze,tables}.go`, `docs/plan.md` (the observability table) |
| 6.5 | `serve` proposes nothing from RBAC older than its limit | none | 6.4 | `internal/analyze/`, `internal/report/`, `internal/ui/{ui,plan}.go`, `internal/ui/web/`, `cmd/kuberbacguard/serve.go`, `hack/e2e-ui.sh`, `README.md`, `docs/plan.md` (the observability table) |
| 6.6 | Nothing reads `Unused` past the end of the log | 6.5 | none | `internal/report/`, `internal/ui/ui.go`, `cmd/kuberbacguard/{report,generate,serve}.go`, `hack/e2e-lag.sh`, `README.md`, `docs/plan.md` (the observability table) |
| 6.7 | One store boundary, no behaviour change | none | 6.3, 6.6 | `internal/store/`, `internal/collect/`, `internal/ui/{ui,exceptions}.go`, `cmd/kuberbacguard/`, `hack/lib/report-eq.sh` |
| 6.8 | Name patterns from several writers | 6.7 | none | `internal/store/merge.go`, `internal/store/merge_test.go`, `hack/e2e-names.sh` |
| 6.9 | Quiet gap measured against the cluster's window | 6.7 | none | `internal/collect/`, `hack/e2e-quiet.sh` |
| 6.10 | The Postgres store behind `--db` | 6.7 | none | `go.mod`, `go.sum`, `internal/store/{postgres.go,schema.go,store.go,flush.go,storetest/}`, `internal/rbac/exception.go`, `cmd/kuberbacguard/`, `.github/workflows/ci.yaml`, `hack/pg.sh`, `hack/e2e-pg.sh`, `Makefile` |
| 6.11 | Chart: Postgres and webhook HA | 6.8, 6.9, 6.10 | none | `charts/`, `hack/chart-check.sh`, `hack/chart-diff.sh`, `hack/e2e-incluster.sh`, `hack/k3s/`, `.github/workflows/ci.yaml`, `docs/deploy.md`, `Makefile` |
| 6.12 | `copy` between stores | 6.10 | 6.11 | `cmd/kuberbacguard/{main,copy}.go`, `internal/store/`, `docs/deploy.md` |
| 6.13 | Stored RBAC and workloads | 6.10 | 6.9, 6.12 | `internal/store/{snapshots.go,schema.go,store.go,sqlite.go,postgres.go,storetest/}`, `internal/collect/`, `internal/kube/`, `cmd/kuberbacguard/{collect,report,generate}.go` |
| 6.14 | `serve --all-clusters` and the switcher | 6.13 | none | `internal/ui/`, `cmd/kuberbacguard/serve.go`, `internal/store/clusters.go`, `hack/e2e-ui.sh` |
| 6.15 | Fleet overview | 6.14 | none | `internal/ui/` |
| 6.16 | Chart: `publishSnapshot` and the central install | 6.11, 6.14 | none | `charts/`, `hack/chart-check.sh`, `hack/e2e-central.sh`, `docs/deploy.md`, `docs/architecture.md`, `README.md`, `Makefile` |

A PR is done when its unit, live and perf boxes are all checked. The owner ticks a PR's boxes in a commit of their own after the merge, so no PR edits this section. Rules for every box:

- **Baseline first.** A perf box names a probe that the PR adds. Run the probe on the PR's merge base first and write the number into the box. The numbers given here are this plan's own runs, or the last ones the docs record.
- **Reports are equal** means `hack/lib/report-eq.sh a.json b.json` exits 0. It compares two outputs of `report --format json` with `generatedAt` dropped, and with `window.sources` dropped where the box says "sources apart". 6.7 adds it.
- **A collector in a live check** runs with `--metrics-listen ""`, so that two of them do not both ask for `:9090`. One that must end runs with `--follow=false`. One that follows is stopped with SIGTERM, which it answers with a last flush.
- **A live check without a cluster** reads the window from `report --format json --snapshot-file internal/report/testdata/snapshot.yaml`.
- **A script a PR adds under `hack/`** runs by its path. Only 6.10, 6.11 and 6.16 add Makefile targets, so the Makefile is no shared file for the others.
- **Each live box says what trunk does.** Where the PR fixes a fault, run the scenario on the merge base first and see the trunk result named in the box. A check that passes on the merge base proves nothing.
- Live checks run one cluster at a time.

#### 6.1 SQLite schema creation survives a simultaneous start

- [ ] Depends on: nothing. Branches from trunk.
- [ ] Files: `internal/store/sqlite.go` (`Open`), `internal/store/open_test.go` (new), `hack/e2e-start.sh` (new).
- [ ] The change: `Open` runs its schema and migration step again while SQLite answers `SQLITE_BUSY`, until `busyTimeout` (10s) has passed. The busy timeout does not cover that step. With the schema inside one immediate transaction the probe still lost a process in 28 of 60 rounds, at `begin`.
- [ ] You see: two collectors started in the same instant on a new file both run.
- [ ] Unit: `open_test.go` starts its own test binary twice a round against one new file, the two starts aligned to one instant, 60 rounds. Pass: no process fails, and every database has every table and column. Trunk measured here: 45 of 60 rounds lose a process. An `Open` against a writer that holds the lock longer than `busyTimeout` still fails with the busy error, so the retry has an end.
- [ ] Live: `hack/e2e-start.sh`, 20 rounds. Each round starts two `collect --mode file --follow=false --no-snapshot` processes together on one new database, each on its own copy of `internal/audit/testdata/kind-events.jsonl` under its own path. Pass: both exit 0 in 20 of 20 rounds, and a third run on either copy logs `22 events seen`. Trunk: one process dies with `create schema: database is locked` in 3 to 8 of 20 rounds.
- [ ] Perf: `store.Open` on an existing database, p50 of 200 opens, by `BenchmarkOpen`, which this PR adds. Baseline: the merge base, measured first. Fails above the baseline plus 1 ms, since the retry runs only after a busy answer.

#### 6.2 Gap merge gives one result in any order

- [ ] Depends on: 6.1, for `sqlite.go` only.
- [ ] Files: `internal/store/sqlite.go` (`joinGaps`), `internal/store/gaps_test.go` (new), `hack/e2e-gaps.sh` (new).
- [ ] The change: `joinGaps` returns one list for one set of gaps. It drops a gap that is already there, joins gaps with a known start and end as today, and orders the result by `From`, then `To`, class, message and kind. Trunk orders by `From` alone and keeps the input order among equals, and it never joins a gap with an unknown start or end, so such gaps come out in the order the flushes arrived.
- [ ] You see: the report lists a window's gaps in one order, whichever collector flushed first.
- [ ] Unit: a property test folds random gap deltas into a window in every order of up to five deltas and gets one gap list. The deltas include gaps that share `From`, gaps with no `To` and gaps with no `From`. It fails on trunk for two gaps with one `From` when one has no `To`. A gap flushed twice is stored once. The coverage tests of `internal/rbac/window_test.go` pass unchanged.
- [ ] Live: `hack/e2e-gaps.sh`, no cluster. Two logs, `a/audit.log` and `b/audit.log`, each hold a short line and a 64 KiB line, neither of them JSON. Run `collect --follow=false` once on each, so each has a cursor and the window has no event. Cut both logs back to their first line, in place, and append the 11 fixture events to `b/audit.log`. Start collector A on `a/audit.log` with `--flush-interval 1h`: it records "audit.log is shorter than the saved offset" at start and holds it. Two seconds later run collector B on `b/audit.log` with `--follow=false`: it records the same message with a later end and flushes. Stop A, so that its earlier gap is flushed last. Pass: the report has two gaps, and the second one's `to` is the later. Trunk, run for this revision: the later gap is listed first. Control: with A run to its end before B starts, trunk and the PR both list the earlier gap first.
- [ ] Perf: `MergeWindow` with 1,000 stored gaps and 10 new ones, by `BenchmarkMergeWindow`, which this PR adds. Baseline: the merge base, measured first. Fails above twice the baseline.

#### 6.3 A window belongs to one cluster

- [ ] Depends on: 6.2, for `sqlite.go` only.
- [ ] Files: `internal/store/sqlite.go` (the column, the check in `flush`), `internal/store/{identity_test.go,flush_bench_test.go}` (new), `internal/rbac/types.go` (`Window.ClusterUID`), `internal/collect/collect.go`, `internal/kube/identity.go` (new), `cmd/kuberbacguard/collect.go` (`--cluster-uid`), `hack/e2e-identity.sh` (new), `docs/deploy.md`.
- [ ] The change: the rule of [who may write a cluster's rows](#who-may-write-a-clusters-rows) on SQLite. `windows.cluster_uid` comes with the column migration. The collector sends the identity with every window delta. A flush claims an empty identity, passes an equal one, and fails for good on a different one before it writes a row. A collector with no identity runs as today.
- [ ] You see: the second cluster's collector stops with `cluster "default" in kuberbacguard.db belongs to another cluster (UID 3f2a...); this one is 9c41...: pass --cluster a name of its own`.
- [ ] Unit: a flush with another identity fails, is not `Temporary`, and leaves the usage, the window and the cursor as they were. The first flush with an identity claims an unclaimed window. Two first flushes with different identities, started together, leave one owner and one failure. A collector with no identity flushes into a claimed window and into an unclaimed one and changes neither identity. A database written by trunk opens, and its first flush claims it. The identity of a snapshot is the UID of `cluster-admin`, and empty without that role.
- [ ] Live: `hack/e2e-identity.sh`. Without a cluster: two one-shot runs on the fixture into one database, the first with `--no-snapshot --cluster-uid a`, the second with `--cluster-uid b`. Pass: the second exits non-zero with both identities in its message, and a third run with `--cluster-uid a` logs the `events seen` of the first. Then one cluster at a time: run the `demo/excess` scenario on k3s into a database under the default name and delete the cluster. Create kind and start `collect` on the same database. Pass: it exits with both UIDs, and with `--cluster other` it collects. Trunk: the second collector runs, and the report is one window over both clusters.
- [ ] Perf: SQLite Flush p50 into 20,000 stored rows, by `BenchmarkFlush`, which this PR adds. Trunk measured here: 11.6 ms at 400 keys, 124.7 ms at 5,000. Fails above 15 ms or 160 ms. Kubernetes requests at collector start, counted by a fake client: 4 lists, as on the merge base. Fails at 5.
- [ ] Waits for the operator's review: a new refusal. It changes no run of a cluster that keeps its identity.

#### 6.4 Keys are text

- [ ] Depends on: nothing. Branches from trunk.
- [ ] Files: `internal/audit/{normalize.go,normalize_test.go,fuzz_test.go}`, `internal/analyze/{analyze,tables}.go` and their tests, `docs/plan.md` (the observability table).
- [ ] The change: `audit.Text` and the grant row of [keys are text](#keys-are-text).
- [ ] You see: requests for `/api/%ff` and `/api/%fe` are two lines in the report, `/api/%FF` and `/api/%FE`. On trunk they are one line, printed twice.
- [ ] Unit: a table test over the URL field. `/api/%ff`, `/api/%00`, `/openapi/%c3%28`, `/api/%76%31` and `/api/caf%C3%A9` give `/api/%FF`, `/api/%00`, `/openapi/%C3(`, `/api/v1` and `/api/café`. The same for a user name, a group, a namespace, an object name and an impersonation `Extra` key that hold `\u0000`. Every key of the committed fixtures is unchanged, and so is every golden report. A fuzz target: for any event, every string of every key and every group is valid UTF-8 with no NUL. A grant whose subject or rule holds a NUL reads `Unobservable` with the reason.
- [ ] Live, on k3s: with `curl --path-as-is` and a ServiceAccount token, request `/api/%ff`, `/api/%fe` and `/api/%00`. Collect, then `report --format json --include-system`. Pass: the report is valid JSON, and it holds the three paths as three different strings under `system:discovery`. Trunk: `/api/\ufffd` twice.
- [ ] Perf: normalizer time per event on the kind fixture, by `BenchmarkAccesses`, which this PR adds. Baseline: the merge base, measured first. Fails above the baseline plus 5%.

#### 6.5 `serve` proposes nothing from RBAC older than its limit

- [ ] Depends on: 6.4, for `internal/analyze/` and the observability table only.
- [ ] Files: `internal/analyze/{analyze,tables,generate,risks}.go` and their tests, `internal/report/` (the reason among the warnings), `internal/ui/{ui,plan}.go`, `internal/ui/refresh_test.go`, `internal/ui/web/`, `cmd/kuberbacguard/serve.go`, `hack/e2e-ui.sh`, `README.md`, `docs/plan.md` (the observability table).
- [ ] The change: the hold of [two ages behind every view](#two-ages-behind-every-view), and the RBAC age in `serve`: `readAt`, the check at every request, the wait past the limit, the held view cached apart, `409` from `/api/v1/plan`, `serve --max-rbac-age`, and the reason in the page's amber strip.
- [ ] You see: when the API has been unreachable for 15 minutes, or nobody opened the page for longer than that and the API is unreachable now, the map stays, dated by its last good read, and nothing on it is a removal candidate. Excepted permissions stay excepted.
- [ ] Unit, analysis: with a hold, over the 500 clusters of the phase 5 property test, no permission reads `Unused` or `Redundant`, and the result holds no removal, no narrowed rule, no "Remove first" or "Narrow first" row and no plan. Every permission that read `Used`, `Excepted` or `Unobservable` without the hold reads the same with it, reason included. Without a hold every golden report is unchanged.
- [ ] Unit, `serve`, with a fake clock. (a) A request 2h24m after the last one, the API down: the held view, and `409` for the plan. Trunk: `Unused` and `200`. (b) The same with the API up: one read, then a view that is not held. (c) Reads that succeed and find nothing changed for an hour: no view is held, and the ETag never changes. An age counted from the date of the inputs fails here. (d) A good read at 09:58 and failed reads from 10:00: held from 10:13, and the reason names 09:58. (e) A view that is not held has the merge base's bytes. (f) `--refresh` above `--max-rbac-age` is refused. (g) With `--snapshot-file` no view is held for its RBAC age.
- [ ] Live, on k3s: `serve --refresh 5s --max-rbac-age 20s` on the host. First add an exception for `create pods` of `demo/excess`. (1) Poll the view every 5s for 60s. Pass: `get secrets` of `demo/excess` reads `Unused` in every answer, and none is held. (2) `k3d cluster stop`, then no request for 30s, then one request for the view and one for the plan of `demo/excess`. Pass: `get secrets` reads `Unobservable` with the time of the last good read, `create pods` still reads `Excepted`, the header says 0 removal candidates, and the plan answers `409`. Trunk: `Unused` and `200`. (3) Start the cluster. Pass: the first request after the API answers reads `Unused` again.
- [ ] Perf: first request for a preset, by a timing step this PR adds to `hack/e2e-ui.sh`, against the k3s database, merge base measured first (the plan records 5, 4, 4 and 5 ms). Fails above 10 ms. RBAC reads for 100 requests in 60s at `--refresh 5m`, counted by the fake client: 1. Fails at 2.
- [ ] Waits for the operator's review: it changes what the page says after 15 minutes without a good read.

#### 6.6 Nothing reads `Unused` past the end of the log

- [ ] Depends on: 6.5.
- [ ] Files: `internal/report/`, `internal/ui/ui.go`, `cmd/kuberbacguard/{report,generate,serve}.go` and their tests, `hack/e2e-lag.sh` (new), `README.md`, `docs/plan.md` (the observability table).
- [ ] The change: the audit lag. `--max-audit-lag` on `report`, `generate` and `serve`, the hold when the lag is longer, and the Confidence line for `--snapshot-file`.
- [ ] You see: a report whose log ends a day before its RBAC was read says so first and proposes nothing: `The audit log ends at 10 Dec 10:00 UTC, 24h before RBAC was read: grants and requests since then are not in it. Run collect, or pass --max-audit-lag 25h to accept that`.
- [ ] Unit, with the commands' clock replaced: a window that ended 24h before the read gives a held report, and `generate` skips every subject with the reason. A window that ended 5 minutes before gives the merge base's report. `--max-audit-lag 25h` on the first gives the merge base's report. `--snapshot-file` gives no hold and one Confidence line with the window's end. A window that ends after the read counts as no lag. The review's case: a role that gains a rule after the window's end has no `Unused` permission, no High removal and nothing under `dropped`. `serve` holds a view whose log lags, and keeps `Excepted`.
- [ ] Live, on k3s: `hack/e2e-lag.sh`. Run the `demo/excess` scenario and stop `collect`. Add the rule `list configmaps` to Role `demo/excess`. On the merge base: `report` reads the new rule `Unused`, and `generate --subject ServiceAccount:demo/excess` lists it under "Drops, never used". On the PR, 40s later, with `--max-audit-lag 30s`. Pass: no permission in `report --format json` reads `Unused`, the first warning names the log's end and the flag, `generate` drops nothing, and `serve --max-audit-lag 30s` gives the same verdicts and `409` for the plan. Start `collect` again. Pass: within 10s `get secrets` reads `Unused`.
- [ ] Perf: `report` wall time on the k3s database, median of 10 runs, merge base measured first. Fails above the baseline plus 10%. First request for a preset: the step of 6.5, fails above 10 ms.
- [ ] Waits for the operator's review: `report`, `generate` and the page propose nothing when the log ends more than 15 minutes before the RBAC.

#### 6.7 One store boundary, no behaviour change

- [ ] Depends on: 6.3 and 6.6, for their files only: `sqlite.go`, `collect.go`, `ui.go`, `serve.go` and `report.go`.
- [ ] Files: `internal/store/` (`store.go`, `merge.go`, `flush.go`, `sqlite.go`, `exceptions.go`, `clusters.go`, `storetest/`), `internal/collect/collect.go`, `internal/ui/{ui,exceptions}.go` (`readStore`, where trunk opens `*store.SQLite` and matches "no such table"), `cmd/kuberbacguard/{collect,report,generate,serve}.go`, `hack/lib/report-eq.sh` (new).
- [ ] The change: the three interfaces and their `Open` functions, `MergeUsage` cut out of `flush`, the shared `flush`, `Window`, a typed "no schema yet" error in place of the string match, and the behaviour tests of `sqlite_test.go` moved into a suite that takes any store. The collector reads the window, not the usage table, at start.
- [ ] You see: nothing new. No command names `*store.SQLite`.
- [ ] Unit: the suite passes against SQLite with every moved test. `go test ./...` is green, and `go test -list '.*' ./...` names every test it named on the merge base. `MergeUsage` table test: counts add, first and last seen widen, groups union, common groups intersect.
- [ ] Live: `make e2e` on kind passes the phase 1 predicate, 11 of 11, and `make e2e-k3s-ui` passes unchanged. On the k3s database of that run the merge base's binary and this PR's binary print equal reports, and their Markdown reports differ in the "Generated" line alone.
- [ ] Perf: Flush p50 into 20,000 stored rows, by the benchmark of 6.3, moved into the suite: fails above 15 ms at 400 keys or 160 ms at 5,000. Binary: trunk 36.57 MiB, fails above 36.67 MiB.

#### 6.8 Name patterns from several writers

- [ ] Depends on: 6.7.
- [ ] Files: `internal/store/merge.go`, `internal/store/merge_test.go`, `hack/e2e-names.sh` (new).
- [ ] The change: the `namedResources` rule of [what several writers share](#what-several-writers-of-one-cluster-share), in `MergeWindow`.
- [ ] You see: a named grant used only through a collector that does not know its pattern reads `Unobservable`, whichever collector flushed last.
- [ ] Unit: a property test merges random window deltas in every order and gets one window. A pattern one writer has and the other lacks is never dated before the other's last flush. A test that fails on trunk: writer A flushes a pattern known from the start, writer B flushes without it, A flushes again. Trunk dates the pattern from the start, and the named grant reads `Unused`. One writer gets today's `namedResources`: the cases of `internal/collect/names_test.go` and the store's window tests pass unchanged.
- [ ] Live, on k3s: `hack/e2e-names.sh`. A Role lets ServiceAccount `demo/named` get ConfigMap `x` by `resourceNames`, before any collector starts. A splitter copies the audit log's lines of that ServiceAccount to `b/audit.log` and every other line to `a/audit.log`. Collector B follows `b/audit.log` with `--no-snapshot`. Collector A follows `a/audit.log` and reads RBAC. Both write one new SQLite database. The ServiceAccount gets ConfigMap `x` three times. Stop B, then A, so that A flushes last. Pass: the named grant reads `Unobservable` with the object-names reason. Trunk: `Unused`.
- [ ] Perf: `MergeWindow` with 200 stored patterns and 200 in the delta, by a benchmark this PR adds to `merge_test.go`. Baseline: the merge base, measured first. Fails above twice the baseline. The Flush benchmark keeps the failing numbers of 6.3.

#### 6.9 Quiet gap measured against the cluster's window

- [ ] Depends on: 6.7, for `Writer.Window`.
- [ ] Files: `internal/collect/collect.go`, `internal/collect/window_test.go`, `hack/e2e-quiet.sh` (new).
- [ ] The change: before it records a quiet gap, the collector reads the cluster's window and measures the silence from the later `end`. When that read fails it records the gap.
- [ ] You see: a replica that got nothing for 10 minutes while the other was busy records no silence.
- [ ] Unit: a collector that saw nothing for 10 minutes while the store's `end` moved records no quiet gap. It records one when the store was silent too, and the gap starts at the store's `end`. A failed window read leaves the gap in.
- [ ] Live: `hack/e2e-quiet.sh`, no cluster. Two collectors, started a second apart, follow `a/audit.log` and `b/audit.log` into one new SQLite database with `--quiet-gap 30s --flush-interval 1s --no-snapshot`. The script writes fixture events with stage times and audit IDs of its own: one at T to each log, then 59 to A from T+1s to T+59s, then, three seconds of wall clock later, one to B at T+60s. Stop both. Pass: the window has 62 events and no gap with `quiet: true`. Trunk, run for this revision, 3 of 3: one quiet gap from T to T+60s. Control: without A's 59 events the quiet gap is there on trunk and on the PR.
- [ ] Perf: `Window` reads in a 10,000-event run with no silence, counted by a store wrapper in `window_test.go`: 1, at start. Fails at 2.

#### 6.10 The Postgres store behind `--db`

- [ ] Depends on: 6.7.
- [ ] Files: `go.mod`, `go.sum`, `internal/store/{postgres.go,schema.go,store.go,flush.go,storetest/}`, `internal/rbac/exception.go` (`Validate`), `cmd/kuberbacguard/` (`--db` help, `--db-password-file`, the refusals), `.github/workflows/ci.yaml` (a `postgres:18` service and `KRG_TEST_POSTGRES`), `hack/pg.sh` (new: a loopback Postgres in a scratch directory, started, stopped and deleted), `hack/e2e-pg.sh` (new), `Makefile`.
- [ ] The change: `store.Open` and its two siblings accept a `postgres://` URL. The row lock, the two set-based statements, `key_hash`, `COLLATE "C"` on every text column, repeatable-read reads, the migration lock, `meta.min_version`, the error classes with the one retry on a new connection, and the password and TLS rules. `collect` refuses `--mode file`, `--no-snapshot` without `--cluster-uid`, and a cluster name or source ID that is not text. The store refuses a flush that carries no cluster identity.
- [ ] You see: `collect --mode webhook --db postgres://krg@host/krg` collects, and `report --db` the same URL prints the report SQLite prints.
- [ ] Unit, the suite: every behaviour test against Postgres. The differential test: 200 random flush sequences into both stores give equal `Usage`, windows, cursors, cluster lists and exceptions, in the same order, with names in mixed case, names that are not ASCII, a 3 KB URL and the escaped keys of 6.4. A schema test finds no text column with a collation other than `C`. The fuzz target of [keys are text](#keys-are-text): no event makes a flush fail on either store.
- [ ] Unit, identity: a flush with no identity is refused by the Postgres store and passes on SQLite. A flush with another cluster's identity is refused by both, with the rows unchanged.
- [ ] Unit, concurrency: the contention test from the prototype, committed: four writers, shared and own keys, no lost count, event, gap or cursor. Eight writers with one identity race the first flush. Two identities race it, and one owns the window. While one writer flushes in a loop, 1,000 `Usage` reads each return a window and rows of the same flush.
- [ ] Unit, errors and flags: a connection ended with `pg_terminate_backend` before a flush: the flush commits on a new connection. One ended between two statements of a flush: `Temporary`, nothing is committed, and the next flush commits everything. A failed `COMMIT` is permanent. An exception with a NUL in a field fails `Validate`, so the page answers `400` and neither store gets it. A URL with a password is refused, a missing `sslmode` becomes `verify-full`, and a store whose `min_version` is above the binary's is refused. Two migrations at once leave one schema.
- [ ] Live: `hack/e2e-pg.sh` on the Postgres of `hack/pg.sh`. Split the fixture's events by audit ID into two `EventList` files. Two `collect --mode webhook --insecure-http --no-snapshot --cluster-uid e2e` processes listen on two ports and write one database. Post one file to each and stop both. Pass: the report from Postgres and the report of one SQLite collector that got both files are equal. Then `kill -9` one collector between two posts and start it again: counts equal an uninterrupted run. Then ten times: rotate the password in the role and in the file, end the collector's connection with `pg_terminate_backend`, wait 1s, post a batch. Pass: every post answers `200`, the collector's process is the one that started, and the counts equal an uninterrupted run. Without the retry rule each of those ten posts fails.
- [ ] Perf: statements per Flush, counted by a `database/sql` driver wrapper in the suite: 8 at 50 keys and at 5,000, and 10 for a cluster's first flush. Fails at 9, at 11 for a first flush, or when 5,000 keys take more statements than 50. Flush p50 on a loopback Postgres: fails above 15 ms at 400 keys or 150 ms at 5,000 (prototype 5.2 and 53.7 ms with 7 statements, and 57 and 698 ms with two statements a key). SQLite: the numbers of 6.3. Binary: trunk 36.57 MiB, fails above 37.17 MiB.

#### 6.11 Chart: Postgres and webhook HA

- [ ] Depends on: 6.8, 6.9, 6.10.
- [ ] Files: `charts/kuberbacguard/`, `hack/chart-check.sh`, `hack/chart-diff.sh` (new), `hack/e2e-incluster.sh`, `hack/k3s/` (a one-pod Postgres for the test), `.github/workflows/ci.yaml` (the chart-diff step), `docs/deploy.md`, `Makefile`.
- [ ] The change: `database.*`, `webhook.replicas`, no PVC with a URL, the UI as its own Deployment with a URL, the refusal of `mode=file` with a URL, and `hack/chart-diff.sh`.
- [ ] You see: `helm install --set mode=webhook --set webhook.replicas=2 --set database.url=...` runs two collectors, and losing one loses no event.
- [ ] Unit: `make chart-check`. `hack/chart-diff.sh <merge base>`: for the default values of file, webhook with TLS, webhook over HTTP and eks, each with and without the UI, the chart at the merge base and the chart at the head render the same bytes, comment lines at column 0 aside. It fails when a template changes a default rendering, and a release that changes `Chart.yaml` on trunk changes both sides alike. Replicas above 1 without a URL is refused. `mode=file` with a URL is refused. A URL renders no PVC, and the password reaches the pod as a mounted Secret and in no other way. `eks` with a URL stays one replica with `Recreate`.
- [ ] Live, on k3s: webhook mode, two replicas, Postgres as one pod in the cluster. Run the `demo/excess` scenario and delete one replica while its watch is open. Pass: the phase 1 predicate, 11 of 11, from `report --db`, no gap in the window, and every batch answered `200` in the end. `make e2e-k3s-incluster` with default values passes unchanged in file and webhook mode.
- [ ] Perf: `kuberbacguard_flush_duration_seconds` p99 and the count of `429` answers under the e2e load. Baseline: trunk webhook mode on SQLite on the same k3s, measured first. Fails above 250 ms, or on any `429` the baseline did not have. Collector peak memory (`memory.peak`): the docs record 36 to 39 MiB for realistic batches. Fails above 48 MiB.

#### 6.12 `copy` between stores

- [x] Depends on: 6.10. After 6.11 for `docs/deploy.md` only.
- [x] Files: `cmd/kuberbacguard/{main,copy}.go`, `internal/store/` (`copy.go`: one export read, one import write, and their tests in the suite), `docs/deploy.md`. Built with `hack/e2e-copy.sh` (new) for the live and perf boxes.
- [x] The change: `kuberbacguard copy --from <db> --to <db> --cluster <name>`. One repeatable-read transaction on the source takes the usage, the window with its identity, the cursors and the exceptions. One write transaction stores them. Keys pass through `audit.Text`, and rows that then share a key are merged with `MergeUsage`, because a SQLite database written before 6.4 may hold keys that are not text. A target that already holds the cluster is refused, so a second run cannot double a count, and a failed run leaves nothing. A stored snapshot is not copied: the collector stores a new one at its next refresh.
- [x] You see: a cluster moves to Postgres with its weeks of observation and its exceptions.
- [x] Unit: a copy either way gives equal `Usage`, window, cursors and exceptions. A target that holds the cluster is refused and unchanged. A write that fails halfway leaves the target empty. 200 exports while a collector flushes in a loop: no cursor is ahead of its counts. Read committed gave 147 in the probe. A source row with `\xff` in its key arrives escaped. Measured: every pair of stores passes; under read committed 101, 97 and 88 of 200 exports tore in three runs, and a SQLite export outside a transaction 11 of 200; repeatable read, 0.
- [x] Live: `collect --mode webhook --insecure-http --no-snapshot --cluster-uid e2e` on SQLite. Post the first half of the fixture's batches and stop the collector. `copy` to Postgres, start the collector on Postgres, and post the second half. Pass: the report on Postgres and the report of an uninterrupted SQLite run are equal, and the collector was not refused for its identity. A second `copy` is refused. Measured: `hack/e2e-copy.sh`, three of three runs pass (33 events seen, 24 counted, no gap), and the same batches on a new Postgres database without the copy report 22 and 16. Trunk has no `copy` and fails at it.
- [x] Perf: time and peak memory to copy a cluster of 20,000 rows from SQLite to a loopback Postgres. A new command has no trunk baseline, so the bound is absolute: fails above 2 s or 100 MiB. Measured on a VM about five times slower than the plan's laptop: 1.08 to 1.14 s and 68.9 to 70.0 MiB in three runs, with usage written 1,000 rows a statement. In one statement the copy took 115 to 121 MiB.

#### 6.13 Stored RBAC and workloads

- [x] Depends on: 6.10. After 6.9 for `internal/collect/collect.go` only, and after 6.12 for `internal/store/` only, when 6.12 is built.
- [x] Files: `internal/store/` (`snapshots.go`, the schema, both stores, the suite; not `merge.go`), `internal/collect/collect.go`, `internal/kube/`, `cmd/kuberbacguard/{collect,report,generate}.go`. Built with `hack/e2e-stored.sh` (new) for the live and peak memory boxes. `internal/kube/` and `generate.go` needed no change: `generate` shares its inputs with `report`.
- [x] The change: the `snapshots` table in both stores, `PutSnapshot` and `Snapshot`, `collect --publish-snapshot`, and `--rbac stored` with `--max-rbac-age` on `report` and `generate`. Stored RBAC feeds both ages: the RBAC age is the database's `now() - checked_at`, and the audit lag is `checked_at` less the window's `end`. `checked_at` is the database's time less what passed since the collector began to read the API. `sha256` covers the RBAC only, so pods that come and go do not rewrite it. A snapshot is refused where a flush of its cluster is. `copy` leaves it behind.
- [x] You see: `report --rbac stored` prints the report with no route to the cluster.
- [x] Unit: a snapshot round-trips through both stores with creation times, labels and annotations intact. An unchanged snapshot moves `checkedAt` and does not rewrite the body. Of two writers the later `checkedAt` wins. The age comes from the database's clock: a test with a skewed process clock reads the same age. `report --rbac stored` refuses a snapshot older than the limit, and a cluster with none. A snapshot checked 10s ago beside a window that ended a day ago gives a held report. Measured: every item passes on both stores, and each of 22 deliberate breakages fails a test. The process clock is skewed by a day in `report` and `generate`, and by 3 hours against Postgres in the store.
- [x] Live, on k3s: a collector with `--publish-snapshot`. Pass: `report --rbac stored` and `report --rbac live`, taken in the same minute, are equal. Stop the cluster and wait past `--max-rbac-age 1m`: the stored report is refused with the age in the message. Measured on kind (v1.35.0), since the machine had no k3d: `hack/e2e-stored.sh` passes in two of two runs. Both reports were read 2 s after the collector stopped and are equal, with the phase 1 predicate, 14 of 14. With the node stopped the stored report is the one from before, and 66 s after the last check `--max-rbac-age 1m` refuses it: `last read from the API at Dec 21 23:49 UTC, 1m ago`. A webhook collector on Postgres 18 gives equal reports too (1,500 events), and the same refusal.
- [x] Perf: collector peak memory with and without `--publish-snapshot` on the k3s e2e cluster, merge base measured first. Fails above 16 MiB more. Stored bytes of the snapshot, recorded here. Body writes over an hour with RBAC unchanged: 1. Fails at 2. Measured on kind, three runs each, in turn: merge base 40.8 to 42.0 MiB, without the flag 42.2 to 43.1, with it 44.6 to 46.2, so at most 5.4 MiB more. Stored bytes: RBAC 12,438 (158,989 before gzip; 13 Roles, 72 ClusterRoles, 71 bindings), workloads 340 to 384. One hour at the default refresh, with a CronJob that changed the pods at every check: 13 checks and 1 body write, on SQLite and on Postgres.

#### 6.14 `serve --all-clusters` and the switcher

- [x] Depends on: 6.13.
- [x] Files: `internal/ui/{ui,exceptions,plan}.go`, `internal/ui/web/`, `cmd/kuberbacguard/serve.go`, `internal/store/clusters.go`, `hack/e2e-ui.sh`. Built with `internal/ui/clusters.go` and `internal/ui/web/clusters.js` (new). `plan.go` needed no change, because each cluster is a server of its own.
- [x] The change: `--all-clusters`, `GET /api/v1/clusters`, `?cluster=`, inputs and views cached per cluster with `--clusters-in-memory`, stored snapshots as the RBAC of every cluster, both ages per cluster, and the switcher. An entry of the list says why it is held in the same words as its view. `--cluster` and `--context` are refused with `--all-clusters` too, and `--clusters-in-memory` without it.
- [x] You see: one page, and the cluster's name in the header changes the map.
- [x] Unit: `?cluster=` is required with `--all-clusters` and checked without. An unknown cluster answers `404`. An exception written for one cluster is absent from another and makes only its own views stale. A fourth cluster opened with three in memory drops the least recent, and the next request for the dropped one rebuilds it. A cluster with a stale snapshot, or with a log that lags, gives a held view that keeps `Excepted`. A cluster with no snapshot gives no view and says why. `ClusterInfo` carries both ages from one query. `--all-clusters` with `--kubeconfig` or `--snapshot-file` is refused. Measured: every item passes, the store's on both stores. Of 18 deliberate breakages 17 failed a test, and the last does since a test was added for it: a cluster read anew with another's exceptions.
- [x] Live, one cluster at a time, on one SQLite database, which holds snapshots as Postgres does: collect on k3s as cluster `a` with `--publish-snapshot` and delete the cluster. Do the same on kind as cluster `b`, with a second demo ServiceAccount, and delete it. With no cluster running, `serve --all-clusters --max-rbac-age 24h`. Pass: `/api/v1/clusters` lists `a` and `b`, each view passes its demo predicate, and an exception in `a` leaves `b` unchanged. With `--max-rbac-age 1m` both views are held. In headless Chrome the switcher changes the map and the hash. Without `--all-clusters` the page has no switcher and its header screenshot equals the merge base's. Measured on kind (v1.35.0) for both clusters, since the machine had no k3d. Both were deleted before `serve` ran, with a `KUBECONFIG` that does not exist. `ALL_CLUSTERS=1 hack/e2e-ui.sh` passes 55 of 55 checks: `a` with 61 subjects and `b` with 62, the phase 1 predicate in each, each view as `report --rbac stored` reads it, and `b` byte for byte as before the exception in `a`. With `--max-rbac-age 1m` both views are held, `a` keeps `Excepted`, nothing reads `Unused`, and the plan answers `409`. Headless Chrome passes 22 of 22. The header of one cluster is equal to the merge base's, byte for byte, in both themes at 1440, 1024, 700 and 390 pixels.
- [x] Perf: one cluster, merge base measured first: first request for a preset (5 ms recorded), cold page bytes, UI peak memory (16 MiB recorded). Fails above 10 ms, above 5% more bytes, or above 20 MiB. Central: 20 copies of the k3s cluster under 20 names, `--clusters-in-memory 3`, every view opened once. Fails above 100 MiB, or when `/api/v1/clusters` takes over 50 ms. Measured on a VM about five times slower than the plan's laptop. First request, median of 20 starts per preset, in turn: merge base 22.1 to 23.6 ms, branch 21.5 to 23.4. Neither is under 10 ms there, so this shows no change, and the limit itself was not checked on the laptop. Cold page: 128,889 bytes from 127,539, 1.1% more, and 1.4% more without the view. `memory.peak`, five runs: merge base 15.2 to 16.0 MiB, branch 15.1 to 15.9. Central, 20 copies of the kind cluster, all 80 views, five runs: `memory.peak` 19.0 to 20.8 MiB and peak resident memory 44.7 to 46.8. `/api/v1/clusters` takes 3.1 to 6.4 ms, 14.7 at most. The first view of a cluster that is not in memory takes 32 to 52 ms, 79 at most.
- [ ] Waits for the operator's review: new flag, new control in the header.

#### 6.15 Fleet overview

- [x] Depends on: 6.14.
- [x] Files: `internal/ui/ui.go` (summaries), `internal/ui/web/`, their tests. Built with `internal/ui/summary.go`, `internal/ui/web/fleet.js` and `internal/ui/web/fleet.css` (new), `internal/ui/clusters.go` and `hack/e2e-ui.sh`.
- [x] The change: the landing screen of `--all-clusters`, and the background summaries behind it. It starts with a throwaway prototype of two or three variants behind one switcher, on the two-cluster store of 6.14, for the operator to pick from. The operator picked the cards. The server now names the default threshold and marks the system identities, so the page and the summaries follow one rule. `stoppedAt` is a field of the server: neither the log nor the RBAC has moved for an hour, or for `--max-rbac-age` when that is longer.
- [x] You see: every cluster as one ring, which one needs attention, and which one has stopped reporting.
- [x] Unit: a summary equals the counts of that cluster's default view. Summaries are computed one at a time and survive the eviction of the inputs. A held cluster has no removal counts and says why. The front-end model, run with node: ordering, the held state, the card's numbers. Measured: every item passes. The summary and the page's own counts are equal on 60 made-up clusters and two fixed ones, held ones and shared accounts among them. Of 13 deliberate breakages 12 failed a test, and the last does since a check was added for it: a view without the marks on system identities.
- [x] Live, in headless Chrome on the store of 6.14: two rings. The card's numbers equal each cluster's own header. With `--max-rbac-age 1m` both dim and show the age. A click opens the map, Escape returns, and a keyboard-only pass reaches every cluster. Measured on kind (v1.35.0) for both clusters, since the machine had no k3d, collected anew by the steps of 6.14 and deleted before `serve` ran. `ALL_CLUSTERS=1 hack/e2e-ui.sh` passes all its checks, and headless Chrome 17 of 17: the cards of `a` and `b` say 2 and 4 removal candidates, as their headers do, and the rings 37 of 46 and 49 of 62, as their maps add up to. With `--max-rbac-age 1m`, 15 of 15: both rings are dim and show the age, and neither card has a removal count. On a made-up store of ten clusters in every state, 41 of 41. The page of one cluster equals the merge base's pixel for pixel, its footer aside, in 24 screenshots: both themes, four widths, the map, a chain and a namespace.
- [x] Perf: time until every summary of 20 clusters is filled. Fails above 20 times one view build, measured first in 6.14. Page weight: fails above 10 KB gzipped more than 6.14. Measured with 20 copies of the kind cluster `b`, on a VM about five times slower than the plan's laptop and busy with other work, merge base and branch in turn, 20 runs. One view build on the merge base takes 40 to 102 ms, and the 20 summaries take 600 to 2,235 ms. That is 16.5 times one build at the median, and 20 or more in four runs. In processor time, which other work disturbs less, the 20 summaries cost 17.1 builds over ten runs. Peak resident memory is 44.9 MiB once they are filled and 49.6 after 29 views, 47.1 on the merge base. `/api/v1/clusters` takes 5.4 ms, and 8.4 while it counts. Page weight: 97,927 bytes gzipped from 92,040, 5.7 KB more. The page of one cluster loads 0.4 KB of it.
- [ ] Waits for the operator's review: a new screen.

#### 6.16 Chart: `publishSnapshot` and the central install

- [x] Depends on: 6.11, 6.14.
- [x] Files: `charts/kuberbacguard/`, `hack/chart-check.sh`, `hack/e2e-central.sh`, `docs/deploy.md`, `docs/architecture.md`, `README.md`, `Makefile`. Built with `hack/kubeconform.sh`, so the new renderings are validated too, `hack/lib/incluster.sh` (new), which `hack/e2e-incluster.sh` shares, `internal/store/postgres_test.go` for the guide's SQL, and `docs/internals/security.md` and `docs/contributing.md`.
- [x] The change: `publishSnapshot`, `central.enabled`, and the docs for both, with the SQL that removes a retired cluster's rows. `central.enabled` is refused without `database.url`, and with `mode`, `cluster` or `publishSnapshot` set, because on a collector's release it would remove the collector. The guide's logins lacked `snapshots`: without it a collector that publishes and the central page are refused by Postgres.
- [x] You see: a UI-only release that lists every cluster writing to the database.
- [x] Unit: `make chart-check`. `central.enabled` renders no collector, no ClusterRole and no token mount. `publishSnapshot` adds `list` on pods, ReplicaSets and Jobs and no other verb. `hack/chart-diff.sh` still finds the default renderings equal. Measured: 111 of 111 checks, 17 of them new, 8 of 8 default renderings equal, and 301 resources in 40 renderings valid. On Postgres 18.7 the retired cluster's SQL leaves no row in the 5 tables that name a cluster and all of the other's. The test fails when a line of the SQL is missing.
- [x] Live, `make e2e-central`, one cluster at a time, Postgres as one container on the host: k3s `a` with the chart in webhook mode and `publishSnapshot`, the scenario, cluster deleted. k3s `b` the same, plus a release with `central.enabled`. Pass through a port-forward: both clusters listed, `b` passes its predicate, `a` is held, reads nothing `Unused` and gives its RBAC age, and `kubectl auth can-i --list` for the central pod's ServiceAccount shows no grant of the chart's. Measured on kind (v1.35.0) for both, since the machine had no k3d: 70 of 70 checks in each of two runs. `a` was held at an RBAC age of 910 and 905 s, with no `Unused`, no removal and `409` for its plan; its report had passed the predicate before the cluster was deleted. `b` passed 14 of 14 and read as `report --rbac stored`. The central ServiceAccount had no rule that one nobody granted anything lacks, and the pod no token. The guide's SQL then removed `a` from the page.
- [x] Perf: the central pod's `memory.peak` with the two clusters. Baseline: the per-cluster UI's 16 MiB, measured again first. Fails above 40 MiB. Measured on kind: merge base 16 MiB in file mode and 43 MiB as its own Deployment on Postgres. Central, all 8 views: 19 and 20 MiB. The 43 MiB was the binary's pages, which the kernel charges to the container that reads them first: a central pod with the binary dropped from the page cache beforehand peaked at 45 MiB, 16 of them its own and 28 of them those pages. So the limit holds for a pod that shares its node with a collector, and not for one that is first on its node, where the kernel can drop the excess.

### Review gates

6.3, 6.5, 6.6, 6.14 and 6.15 change what the operator sees and wait for review before merge. 6.3 adds a refusal. 6.5 and 6.6 make the page and the report propose nothing when their RBAC or their log is old. 6.14 and 6.15 add a flag, a control and a screen. 6.7 branches after 6.3 and 6.6, so it waits for their reviews too.

6.11 and 6.16 add chart values whose defaults render what the merge base renders. 6.10 widens what `--db` accepts and changes no existing run. 6.4 changes a key only where it held bytes that no report could print.

### Open product questions

No run settles these. Each has a recommendation, and the plan above assumes it.

| Question | Recommendation |
|---|---|
| The overview's form: rings, a list, or the switcher alone | Rings, in the map's language. Decide in the prototype round of 6.15. If the fleet is three clusters, stop after 6.14 |
| Should stale RBAC silence today's one-cluster page after 15 minutes without a good read | Yes. It is the hazard the central page has, and one rule is easier to trust than two. If not, 6.5 keeps the hold for stored snapshots only |
| Should a log that ends long before its RBAC silence `report`, `generate` and the page | Yes. Trunk proposes the removal of a rule added after the log's end. If not, 6.6 prints the warning and keeps the verdicts, and that hazard stays |
| 15 minutes for both limits, and a held cluster still drawn | Yes to both. Three missed refreshes is a collector that is down, and a dated map still answers who can do what |
| The cluster's identity: the UID of `cluster-admin`, or of the `kube-system` Namespace | `cluster-admin`'s. The collector lists it already, so the chart's role stays list-only. Take the Namespace's if you have seen `cluster-admin` deleted and recreated |
| A cluster rebuilt under its old name | A new cluster. It takes a new name, and the old window stays as history |
| File mode on Postgres | Cut, in the chart and in the binary. Confirm that webhook mode covers every cluster with more than one API server. If a fleet ships its logs as files, allow a one-shot `--follow=false` import first |
| One exception for the same identity in every cluster | No. It would hide findings in clusters its author never opened. Revisit when someone excepts the same add-on a third time |
| Who may see or except which cluster | One allow list for the page, as today. Run one central page per trust domain |
| Collectors of different owners in one database | One database per trust domain, written in the docs. Row-level security by database role later, if a fleet needs it |
| Is `copy` wanted | Yes, if a cluster with more than a week of observation moves. Otherwise cut 6.12. A fresh window on Postgres is a week of waiting, not a defect |

### Unproven

- A real network. The delays came from a local proxy, and no managed Postgres, PgBouncer or version other than 18.7 was tried.
- Webhook HA end to end. That an API server stays on one replica, that the quiet-gap reread removes the false silence, and what a batch sent again to the other replica does are reasoned from the code. No cluster was run.
- The hold, the two ages, the `namedResources` rule and `audit.Text` are designed, not prototyped. The trunk faults they answer were each reproduced by a run.
- The live scenarios of 6.2 and 6.9 were run on the trunk binary and fail there as their boxes say. Every other live scenario is written from the code. None that needs a cluster was run for this revision.
- The start race of 6.1 was run as a unit probe on macOS, with the retry around the schema statement alone. Not run: Linux, the live script, and the retry with the column migration inside it.
- `cluster-admin`'s UID as the identity is read from the API's rules. Not known: a distribution that deletes and recreates the role at an upgrade.
- The retry on a new connection. The probe showed the failure and that the next statement connects again. A whole flush run again inside the store was not run, and neither was a connection that dies during `COMMIT`.
- Impersonation `Extra` keys with a NUL or bytes that are not UTF-8.
- The size of a stored snapshot, and the collector's memory when it lists workloads on a large cluster.
- The `serve` baselines were not measured again, because they need the k3s database. The perf boxes of 6.5 and 6.14 cite the last recorded values.
- Each latency row is one run of 2 to 30 flushes, with a load average of 2.5 on 10 cores. The decisions rest on gaps of ten times or more.

### Out of scope for phase 6

- File mode on Postgres, a claim on the cursor row, and `store.Remote`.
- A rule added to a role that existed before the window. It reads `Unused` while the collector runs, because Kubernetes dates the role and not the rule, and `lifetimeReason` reads the creation time. Release 0.3.0 has this hole, and the lag rule closes it only for a log that stopped. The premise to test first on a cluster: the latest `managedFields` time of the role moves when a rule changes. This is [phase 7](#phase-7-date-rules-and-binding-subjects), where the premise was tested and does not hold for what the tool reads later.
- A kube context per cluster in `serve`.
- Exceptions across clusters, per-viewer or per-cluster access, and row-level security.
- More than one `serve` replica.
- A command that removes a cluster from the store. 6.16 documents the SQL.
- Comparing clusters, such as the same role drifting between two.
- Any change to the SQLite schema's primary key.

### Review record (6)

Three reviews of the first draft, on 20 Dec 2026 (Claude Fable 5.2, Claude Opus 5.5, Gemini 4 Neon). Each finding below was reproduced by a run before it was accepted, and the runs are in [measured before deciding](#measured-before-deciding). The letters are the review's.

The PR ids changed with this revision. The draft's 6.1 is now 6.7, 6.2 is 6.8 and 6.9, 6.3 is 6.10, 6.4 is 6.11, 6.5 is 6.13, 6.6 is 6.5 and 6.6, 6.7 is 6.14, 6.8 is 6.15, 6.9 is 6.16 and 6.10 is 6.12.

| Finding | Disposition |
|---|---|
| B: two clusters under one name merge into one window, and a second cluster looks like a webhook replica | Fixed. The window stores the cluster's identity, and a flush from another cluster is refused in its transaction (6.3, and required on Postgres in 6.10) |
| C1: the chart's file mode is a DaemonSet whose pods share one source ID, the ReadWriteOnce volume was its only single-writer guard, and the draft's "file keeps one replica and `Recreate`" was false | Fixed by a cut. File mode is refused on Postgres, by the chart (6.11) and by `collect` (6.10). Rejected: a source ID per node, which lets a lagging node's clients read `Unused` |
| A: `/api/%ff`, `/api/%00` and `/openapi/%c3%28` give keys Postgres refuses, the collector stops for good, and the draft's NUL rule covered three fields | Fixed. One rule, `audit.Text`, on every string of every key, before either store (6.4). No event is dropped. Rejected: the escaped request path as the key, because RBAC matches the decoded path |
| A, low: NULs in verbs, and impersonation `Extra` keys | Verbs cannot carry one from a real API server. `Extra` keys go through the same rule and the fuzz target, and stay unproven |
| H: `serve` serves cached inputs at any age, dates a failure by the first failed read, and keeps the date of unchanged inputs | Fixed. `readAt` is kept apart from the date of the inputs and checked at every request (6.5), as an early PR, because a one-cluster page has the fault today |
| M: nothing compares the window's `end` with a clock, in `serve`, `report` and `generate` | Fixed. The audit lag and its limit (6.6), as an early PR. For stored RBAC in 6.13 |
| I: the stale rule as a whole-window reason turns `Excepted` into `Unobservable` | Fixed. The hold is checked after the exception, and the property test asserts that `Excepted` is unchanged (6.5) |
| G: the export of `copy` under read committed puts a cursor ahead of its counts | Fixed. Every read of several statements is one repeatable-read transaction: `Usage` and the cluster list in 6.10, the export in 6.12 |
| J: `lib/pq` reports an ended connection as `*net.OpError`, which `database/sql` does not retry, and the draft's live check was a race | Fixed. A flush whose connection failed before `COMMIT` runs once more on a new connection and is `Temporary` after that. Only a failed `COMMIT` is permanent. The live check asserts `200` for every post (6.10) |
| K: `cursors.source` and `windows.cluster` had no `COLLATE "C"` | Fixed. Every text column, and a schema test that finds any other collation (6.10) |
| D: the draft's two-collector check passed on trunk, could not run as written, and every "equal" report differed in `generatedAt` | Fixed. Each rule has a scenario with a named trunk result (6.8, 6.9). One comparator drops `generatedAt` (6.7). Every live box states the flags that let two collectors run and end |
| L: "7 statements, fails at 8" could not pass | Fixed. The statements are listed: 8, and 10 for a cluster's first flush. The box fails at 9, at 11, or when the count grows with the keys (6.10) |
| F: the draft's 6.1 and 6.6 shared `serve.go` and `ui.go` and were called independent, two pairs shared `docs/deploy.md` and `internal/store/`, and a stored chart rendering breaks at every release | Fixed. The graph marks every shared file as an edge, and only pairs with no common file are called parallel. The chart check compares against the merge base's rendering (6.11) |
| E: two collectors that start together on a new SQLite file lose one | Fixed as its own PR (6.1). A transaction around the schema was tried for this revision and does not fix it |
| N: `MergeWindow` gives a different gap list for the same gaps in another order | Fixed as its own PR (6.2). The property test of 6.8 rests on it |
| The UI Service's selector matches the collector's pods | Dropped by the review. Trunk's Services use named target ports |

## Phase 7: date rules and binding subjects

Goal: a permission that was added inside the window does not read `Unused` while a collector reads the cluster's RBAC. Kubernetes dates a Role and a binding. It dates no rule and no subject. So a rule added to an old Role an hour ago has the whole window behind it on paper, and nobody had the whole window to use it. This phase gives every rule and every binding subject a date of its own. The collector records when it first read each. The object's own `managedFields` time is used in two places only: at a cluster's first read, and to vouch for what the history already held across a stretch that nobody read. The report says how much rests on it.

The goal is not "never". Five cases still read `Unused` too early, and [what remains after phase 7](#what-remains-after-phase-7) lists them.

Status: 7.1 is merged (PR 70, commit `d3c9e7f`, after release 0.3.0). 7.2 to 7.7 are planned and not built. The premise that phase 6 left open was tested on 23 Dec 2026 and does not hold in the form the tool needs ([what Kubernetes dates](#what-kubernetes-dates)). Three reviews of the first draft were folded in on 23 Dec 2026, each finding checked by a run or against the code first ([review record](#review-record-7)). The fold was run again as a simulation with the revised rules, and the body was measured again in its revised form. The store, the readers and every live scenario of 7.2 to 7.7 are designed, not run.

### The hole

Until 7.1, `lifetimeReason` compared the window's start with the later of two creation times, the binding's and the role's. An edit moves neither. 7.1 reads the object's own time as well, which closes most of the hole and opens a smaller one.

| Change inside the window | 0.3.0 reads | Trunk, with 7.1, reads |
|---|---|---|
| A rule added to an existing Role or ClusterRole | `Unused`. It was held for an hour of a 7 day window | `Unobservable`, and with it every other unused rule of the role. `Unused` again when a later write set the role's time back |
| A verb, a resource, an API group or an object name added to an existing rule | `Unused` | The same |
| A subject added to an existing RoleBinding or ClusterRoleBinding | `Unused`, for every rule of the role | `Unobservable`, for every subject of the binding, with the same exception |
| A child ClusterRole gains a rule, and the aggregation controller copies it into `admin` | `Unused`, for everyone bound to `admin` | `Unobservable`, for every unused rule of `admin` |
| A label or an annotation alone, as a Helm upgrade writes | By its usage | `Unobservable`, for no cause. In PR 70's run on kind, `Unused` fell from 92 to 40 of 145 grants once every chart was upgraded |
| A Role or a binding deleted and created again | `Unobservable` | The same. Nothing is wrong: the creation time moved |

The audit-lag hold of 6.6 covers a log that stopped. This is the other case: the collector runs, the log is current, and the grant is new.

### What Kubernetes dates

Phase 6 named the premise to test: the latest `managedFields` time of a role moves when a rule changes. Tested on 23 Dec 2026 on kind, Kubernetes 1.35.0 and 1.31.14, with the kubectl of each version, Helm 3.19.4 and 4.3.3, client-go 0.37.4 and Flux's `ssa` package 0.87.0. Role and ClusterRole gave the same result in every row, and so did both versions. The scripts are throwaway and are not in the tree.

| Probe | Result |
|---|---|
| A write that changes the rules | The latest time moves. Every scripted case: `kubectl apply`, `edit`, `patch`, `replace`, a Go client, Helm, Flux, Argo CD, the aggregation controller. 15,998 of 15,998 rule changes in random writes |
| A subject added to a binding | The latest time moves |
| The same content applied again | No write is stored. The time stays |
| A label or an annotation alone, such as a Helm chart version label | The time moves, and no rule changed |
| `kubectl apply` adds a rule, then `kubectl apply --server-side` with the same file, on a role first made server-side | **The time goes back** to the first apply. Nothing shows the change |
| The same, after a server-side apply that changed a label alone | **The time goes back** to the label's apply. Run for the review on 1.35.0: a read at 19:11:08, the label at 19:11:11, the rule at 19:11:14, the same file server-side at 19:11:18. The role's time is then 19:11:11: later than the read, and earlier than the rule |
| The same, on a role last changed client-side | The time is gone. The only entries have none |
| Flux applies a rule that `kubectl edit` had added | **The time goes back** to Flux's previous apply |
| One manager adds a rule, a second applies the same rules, the first withdraws | **The time goes back** to the second manager's |
| `kubectl replace` twice from a saved copy that carries old `managedFields` | **The time goes back** at the second replace |
| A patch sets `managedFields` to `[{}]` or `[]` | Gone, and no later write is tracked until the next server-side apply |
| `kubectl get -o yaml`, the command the tool names for `--snapshot-file` | No `managedFields`: 0 of 179 objects on 1.35. It needs `--show-managed-fields` |
| `generation` | Never set on these four kinds |
| The times themselves | Whole seconds. The window's times have microseconds |

A late time proves that something changed. An old time proves nothing, and neither does a time that is merely later than the last read. As the only date it still gives a false `Unused`, and it doubts every role that a Helm upgrade relabels.

### Where the date comes from

| Option | For | Against | Verdict |
|---|---|---|---|
| A. The object's own time: the later of creation and the latest `managedFields` time | No store, no collector. It moves at every rule change | A later write sets it back. A label change moves it | Kept as the fallback (7.1) |
| B. The list's `resourceVersion` at the window's start, and doubt for every object with a higher one | It never went back in the random writes | It flags every label change. The window's start moves with the idle threshold. Kubernetes documents the comparison from 1.35 only | Rejected |
| C. Each collector keeps in memory when it first saw a rule, and the store keeps the earliest | A merge that works in any order, as `MergeWindow` does | A collector that missed a removal puts the old date back. Measured below | Rejected |
| D. A history in the store. Every read is folded into it, in the order the reads began | A rule seen absent and then present is dated by the read that found it, whoever read | It reaches no further back than the first read, and across a stretch with no read it can only doubt or trust option A | Chosen |
| E. A row per rule | Plain SQL | 257,300 rows for 15,400 objects. Nearly all carry their object's date | Rejected. One body per cluster |
| F. Every snapshot kept, as a log of RBAC over time | It could answer more than dates | It grows with time. Only the dates are needed | Rejected |
| G. A watch on the four kinds | It sees a rule removed and added back between two reads | The chart's role is list-only, and a watch needs a reconnect path of its own | Later |
| H. The audit log's own record of writes to RBAC objects | It cannot be set back, and it is on the window's clock | At Metadata level a write that changes nothing looks like one that does. Untested | Later, premise first ([out of scope](#out-of-scope-for-phase-7)) |

Chosen: **D**, with **A** at the first read and as a witness for what D already held. The collector lists all four kinds at start and every 5 minutes already (`refreshSnapshot`). So D needs no new request and no new Kubernetes permission. On Postgres with logins that do not own the tables it needs one grant ([the store](#the-store-of-the-history)).

### Measured for phase 7

Run on 23 Dec 2026 on a 4 vCPU VM, about five times slower than the laptop of phase 6, Go 1.27.5. The prototypes are throwaway and are not in the tree. The draft's prototype is gone, so the fold was written again for this revision and runs both sets of rules on the same reads.

The fold as a simulation. A cluster of 40 roles changes about once a minute: a role is created, deleted, or created again under its name, a permission is added or removed, a label is written. One change in five removes a permission and adds it back, two thirds of those within two minutes and the rest within six hours, which is far more often than a real cluster does it. The cluster runs for a day before the first read. Then collectors read every 5 minutes for 14 days. One list in 50 fails, one write in 20 lands up to 400 seconds late, and all collectors stop at once about twice a day, for 20 minutes to 2 hours, and one time in ten for 6 hours to 3 days. The gap is 17.5 minutes. In the rows where the own time lies, half the writes of a rule are followed within ten minutes by a write that takes the rule's time away, as a server-side apply of the same file does, and one change in a hundred empties `managedFields`.

After every fold, the date of every permission in the history is compared with the time it was really last added. A permission dated too early is counted once, by how that came about. Each row is 40 runs. The numbers in brackets are the longest the permission was gone, or the most a date was too early.

| Collectors | The object's own time | Rules | Reads folded | Stale reads dropped | Gone and back between two watched reads | Own time wrong before the first read | Added in an unread stretch | Gone and back in an unread stretch | Any other way |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Always moves | Revised | 112,819 | 1,337 | 57,193 (9.5 min) | 0 | 0 | 0 | 0 |
| 2 | Always moves | Revised | 207,258 | 6,995 | 44,436 (6.6 min) | 0 | 0 | 0 | 0 |
| 3 | Always moves | Revised | 345,056 | 16,278 | 42,394 (4.2 min) | 0 | 0 | 0 | 0 |
| 1 | Set back or removed 281,946 times | Draft | 112,812 | 1,279 | 57,506 (9.2 min) | 765 (17.7 h) | 2,576 (8.7 h) | 1,335 (35.8 h) | 0 |
| 1 | The same | Revised | 112,812 | 1,279 | 57,504 (9.2 min) | 765 (17.7 h) | 0 | 464 (58 min) | 0 |
| 3 | Set back or removed 281,360 times | Draft | 319,906 | 15,031 | 38,321 (4.4 min) | 731 (11.7 h) | 2,443 (13.4 h) | 1,360 (33.8 h) | 0 |
| 3 | The same | Revised | 319,906 | 15,031 | 38,321 (4.4 min) | 731 (11.7 h) | 0 | 546 (1.8 h) | 0 |

With an own time that always moves, the draft's rules and the revised ones date the same permissions too early, give or take 6 of 57,000. No fold of the revised rules moved a date earlier. The draft's did, 3 times.

The same runs with option C, dates from each collector's memory and the earliest kept:

| Collectors | The object's own time | Dated too early: any other way |
|---|---|---|
| 1 | Always moves | 82 |
| 2 | Always moves | 20,715 |
| 3 | Always moves | 33,368 |
| 1 | Set back or removed | 63 |
| 3 | Set back or removed | 32,252 |

Size. The RBAC of a new kind cluster, v1.35.0: 72 ClusterRoles, 58 ClusterRoleBindings, 12 Roles and 12 RoleBindings, 441,157 bytes of JSON with `managedFields`. The larger clusters are copies of it under other names and UIDs. The body is in the [revised form](#data-shapes-added): per object its reference, UID, own time and one group of rules or subjects with a date.

| Cluster | Objects | Permissions and subjects | History body | Gzipped |
|---|---|---|---|---|
| kind | 154 | 2,573 | 85,124 bytes | 9,038 bytes |
| 100 copies | 15,400 | 257,300 | 8.6 MB | 815 KB |
| 650 copies | 100,100 | 1,672,450 | 55.7 MB | 5.3 MB |

The draft's prototype, with a body about a tenth smaller, folded a read that changes nothing in 1 ms, 93 ms and 786 ms, and gzipped the body in 3 ms, 123 ms and 886 ms. Those times were not measured again. One role that gains 500 resources of 8 verbs each at one read holds 4,000 new permissions: 417,501 bytes as a list of permissions with their dates, and 6,689 bytes as one group of rules with one date.

What the numbers decide:

- The order of the folds is the design. The earliest date from several memories makes a newer rule look older, with one collector too.
- What the history lacks is dated by the read that finds it, never by the object's own time. The draft dated it by the own time at the end of an unread stretch, and 2,576 permissions that were added in such a stretch came out too early. The revised rules leave none.
- The own time may still vouch for what the history already held. That leaves the column "gone and back in an unread stretch": a permission removed and added back there, when a later write returned the role's time to the very second the history had stored. It is 464 against the draft's 1,335, and the longest absence falls from 35.8 hours to under 2. A longer stretch is more likely to hold a write that moves the time (inferred).
- The other two columns are limits the design keeps and states: [a rule gone and back between two reads](#the-fold), for minutes, and [an own time that was already wrong at the first read](#where-the-history-does-not-reach), which is 7.1's limit and ends after one threshold of reads.
- One body per cluster is enough for kind and for 15,400 objects. A cluster whose RBAC changes before every read writes that body at every read: 288 bodies of 815 KB a day at 15,400 objects, about 235 MB. 7.4 measures it, and a body per namespace is the way out if a cluster shows the need ([unproven](#unproven-in-phase-7)).
- A fold takes too long to hold the cluster's lock, which every flush waits for. It runs outside the lock.
- Dates are stored in groups of rules, not per permission.

### Data shapes added

```
Atom          the smallest thing an object grants. Three kinds, and atoms of two kinds are never equal
              resource   {verb, apiGroup, resource, named, name}
                         named false: the rule has no resourceNames and means every object
                         named true, name "": the rule's resourceNames holds "", which allows only a request that names nothing
              url        {verb, nonResourceURL}
              subject    {kind, namespace, name}     the subject as ExpandGrants reads it (bindingSubject)

OwnTime       what the object itself tells          7.1 has it as analyze.lifetime, 7.3 moves it to internal/rbac
              changed   the later of creationTimestamp and the latest managedFields time, a whole second
              known     false without managedFields, and when no entry that owns f:rules
                        (for a binding, f:subjects) has a time

Date          {at, by}   by: read     a collector's read found it new. at is that read's date
                             unread   a collector's read after an unread stretch could not tell that it is older. at is that read's date
                             own      the object's own time, at the cluster's first read
                             reader   the reader's own read found it new, after the last collector's. No time: it is after every start
                             none     no time of any kind, as in a file without managedFields. It is after every start

Read          {began, new, objects[] {ref, uid, own OwnTime, part}}
              began     when the list began, on the database's clock. It orders the reads of collectors
              new       the Date of what this read finds new. A collector's: by read, at the later of the
                        database's time and the stored window's end. A reader's: by reader. A file's: by none
              part      the rules of a role, or the subjects of a binding, as written

History       {from, unbroken, checkedAt, gap, objects[]}     one per cluster
              from        the date of the cluster's first read
              unbroken    the date of the read that ended the latest unread stretch. from, while there was none
              checkedAt   began, of the last read folded
              gap         of the collector that folded last. A reader has no refresh of its own and uses this one
ObjectHistory {ref, uid, own, dated[]}
              uid         another UID under the same name is another object, and starts again
              own         the object's own time as the last read found it. The next unread stretch is judged by it
              dated[]     {since Date, part}    the object's atoms in groups of one date, each group written as
                          rules or subjects, not as atoms. Nearly every object has one group, and its part is then
                          the object's part as written, so an object that did not change is not expanded

rbac.Fold(h History, r Read, watched bool) History     pure, beside ExpandGrants. The only code that dates.
                                                        It has no clock and drops no read
History.Held(ref, atom) Date

table history   cluster PK, from_at, unbroken_at, checked_at, gap, sha256, body (gzipped JSON of objects[])
                sha256 is the hash of the last read folded: ref, uid, own and part of every object
store.Writer    Observe(read, snapshot?)    in place of PutSnapshot. Every collector that reads RBAC calls it
store.Reader    += History(cluster) (History, age, found)    age is the database's time less checkedAt, as StoredSnapshot.Age
store.UsageAfter    the window, then RBAC, then the usage, then the history            from 7.6
store.Export    += History                                                             7.5

analyze.Options += Dates        the history, already folded with the reader's own read, once per read of the inputs
rbac.Permission += heldSince Date    only on a permission that is Unobservable for its date
report.Report   += dating {from, unbroken, weak}
                weak        the permissions that read Unused while unbroken is after the window's start: all of them, or 0
View            += dating, the same
metrics         kuberbacguard_rbac_reads_total{result=folded|unchanged|dropped|failed}
```

### What gets a date

A verdict is per permission, and a grant is a subject, a binding, a role and a rule. Two of the four can change in place: the rules of a role and the subjects of a binding. A binding's `roleRef` cannot. The API refuses the change, so a binding with another `roleRef` is another object with another UID.

The dated unit is the atom. A rule is the cross product of its lists, as `expand` already makes it, times its `resourceNames`.

| Question | Rule | Why |
|---|---|---|
| Order of the rules, a rule listed twice, one rule split in two | No effect. The atoms of an object are a set | A rule's index is not its identity. `kubectl edit` can reorder a role without granting anything |
| A verb or a resource added to a rule | One new atom per combination it adds. The others keep their dates | Only what is new is in doubt |
| A verb, a resource or a name removed from a rule's lists | No new atom. What stays keeps its dates | Nothing new is granted |
| A wildcard replaced by what was used, as the tool's own suggestion does | New atoms. `get *` and `get pods` are two atoms | Atoms are compared byte for byte. The new atoms are the requests the log showed, so they read `Used`. If the last use of one leaves the window while the narrowing is less than a window old, it reads `Unobservable` until the narrowing is. That is doubt, not harm |
| Names: `resourceNames: [a]` gains `b` | One new atom per verb and resource, for `b` | A permission is dated by the latest of its atoms, so it reads as new until `b` has had a window |
| A rule gains names where it had none, or loses them all | New atoms either way | The atom with no name means every name. A rule narrowed to names reads as new for one window. Where no rule named objects of that resource before, the collector records such names only from then on, and the rule reads `Unobservable` for that window in any case |
| `resourceNames: [""]` against no `resourceNames` | Two atoms. The flag `named` tells them apart | Checked on kind 1.35.0: with `[""]` a ServiceAccount may `list secrets` and may not `get` one by name. With an empty string for "no name", dropping `[""]` would widen the rule and add no atom |
| A rule with `resources: [""]`, and one with `nonResourceURLs: [""]` | Atoms of two kinds | The API accepts both. With one shape for both kinds they would be equal |
| Spelling: case, a trailing `*`, `""` against `core` | Compared byte for byte | Folding two spellings into one would give the newer one the older date |
| An aggregated ClusterRole | Dated as it is read, by the rules the controller wrote into it | A rule that a child gains is new in the parent at the first read after the controller copied it |
| A subject spelled twice, or in a way the authorizer ignores | One atom, or none, as `bindingSubject` reads it | The date must join the grant that `ExpandGrants` makes |
| An object deleted and created again under its name | Another UID. Every date starts again | `creationTimestamp` says the same, and both are checked |

A permission of a grant is held since the latest of four dates: the subject's in the binding, the binding's creation, the role's creation, and the latest among the atoms of that permission in the role. The date belongs to the tuple of the rule. It is looked up once per grant, and every request the analysis derives from that tuple inherits it: the catalogue's requests in `dangers`, the shapes `narrow` keeps and the probes of `generate`. No derived request is looked up in the history. `get secrets` is not an atom of a role that grants `*` on `*`, so a lookup would call an old wildcard new, or a new one old.

### The fold

`Fold` takes the stored history, one read, and whether the read is watched, and returns the next history. It has no clock. The caller knows the database's time and says whether the read is watched.

A read is *watched* when the read folded before it began at most the gap earlier, and the history is not dated after the database's time. Every other read ends an *unread stretch*: the first after a collector was down or could not reach the API. The cluster's *first read* is the one folded into an empty history.

The gap is 3.5 `--snapshot-refresh` intervals, 17.5 minutes by default, and never more than one hour. After two failed lists the next read begins 3 intervals after the last good one, give or take the time a list takes, so a gap of 3 would call half of those reads unwatched. The hour is the longest a permission can be gone and come back with its old date. A refresh above 17 minutes survives fewer failed lists, and with one above an hour no read is watched, which the collector logs at start.

The rules, by the kind of read:

| Rule | Read | What | Its date |
|---|---|---|---|
| 1 | The first | Every object | Its own time, `by: own`. With no usable own time, this read |
| 2 | Watched, or the end of an unread stretch | An object the history lacks, or has under another UID | It is new: every atom of it is dated by this read |
| 3 | Watched | An atom the history lacks | This read |
| 4 | Watched, or the end of an unread stretch | An atom or an object the read lacks | It leaves the history. Added back later, it is new |
| 5 | Watched | Everything else | It keeps its date. The object's own time is stored and not consulted, so a label change causes no doubt |
| 6 | The end of an unread stretch | An object the history has under this UID with exactly these atoms, whose own time is known and is the one the history stored at the last read | It keeps its dates. Its own time vouches for the stretch |
| 7 | The end of an unread stretch | Every other object the history holds: its atoms changed, or its own time moved forward or back, or it has none | The whole object is dated again by this read, `by: unread`, the atoms it gained included |
| 8 | Every | Every date | It never moves earlier. The one exception is a date after this read's own, which a database clock set back or a copy from a faster clock leaves behind. It becomes this read's |

A read that ends an unread stretch cannot know what happened in it. So after the first read nothing is dated by an object's own time. An own time can only keep what the history already holds, by rule 6.

Rule 6 compares two own times with each other. Both are the API server's, in whole seconds. The draft compared the own time with `checkedAt`, which is the database's clock and finer than a second.

Why the own time dates nothing after the first read: the sequence in [what Kubernetes dates](#what-kubernetes-dates) leaves a time that is later than the last read and earlier than the new rule. The draft dated the whole role by that time. With days between the steps, as when a collector cannot list RBAC for a weekend, a rule added on day 4 was dated day 1 and read `Unused` under a 3 day threshold. `refreshSnapshot` only logs a list that failed, so such a stretch needs no crash.

The price: an object that changed in an unread stretch reads `Unobservable` for one threshold after the stretch's end, not after the change. A label counts as a change there.

Rules 4 and 5 hold the answer to "removed and added back". A collector that sees the rule gone drops it, and the read that finds it again dates it. What no read sees is a rule gone and back between two watched reads, 17.5 minutes apart by default and an hour at most. It keeps its old date. That is the resolution of the history. The alternative is to doubt every object whose own time moved between two reads, which brings back the doubt after every Helm upgrade.

A collector that restarts loses nothing, because the history is in the store. Its next read is folded onto what the store holds. If it was down for more than the gap, and no other collector of the cluster read meanwhile, that read ends an unread stretch.

### Several collectors of one cluster

Webhook replicas read the same API at different moments. The history must not depend on who read.

- **The history lives in the store, never in a collector.** A collector that kept its own dates would write back the date of a rule that another collector saw removed. That is option C, measured above.
- **Reads are folded in the order they began.** The store drops a read that began before the last one folded, as it drops such a snapshot today. A dropped read counts as a read that was never made. `Fold` itself drops nothing: a reader may hold RBAC that is older than the history, and looks it up there.
- **A hole is the cluster's.** `checkedAt` is the last read by any collector. One collector's restart leaves no hole while another reads.
- **One clock.** `began` is the database's time, as for snapshots. Two collectors with different clocks still fold in one order.
- **The fold runs outside the lock.** `Observe` reads the database's time, the window's end and the history's `checked_at`, `gap` and `sha256` in one statement. It reads the body only when it must fold, folds in memory, and then writes.
- **Every write is one transaction under the cluster's lock.** It checks the cluster's identity as a flush does, reads `checked_at` and `sha256` again, and writes only if both are the ones the fold started from. Otherwise it starts over from the new state, three times at most, and then counts the read as dropped. A read that is now the older one is dropped at once.
- **A read that changes nothing writes no body.** That is a watched read whose hash equals the stored `sha256`. The comparison is with the store, not with what this collector folded last: between two reads that are equal, another collector may have folded a third that is not. `checked_at` and `gap` then move, in the same transaction and under the same checks.
- **The stored snapshot goes by its own hash.** A label changes the snapshot's `sha256`, which covers the whole object. So one `Observe` may rewrite the snapshot and not the history, or the reverse.
- **A history that cannot be read or written does not stop the collector.** It stores its snapshot as before 7.4, in a transaction of its own, logs the error with the grant it names, and counts the read as failed.

A collector folds by its own gap. Replicas of one release share it. Collectors of one cluster with different refreshes make the shorter gap end more stretches than it must, which costs doubt and nothing else.

A collector with `--no-snapshot` reads no RBAC and folds nothing. A collector built before 7.4 does the same. Either may run beside one that folds.

`Observe` checks the cluster's identity as a flush does. A read with no identity is not folded, is logged and counts as failed. That takes a cluster with no ClusterRole `cluster-admin` and no `--cluster-uid`.

### Where the history does not reach

| Stretch | What dates the atoms | What it can miss | Stored |
|---|---|---|---|
| Before the cluster's first read: the backlog of a file, `--since` in eks mode, the weeks a store collected before 7.4 | Each object's own time, asked at the first read | 7.1's limit: any change whose time a later write set back | Yes |
| A hole: no collector read for more than the gap | Nothing new by an own time. An object the history holds keeps its dates only by rule 6, and is dated by the read that ends the hole otherwise | An atom removed and added back in the hole, when a later write returned the object's time to the second the history had stored | Yes |
| From the history's last read to the reader's own, when that is longer than the gap | The same two rules, applied by the reader in memory. What it dates is `by: reader` | The same | No. The collector does it again at its next read |
| No history at all: `--no-snapshot`, a store that no collector with 7.4 wrote | Own time. The reader folds its one read into an empty history, which is 7.1's rule | 7.1's limit | No |
| `--snapshot-file` | Own time, when the file has `managedFields`. A file has no read time and never meets a stored history: it is folded into an empty one | 7.1's limit | No |

The own time is asked at the read that ends the stretch, and what it vouched for is stored. A label written a week later cannot raise a doubt about that stretch, and a write that sets the time back later cannot remove one.

An object with no usable own time is dated by the read that found it. With 7.1 alone such a role reads `Unobservable` until its rules next change. With the history it reads so until the read is older than the window's start, which is one idle threshold later.

### Clocks

A date is compared with the window's start, and the two come from different clocks.

- The window is the API server's clock: `stageTimestamp`, in microseconds.
- A date `by: read` or `by: unread` is the later of the database's time and the stored window's end, both as the fold's first statement read them. A database clock that is behind the API server's is so corrected up to the audit lag, because the log already holds events later than that clock. A flush that lands while the fold runs can move the end past that date by the time the fold takes, 93 ms at 15,400 objects in the draft's prototype. To fold again under the lock would hold every flush for that long, so the date stays.
- A date `by: own` is a `managedFields` time or a creation time. The API server wrote it, so it is on the window's clock, in whole seconds. The write may be up to a second later, and the date counts as the end of its second.
- A date is old only when it is strictly before the window's start. A date equal to the start is new.
- **A history dated after the database's time** has a `checked_at` in the future: the clock was set back, or `copy` brought the history from a faster clock. Dropping reads against it would freeze the history until the clock caught up. So the next read is not dropped. It ends an unread stretch, and rule 8 brings every later date down to its own. `putSnapshot` treats a stored snapshot the same way.
- **A reader never uses its own clock.** `Reader.History` returns the history with its age by the database's time, as `Reader.Snapshot` does. A reader's read is watched when that age is not negative and the read is at most the gap after the history's last. The gap is the stored one, and never more than the hour.
- What is left: a database clock that is x behind hides at most x, and less than the lag. That is the limit the audit-lag rule already states.

A collector that reads a backlog dates what it finds by the time it reads, not by the events it is reading. A rule first read today is new today, whatever the log's date.

### The store of the history

One table in both stores, and no change to any other:

```sql
CREATE TABLE IF NOT EXISTS history (
	cluster     TEXT   NOT NULL PRIMARY KEY,
	from_at     BIGINT NOT NULL,
	unbroken_at BIGINT NOT NULL,
	checked_at  BIGINT NOT NULL,
	gap         BIGINT NOT NULL,
	sha256      BLOB   NOT NULL,
	body        BLOB   NOT NULL
);
```

On Postgres the text is `COLLATE "C"` and the blobs are `BYTEA`, by `postgresDDL`, as for every table.

- **Migration.** The collector creates the table at start, as it creates the others. Nothing is backfilled. `meta.min_version` does not move, since an older binary ignores the table.
- **Who creates it on Postgres.** Only the login that owns `windows`. The guide's `krg_collector` has `CREATE` on the schema, so it would create the table and own it. Run on Postgres 18 for the review: the owner of the other tables and of the database is then refused every read and write of `history`, and cannot grant on it either. A collector under another login finds no table, runs without the history, and says so in its log until the owner's login has started once. The guide already asks for that order after an upgrade that adds a column.
- **Grants on Postgres.** The guide's SQL gains `history`: `SELECT, INSERT, UPDATE` for `krg_collector`, and `SELECT` for `krg_report` and `krg_ui`. The retired cluster's SQL gains the table. The chart's upgrade note names all three grants once, in 7.4, so that one step covers the release. `TestPostgresLoginsOfTheDeploymentGuide` runs the SQL and checks each login.
- **A collector without its grant** keeps collecting and keeps storing its snapshot, with no history. Verdicts stay 7.1's, and the central page is not held. The snapshot needs a transaction of its own for that: in the same run, the refused statement on `history` aborted the transaction, and Postgres ignored the snapshot's statement after it.
- **A reader without its grant gets an error** that names it, as for `meta`. It is not "no history". A reader that fell back in silence would call `Unused` what the collector saw added. No reader reads the table before 7.6.
- **An old store.** It has no table, and a reader finds no history. Verdicts are 7.1's. The first read of a collector with 7.4 starts the history with every object dated by its own time. One idle threshold later the dates rest on reads alone.
- **An old reader on a new store** ignores the table and gives the verdicts of its own version.
- **`copy`** carries the history with the usage and the window, in the same export transaction (7.5). A source that has no table copies as a cluster with no history. A source whose login may not read the table fails the copy: a history dropped in silence would put 7.1's dates back. `holds` counts a history row, so a target that holds one is refused. The dates are times and mean the same in the target. The first read there is watched when the move took less than the gap and the clocks agree, and ends an unread stretch otherwise. A stored snapshot is still left behind.
- **Retention.** Nothing in the history grows with time. An object or an atom that leaves the cluster leaves the history at the next read, and every atom is in one group. No pruning is needed.
- **Size.** 9,038 bytes on kind, and 815 KB for 15,400 objects. A collector writes the body when the rules, the subjects or an own time changed since the last read, and after an unread stretch. It reads the body only then. A reader reads it with its other inputs.
- **Stored snapshots.** A collector with `--publish-snapshot` folds and stores the snapshot in one transaction. The stored RBAC is then the history's last read.

### Readers and the read order

`UsageAfter` reads the window, then RBAC, then the usage. That order stays, and from 7.6 the history comes last.

| Step | Why it is there |
|---|---|
| 1. The window | Cheap. Nothing is compared while it credits no request |
| 2. RBAC | Before the usage. RBAC read after it could hold a grant first used between the two reads |
| 3. The usage and its window | One transaction, as today |
| 4. The history, with its age | A history read later can only date an atom later, or lack it. An atom the history lacks reads as new |

Read before RBAC, a history could hold the old date of a rule that was removed and added back just before the RBAC was read. Read last, it has had every fold up to that moment.

The reader then folds its own read into the history in memory, once per read of its inputs. Every `Analyze` call on those inputs gets the same result as `Options.Dates`: each view of the page, and the pass over the older usage that the page and `mcp` make for `Earlier`. `Analyze` still has no clock and folds nothing when it is given dates. Given none, it folds the snapshot into an empty history, which is 7.1.

| Reader | Its read | The fold |
|---|---|---|
| `report`, `generate`, `mcp`, `serve`, live RBAC | Now, by the database's time | Watched, when the history's age is between 0 and the gap. `--max-rbac-age` is not that limit: it bounds the age of stored RBAC, and `report` has none for live RBAC. An atom the history lacks was added since the collector's last read, and is new |
| `--rbac stored`, `serve --all-clusters`, the fleet summaries | `checked_at` of the stored snapshot | A snapshot that is not newer than the history is looked up in it: an atom the history lacks is new, and nothing else changes. That is the usual case, since one transaction wrote both, and it also covers a collector that folded between the reader's two reads. A snapshot newer than the history was stored without one. It is folded as a read at its `checked_at`: watched within the gap, the end of an unread stretch past it |
| `--snapshot-file` | No time | Folded into an empty history, whatever the store holds. A file without `managedFields` gives `by: none`, so nothing in it reads `Unused`, as in 7.1 |
| Any reader, no history | Its own | The first read of an empty history. This is 7.1, by the same code |

What a reader's read finds new carries no time, so the result of the fold does not change from one refresh to the next while RBAC and history stay as they are.

`serve` reads the history with its other inputs, once per refresh. With `--all-clusters` it is part of a cluster's inputs and falls under `--clusters-in-memory`. `digest` leaves out the history's `checkedAt` and age, as it leaves out the other read times. The collector moves `checkedAt` every 5 minutes, and with it in the digest every refresh would discard the cached views, the ETags and the fleet summaries.

### Verdicts and reasons

The order of the decision does not change. A date is one more reason the log could have missed a use, so it is checked at step 2, before an exception and before the hold. An exception never hides it. `Redundant` needs a grant with no reason, as today.

A date is new when it is not strictly before the window's start, or carries no time. That happens in one of two ways:

| What is new | Reason is about | Reads `Unobservable` |
|---|---|---|
| The subject in its binding, or the binding or the role as a whole: created, first read, read again after an unread stretch in which it changed, or last changed by its own time, inside the window | The whole grant, as `lifetimeReason` is today | Every permission of the grant that was not used |
| Some atoms of the role, in a later group | Those permissions alone | Only they. The rest of the rule keeps its verdicts |

`Used` stays `Used` at any age. The start is the one `Recent` set, so under a 7 day threshold a rule added eight days ago is old.

The reasons, each with the time and how much of the window is left:

- `list configmaps was first read in Role demo/grows at 2026-12-23T10:05:00Z, so it was held for only 2h of the 7d window`
- `ServiceAccount demo/late was first read in RoleBinding demo/joined at ..., so it held this grant for only 2h of the 7d window`
- `Role demo/grows changed while no collector read this cluster's RBAC, and was read again at ..., so this grant may have existed for only 2h of the 7d window`. For a date `by: unread`.
- `Role demo/grows last changed at ..., maybe in its rules, so this grant may have existed for only 2h of the 7d window`. This is 7.1's, for a date `by: own`.
- `Role demo/undated was first read at ..., and has no time for its rules in managedFields, so this grant may have existed for only 3d of the 7d window`
- `list configmaps is in Role demo/grows since the collector's last read, so it is too new to judge`. For an atom dated `by: reader`.
- `Role demo/grows changed after the collector's last read, which is longer ago than 17m, so this grant is too new to judge`. For an object the reader dated as a whole, by rule 7.
- `RoleBinding demo/excess was created at ...`. This is trunk's, unchanged. It speaks when the object was created inside the window, because the creation time is the API server's and exact.

In the dangerous-permission lists a new permission is never "never exercised". `dangers` gives each catalogue request the date of the tuple it came from, so a wildcard first read inside the window is in `Review` with the date as its reason, and not in `Narrow`. An old wildcard reads as it does with no history.

The observability table gains two rows:

| Match | Why |
|---|---|
| every permission of a grant whose subject was first read in its binding at or after the window's start, or whose binding or role was first read, was read again after an unread stretch in which it changed, or last changed by its own time, at or after it | The subject held the grant for only part of the window. The reason says how long |
| a permission first read in its role at or after the window's start | It was held for only part of the window. The other permissions of the rule keep their verdicts |

### What the operator sees in phase 7

- **`report --idle` and `generate --idle`** (7.2). The threshold the page and `mcp` have. Without it both commands read the whole window, and there a date never grows old: the window's start does not move, so a role relabelled once stays `Unobservable` for good. With `--idle 168h` the start is 7 days of covered log before the window's end. The default stays the whole window. When a date kept a permission from `Unused` and no threshold was given, one confidence line names the flag.
- **`report`.** The reason, in the rule's details. JSON carries `heldSince {at, by}` on each such permission. A script can tell from it when the permission can first be judged: once the window's start is after `at`. With `--idle` and no gap in the log since, that is `at` plus the threshold. A gap moves it later, and without `--idle` it does not come.
- **The dating line.** Present only while `unbroken` is after the window's start. When that is the cluster's first read: `The 41 permissions that read Unused rest on the managedFields time of their roles and bindings for the part of the window before 21 Dec 09:14 UTC, when a collector first read this cluster's RBAC. A later write can set that time back, so such a permission may be newer than it reads.` After a hole: `The 41 permissions that read Unused rest on the managedFields time of their roles and bindings for a stretch that ended at 21 Dec 09:14 UTC, in which no collector read this cluster's RBAC. A permission removed and added back in it may be newer than it reads.` With no history the line is 7.1's.
- **The standing line** of 7.1 on what the dating misses is rewritten for the history: a permission gone and back within the gap, 17.5 minutes by default, keeps its date, and a ServiceAccount or a namespace created after a binding that names it is not dated at all.
- **The page.** A permission that is `Unobservable` for its date says so on its chip and in the panel, with the day it can first be judged: "First read 2h ago. It can read unused from 30 Dec at the earliest." A quiet strip, like the short-window one, carries the dating line while it applies. It is not in `dataLoss`, because no activity is missing.
- **The central page and the fleet overview** date from the same history, read with each cluster's inputs. A card's counts follow its default view, so they need no change.
- **MCP.** The tools return the same findings and confidence lines. The server's instructions gain one sentence: a permission that is `Unobservable` for its date can be asked about again once the window's start is after `heldSince`.
- **`generate`.** A date about the whole grant names no part, so phase 5's rule holds: the binding is not replaced, and the identity stays in it under `keep`. A permission that is new in an old role is carried into the new role as it is, names and wildcards included, with verdict `Unobservable` and its reason as the comment. That is narrower than keeping the whole binding. Generating again after a full window narrows it or drops it.
- **The collector.** `kuberbacguard_rbac_reads_total{result}` counts reads folded, unchanged, dropped and failed. A collector that cannot list RBAC, or lacks its grant, shows there before the history has a hole. A collector with a refresh above an hour logs at start that none of its reads is watched.
- **Postgres with a login for each component.** The release that brings 7.4 to 7.6 needs the guide's new grants. Before them the collector runs without the history and names the grant in its log, and `report`, `generate` and the page stop with an error that names theirs.

What stays as it is for one cluster on SQLite: no permission and no chart value is new, and the one new flag is `--idle`. The database grows by about 9 KB on kind. The first window after the upgrade reads as 7.1 reads it.

### What remains after phase 7

A permission can still read `Unused` too early in these cases. Each is stated to the operator where the list says.

| Case | How long it lasts | Where it is said |
|---|---|---|
| A permission removed and added back between two reads that are at most the gap apart. It keeps its old date | It was gone for 17.5 minutes at most by default, and an hour at most with a long refresh | The standing confidence line |
| A change before the cluster's first read, whose time a later write set back. This is 7.1's limit, and it is all there is with `--snapshot-file`, `--no-snapshot` and a store that no collector with 7.4 wrote | Until the window's start is after the first read: one idle threshold | The dating line, while it lasts |
| A permission removed and added back inside a stretch that no collector read, when a later write returned the object's time to the second the history had stored | Until the window's start is after the stretch's end. With a refresh above an hour every read ends such a stretch | The dating line, while it lasts |
| A ServiceAccount created after a binding that names it, when no collector with [7.8](#78-a-serviceaccount-is-dated-by-its-creation-in-the-log) read its creation in the log. A namespace created after a binding that names its group. A user or another group has no object at all | Until the window's start is after the creation | The standing confidence line |
| A database clock that is behind the API server's | It hides at most the audit lag | [Clocks](#clocks) |

### PRs of phase 7

Landing order: 7.1 to 7.8, by number. 7.1 closes most of the hole with no store, and is merged. 7.2 lets `report` and `generate` judge by a threshold, so that 7.1's doubt ends. 7.3 and 7.4 build the history and change no verdict. 7.5 makes `copy` carry it. 7.6 makes the verdicts read it. 7.7 follows. 7.8 was added on 29 Dec 2026, after the test of option H.

```mermaid
flowchart LR
  trunk --> q1[7.1] --> q2[7.2] -.-> q3[7.3] --> q4[7.4] --> q5[7.5] -.-> q6[7.6] --> q7[7.7]
  q1 --> q3
  q4 --> q6
```

A solid arrow means the later PR needs the earlier change. A dotted arrow means the later one branches from the earlier for another reason. 7.3 shares `analyze.go` with 7.2. 7.6 shares `report.go` and `generate.go` with 7.2, and lands after 7.5 so that no release has verdicts that read a history which `copy` drops. So the seven are built one after another, and 7.8 after them.

| PR | Change | Needs | After, for files or the release | Files it may touch |
|---|---|---|---|---|
| 7.1 | The object's own time, where nothing better is known. Merged | none | none | `internal/analyze/`, `internal/report/`, `internal/kube/snapshot.go`, `cmd/kuberbacguard/`, `hack/e2e-rule-added.sh`, `README.md`, `docs/` |
| 7.2 | `--idle` on `report` and `generate` | 7.1 | none | `cmd/kuberbacguard/{report,generate,mcp}.go`, `internal/analyze/analyze.go`, `internal/report/`, `hack/e2e-rule-added.sh`, `README.md`, `docs/reference/cli.md`, `docs/guides/` |
| 7.3 | The fold, pure | 7.1 | 7.2 | `internal/rbac/{history.go,history_test.go}`, `internal/analyze/{analyze,lifetime}.go` |
| 7.4 | The history in both stores | 7.3 | none | `internal/store/{history.go,schema.go,store.go,snapshots.go,sqlite.go,postgres.go,postgres_test.go,storetest/}`, `internal/collect/collect.go`, `internal/metrics/`, `cmd/kuberbacguard/collect.go`, `charts/` (the upgrade note), `hack/chart-check.sh`, `hack/e2e-history.sh`, `docs/deploy.md`, `docs/internals/{store,security}.md` |
| 7.5 | `copy` carries the history | 7.4 | none | `internal/store/copy.go` and its tests in the suite, `hack/e2e-copy.sh`, `docs/deploy.md` |
| 7.6 | Verdicts read the history | 7.4 | 7.2, 7.5 | `internal/store/{store.go,postgres_test.go}`, `internal/analyze/`, `internal/rbac/types.go`, `internal/report/`, `internal/ui/{ui,clusters,summary}.go`, `internal/mcpserver/`, `cmd/kuberbacguard/{report,generate,mcp,serve}.go`, `hack/e2e-rule-added.sh`, `README.md`, `docs/internals/{verdicts,window}.md`, `docs/plan.md` (the observability table) |
| 7.7 | The page says what is new, and what the dates rest on | 7.6 | none | `internal/ui/`, `hack/e2e-ui.sh` |
| 7.8 | A ServiceAccount is dated by its creation in the log | 7.6 | 7.5, 7.7 | `internal/audit/births.go`, `internal/rbac/history.go`, `internal/store/`, `internal/collect/collect.go`, `internal/analyze/lifetime.go`, `internal/report/`, `internal/ui/web/model.js`, `charts/` (the upgrade note), `hack/e2e-births.sh`, `docs/` |

The rules for every box are phase 6's: the baseline first, what trunk does in every live box, one cluster at a time, and the owner ticks the boxes after the merge.

#### 7.1 The object's own time, where nothing better is known

- [x] Depends on: nothing. Merged as PR 70, commit `d3c9e7f`.
- [x] Files: `internal/analyze/lifetime.go` (new) and `analyze.go`, `generate.go`, `internal/report/` (the confidence line), `internal/kube/snapshot.go` and `cmd/kuberbacguard/` (the command the tool names), `internal/rbac/rbactest/` (new: test RBAC with `managedFields`), `hack/e2e-rule-added.sh` (new), `internal/ui/web/` (the note on the removal list), `README.md`, `docs/`.
- [x] The change: `lifetimeReason` reads each object's own time, the later of its creation and its latest `managedFields` time, for the role and for the binding. A grant whose role or binding changed inside the window reads `Unobservable`. So does one whose object has no `managedFields`, or no time on an entry that owns its rules or its subjects, and the reason says what is missing. The report says what this dating can miss. The message for `--snapshot-file` names `--show-managed-fields`, and nothing reads `Unused` from a file without them.
- [x] You see: a rule added an hour ago reads `Unobservable`: `Role demo/grows last changed at ..., maybe in its rules, so this grant may have existed for only 1h of the 7d window`.
- [x] Unit: a role whose latest time is after the start, a binding the same, an object with no `managedFields`, one whose owner of `f:rules` has no time, and one whose times are all before the start, which alone reads `Unused`. Creation inside the window keeps trunk's reason. Measured: `go test ./...` passes on SQLite and on Postgres, and the reports of the dated fixture differ from the merge base's by the new confidence line alone.
- [x] Live, on kind with a real audit log: `hack/e2e-rule-added.sh`. Before a collector starts it makes four roles of one rule, each bound to a ServiceAccount of its name: `control`, `grows`, `joined` and `undated`, which is applied client-side and then server-side, so that Kubernetes no longer dates its rules. While the collector follows the log, `grows` gains a rule and the binding `joined` a second ServiceAccount, and nobody uses either. Pass: `control` reads `Unused` and the rest `Unobservable`, each with its reason. The report from stored RBAC equals the live one. A file written with `--show-managed-fields` gives the same verdicts, and from a file without them nothing reads `Unused`. Measured on kind, in PR 70: every check passes. The merge base fails 10 of them with `got Unused, want Unobservable`, and reads 24 grants `Unused` from a file without `managedFields`.
- [ ] Perf: `report` wall time on the database of the live check, median of 10 runs, merge base measured first. Fails above the baseline plus 10%. PR 70 records no such run.
- [x] Waited for the operator's review: it changes verdicts. More reads `Unobservable`, among it every role that a Helm upgrade relabelled inside the window, until 7.6. PR 70 measured it on kind with cert-manager, ingress-nginx and kube-prometheus-stack: `Unused` fell from 92 to 40 of 145 grants once every chart was upgraded inside the window. From `report` that doubt does not end before 7.2.

#### 7.2 `--idle` on `report` and `generate`

- [ ] Depends on: 7.1. Branches from trunk.
- [ ] Files: `cmd/kuberbacguard/{report,generate,mcp}.go` and their tests (the flag moves into the inputs the three commands share), `internal/analyze/analyze.go` (the result says that a date kept something from `Unused`), `internal/report/` (the confidence line), `hack/e2e-rule-added.sh`, `README.md`, `docs/reference/cli.md` by `make docs-cli`, `docs/guides/{review-a-report,generate-roles}.md`.
- [ ] The change: `report --idle <duration>` and `generate --idle <duration>`, as `mcp --idle` today. `analyze.Recent` starts the window that much covered log before its end, and `Options.Idle` keeps a window shorter than the threshold from showing anything `Unused`. The default is 0, the whole window, as today. A negative value is refused. When no threshold was given and a date kept a permission from `Unused`, one confidence line says so: `12 permissions read Unobservable because their role or binding changed inside the 41d window. report reads the whole window, where that never ends: pass --idle 168h to judge the last 7 days alone`.
- [ ] You see: `report --idle 168h` reads a role that Helm relabelled three weeks ago by its usage. Without the flag it reads `Unobservable`, as 7.1 made it.
- [ ] Unit, with the commands' clock replaced: without the flag, and with `--idle 0`, the report has the merge base's bytes where no date keeps anything from `Unused`. `report --include-system --idle 168h` gives the findings of the page's 7 day view on the same inputs, finding for finding, and `generate --idle 168h --subject` gives the plan `GET /api/v1/plan?idle=7d` gives. A grant whose role's own time is 10 days old in a 30 day window reads `Unobservable` without the flag and by its usage with `--idle 168h`. A permission last used 10 days ago reads `Used` without the flag and `Unused` with it. A window shorter than the threshold shows nothing `Unused`. The confidence line appears only without the flag and only when a date kept something from `Unused`. `mcp --idle` reads as on the merge base.
- [ ] Live, on kind: `hack/e2e-rule-added.sh`, extended. A role `relabelled` exists before the collector starts and gets a label while it runs. 40 seconds of log later: `report` reads it `Unobservable`, and `report --idle 30s` reads it `Unused`. `grows`, whose rule is 10 seconds old, reads `Unobservable` either way. `generate --idle 30s --subject ServiceAccount:demo/relabelled` drops its rule, and without the flag keeps the binding. Trunk: `flag provided but not defined: -idle`.
- [ ] Perf: `report --idle 168h` wall time on the database of the live check, median of 10 runs, against `report` on the merge base, measured first. Fails above the baseline plus 10%.
- [ ] Waits for the operator's review: a new flag on two commands, and a new confidence line. No run without the flag changes its verdicts.

#### 7.3 The fold, pure

- [ ] Depends on: 7.1. After 7.2, for `internal/analyze/analyze.go` only.
- [ ] Files: `internal/rbac/history.go` and `history_test.go` (new), `internal/analyze/lifetime.go` (`OwnTime` moves to `internal/rbac`), `internal/analyze/analyze.go`.
- [ ] The change: `Atom`, `OwnTime`, `Read`, `History`, `Date`, `Fold` and `Held`, with the body's encoding in groups of rules. The analysis gets its dates from the fold of its one read into an empty history, in place of 7.1's direct read of `managedFields`. No store yet.
- [ ] You see: nothing new. Every report is 7.1's.
- [ ] Unit, the simulation above as a property test, with one, two and three collectors and with own times that lie. No atom is ever dated before it was last added, except in three ways: gone and back between two watched reads, an own time already wrong at the first read, and gone and back inside an unread stretch. The test counts the three and fails on any other. It fails on option C, and on the draft's rule that dates by an own time after the first read. No fold moves a date earlier, except down to the read's own date.
- [ ] Unit, cases: a table test per rule of [the fold](#the-fold). The review's sequence: a read, a label by server-side apply, a rule by `kubectl apply`, the same file server-side, and a read after the gap. The new rule and the whole role are dated by the second read. An own time that went back, one that vanished, and one that is equal to the stored second while the atoms changed are each dated by the read. A date after the read's own comes down to it. Atoms: the rows of [what gets a date](#what-gets-a-date), each as a case, with `resourceNames: [""]` against none and an empty resource against an empty URL. A read with `new` `by: reader` or `by: none` dates with no time. A body with 4,000 atoms of one date round-trips as one group. Every golden report of 7.1 is unchanged.
- [ ] Live: none of its own. `hack/e2e-rule-added.sh` passes with the reports of the merge base's binary and this PR's equal.
- [ ] Perf: `Fold` of a read that changes nothing, 15,400 objects, by `BenchmarkFold`, which this PR adds. The draft's prototype took 93 ms on the VM. A new function has no trunk baseline, so the bound is absolute: fails above 200 ms there. A read that changes one object of the 15,400 expands that object alone: fails above 1.5 times the unchanged read, in time or in bytes allocated. `report` wall time: fails above the merge base's plus 10%.

#### 7.4 The history in both stores

- [ ] Depends on: 7.3.
- [ ] Files: `internal/store/` (`history.go` new, the schema, `store.go`, `snapshots.go`, both stores, the suite, `postgres_test.go` for the guide's logins), `internal/collect/collect.go`, `internal/metrics/`, `cmd/kuberbacguard/collect.go`, `charts/` (the upgrade note) and `hack/chart-check.sh`, `hack/e2e-history.sh` (new), `docs/deploy.md` (the grants of all three logins, who creates the table, and the retired cluster's SQL), `docs/internals/{store,security}.md`.
- [ ] The change: the `history` table, `Observe` in place of `PutSnapshot`, and `Reader.History`. Every collector that reads RBAC folds at start and at every refresh, with or without `--publish-snapshot`. The rules of [several collectors](#several-collectors-of-one-cluster), [clocks](#clocks) and [the store](#the-store-of-the-history): the fold outside the lock, the write by compare and set under it, the unchanged read, the history dated after the database's time, the snapshot by its own hash, the collector that goes on without the history, and the table that only the owner of `windows` creates. No command reads the history yet, and `UsageAfter` does not change.
- [ ] You see: `kuberbacguard_rbac_reads_total` on `/metrics`. Every report is the merge base's. On Postgres with the guide's logins, until the grant: `the history of cluster "prod" is not kept: permission denied for table history: GRANT SELECT, INSERT, UPDATE ON history TO krg_collector (docs/deploy.md)` in the collector's log, once, while it collects and stores its snapshot as before.
- [ ] Unit, the suite, on both stores: a history round-trips. A read that changes nothing writes no body, and a label alone writes one, because the own time is part of the read. Two writers that fold at once leave what their reads give in the order they began. A read that began before `checked_at` changes nothing. A fold that lost the race is folded again onto the new state, and after three losses the read is dropped and counted. The review's three steps: A folds S1, B folds S2, A reads S1 again and must fold, not skip. A read with another cluster's identity is refused and changes neither table. A history whose `checked_at` is after the database's time is not frozen: the next read is folded as the end of an unread stretch, and no date is later than it. A label alone rewrites the stored snapshot and moves `checked_at` of both. `StoresAgree` compares the histories too. A store written by 0.3.0 opens, a reader finds no history in it, and the collector's start adds the table. `FlushIsOneTransaction` and `ConcurrentFlushesLoseNothing` pass while a second writer folds in a loop.
- [ ] Unit, the guide's logins, by `TestPostgresLoginsOfTheDeploymentGuide`: with the guide's SQL the owner and `krg_collector` both fold and store, and `krg_report` and `krg_ui` read the history and cannot write it. With 0.3.0's grants `krg_collector` stores its snapshot, keeps no history, and its error names the grant. `krg_collector` started first on a database whose tables the owner made creates no `history`, and the owner's next start does. The retired cluster's SQL leaves no row in the 6 tables that name a cluster.
- [ ] Live: `hack/e2e-rule-added.sh` and `hack/e2e-stored.sh` pass, with reports equal to the merge base's. Then `hack/e2e-history.sh`. On kind, a collector with `--snapshot-refresh 5s` for 60s with RBAC unchanged: `result="folded"` is 1 and `result="unchanged"` is 11 or 12. Add a rule: `folded` becomes 2. Label a role: 3. Stop the collector for 30s, longer than its gap of 17.5s, and start it: 4, and `unbroken_at` has moved. Two webhook collectors on the Postgres of `hack/pg.sh`, as in `hack/e2e-pg.sh`: neither is refused, and `dropped` plus `folded` plus `unchanged` equals the reads both made. Then the upgrade, on kind with Postgres as one container: release 0.3.0 of the chart in webhook mode with `publishSnapshot`, with the logins of 0.3.0's guide, and a central release. `helm upgrade` both to this chart. Before the new grants the collector is ready, every batch answers `200`, the central page is not held, and the log names the grant. After the guide's SQL, `folded` counts. Trunk has no such metric and no table.
- [ ] Perf: collector `memory.peak` on the kind e2e cluster, merge base measured first. Fails above 8 MiB more. The same against a fake API that serves the 100 copies, 15,400 objects, in a cgroup with the chart's default limits of 128Mi and 200m, merge base first: fails above 24 MiB more, or when a read that changed is not folded and stored before the next refresh. If the merge base does not fit that cgroup at that size, record it and measure both with the limit raised. Flush p50 into 20,000 rows while another writer folds 15,400 objects in a loop, by the benchmark of 6.3: fails above the baseline plus 20%, which is what running the fold outside the lock is for. Body writes over an hour with RBAC unchanged: 1. Fails at 2. Stored bytes on kind, recorded here: the revised form gives 9,038. Bytes written in an hour on the 100 copies when one object changes before every read, recorded here: the plan expects 12 bodies of 815 KB. Measured on a VM of 4 cores: 9,267 to 9,285 bytes on kind, 155 objects. In 61 minutes at the default refresh, 15,400 objects: RBAC unchanged, 1 body and 12 unchanged reads. One object changed before every read, 13 bodies of 154 KB each, 2.0 MB. A body there is smaller than the 815 KB above, because the fold keeps objects by name, so the copies of one role lie side by side and compress into each other. A cluster of 15,400 different roles is nearer to 815 KB (inferred).
- [ ] Waits for the operator's review: on Postgres with logins that do not own the tables it needs a grant, and until then a collector keeps no history. A new table and a new metric.

#### 7.5 `copy` carries the history

- [ ] Depends on: 7.4.
- [ ] Files: `internal/store/copy.go` and its tests in the suite, `hack/e2e-copy.sh`, `docs/deploy.md`.
- [ ] The change: `Export` holds the history, read in the export's one transaction and written in the import's. `holds` counts a history row. A source whose login may not read `history` fails the copy with the grant in the error. A source with no table copies as a cluster with no history.
- [ ] You see: a cluster moved to Postgres keeps the dates of its rules.
- [ ] Unit: a copy either way gives an equal history. A source with no table copies as a cluster with no history. A source login without `SELECT` on `history` fails, and the target is unchanged. A target that holds only a history row of the cluster is refused. 200 exports while a collector folds and flushes in a loop: every exported history is one that a fold wrote, whole. A failed import leaves no history. A copy to a database whose clock is an hour behind: the next read there is folded as the end of an unread stretch, none is dropped, and no date is after it.
- [ ] Live: `hack/e2e-copy.sh`, extended. After the copy the collector's first read on the target counts as `unchanged`, not `folded`, when the move took less than the gap. The merge base copies no history, and there that read counts as `folded`.
- [ ] Perf: the bound of 6.12 holds with a history of 15,400 objects beside the 20,000 rows: 2 s and 100 MiB.

#### 7.6 Verdicts read the history

- [ ] Depends on: 7.4. After 7.2 for `report.go` and `generate.go`, and after 7.5 for the release.
- [ ] Files: `internal/store/store.go` (`UsageAfter` returns the history) and `postgres_test.go` (the reader logins), `internal/analyze/{analyze,tables,generate,risks,lifetime}.go` and their tests, `internal/rbac/types.go` (`heldSince`), `internal/report/`, `internal/ui/{ui,clusters,summary}.go` (the history among the inputs and out of the digest, no change to the page), `internal/mcpserver/` (one sentence of the instructions), `cmd/kuberbacguard/{report,generate,mcp,serve}.go`, `hack/e2e-rule-added.sh`, `README.md`, `docs/internals/{verdicts,window}.md`, `docs/plan.md` (the observability table).
- [ ] The change: every reader reads the history through `UsageAfter`: `report`, `generate`, `mcp`, and both loaders of `serve`. It folds its own read into it once and passes the result as `Options.Dates`. The reasons, `heldSince`, `dating` and its line, and the standing line rewritten. `dangers`, `narrow` and `generate` take the date of the tuple a request came from. `generate` carries a new permission of an old role into the new role. A reader whose login may not read `history` stops with the grant in the error.
- [ ] You see: three things. A rule added to an old role reads `Unobservable` by itself, and the role's other rules keep their verdicts. A role that Helm relabelled reads as before the label. A rule whose time a later write set back reads `Unobservable`, where 7.1 reads `Unused`.
- [ ] Unit, analysis: the phase 1 safety test gains histories. Over its random clusters, a permission whose atom or subject is dated at or after the window's start, or with no time, never reads `Unused`, and never appears in a removal, a narrowed rule, under `dropped`, or in `Risks.Remove` or `Risks.Narrow`. A permission dated before the start reads as it does with no history given. `Used` and `Excepted` are unchanged by any history, and an excepted permission with a new date reads `Unobservable`. The phase 5 property test gains them too: all five properties hold, and a new permission of an old role is in the new role, as it is.
- [ ] Unit, the dangerous lists: a role that grants `*` on `*`, first read inside the window, has no row in `Risks.Narrow` and one in `Risks.Review` whose reason is the date. The same role dated before the start gives the rows it gives with no history, byte for byte. A role with an old wildcard and a new rule `get secrets`: the wildcard's rows are unchanged, and the new rule is in neither `Remove` nor `Narrow`.
- [ ] Unit, readers, with the database's clock replaced and the reader's own clock set a day wrong: a history whose last read is older than its gap is bridged by rule 6 and 7 in memory and not written, whatever `--max-rbac-age` says. A history dated after the database's time is never read as watched. A stored gap of a day counts as an hour. A stored snapshot and its history from one transaction give the history's dates. A snapshot older than the history is looked up and adds nothing but atoms `by: reader`. A snapshot newer than the history is folded as a read at its `checked_at`. A fold that lands between the RBAC read and the history read never dates an atom earlier. A file is folded into an empty history beside a full one, and gives `by: none` without `managedFields`. No history gives 7.1's report, byte for byte. `dating` is absent when `unbroken` is before the window's start, and `weak` is otherwise the count of `Unused`.
- [ ] Unit, `serve`: with a collector that moves `checked_at` every 5s and RBAC unchanged for an hour, no view is rebuilt, no ETag changes and no summary is computed again. A fold counter finds one fold per read of the inputs, with three presets and `Earlier` asked for. The same for `mcp`.
- [ ] Unit, the guide's logins: `krg_report` and `krg_ui` read the history. Without `SELECT` on it each command stops with an error that names the grant.
- [ ] Live, on kind: `hack/e2e-rule-added.sh`, extended, with `--snapshot-refresh 5s`. (a) `grows` gains a rule: the new rule reads `Unobservable`, "first read", and its old rule `Unused`. 7.1 reads both `Unobservable`. (b) `relabelled` gets a label while the collector runs: `Unused`. 7.1: `Unobservable`. (c) `setback` was made with `kubectl apply --server-side` before the window. With the collector stopped for 40s, longer than its gap, it gets a label server-side, 20s later a rule by `kubectl apply`, and then the same file server-side, so that its time is later than the last read and earlier than the rule. The report is read with `--idle` set so that the window starts between the label and the rule. Pass: the rule reads `Unobservable`, "changed while no collector read". The merge base reads it `Unused`, which is the false `Unused` 7.1 cannot see, and so would the draft's rule 8. (d) `joined` gains a subject: the new subject's grant reads `Unobservable`, the old subject's `Unused`. (e) `narrowed` loses a verb: the verbs left keep their verdicts. (f) After the stop of (c), `control`, which nobody touched, still reads `Unused`, and the report carries the dating line with the stretch's end. (g) `--rbac stored` equals live. (h) `generate --subject ServiceAccount:demo/grows` keeps the new rule in its role with the reason, and drops the old unused one. (i) `wide` gains `*` on `*`: it is in the report's `Review` list and not in `Narrow`.
- [ ] Perf: `report` wall time on the database of the live check, and the first request for a preset by the step of 6.5, merge base measured first. Fails above the baseline plus 10%. `report --rbac stored` on a store that holds the 100 copies, 15,400 objects, with their history, merge base first: fails above the baseline plus 25% in wall time or plus 32 MiB in peak memory. Measured on the VM of 6.15, with the store of three charts on kind, medians of 40 runs in turn: `report` 93 to 102 ms (+9%), and 69 to 77 ms (+11%) from stored RBAC, where decoding the history is a larger part. First view 99 to 104 ms, a preset after it 40 ms on both. With 15,400 objects, medians of 20: 1.85 to 2.15 s (+16%), and a peak of 214 to 231 MiB.
- [ ] Waits for the operator's review: it changes verdicts, reasons and the report's JSON, and on Postgres with the guide's logins a reader needs its grant.

#### 7.7 The page says what is new, and what the dates rest on

- [ ] Depends on: 7.6.
- [ ] Files: `internal/ui/` (the view, the web files and their tests), `hack/e2e-ui.sh`.
- [ ] The change: `View.dating`, the strip, and the day a new permission can first be judged, on its chip and in the panel. No new control. Built without `View.dating`: the view already carries the report with its `dating` from 7.6, and the page reads that.
- [ ] You see: "First read 2h ago. It can read unused from 30 Dec at the earliest." on a new permission, and, while dates rest on `managedFields`, one quiet line that says for which part of the window.
- [ ] Unit: a view with no `dating` has the merge base's bytes. The front-end model, run with node: the day is `heldSince` plus the threshold, a permission `by: reader` or `by: none` shows no day, the strip follows `dating`, and a new permission offers no Except action, as no `Unobservable` one does.
- [ ] Live, in headless Chrome on the store of 7.6's live check: the chip, the panel and the strip, in both themes. Dismissing the strip is remembered per cluster and `unbroken`. `ALL_CLUSTERS=1 hack/e2e-ui.sh` passes, and each cluster's view equals `report --rbac stored --idle` of its preset.
- [ ] Perf: page weight, fails above 2 KB gzipped more than 7.6. First request for a preset: the step of 6.5. Measured: the files under `internal/ui/web` without the icons are 89,609 bytes gzipped in 7.6 and 91,645 in 7.7, 2,036 more. First request on the VM of 6.15, medians of 40 starts in turn: 37 to 43 ms in 7.6 and 39 to 42 ms in 7.7. No server code changed.
- [ ] Waits for the operator's review: new text on the page.

#### 7.8 A ServiceAccount is dated by its creation in the log

A ServiceAccount made after the binding that names it holds the grant only from then on. The binding and the role are old, so without this step its permissions read `Unused` for a time in which it did not exist. The audit log holds the creation, at `Metadata` level and with no new Kubernetes permission. Option H of the [open questions](#open-product-questions-of-phase-7) was tested for it on kind 1.35.0 and 1.31.14, 62 kinds of write under the audit policies of this repository, EKS and GKE. The two other signals of that test stay out: the last write to a role or a binding, and a rule gone and back between two reads.

**Data shape**

```
Birth          {namespace, name, at}     a ServiceAccount, and when the log last showed it created. at is stageTimestamp
History        += births[]               filled by UsageAfter after the reader's fold. Fold neither reads nor keeps it
Date.by        += log                    the audit log's record of the ServiceAccount's creation
table births   (cluster, resource, namespace, name) PK, born_at
               resource is serviceaccounts. It is in the key so that a later step can keep namespaces here with no new
               table, which on Postgres is a new grant
store.Writer   += RecordBirths(cluster, uid, births)
store.Reader   += Births(cluster)
store.Export   += births
```

**What counts as a creation**

| Event | Counts | Why |
|---|---|---|
| `create serviceaccounts`, code 2xx | Yes | `kubectl create`, client-side apply, Helm 3, the namespace's `default` |
| `patch serviceaccounts`, code 201 | Yes | Server-side apply of a missing object: Helm 4, Flux, Argo CD |
| `create` with a 5xx or no code, `patch` with no code | Yes | The object may have been stored. A date too late is doubt, and one too early is a false `Unused` |
| `patch` with any other code, `update` | No | It changed a ServiceAccount that was there. An update cannot create one |
| `create serviceaccounts/token`, or any subresource | No | Every kubelet and controller mints tokens, under the ServiceAccount's name and with code 201. Counted, every running ServiceAccount would look new |
| Any with `dryRun` in `requestURI` | No | Nothing was stored |
| Code 4xx, or the decision `forbid` | No | Refused |
| Stage `RequestReceived` | No | It has no code yet. EKS logs this stage |
| `delete` | No | At `Metadata` level a dry run of a delete looks like a delete. A ServiceAccount made again has a `create` of its own |
| No name, as `generateName` leaves at `Metadata` level, or a name the API does not accept | No | A binding made earlier cannot name it. The check also keeps a forged webhook event from holding a key the database refuses |

**Rules**

1. The date of a grant to a ServiceAccount is the latest of the dates it had and the birth. A birth only makes a date later, so it can turn `Unused` into `Unobservable` and nothing else. `Used` is not touched.
2. No birth says nothing. It never vouches that a ServiceAccount is old.
3. The latest birth of a name counts. The merge is a maximum, so any number of collectors, in any order, and the same event twice give the same row.
4. The reader applies it, in `dating.subject`. The fold cannot: at its start a collector reads the RBAC before the backlog, so the births of an unread stretch are not known then.
5. It applies whatever the RBAC was read from: live, stored, a file, and with no history at all. The log dates the ServiceAccount, not the read.
6. A binding that names the ServiceAccount by its username, as `kind: User`, is dated too.
7. The collector stores births just before the flush of their events, in a transaction of their own under the cluster's lock. A crash between the two reads the events again, which changes nothing. So no counted event ever stands without its birth.

**Limits.** Each leaves the verdict as it was before this step.

- A creation the collector did not read: in a gap of the log, before the log began, or read by a collector without this step. The log a store already holds is not read again.
- A creation that is not flushed yet. The verdict is right from the next flush.
- A server-side apply that stored the ServiceAccount and answered 5xx.
- The groups `system:serviceaccounts:<namespace>`, when the namespace is younger than the binding. Users and other groups have no object.

**Grants on Postgres.** As for `history`: only the login that owns `windows` creates the table, `krg_collector` needs `SELECT, INSERT, UPDATE`, and `krg_report` and `krg_ui` need `SELECT`. It ships in the release of 7.4 to 7.6, so the operator runs the grants once. A collector without the table or the grant goes on counting. It keeps the births in memory, 20,000 at most, tries again once a minute, and logs once what is missing. A reader without its grant stops with an error that names it, since falling back in silence would call `Unused` what the collector saw created. A reader of a database with no such table has no births.

**Growth.** One row for each ServiceAccount name ever seen created, also after it is gone. The rows of its usage stay as well. A cluster that makes a namespace for each CI run gains a row for each `default`.

- [x] Depends on: 7.6.
- [x] Files: `internal/audit/births.go` (new), `internal/rbac/history.go`, `internal/store/` (`births.go` new, the schema, `copy.go`, `store.go`, `postgres.go`, the suite), `internal/collect/collect.go`, `internal/analyze/lifetime.go`, `internal/report/report.go`, `internal/ui/web/model.js`, `charts/` (the upgrade note), `hack/e2e-births.sh` (new), `docs/`.
- [x] You see: `ServiceAccount demo/late was created at 2026-12-29T10:05:00Z, so it existed for only 2h of the 7d window`.
- [x] Unit: every row of the table above. A birth before the window, at its start and inside it. The dates of 7.6 and a birth, in either order. The property test of 7.6 gains births: what a ServiceAccount born inside the window holds never reads `Unused` and is in no removal, narrowed rule, `dropped`, `Risks.Remove` or `Risks.Narrow`. With births before the window every report is what it is without them.
- [x] Unit, the suite, on both stores: births round-trip, the latest wins from two writers at once, another cluster's identity is refused, an old database has none. A copy carries them either way, and is refused by a target that holds one. The guide's logins, with and without the grant.
- [x] Unit, the collector: a birth is stored before its event is counted. A store that refuses births does not stop the counting, and gets them once it accepts them.
- [x] Live, on kind: `hack/e2e-births.sh`. Bindings are made first, and their ServiceAccounts inside the window, by `kubectl create`, by a server-side apply and with a namespace. The merge base reads their grants `Unused`. An old ServiceAccount whose token is requested all the time still reads `Unused`, and so does one labelled inside the window and one created again as a dry run. Passed. The merge base fails 16 of the script's checks: all the grants of the new ServiceAccounts read `Unused`, 6 of them are in the removals, and `generate` drops 3 permissions. The three controls read `Unused` in both. `hack/e2e-history.sh` passes with the grants on both tables.
- [x] Perf: flush p50 on both stores and `report` wall time, merge base first. Fails above the baseline plus 10%. A read of 15,400 births, recorded here. Measured on the VM of 6.15, both builds in turn. Flush p50 into 20,000 rows: Postgres 26.4 to 26.2 ms with 400 keys and 222.0 to 224.1 ms with 5,000, SQLite 54.8 to 55.3 ms and 656.8 to 657.2 ms. A flush that has births takes a second transaction: one birth 2.4 ms on SQLite and 3.1 ms on Postgres, 1,000 births 65 ms and 31 ms. A read of 15,400 births: 24 ms and 48 ms. `report` on 15,400 objects and 20,000 rows: 6.72 to 6.80 s with no births, 6.74 to 6.83 s with 15,400 of them. Collecting a log of 200,000 events, one in ten a token request: 3.94 to 3.85 s with no births in it, and 3.87 to 4.10 s (+6%) and 43 to 46 MiB with 4,000.
- [ ] Waits for the operator's review: it changes verdicts, and on Postgres with the guide's logins it needs a grant.

### Review gates of phase 7

7.2, 7.4, 7.6, 7.7 and 7.8 change what the operator sees and wait for review before merge. 7.1 waited too, and is merged.

- 7.2 adds a flag to two commands and one confidence line.
- 7.4 adds a table, a write of a few kilobytes when RBAC changes, and a metric, and changes no report. On Postgres with logins that do not own the tables it needs a grant. The draft said it needed none, and that was wrong: the guide's `krg_collector` owns no table, so it is refused on a table the owner created, and it would own, alone, a table it created first.
- 7.6 changes verdicts, reasons and the report's JSON, and a reader on Postgres needs its grant.
- 7.7 adds text to the page.
- 7.8 changes verdicts and adds a table, and on Postgres its grants.

7.3 changes no report. 7.5 changes what `copy` moves, and its login's grant comes with 7.4's.

Releases. 7.1 and 7.2 may ship as soon as 7.2 is merged. 7.4, 7.5 and 7.6 ship in one release, with one upgrade note that holds every grant. No release holds 7.6 without 7.5: a cluster moved with `copy` would silently fall back to 7.1's dates. No release holds 7.4 alone either, so that Postgres needs its grants once. 7.7 may follow in a later release.

### Open product questions of phase 7

No run settles these. Each has a recommendation, and the plan above assumes it.

| Question | Recommendation |
|---|---|
| A new verdict for a permission that is too new, or `Unobservable` with a reason | `Unobservable`. The enum stays closed, a binding created inside the window reads so today, and `heldSince` carries what a new verdict would |
| Should every collector that reads RBAC keep the history, with no flag | Yes. A flag that is off leaves the false `Unused`. The cost is 9 KB on kind and no request |
| `--idle` on `report` and `generate` | Yes, now, as 7.2. The draft left it for later. With 7.1 merged, `report` is where its doubt never ends |
| Should `report` and `generate` judge by a threshold when none is given, as the page does | No, not in this phase. A default threshold turns a permission last used 10 days ago from `Used` into `Unused` in every existing run. The confidence line names the flag instead |
| The gap: 3.5 refreshes, and an hour at most, for the collector and, through the stored `gap`, for a reader | Yes. Two failed lists in a row should not date a cluster again, and a permission gone for more than an hour should not keep its date |
| A rule gone and back between two reads keeps its date | Accept and state it. The rule was missing for under 18 minutes. To doubt every object written between two reads would undo 7.6 for Helm |
| Across a hole, the own time vouches for what the history already held | Yes. Without it every hole of 18 minutes doubts the whole cluster for one threshold. With it a permission removed and added back in the hole can read too old, when a write returned the time to the stored second. The dating line says so while it lasts |
| After a hole, an object that changed in it is doubted from the hole's end, not from its change | Accept. It is the price of not dating by a time that can be set back. A label written in a hole counts |
| A wildcard narrowed to what was used, and a rule narrowed to `resourceNames`, read as new | Accept. What the narrowing keeps was used, so it reads `Used`. To let a new atom take the date of an older one that covers it would put the authorizer's matching into the one function that dates |
| `generate` and a new permission in an old role: carry it, or keep the old binding | Carry it. It grants less than the binding, and the next run settles it |
| A file beside a stored history | The file is dated by itself, as in 7.1. It has no read time, so nothing ties it to the history's last read |
| The first window after the upgrade rests on `managedFields` | Accept, and show the line. After one idle threshold it is gone |
| A date for the subject itself: a ServiceAccount created after its binding | Not by a `list`, which needs a permission for the chart's role. The audit log has the creation, and [7.8](#78-a-serviceaccount-is-dated-by-its-creation-in-the-log) dates by it |
| On Postgres with a login for each component, the upgrade needs an administrator to run three grants | Accept. It is what logins that own no table cost at every new table. The collector goes on without the history meanwhile, and a reader stops with the grant named |
| The strip on the page | Yes, quiet and dismissible. Decide its words in 7.7's review |
| Test option H next | Yes, after 7.6. It is what could close the hole case where the log is whole |

### Unproven in phase 7

- The fold is a simulation against a model of a cluster written for this plan. It was not run against a cluster or a store. The stored form, the compare and set, the reader's fold and the fallback of a collector without its grant are designed, not prototyped.
- The simulation's own times lie in one way, by a write that takes a rule's time away within ten minutes, and its labels are frequent. How early a date can be, and how long an absence the own time can hide, follow from that model. The kind run shows the mechanism, not its rate.
- The simulation has no clock skew. The rules for a history dated after the database's time, for the window's end as a floor and for the second of an own time are reasoned.
- The sizes are kind's RBAC and copies of it. No cluster with thousands of CRDs was measured. The fold's and gzip's times are the draft's prototype's, whose body was a tenth smaller.
- A cluster whose RBAC changes before every read writes its body at every read. Whether that is too much, and whether a body per namespace is then worth a second table, waits for 7.4's measurement and a cluster that shows it.
- How often the sequences that set a time back happen on real clusters.
- Kubernetes before 1.31, an etcd restore, and k3s on an SQL store were not in the premise run. Flux and Argo CD were their libraries' calls, not the controllers.
- The aggregation controller's write was seen to move the parent's time. A read that falls between a child's change and the controller's copy was not tried. The parent is dated when the copy is read, which is later.
- The collector's memory while it decodes a body of megabytes under the chart's limits. 7.4 measures it.
- 7.1's perf box was not measured.
- A live scenario that needs a cluster was run for none of the boxes of 7.2 to 7.7. The `setback` sequence of 7.6 was run by hand for the review, without a collector.

### Out of scope for phase 7

- A watch on RBAC. It would see a rule gone and back between two reads.
- The rest of option H, the audit log's own record of RBAC writes. It was tested on 24 Dec 2026, and [7.8](#78-a-serviceaccount-is-dated-by-its-creation-in-the-log) takes the creation of ServiceAccounts from it. The time of the last write to a role or a binding would close the case of an own time that a later write set back. Its price is that a server-side apply with nothing changed is logged at `Metadata` level like a change, and Argo CD, Helm 4 and `kubectl apply --server-side` send those.
- Counting writes between two reads to rule out a rule gone and back. It needs option H.
- A history of what a role held in the past. Only dates are kept.
- A date for a namespace, for the groups `system:serviceaccounts:<namespace>` of a binding that is older. The log has the creation of namespaces too, and the table of 7.8 has room for it.
- A date for a group's members. Membership is the identity provider's.
- A new atom that takes the date of an older atom covering it, such as `get pods` after `get *`.
- A default threshold for `report` and `generate`.
- A body per namespace, and counters of how often a cluster's own times fail to move.
- A command that shows or resets the history.

### Review record (7)

Three reviews of the first draft, on 23 Dec 2026 (Claude Fable 5.2, Claude Opus 5.5, Gemini 4 Neon), each "approve with changes". The letters are those of the list the three were merged into, and each row names who raised it. Every finding was checked before it was accepted or rejected: against the code, on a kind cluster (v1.35.0) made for it and deleted, or by the simulation of [measured for phase 7](#measured-for-phase-7). The row says which.

The PR ids changed with this revision. The draft's 7.2 is now 7.3, 7.3 is 7.4, 7.4 is 7.6 and 7.6 is 7.7. 7.5 keeps its id and now lands before the verdicts. 7.2 is new.

Kept from the draft, as all three confirmed: the fold in the order the reads began, with stale reads dropped, errs late. The history is read last. UIDs tell a recreated object and a changed `roleRef`. An aggregated role is dated as read. An old store and an old reader fall back to 7.1. Atoms per rule, not a hash per object.

| Finding | Disposition |
|---|---|
| A (all three): the draft's rules 6 and 8 date what the history lacks, and a whole object, by an own time that a later write set back. With a list that fails for days, a rule added on day 4 is dated day 1 and reads `Unused` | Fixed. Reproduced on kind: the role's time ends at 19:11:11, after the read at 19:11:08 and before the rule at 19:11:14. In the simulation the draft's rules date 2,576 such permissions too early, and the revised rules none. After the first read nothing is dated by an own time: it only vouches, by rule 6. The draft's rules 8 and 9 are one rule now, 7, and it dates by the read |
| A (Gemini): a date must never move earlier. Compare the own time with the one stored at the last read, not with `checkedAt`. The own time is in whole seconds | Fixed. The new rule 8, with a property test: the draft's rules moved a date earlier 3 times in the simulation, the revised ones never. The history stores each object's own time, and rule 6 asks for the same second. An own date counts as the end of its second |
| B (all three): 7.3 breaks a Postgres deployment that follows the guide. `krg_collector` owns no table, so `history` refuses it, or it creates the table and locks out the owner. 7.3 read the history in `UsageAfter` before 7.4's note. The gate said "needs no grant" | Fixed. Read in `docs/deploy.md` and `migrate`, and run on Postgres 18: a table that `krg_collector` created refuses the owner, and one the owner created refuses `krg_collector`. Only the owner of `windows` creates the table. 7.4 carries every grant, the login test, the upgrade note and a live check of the upgrade, and waits for review. `UsageAfter` and every reader move to 7.6. The gate is corrected |
| B: a history write that fails must not stop the stored snapshot | Fixed. Run on Postgres 18: the refused statement aborts the transaction, and the snapshot's statement after it is ignored. The collector stores its snapshot in a transaction of its own, logs the grant and counts the read as failed |
| C1 (all three): a stored `checked_at` after the database's time freezes the history | Fixed, as `putSnapshot`'s `misdated` does it: the next read ends an unread stretch, and rule 8 brings later dates down. It covers `copy` from a faster clock |
| C2: the reader folds by its own clock, and a negative difference counts as watched | Fixed. `Reader.History` returns the age by the database's time. A negative age is never watched. What a reader dates carries no time |
| C3: with `--rbac stored`, a collector may fold between the snapshot read and the history read | Fixed without a transaction over both. A snapshot that is not newer than the history is looked up in it, which can only date later. One that is newer is folded as a read at its `checked_at` |
| D (Opus, Fable): the gap has no upper bound, since `--snapshot-refresh` has none | Fixed. Read in `cmd/kuberbacguard/collect.go`. The gap is an hour at most, for collector and reader, and a collector above it logs that no read is watched |
| D (Opus): three intervals are a coin flip after two failed lists | Fixed. 3.5 intervals. Reasoned from the ticker, not run |
| E (Opus): `report` and `generate` read the whole window, so doubt never ends, and 7.1 already shows it | Fixed, as 7.2, first. The flag exists on `mcp`, and the loader has the field. "`at` plus the idle threshold" is corrected: the start must pass `at`, which a gap delays and the whole window never does |
| F (Opus, Fable): a ServiceAccount created after its binding reads `Unused` | Stated as a limit, in [what remains](#what-remains-after-phase-7), the standing confidence line and out of scope. Checked on kind. Not fixed: it needs a new permission |
| G (Opus, Gemini): `resourceNames: [""]` equals no names, and an empty resource equals an empty URL | Fixed. Checked on kind: the API accepts all three, and `[""]` allows `list` and refuses `get` by name. Atoms have a kind, and a resource atom says whether it is named |
| H (Opus): "a rule narrowed as the tool suggests keeps the dates" is false for wildcards | Corrected in [what gets a date](#what-gets-a-date). Read in `narrow`: it replaces the wildcard by the shapes seen. Rejected: a new atom taking the date of an older one that covers it. The kept shapes were used and read `Used`, so the doubt is small, and the matching does not belong in `Fold` |
| I (Gemini): `dangers` asks `blind` about requests the catalogue made up, not about the rule's tuple, so a lookup in the history misses an old wildcard or matches wrongly | Fixed. Read in `risks.go`: `blindPart` builds a tuple from each `risk.Request`. The date is looked up once per tuple and inherited. `risks.go` is in 7.6, with tests of old and new wildcards in `Narrow` and `Review` |
| J (Opus, Gemini): the unchanged path must check identity, `sha256` and `checked_at` | Fixed. Every write is one transaction under the cluster's lock, after the identity check, and writes only if both are unchanged |
| J (Fable): the hash covers no dates, so after S1, S2, S1 a collector that compares with its own last hash skips a fold | Fixed. The comparison is with the stored hash, and the three steps are a test |
| J (Gemini): the history's hash ignores labels and workloads, so the unchanged path must not skip the snapshot | Fixed. Each table goes by its own hash, in one transaction |
| J (Gemini): bound the retries, and compare strictly with the window's start | Fixed. Three tries, then the read is dropped and counted. A date equal to the start is new |
| J (Gemini): a flush may move the window's end past the fold's date while the fold runs outside the lock. Fold again under the lock | Changed, not as proposed. The date is the later of the database's time and the window's end as the fold's first statement read them. A flush can pass it by the time the fold takes. Folding again under the lock would hold every flush for that long |
| K (Gemini): `digest` hashes the inputs, and the history's `checkedAt` moves every 5 minutes | Fixed. Read in `ui.go`. `digest` leaves it out, what a reader dates carries no time, and the fold runs once per read of the inputs. The `Earlier` passes get the same dates and fold nothing |
| L (Gemini, Fable): `later[]` holds expanded atoms. The plan says in one place that the body is read only when RBAC changed, and in another that every reader reads it | Fixed. Dates are stored in groups of rules: 4,000 new permissions of one role are 6,689 bytes, not 417,501. The collector reads the body only to fold, and a reader reads it with its inputs |
| L (Fable): a cluster that changes before every read rewrites its body every 5 minutes. Add a reader benchmark at 15,400 objects, and measure under the chart's 128Mi and 200m | Stated and measured, not redesigned. 7.4 records the bytes and runs the collector in the chart's limits, and 7.6 has the reader's bound. A body per namespace would cut the writes, and waits for a cluster that needs it |
| M (all three): cut `changes` and `unmoved` | Cut. No verdict used them |
| N (Opus): 7.4 must not ship without 7.5 | Fixed. `copy` lands before the verdicts, and [review gates](#review-gates-of-phase-7) names the release |
| N (Gemini): `holds` omits the history, and an export must fail on a table it may not read | Fixed. Read in `copy.go`. Both are in 7.5 |
| O (Opus): the goal and the README promise "never" | Fixed. The goal says where it holds, and [what remains](#what-remains-after-phase-7) lists the rest |
| O (Fable): the draft's rule 6 omits "or has under another UID". "Watched" names a read and a field. A file has no time for its rules 6 and 9. The store drops a stale read, and `Fold` must not | Fixed. Rule 2 has the UID. The field is `unbroken`, and the per-object one is gone: after a hole every permission that still reads `Unused` was vouched for, so one date per cluster says it. A file is folded into an empty history. `Fold` drops nothing |
| O (Gemini): the line's wording is wrong for a hole in the middle of the window | Fixed. Two wordings, one for the first read and one for a hole |

## Phase 8: a gate for RBAC changes

Until now the tool looks back: what is granted and was not used. A pull request that edits a role asks the opposite question, before the merge: would this refuse a request the cluster makes? The store has the requests, and the matcher is there.

### 8.1 `check`

`kuberbacguard check --after <file or directory>` reads the RBAC manifests of a change, builds the RBAC the cluster would have, and replays the recorded usage against it.

**Data shape**

```
after          before with the change applied: Snapshot.With(set, deleted). A set object replaces the one of its kind,
               namespace and name. When a ClusterRole changes, the rules of every aggregated ClusterRole are built again,
               as the aggregation controller does: a manifest of one carries none
Refusal        {subject, verb, resource or URL, namespaces, names, count, lastSeen, through[], unsure}
NewGrant       {subject, binding, role, rule, level, ids[], permissions[]}
Loss           {subject, binding, role, rule, permissions[], reason}
analyze.Check(before, after, usage, window, options) = refusals, new grants, losses. Pure
```

**What fails it**

| Finding | Exit code 1 |
|---|---|
| A recorded request that today's RBAC allows, and no grant allows after the change | Always |
| A new permission in the [catalogue](#catalogue) of dangerous ones | From the level of `--fail-on` |
| A permission taken away that reads `Unobservable` or `Excepted` today: the log cannot say that nobody needs it | With `--strict` |
| A binding whose role neither the cluster nor the change has, or whose `roleRef` changes, which the API server refuses | With `--strict` |

Exit code 0 says that none of these was found, and 2 that there is no answer: a wrong flag, an unreadable manifest, or a window that cannot vouch. The last is every case in which `report` proposes nothing or refuses to report: no request was credited, the log ends more than `--max-audit-lag` ago, more than half of it was not read, or it covers less than `--idle`. `check` adds two: most requests carry no authorizer decision, and today's RBAC allows none of the recorded requests, so it is of another cluster. A gate that cannot see must not pass.

The output never says that a change is safe. It says that no recorded request would be refused, from when to when requests were recorded, and what of that time the log does not cover.

**One matcher, and what a usage row does not tell**

A row stands for many requests, and two things of them may be unknown: the groups the requester had on each (the row keeps the union and the intersection), and the name of the object, which is recorded only where a rule of the RBAC of that time had `resourceNames`. `rbac.Grant.Allows` decides with both filled in, and `Check` asks it twice.

- Today's grant `g` may have allowed the row: with every group the requester was seen in, and any name where none was recorded.
- A grant `h` of the changed RBAC keeps what `g` allowed: it matches as well, its subject is that of `g`, or no group, or a group of every request, and it asks for no name that `g` did not ask for.

A row is refused when some `g` may have allowed it and no `h` keeps that. So RBAC that does not change refuses nothing, whatever the rows leave out: each grant keeps its own. When a grant of the changed RBAC matches but may not cover every request, the refusal is `unsure` and says why. It fails the check too.

- A row that no grant of today allows is counted and left out: RBAC changed since, or another authorizer allowed it, such as the Node authorizer or the cloud provider's IAM.
- A row whose every request came from `system:masters` is left out: the API server asks no RBAC for that group.
- Control-plane identities are replayed like any other. `report` hides them, as there is nothing to clean up, but a change can break them.

**Decided**

- `--deleted` takes manifests, like `--after`, and what of them `--after` also has is not deleted. So both the files a pull request removes and the whole rendered base are right. Rejected: a list of names, which needs a syntax of its own, and an annotation, which means an edit of a file that goes away.
- Two different objects of one name are an error. That is a Kustomize base beside its overlay, and the order of files must not decide: render it and pass it with `-`.
- A Role or RoleBinding without a namespace is an error unless `--namespace` names it.
- `--after` without any RBAC object is an error, also beside `--deleted`: the path is wrong, or the render failed, and then everything would read as deleted. A change that does delete them all passes `--deleted` alone.
- With `--snapshot-file` nothing says when RBAC was read, and `report` checks no lag. `check` measures it against its own clock: a nightly copy of the database needs `--max-audit-lag 26h`, which is a decision someone should write down.
- `report --fail-on <level>` uses the same exit codes for the permissions under "Remove first". Without the flag its exit codes stay.

**Checks**

- [x] Property (`TestCheckFindsWhatTheChangeRefuses`), on generated clusters whose requests went through the collector and a store: RBAC that does not change, and every plan of `generate`, refuse nothing and add nothing dangerous. Any other change: each request that the API server's rule matching would refuse is in a refusal, and each refusal that is not `unsure` holds one. Taking away every rule that allows one recorded request always refuses it. 400 clusters a run. Two runs of 4,000 on other seeds: 27,500 refusals, of which 3,729 `unsure`, and no failure. Without the rule on names, on groups, or on a grant's own group it fails.
- [x] Unit: names that were not recorded, a group that the requester had only at times, an aggregated ClusterRole whose child changes, a wildcard replaced by what was seen, each reason for exit code 2, and golden files of the three formats.
- [x] Live, on kind: `hack/e2e-check.sh`. For six changes `check` names the requests that `kubectl auth can-i` refuses once the change is applied, and no other: nothing changed, a wildcard narrowed to what was used, two verbs taken away, another object name, a rule taken out of a child of an aggregated ClusterRole, and a binding deleted. RBAC from a file and a copy of the database give the same.

**Not covered.** The replay knows the requests of the window and no others. A code path that no one took breaks without a finding, unless the log says that it cannot tell. Of a CronJob that did not run in it [8.2](#82-workload-aware-verdicts) knows. Admission policies and other authorizers are not asked.

### 8.2 Workload-aware verdicts

A permission reads `Unused` when no request of the window needed it. That says little of a workload that did not run in the window: a monthly CronJob, a suspended one, a Deployment at zero replicas. Its next run needs what this one never showed. Until now the report only warned of it in general. The API server knows which workloads those are, so the verdict can.

**Data shape**

```
Workload   {namespace, kind, name, serviceAccount, pods[]}, as before, and new
           started      when the newest of its unfinished pods started
           replicas     how many pods it asks for: Deployment, StatefulSet, DaemonSet. Absent when that is not known
           suspended    CronJob, and a Job without an owner
           schedule, created, lastRun   CronJob
Workloads  {read, items[], unlisted[]}. unlisted are the kinds the login may not list
Options.Workloads   what Analyze, Generate and Check judge by. The zero value is: not read
```

A workload is now also listed when it has no pod. Its ServiceAccount is then that of its pod template, `default` when the template names none.

**Rules.** Each one adds doubt or a note. None takes a reason away, so a workload that is not in the list changes nothing.

| The ServiceAccount has | Effect on what no request used |
|---|---|
| A CronJob whose longest pause between two runs is longer than the window. With `--idle` the window is that long | `Unobservable`: "its CronJob ns/name runs less often than the window" |
| A CronJob that is suspended, or a suspended Job without an owner | `Unobservable`: "its CronJob ns/name is suspended" |
| A CronJob whose last run is before the window, or that never ran | `Unobservable`: "its CronJob ns/name did not run in the window" |
| Workloads scaled to zero, and none that runs | `Unobservable`: "its only workload, Deployment ns/name, is scaled to zero" |
| A workload whose unfinished pods all started before the window | The verdict stays, with the note "startup-only calls are not in the window; restart before acting" |

The reason goes where the date of a grant goes since phase 7: on every permission of the grant, beside its other reasons. So one rule in `newPass` gives the same answer everywhere:

- `report`, the UI and `mcp` show the reason, and nothing is proposed for removal or narrowing.
- `generate` leaves the binding as it is, and says why. A plan that drops something carries the note.
- `check` lists such a permission as one the log cannot vouch for, and fails on it with `--strict`.
- The count of permissions that are only too new, on the command line and on the page, leaves out one with a second reason, as it already does.

A ServiceAccount also holds what is granted to its groups: `system:serviceaccounts`, `system:serviceaccounts:<namespace>` and `system:authenticated`. The first four rules apply to those grants too, and the reason names the member.

**The last run.** `status.lastScheduleTime` is the last one only. When it is after the window's end, because the log lags, or in a stretch that was not read, an earlier run must be in the log: some stretch that was read, after the CronJob was created and before its last run, has to be as long as the longest pause. If none is, the rule applies.

**The schedule** is parsed by `github.com/robfig/cron/v3`. It is a new dependency, and the only one: the CronJob controller and the validation of the API server use the same version of it (v3.0.1 in Kubernetes 1.35), so what the cluster accepts is read the same way, and it needs no module itself. Rejected: a parser of our own. Day of month and day of week are joined by "or" unless one is `*`, and names, steps, `?` and `@every` all have rules of their own. The longest pause is found by walking four years of the schedule, day by day, in UTC. The time zone moves every run alike, except for the hour of a clock change. A schedule that cannot be read, or that never comes, makes the rule apply.

**New permissions**

| Verb | Kinds | Who |
|---|---|---|
| `list` | `deployments`, `statefulsets`, `daemonsets` (`apps`), `cronjobs` (`batch`) | Beside `list` on pods, ReplicaSets and Jobs: `serve` and `collect --publish-snapshot`, as before, and now `report`, `generate`, `check` and `mcp` that read a live cluster |

The chart grants the four always, so that `report` in the pod of the default install knows the CronJobs, and the other three with `ui.enabled` or `publishSnapshot`, as before. Not the pods by default: only the web UI and the note on pods that started before the window need them.

Nothing fails without them. When one of the four new kinds is forbidden, the rest is used. When pods, ReplicaSets or Jobs cannot be listed, no pod leads to its workload, and the four are judged by what their own objects say. That can only add doubt: a workload at zero counts as the only one, although a pod nobody listed may run beside it. For `--snapshot-file` no workload is known. A confidence line then says which kinds were not listed and what can read `Unused` because of it. `doctor` warns of them.

**The store.** No new table, no new column and no new grant. The workloads are in the column `workloads` of `snapshots` already, as gzipped JSON, and older readers ignore the new fields. A reader must tell "no CronJob" from "written by a collector that lists none", so the kinds that were listed go into the comment of the gzip header, which older readers skip. `workloads_read` stays what 0.4.0 takes it for: the pods were listed. Rejected: a column. On Postgres only the tables' owner can add one, and every other collector would stop at the upgrade until it has. It could also go stale: a collector of an older version writes the workloads and does not know the column.

**Limits**

- Only the workloads of now are known. A Deployment that was at zero for most of the window and runs today, or a CronJob that was deleted, leaves no trace.
- A workload of another kind, such as an Argo Rollout or what an operator creates, is known by its pods. At zero pods it is not known.
- A ServiceAccount with one workload at zero and another that runs keeps its verdicts, with a note that names the one at zero.
- A run in the window shows what that run did. A code path it did not take reads `Unused`, as before.
- The start of a pod is judged, not that of a container: after a crash in the window the note is there although the calls are too.
- A program outside the cluster that uses a token of the ServiceAccount is no workload.

**Checks**

- [x] Property (`TestWorkloadsOnlyAddDoubt`), on generated clusters, whose requests went through the collector and a store, and generated workloads: with the workloads every permission has the verdict it has without them, or went from `Unused` or `Excepted` to `Unobservable`. Nothing becomes `Unused`, no removal is new, following the report or a plan still allows each recorded request, and the count of permissions that are only too new does not grow. 400 clusters a run. Two runs of 4,000 on other seeds: 12,857 permissions went to `Unobservable`, 12,496 plans, no failure.
- [x] Unit: each rule in the report, the plan and the check at once (`TestWorkloadRules`), grants of groups, the schedules, against a walk of every run and by fuzzing, a kind that may not be listed, the stored form with a row of 0.4.0, the page's counts, `mcp` against the report, and a golden file.
- [x] Live, on kind: `hack/e2e-cronjob.sh`. Of seven ServiceAccounts with one Role, those of a monthly CronJob, a suspended one and a Deployment at zero read `Unobservable`, 9 permissions that the merge base reads `Unused`. A CronJob of every minute, a Deployment and a ServiceAccount without a workload read as before. In the whole cluster `Unused` went from 62 to 50 permissions and `Unobservable` from 29 to 41: the other three are built-in grants of `system:authenticated`. Stored RBAC, `generate` and `check` agree. A login with 0.4.0's ClusterRole gets the old verdicts and a line that says so. After a run, a scale-up and a restart the three read like any other.

`make chart-diff` fails when a default rendering changes, and `ui.enabled` renders the new permissions. So the lines that are meant to change are in `hack/chart-diff.expected`, and it passes only when they are the whole difference.

### Phase 8.3: prove the log is complete

`Unused` means that the log shows no use. That is worth something only if a use would have been logged, and until now the tool assumed it: "every request must be logged at `Metadata` level" was a line of text under Confidence. Many policies leave requests out: `level: None` for some users, resources, verbs, namespaces or URLs, or a stage left out that carries the outcome. The class silences of phase 7 notice a verb that nobody is ever seen to use. They do not notice a policy that drops the reads of one resource, or the requests of one user.

Two parts, each in a pull request of its own:

1. **`doctor`** checks a setup before anyone trusts its report, and needs a reader of audit policies for it. No verdict changes.
2. **Verdicts by the policy.** With the policy at hand, a permission whose requests it may keep out of the log reads `Unobservable`, with the index of the rule. It only ever adds doubt.

**The policy, evaluated as the API server does**

```
auditpolicy.Parse(bytes)      the strict decoder and the validation of k8s.io/apiserver. Anything the API server refuses is an error
Policy.Evaluate(Request)      Decision{rule index or -1, level, omitted stages}: the first rule that matches decides, none is level None
Decision.Keeps(longRunning)   whether an event that shows the outcome is logged
```

- The user of a request is the authenticated one. The audit filter runs after authentication and before impersonation (`DefaultBuildHandlerChain`), so what a proxy does for its users is judged by the rules for the proxy.
- Stages. A request is counted at `ResponseStarted`, `ResponseComplete` or `Panic`. Only long-running requests (`watch`, `proxy`, `exec`, `attach`, `portforward`, `log`) have a `ResponseStarted`. So a policy that omits `ResponseComplete` hides every other request, and one that omits `RequestReceived` hides nothing.
- `Metadata`, `Request` and `RequestResponse` are the same to the tool, and so is `omitManagedFields`: the decision is an annotation, which every level above `None` has.
- A field the decoder does not know is an error here. The API server logs a warning and goes on without it. A selector that is left out makes a rule look wider than it is, which would hide the rules after it.
- The evaluator is the tool's own, because the second part asks it about permissions, not only about requests. The API server's evaluator is the reference in the tests and is not linked into the binary.

**What `doctor` checks**

`kuberbacguard doctor` takes the flags of `collect` and `report`, writes nothing anywhere, and prints one line per check: `PASS`, `WARN` or `FAIL`, what it found, and what to do. It exits with 1 if a check failed, and with 0 on warnings.

| Check | Fails | Warns |
|---|---|---|
| API and permissions | The API does not answer, or the identity may not list the four RBAC kinds (`SelfSubjectAccessReview`) | It may not list one of the seven kinds that say which workloads there are |
| `managedFields` | No RBAC object has them, so nothing can be dated and nothing reads `Unused` | Some objects lack them |
| Audit log, by a sample of its end: the last 8 MiB of the file, or the last minutes in CloudWatch Logs | It cannot be read, or holds no event | Its last event is older than 15 minutes |
| Decisions in the sample | Most requests carry no `authorization.k8s.io/decision` | |
| Times in the sample | An event is dated in the future, which would make every permission look idle | An event is dated more than 10 minutes before one written earlier |
| Webhook | The certificate or a CA file cannot be used, or has expired | It expires within 14 days, nothing listens, or any caller may send events |
| Audit policy | It does not parse, it logs neither reads nor writes, or the sample holds an event that it would not have logged so, which means another policy is in force | Some rules keep requests out of the log |
| Database | It cannot be read, a Postgres login lacks a grant (with the `GRANT` to run), or nothing in the window was credited | No collector wrote it yet, the window ended too long ago, or `report` would warn of lost data |
| Chart, in a pod | | The Go memory limit is not below the container's, or the cluster is named `default` in a shared database |

- In the collector's container the flags that are not given come from the collector itself, which is process 1 there. So `kubectl exec` with `kuberbacguard doctor` checks what the chart rendered, mounted and granted.
- The comparison of the sample with the policy is exact: each event has its level and its stage, and the user, verb and object the API server asked the policy about.
- Rejected: a test request that must then show in the log. It would prove more, but `doctor` would write to the cluster, and it would have to wait for the delivery of the log.

**Checks**

- [x] Differential: random policies, in every form a selector can take, and random requests. The bytes of each policy go through the API server's own loader and evaluator (`k8s.io/apiserver/pkg/audit/policy`) and through this one; the level and the omitted stages must be equal. 4,000 policies with 60 requests each on every run, and once 200,000 policies with 12 million requests: no difference. Taking any one form of a selector out of the evaluator makes the test fail.
- [x] Unit: each check of `doctor` passes, warns and fails.
- [x] Postgres: the logins of the deployment guide have what they need, and each grant taken away is named.
- [x] Live, on kind (`hack/e2e-doctor.sh`, Kubernetes 1.35): a complete setup passes, and all 1,373 events in the log have the level and the stage that the evaluator gives them under a policy of 8 rules. The policy file of another cluster, an identity without `list`, and RBAC without `managedFields` fail, each with its reason. In the pod of the chart, with no flags, the setup passes with two warnings: no policy was given, and the collector may not list workloads.

**Verdicts by the policy**

`--audit-policy-file` on `collect` stores the policy with the window. On `report`, `generate`, `check`, `serve` and `mcp` it adds one for that reader. The chart mounts it from a ConfigMap (`auditPolicy.configMap`). A file that does not parse ends the command with 2: going on without it would be the mistake it is there to prevent.

```
Policy.For(who) View                   the rules that mean a user or a member of a group: yes, no, or maybe
View.Hides(permission, scope) []Hidden   which requests of it may be missing, each with the rule's index, or -1 for no rule
```

- A permission is asked about by one request for each kind that the policy tells apart: every verb, group, resource, subresource, name, namespace and path that a rule names, and one that none names. A rule that may mean the subject counts, and the next rule is asked as well.
- Groups come from what Kubernetes fixes: those of a ServiceAccount, of `system:anonymous`, and of the names it reserves. For anyone else every other group is a maybe. Rejected: the groups that the log shows. What is asked is which requests the log lacks, and a user seen without a group may have made the others with it.
- What the tool infers from a request falls with the request. A lost watch puts `list` in doubt, a lost patch `create`, a lost write of a role everything the subject holds there, and a lost carrier write the check inside it.
- The policy is asked about who signed in. So a holder of `impersonate` whose requests are lost puts those in doubt whom it may act as. A holder by wildcard, such as a GitOps controller with `*` on `*`, would put everyone in doubt. It gets a Confidence line and changes no verdict of others.
- The policy is a column of `windows`, not a flag of the reader alone, because the central page has no cluster to ask and the person who runs `report` may not know the policy. The times it was given for are kept with it, so a change of the policy inside the window keeps the doubts of both.
- Rejected: finding the policy by itself. It is a file of the control plane, no API serves it, and [`doctor`](guides/doctor.md) shows how to compare it with the log.

**Checks**

- [x] Property (`TestHidesIsWhatEvaluateLeavesOut`): for random policies, permissions and scopes, every request of a grid is asked of the evaluator. Whatever it does not keep is in an answer of `Hides`, and where no rule is a maybe, whatever is in an answer is not kept. 1,500 cases a run, and once 60,000 on another seed.
- [x] Property (`TestAPolicyNeverMakesAnythingUnused`), on generated clusters whose requests go through a generated policy into the log: a policy turns `Unused` into `Unobservable` and changes nothing else. What reads `Unused` with the policy also reads `Unused` from the log that lacks nothing; for a group, from all the requests made in it. Following every proposal refuses no request, those that were not logged included. 1,000 clusters a run, of which 574 lacked a request: 9,038 permissions doubted, 1,140 `Unused`. Two runs of 20,000 on other seeds: 340,013 doubted, 43,059 `Unused`, and no failure. The first of them had found that a lost `get` on `pods/exec`, which counts as a write, put no carried check in doubt, and neither did a lost patch that creates a CertificateSigningRequest. Both do now. A policy that logs everything changes nothing.
- [x] Property (`TestPolicyAndWorkloadsDoubtTogether`), with the workloads of [8.2](#82-workload-aware-verdicts) too: a permission reads `Unused` only where the policy alone and the workloads alone leave it so, and following every proposal refuses no request, hidden ones included.
- [x] Taking each rule above out of the code fails a test. One does not: telling a write by someone who may grant only what it holds from any other write of a role. It only makes the doubt narrower.
- [x] Unit: each command reads the file, refuses one that the API server would refuse, and refuses it with `--all-clusters`. The stored policy survives a flush, a merge in any order, `copy`, and both stores, and a database without the column reads as one without a policy.
- [x] Live, on kind with Kubernetes 1.35: 8 random policies of 6 or 7 rules, one after the other in the same API server, and 400 marked requests under each, by two ServiceAccounts, an administrator and nobody. Of 3,200 requests, 1,862 had level `None`. Each was logged, or not logged, with the level and the stages that the evaluator gives it.
- [x] Live (`hack/e2e-policy.sh`): the policy leaves out `get secrets` of one ServiceAccount, which reads a Secret three times. Of the cluster's 994 permissions one changes, from `Unused` to `Unobservable`, whether `collect` or `report` was given the policy. The same permission of another ServiceAccount stays `Unused`. Without the policy `generate` leaves the permission out of the new role, and with it keeps it.

**Not covered.** A policy that nobody gave is not found out, and neither is one that is not the API server's: `doctor` compares the two. A webhook backend can drop events that the policy logs, which the gaps and the batch counters are for.

## Phase 9: denied requests, and drift

The tool reads one half of the authorizer's answers. A request that was allowed is counted. One that was denied adds 1 to `eventsDenied`, and nothing says who was denied what. So the tool's two worst mistakes, a false `Unused` and a generated role that grants less than needed, are found by the team whose workload breaks, and the tool is the last to know. Nothing gives a number over time either: how many permissions a cluster gained this week, and how much of what it grants goes unused.

Goal: catch a harmful cut soon after it ships, and show how a cluster's RBAC drifts. Three parts:

- **Denied requests are kept, by shape, and shown** where the operator already looks: `report`, the page, `mcp`, a gate for the time after a change, and counters on the collector.
- **A denial counts against `Unused`.** A permission that was asked for and denied is not one that nobody needs.
- **What the page counts is exported** as Prometheus gauges per cluster, and the tool's rule matching is checked against the API server's own account of every allowed request.

Words: a *denial* here is a request the log shows denied. A *refusal* stays what [`check`](#81-check) predicts from a change that is not applied yet.

Status: designed on 2 Jan 2027. Nothing is built. What an audit event holds was checked on kind with Kubernetes 1.35.0, authorization modes `Node,RBAC`, on a cluster made for it and deleted ([what the log holds](#what-the-log-holds-of-a-denied-request)). The store, the verdict rule, the gate and the metrics are designed, not prototyped. The probe scripts are throwaway and are not in the tree.

### What earns its place

| Part | Decision | Why |
|---|---|---|
| Keep denied requests by shape, as usage is kept | Yes, 9.1 and 9.2 | The log has them, the normalizer already builds their key and throws it away |
| A denial keeps a permission from `Unused` | Yes, 9.3 | Without it a cut that was reverted within minutes is proposed again the same day |
| `report`, `mcp`, the page | Yes, 9.4 and 9.6 | They run one analysis. A section there costs no second reader |
| A gate for the time after a change: `check --since` | Yes, 9.5 | `check --after` asks before the merge, and nothing asks after the apply. It has the exit codes for "cannot tell" |
| `--fail-on` of `report` or of `check` for denials | No | Both are about dangerous permissions: unused ones in `report`, new ones in `check`. Two meanings behind one flag would make its exit code unreadable |
| Notifications, a webhook of the tool's own | No | Alertmanager routes, groups and silences. The tool gives it counters. Without Prometheus, `check --since` in a CronJob exits with 1 |
| The `reason` annotation to confirm the tool's matching | Yes, 9.7, as a counter | It is an independent account of the same decision, and it agreed on every request measured |
| The `reason` annotation to correct attribution | No | It names one binding of several, and no rule ([the second opinion](#the-second-opinion)) |
| Drift as gauges on `serve` | Yes, 9.8 | The fleet overview counts them already. Prometheus keeps the series |
| A table of daily counts, for a trend without Prometheus | No | A second store of time series that grows, and needs a grant on Postgres |
| ServiceMonitor in the chart, off by default | Yes, 9.9 | The chart has a metrics Service and nothing that scrapes it |
| Alert rules as a chart template | No | Thresholds are the operator's. The guide gets the expressions |
| A memory of what was removed, to tell "denied after a cut" from "never granted" | Not in this phase | It changes the fold of phase 7. Decide with a real cluster's list in hand ([open questions](#open-questions-of-phase-9)) |
| Denied checks from the bodies of SubjectAccessReviews | No | A page that asks "may I?" to grey out a button would read as a denial |
| Who wrote the change, GitOps ownership | No | Out of scope |

### What trunk does

The log of the test cluster, 13 minutes from the API server's first second, read by the build of 0.6.0:

```
4763 events seen: 4499 counted, 65 denied, 199 ignored (1 without an authorizer decision
(annotation authorization.k8s.io/decision), 1 that failed authentication (code 401), so no
authorizer saw them, 197 later stages of requests already counted); 0 malformed, 0 truncated
```

The report's JSON has `"eventsDenied": 65`, and the word appears nowhere else in it. No subject and no request is named. The denied impersonation is the "1 without an authorizer decision". The write of a Role that the API server refused counts as a use of `create roles`, which is right, and nothing says that it failed.

### What the log holds of a denied request

A ServiceAccount lists Secrets without a grant, at `level: Metadata`. The event as the API server wrote it, with `sourceIPs`, `userAgent`, `uid` and `extra` left out:

```json
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"p9-plain-list","stage":"ResponseComplete",
 "requestURI":"/api/v1/namespaces/demo/secrets","verb":"list",
 "user":{"username":"system:serviceaccount:demo:app","groups":["system:serviceaccounts","system:serviceaccounts:demo","system:authenticated"]},
 "objectRef":{"resource":"secrets","namespace":"demo","apiVersion":"v1"},
 "responseStatus":{"metadata":{},"status":"Failure","reason":"Forbidden","details":{"kind":"secrets"},"code":403,
   "message":"secrets is forbidden: User \"system:serviceaccount:demo:app\" cannot list resource \"secrets\" in API group \"\" in the namespace \"demo\""},
 "requestReceivedTimestamp":"2027-01-02T11:07:32.596953Z","stageTimestamp":"2027-01-02T11:07:32.598423Z",
 "annotations":{"authorization.k8s.io/decision":"forbid","authorization.k8s.io/reason":""}}
```

The reason annotation is there and empty: RBAC gives no reason for "no rule matched". Two denials have no `forbid` at all. An impersonation that is itself denied has no annotation, and the verb and the object of the request that never ran:

```json
{"stage":"ResponseComplete","requestURI":"/api/v1/namespaces/demo/configmaps","verb":"list",
 "user":{"username":"system:serviceaccount:demo:noimp"},"objectRef":{"resource":"configmaps","namespace":"demo","apiVersion":"v1"},
 "responseStatus":{"status":"Failure","reason":"Forbidden","details":{"name":"app","kind":"serviceaccounts"},"code":403,
   "message":"serviceaccounts \"app\" is forbidden: User \"system:serviceaccount:demo:noimp\" cannot impersonate resource \"serviceaccounts\" in API group \"\" in the namespace \"demo\""}}
```

And a write of a Role by someone who does not hold what the role grants is allowed by the authorizer and refused after it:

```json
{"stage":"ResponseComplete","requestURI":"/apis/rbac.authorization.k8s.io/v1/namespaces/demo/roles","verb":"create",
 "user":{"username":"system:serviceaccount:demo:op"},
 "objectRef":{"resource":"roles","namespace":"demo","name":"p9-grant","apiGroup":"rbac.authorization.k8s.io","apiVersion":"v1"},
 "responseStatus":{"status":"Failure","reason":"Forbidden","code":403,
   "message":"roles.rbac.authorization.k8s.io \"p9-grant\" is forbidden: user \"system:serviceaccount:demo:op\" (groups=[...]) is attempting to grant RBAC permissions not currently held:\n{APIGroups:[\"\"], Resources:[\"secrets\"], Verbs:[\"get\"]}"},
 "annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by RoleBinding \"op/demo\" of Role \"op\" to ServiceAccount \"op/demo\""}}
```

Every probe was sent with an `Audit-ID` header of its own and looked up in the log.

| Probe | What the log holds |
|---|---|
| `list` and `get` of Secrets without a grant | One event, `ResponseComplete`, code 403, decision `forbid`, reason `""`. `responseStatus` has the message, the reason `Forbidden` and the details at `Metadata` level |
| The same as a `watch`, and `create` on `pods/exec` | Two events, `ResponseStarted` and `ResponseComplete`, each with the code and both annotations. 24 of the 65 requests with `forbid` were logged twice |
| A `create` with `?dryRun=All` | As a real one. Only `requestURI` says that it was a dry run |
| `/metrics` by the ServiceAccount, and with no credentials | `forbid`, reason `""`, no `objectRef`. The second is `system:anonymous` |
| A `list` in an API group that does not exist | `forbid`, with the `objectRef` of the resource that does not exist. The authorizer runs before the API server looks the resource up, so any token can mint shapes without end |
| A request by someone who may impersonate the ServiceAccount, as it | `user` is the impersonator, `impersonatedUser` the ServiceAccount, `forbid`, and the message names the ServiceAccount |
| A request with an impersonation header by someone who may not impersonate | Code 403 and **no annotation**, so trunk counts it as undecided. No `impersonatedUser`. The verb and `objectRef` are those of the inner request. Only `responseStatus.details` (`kind: serviceaccounts`, `name: app`) and the message say what was denied |
| A binding to a ClusterRole that does not exist | `forbid`, reason `RBAC: clusterrole.rbac.authorization.k8s.io "p9-does-not-exist" not found` |
| The kubelet's certificate reads a Secret of no pod of its node | `forbid`, reason `no relationship found between node 'krg-p9-control-plane' and this object`. A `list`: `No Object name found` |
| A Role that grants what its writer does not hold, and a RoleBinding to such a role | Decision **`allow`**, code 403, and the message above with the rules that are missing |
| A privileged pod in a namespace with Pod Security `restricted` | Decision `allow`, code 403, `violates PodSecurity`. The same at the cluster's start: `no PriorityClass with name system-node-critical was found`, five times |
| A token that is not one | Code 401 at `ResponseStarted`, no annotation, as trunk knows |
| A SelfSubjectAccessReview and a SubjectAccessReview about a request that RBAC denies | Code 201, decision `allow`. At `Metadata` level nothing holds the answer. At `RequestResponse` the response body has `"status":{"allowed":false}` |
| The same `list` under rules of each level | `None`: no event. `Request` and `RequestResponse`: as `Metadata`. A rule that omits `ResponseComplete`: no event, since a denied `list` has no other stage |
| Allowed requests | The reason names one binding: `RBAC: allowed by RoleBinding "app/demo" of Role "app" to ServiceAccount "app/demo"`, or `... to Group "system:serviceaccounts:demo"`. The Node authorizer, `system:masters` and the API server's own loopback allow with reason `""` |
| The first seconds of the cluster | 64 denied events in 2.2 s: the scheduler 57 of 38 shapes, the controller manager 1, kubeadm's admin 6. The first ClusterRoleBinding was created 1.5 s after the first of them |
| A cut: a Role loses `list`, and its ServiceAccount lists again | Denied 0.36 s after the patch was logged |

What the run decides:

- **`forbid` is not the whole set.** A denied impersonation has no decision, and a refused write of a role has `allow`. Both are what a cut of `impersonate`, or of a permission an operator only hands on, looks like.
- **The key of a denied request is the key of the same request allowed.** Verb, `objectRef` and the impersonated user are filled alike, so `requestKey` serves both and the two can be compared by equality.
- **Stages pair as for allowed requests.** The normalizer's pending set already gives one `Denied` per request.
- **The audit policy cannot tell a denial from a use.** It decides before the authorizer does. A rule that hides a subject's requests hides its denials, and the evaluator of [8.3](#phase-83-prove-the-log-is-complete) says which.
- **A 403 alone says nothing.** Admission answers 403 for a request the authorizer allowed.
- **Shapes are unbounded.** Allowed usage is bounded by what is granted. A denial needs only a token, or none.
- **A cluster denies its own control plane at start.** A denial before a binding existed is the normal case of a start, a rollout and a Helm install.
- **The delay is the reader's.** The event is in the log within a second of the cut.

### Data shapes of phase 9

```
Denial        AccessKey + {why, count, impersonated, firstSeen, lastSeen, groups[]}
              the key is made by requestKey, which makes a usage key, so a denied request and the same
              request allowed have equal keys. No type and no function turns a Denial into a Usage
why           rbac          decision forbid, and the reason is empty or RBAC's own
              other         decision forbid, and another authorizer gave its reason: the Node authorizer, a webhook
              impersonate   the impersonation was denied, before any authorizer saw the request
              escalation    the authorizer allowed a write of a role or a binding, and the API server refused it,
                            because the writer does not hold what it grants
impersonated  how many of count came with an impersonatedUser

audit.Denied(cluster, event, keepName, named) (Denial, bool)    pure, beside Born. The only code that says what a denial is
table denials   the columns of usage without common_groups, and why in the key, and impersonated
                the row with an empty subject and an empty why is the cluster's total: every flush of a collector of this phase
                moves its last_seen, so its first_seen is since when denials are kept
store.Writer    Flush carries the batch's denials, and answers how many shapes it stored for the first time,
                and how many of those usage holds
store.Reader    += Denials(cluster) ([]Denial, total, found)
store.Dated     += Denials          read after the usage, with the births
store.Export    += denials
analyze.Options += Denials
impliedKind     += denied           a denial implies the request, as a watch implies a list

DeniedRow     a Denial as a reader shows it
              allowed       firstSeen and lastSeen of the usage row with the equal key, when there is one
              allowedNow    a grant of the RBAC just read allows it, asked as check asks: with every group
                            it was seen in, any name where none was recorded, and any namespace for a denied
                            impersonation of a ServiceAccount
              class         lost       the same request was allowed before its last denial
                            new        it was not, and the first denial is inside the judged window, and after
                                       the first event a collector of this phase read
                            standing   it was not, and the first denial is older: nothing recent caused it
              state         granted      the same request was allowed after its last denial. Or allowedNow, by
                                         a grant dated no more than 10 s before the last denial: the
                                         authorizer reads RBAC from a cache
                            unexplained  allowedNow, by a grant older than that, and not allowed since
                            open         neither: not allowed since, and no grant allows it now
              fix           the rule that would allow it, for an open row: text, as a suggestion is
report.Report   += denied {since, rows[], standing, past, hidden, other, dropped}
View            += denied, the same
Summary         += denied {open, lost}        the fleet card
```

The judged window is the one the verdicts use: the last `--idle` of covered log, or the whole stored window without the flag. A row is listed when its last denial is inside it. An older one is counted under `past`.

### What counts as a denial

`audit.Denied` is a table, as `Born` is. It runs after the normalizer has paired the stages.

| Event | Counts | As |
|---|---|---|
| Decision `forbid` | Yes | `rbac` when the reason is empty or begins with `RBAC:`, `other` with any other reason |
| The same with an `impersonatedUser` | Yes, for the impersonated user, as a use is credited | Its `why`, and 1 more in `impersonated` |
| No decision, code 403, `responseStatus.reason` `Forbidden`, and `details.kind` one of `users`, `groups`, `serviceaccounts`, `userextras`, `uids` | Yes, for the authenticated user | `impersonate`: verb `impersonate` on that kind and `details.name`. No namespace, since only the message text has it. The inner request is not counted: no authorizer saw it |
| Decision `allow`, code 403, a `create`, `update` or `patch` of `roles`, `clusterroles`, `rolebindings` or `clusterrolebindings`, and a message that holds `attempting to grant RBAC permissions not currently held` | Yes, and as a use of the write, as today | `escalation` |
| Decision `allow` and any other 403 | No | Admission or the registry refused it: Pod Security, a quota, a validating policy, NodeRestriction |
| Code 401, or no decision in any other form | No | Nobody was authorized. It stays in `eventsUnauthenticated` or `eventsUndecided` |
| Stage `RequestReceived`, or the second stage of a request already seen | No | The normalizer's rule |
| `dryRun` in `requestURI` | Yes, as any | The authorizer does not know a dry run, and an allowed one counts as a use today. `kubectl diff` and Argo CD's diff break on such a denial |
| A line cut short by the log service | No | `Decode` marks it allowed. A denied request has no body that could be cut |
| An access review whose answer is "no" | No | There is no event to count |

The key, and what bounds it:

- **The object's name** is kept as for usage: only for a resource that some `resourceNames` rule names, and not on a `create` of the resource itself.
- **A resource that no rule names** in any read of the RBAC since the collector started is kept as `*` in `*`, and such a path as `*`, unless the cluster's usage holds the equal key, which the flush looks up. So a request that was allowed before keeps its name, and so does one whose rule was cut while this collector ran. What a denied request can add to the table is what the cluster already spelled, plus a namespace. A collector with `--no-snapshot` has no rules, and folds every shape that usage does not hold.
- **A folded shape names no request.** It is counted and listed. It is never `lost`, and it doubts no permission: as a request it would match only a wildcard, and keep it from being narrowed.
- **A value the API would not accept as a name** drops the shape. It is still counted in the total. This also keeps a forged webhook event out, as for births.
- **A subject holds 500 shapes at most, a cluster 20,000.** Past either, the shapes denied longest ago go first, the subject's own before anyone else's. So a scanner churns its own rows. The total row keeps counting, and `dropped` is the total less the rows' counts.
- **Between two flushes a collector keeps 5,000 new shapes**, and counts the rest in the total alone.

### The store of the denials

One table in both stores. `usage` does not change, so no reader of any version can take a denial for a use.

```sql
CREATE TABLE IF NOT EXISTS denials (
	cluster           TEXT   NOT NULL,
	why               TEXT   NOT NULL,
	subject_kind      TEXT   NOT NULL,
	subject_namespace TEXT   NOT NULL,
	subject_name      TEXT   NOT NULL,
	verb              TEXT   NOT NULL,
	api_group         TEXT   NOT NULL,
	resource          TEXT   NOT NULL,
	subresource       TEXT   NOT NULL,
	namespace         TEXT   NOT NULL,
	name              TEXT   NOT NULL,
	non_resource_url  TEXT   NOT NULL,
	count             BIGINT NOT NULL,
	impersonated      BIGINT NOT NULL,
	first_seen        BIGINT NOT NULL,
	last_seen         BIGINT NOT NULL,
	groups            TEXT   NOT NULL,
	PRIMARY KEY (cluster, why, subject_kind, subject_namespace, subject_name, verb, api_group,
	             resource, subresource, namespace, name, non_resource_url)
);
```

On Postgres it is keyed by `key_hash`, as `usage` is, with `COLLATE "C"` text.

- **Rejected: a `decision` column on `usage`.** It changes the primary key of the largest table, and a binary of 0.6.0 that reads the new rows counts every denial as a use.
- **Rejected: a column of JSON on `windows`.** Only the owner adds a column on Postgres, every other collector stops until it has, and 20,000 shapes would be rewritten at each flush.
- **The merge** is that of usage: counts add, `first_seen` is the minimum, `last_seen` the maximum, groups the union. Any number of collectors in any order give one row. `why` is in the key because a last writer's value would depend on the order.
- **One transaction with the flush, inside a savepoint.** Counts are exact, as for usage: a crash reads the events again and stores neither half. If the database refuses the table, the savepoint is rolled back and the flush commits without denials. Births use a transaction of their own, which is right for a maximum and wrong for a sum: the events read again would be added twice.
- **Migration.** The table is one of `ownersTables`, so on Postgres only the login that owns `windows` creates it. Nothing is backfilled: a log the store already holds is not read again. `meta.min_version` does not move.
- **Grants on Postgres.** `SELECT, INSERT, UPDATE, DELETE` for `krg_collector`, and `SELECT` for `krg_report` and `krg_ui`. `DELETE` is new for a collector. It is what the two limits cost, and it reaches this table alone. The upgrade note carries them once, with the SQL of a retired cluster.
- **A collector without the table or its grant** goes on counting, keeps no denial, says so once in its log with the grant, and tries again once a minute.
- **A reader without its grant gets an error** that names it. From 9.3 on a denial changes verdicts, so a reader that fell back in silence would call `Unused` what was asked for.
- **An old store** has no table and no total row. Verdicts are those of 0.6.0, and the report says that denials are not kept.
- **Collectors of two versions on one cluster.** The total row's `last_seen` then trails the window's end. Readers say so, and the gate gives no answer.
- **`copy`** carries the rows with the usage, in the export's transaction. `holds` counts them. A source whose login may not read the table fails the copy.
- **Retention is by count.** A shape stays until 20,000 later ones push it out. No verdict reads a row older than the judged window.
- **Read order.** `UsageAfter` reads the denials after the usage, with the births. Read before it, the list could lack a denial that the window already covers, and the doubt of 9.3 with it.

### Verdicts and denials

A denial is a request, not a use. It credits no grant, moves no `lastSeen`, and is in no `[]Usage`: the analysis gets it as `Options.Denials`, and the one function that reads it can only add a reason. That is the whole guarantee that a denial never makes anything `Unused`, and a property test holds it.

| A denial inside the judged window, of a request that a permission the subject holds now would allow | The permission reads |
|---|---|
| It was used | `Used`, as before |
| It would read `Unused`, and its grant is older than the last denial, as for the state `unexplained` | `Unobservable`: `list secrets was denied 3 times, last at 2027-01-02T11:18:12Z, although RBAC as read now allows it: the permission was gone meanwhile, or another authorizer denied it` |
| It would read `Unused`, and its grant is as young as the denial. Phase 7 doubts such a grant by its date, where it has one | `Unobservable`: `list secrets was asked for and denied 38 times until 2027-01-02T11:18:12Z, before it was granted` |
| It would read `Excepted` | `Unobservable`. A reason comes before an exception, as everywhere |
| It is `Unobservable` already | The same, with one more reason |
| Its grant would be `Redundant` | Not marked. A grant with a reason never is |

The loop this closes: a permission reads `Unused` and is cut. The workload is denied. The operator puts the permission back within minutes. A rule that is gone and back between two reads of the RBAC keeps its old date, which is a limit [phase 7 states](#what-remains-after-phase-7). So nothing in the store says that anything happened, the permission reads `Unused` the same day, and the tool proposes the cut that broke the workload. The denial is the only trace of it.

A revert slower than that is dated as new by phase 7 and doubted for one threshold by its date. There the denial adds its reason and no time.

- **The mechanism is the implied request.** A watch implies a list. A denial implies the request itself. `impliedReasons` gives the reason, and `narrow` keeps the shape, so a wildcard that was used for pods and asked for Secrets is narrowed to both. `generate` carries the shape into the new role with the reason as its comment.
- **It lasts as long as a use would.** A denial older than the judged window changes no verdict, as a use older than it does not. The pass over the older usage shows it as "last asked for". What is rarer than the threshold needs an exception, or a CronJob that [8.2](#82-workload-aware-verdicts) knows.
- **Groups.** A grant to a group gets the reason when the denied requester was in the group on any of the denials. That is weaker than what a use must show, and the weaker test is the safe one for a doubt.
- **A denied impersonation of a ServiceAccount has no namespace** in its event, so it counts for a grant of `impersonate` on that name in any namespace. The wider doubt is the safe one.
- **`why`.** `rbac`, `other` and `impersonate` count. After the Node authorizer's "no opinion" an RBAC rule would have allowed the request, and the log cannot tell that from a webhook that denied outright. `escalation` does not count: the write was allowed and is a use, and [granting what one holds](internals/verdicts.md#granting-what-one-holds) already doubts what the writer holds.
- **An impersonated denial counts.** The authorizer judged the impersonated user. Behind Rancher, Teleport or Argo CD's impersonation every request of a user looks like that.
- **`check --after`** needs no change. A permission that a denial keeps from `Unused` is one the log cannot vouch for, and `--strict` fails on taking it away.
- **A denial is no proof that a class of request is logged,** and is not needed for one: `Window.Seen` counts events of any decision today, and the policy cannot log a denied watch and drop an allowed one.

The observability table gains one row:

| Match | Why |
|---|---|
| a permission that would allow a request the subject was denied inside the window | It was asked for while it was not granted, so the log can show no use of it. The reason says how often and until when |

### False positives, and what is not seen

| Source | What it does | How it is handled |
|---|---|---|
| A dry run | Nothing would have changed | Counted. The same grant is needed, and the tools that send dry runs break |
| An administrator tries a request as someone else (`kubectl --as`) | A denial of the ServiceAccount that its workload never made | Counted for the verdict, where it adds doubt. The row says how many of its denials were impersonated, so one made only by hand is told apart |
| An impersonation that is denied | The inner request never ran | The inner request is not counted. The impersonator gets a row of `impersonate` |
| An access review that answers "no" | A question, not a request. Pages ask them to grey out buttons | No event has the answer at `Metadata` level, so nothing is counted. Bodies are not read |
| The kubelet, by the Node authorizer | Denied for the Secret of a pod that is gone. Common and harmless | `why: other`, and `system:node:*` is hidden as in `report` |
| A webhook authorizer | It may deny what RBAC allows | `why: other` when it gives a reason. Not tested ([unproven](#unproven-in-phase-9)) |
| A denial before the binding existed: a start, a rollout, a Helm install | Denied for seconds, then allowed for good | State `granted`: the request was allowed after its last denial, or its grant is as young as the denial. Listed last, and no gate fails on it |
| The control plane at the cluster's start | 64 events on kind | The same, and hidden with the other control-plane identities |
| A controller that tries an optional API and goes on without it | Denied at every restart, for years | Class `standing`. Counted, not listed first, no alert after the first day |
| A scanner, or a person who mistypes | Many shapes, once each | The limits per subject. Users are listed after ServiceAccounts. `lost` still comes first for anyone |
| Admission: Pod Security, a quota, a policy | A 403 that RBAC did not cause | Not counted |
| A workload that needs a permission its chart never granted | A true denial that no cut caused | Class `new`. The tool cannot tell it from a cut of a permission that was never used, because nothing remembers what was removed. The row says so |

What no list shows:

- A request the audit policy keeps out of the log, and one whose only stage is omitted. With the policy given, the section names the identities whose requests it may hide, by `View.Hides`.
- A check that another server makes by a SubjectAccessReview: the kubelet's API, kube-rbac-proxy, a controller's metrics endpoint. The answer is in a body.
- What admission or a webhook refuses, and a stretch of the log that was not read.
- What was denied before a collector of this phase read the log.
- **What was removed.** The history of phase 7 holds what is granted, and an atom that leaves the cluster leaves the history. So "denied after a cut" rests on two signs: the same request was allowed before (`lost`), or an identity with a past is denied something for the first time (`new`).

### What the operator sees in phase 9

**`report`.** A section "Denied requests", first in the report while it has an open row of class `lost`, and after the dangerous permissions otherwise. Rows come `lost` before `new`, open before granted, ServiceAccounts before users.

```
ServiceAccount demo/app is denied list configmaps in demo since 2027-01-02T11:18:12Z (3 times).
  It was last allowed at 11:17:58Z. No grant allows it now.
  This would allow it: a Role in demo with verbs [list], resources [configmaps], bound to the ServiceAccount.
ServiceAccount demo/monthly is denied list secrets in demo since 2027-02-01T00:00:04Z (3 times).
  No request of this shape was allowed in the 41d window. If a permission for it was removed as unused,
  this is the use that the log had not shown.
```

Under them, one line each: how many shapes are standing, past, of hidden identities, of another authorizer, and dropped for room. Since when denials are kept. Which identities the audit policy may hide. JSON has `denied`.

**`check --since <duration>`**, the gate for the time after a change, where `--after` is the gate before it:

```bash
kubectl apply -f rbac/ && sleep 600 && kuberbacguard check --since 10m
```

| Finding | Exit code 1 |
|---|---|
| An open row of class `lost`, denied in the period | Always |
| An open row first denied in the period, of an identity that was seen before it | Always |
| An open row first denied in the period, of an identity first seen in it | With `--strict` |

Exit code 2 is "no answer", as for `--after`, in every case in which the list may lack a row: the log ends more than `--max-audit-lag` ago, a stretch of the period was not read, denials are not kept or have been kept for less than the period, a collector of another version writes the cluster, or the login lacks its grant. The output never says that nothing was denied. It says that no denial is recorded from when to when. `--since` does not go with `--after` or `--deleted`.

**The page.** A strip while a row is open and `lost` or `new`: "ServiceAccount demo/app is denied list configmaps since 11:18 (3 times). It was allowed until 11:17." It leads to the identity's panel, which lists its denied requests with the rule that would allow each, to copy. A permission that a denial keeps from `Unused` says so on its chip: "Asked for and denied 38 times, last 2h ago." The fleet card counts the open rows. The page is as old as `--refresh`, 5 minutes by default, so the counters below are the fast path.

**`mcp`.** `summary` and `explain_subject` carry the rows of their scope, and a tool `denied` lists them in pages. The tools hand on the report's section, as every tool does. The instructions gain two sentences: a denial is not a use, and an open one comes first in an answer. [Untrusted names](mcp.md#untrusted-names) gains that the namespace of a denied request is chosen by whoever sent it, with no more than a token.

**The collector's counters**, on the `/metrics` it has:

| Metric | Labels | Counts |
|---|---|---|
| `kuberbacguard_denied_requests_total` | `why` (4), `subject`: `serviceaccount`, `user` or `system` | Denied requests read. From 9.1, with no store |
| `kuberbacguard_denied_shapes_first_seen_total` | `subject` (3), `was`: `allowed` or `never` | Shapes a flush stored for the first time. `allowed`: usage holds the equal key |
| `kuberbacguard_denied_shapes_dropped_total` | `reason`: `subject_limit`, `cluster_limit`, `memory`, `not_a_name` | Shapes not kept |

`increase(kuberbacguard_denied_shapes_first_seen_total{was="allowed"}[15m]) > 0` says within one flush, 10 seconds, that a request which used to be allowed is denied. No label names a subject or a resource: the page and `check` do.

### The second opinion

On an allowed request the API server says which binding its RBAC authorizer matched. The plan has so far left that annotation alone, because it names the first match only. Checked on the test cluster, by replaying the log through `rbac.Grant.Allows` against the RBAC read afterwards:

| Measured | Result |
|---|---|
| Allowed events whose reason names a binding, with the RBAC unchanged | 2,326. For all 2,326 a rule of the named role, for the named subject, allows the request as the tool reads it |
| The same over the whole log, after one cut, a Role that lost `list` | 3,350, of which 4 do not agree: the four `list` requests that the cut rule had allowed before it |
| Allowed events with an empty reason | 1,322 of 4,672: the Node authorizer, `system:masters`, the loopback. RBAC did not decide them |
| Events whose reason names a binding, and that more than one binding allows as the tool reads the RBAC | 821 of 3,350 |
| A ServiceAccount with a ClusterRoleBinding and a RoleBinding that both allow the request | Named the ClusterRoleBinding 20 times of 20 |
| The subject named | The binding's own: `ServiceAccount "app/demo"`, or `Group "system:serviceaccounts:demo"` for a grant to a group |

| Can the reason | Answer |
|---|---|
| Confirm that the tool matches as the API server does | Yes. A request that the API server allowed by a binding, and that no rule of that binding allows as the tool reads it, is a false `Unused` in the making: the grant goes uncredited |
| Say which of several bindings a request needs | No. One in four requests has more than one, and the one named is the first in the authorizer's order |
| Say which rule | No. It names the binding, the role and the subject |
| Show that a binding is not needed | No. Not named is not the same as not allowing |
| Correct a verdict | Only if it were kept per request shape, which is a second usage table. Not in this phase |

So it confirms, and it does not correct.

```
audit.Granter(reason) (binding, role, subject, ok)      pure. RBAC's sentence, and nothing else
the collector keeps the rules and subjects of its last two reads of the RBAC, without managedFields
for each counted request whose reason names a binding, once per shape and read:
    agreed      a rule of the named role, for the named subject, allows it
    changed     none does, and the binding or its role is not the same in the reads before and after the request
    disagreed   none does, and both are the same in both reads
    not_rbac    the reason is empty, or another authorizer's
kuberbacguard_authorizer_checks_total{result}
```

- **The check waits for the next read.** The four requests above are why: against RBAC read after a cut, a request from before it looks like a disagreement. A shape that does not agree is held, 256 at most, until the next read says whether the objects changed.
- **A disagreement is logged once per shape,** with the request and the binding, and asks to be reported. It changes no verdict in this phase.
- **`doctor`** runs the same check on its sample of the log's end, against the RBAC it reads.
- **The other direction comes with the denials.** State `unexplained` is a request that RBAC denied although, as the tool reads RBAC, a grant older than the denial allows it. One cause is a permission that was gone between two reads. The other is the tool matching more than the API server does, which is what makes a grant `Redundant` that is not, or a `check` that misses a refusal. The row names both, and the store cannot tell them apart.
- **Limits.** A rule that was there only between two reads, and allowed a request, counts as a disagreement. A collector with `--no-snapshot` checks nothing.

### Drift

The fleet overview counts, per cluster and at the threshold its card opens on, the permissions that can be removed, the identities that hold one, and the dangerous grants. Drift is those numbers over time. `serve` exports them, and Prometheus keeps them. The tool stores no series.

**Definitions**, each from what the store holds:

| Number | From |
|---|---|
| Permissions by verdict | The findings of the card's view: the identities `report` shows, at the card's threshold |
| The unused share | `Unused` over all four verdicts. Not exported as a ratio |
| A new permission | Its date is inside the last day, or the last 7 days, of the window. The date is [phase 7's](#what-gets-a-date): the latest of the role's creation, the binding's, since when the role holds the permission, since when the binding holds the subject, and the ServiceAccount's creation in the log. A date with no time counts as new |
| A new dangerous grant | A row of the dangerous lists whose permission is new |
| Denied shapes | The rows of the report's section, by class and state |

**Gauges** on `serve`, at `/metrics` beside `/healthz` on `--health-listen`. Every one has the label `cluster`.

| Metric | Other labels | Series per cluster |
|---|---|---|
| `kuberbacguard_view_timestamp_seconds` | | 1 |
| `kuberbacguard_view_held` | | 1 |
| `kuberbacguard_view_idle_seconds`, `kuberbacguard_view_covered_seconds` | | 2 |
| `kuberbacguard_permissions` | `verdict`: `Used`, `Unused`, `Unobservable`, `Excepted` | 4 |
| `kuberbacguard_removal_candidates` | | 1 |
| `kuberbacguard_permissions_new` | `within`: `1d`, `7d` | 2 |
| `kuberbacguard_dangerous_grants` | `level` (3), `list`: `remove`, `narrow`, `review`, `kept` | 12 |
| `kuberbacguard_dangerous_grants_new` | `level` (3), `within` (2) | 6 |
| `kuberbacguard_denied_shapes` | `class` (3), `state` (3) | 9 |

That is 38 series for a cluster, and 7,600 for 200 clusters.

- **No label is a name.** Not a subject, a namespace, a role, a verb or a resource. "Which one" is the page's answer. So the number of series depends on the number of clusters alone.
- **A scrape computes nothing.** It reads the counts that the last refresh made, for `--all-clusters` the fleet's summaries. `kuberbacguard_view_timestamp_seconds` says how old they are.
- **A held cluster has no verdict series.** A view that proposes nothing has no number of unused permissions, so the series is absent, and a graph shows a gap where a zero would read as "nothing left to remove". `kuberbacguard_view_held` is 1 meanwhile.
- **The share moves for reasons that are not drift:** a hold, a window that became long enough for its threshold, a Helm upgrade that creates its roles again and makes them new. The guide says so beside each expression.
- **With RBAC from a file without `managedFields`** nothing is dated, and the two `_new` metrics are absent.
- **No dates from the fold.** A counter of what each fold added would be a second definition of "new" beside the dates, and would count an object dated again after an unread stretch.
- **Removals show as the net change** of `kuberbacguard_permissions` summed over verdicts. How many were removed and how many added in the same week is not known, for the reason the denied list cannot say "after a cut".
- **The endpoint** has no sign-in, as `/healthz` beside it. It gives cluster names and counts. The chart's NetworkPolicy opens it to `metricsFrom`.

**The chart.** `metrics.serviceMonitor.enabled`, off by default, adds a ServiceMonitor for the collector's port, and with the UI or the central page for the health port. The default rendering does not change.

### PRs of phase 9

Landing order: 9.1 to 9.9, by number. 9.1 gives a counter with no store. 9.2 builds the table and changes no report. 9.3 changes verdicts. 9.4 to 9.6 show the list. 9.7 and 9.8 each stand alone. 9.9 is the chart.

```mermaid
flowchart LR
  trunk --> r1[9.1] --> r2[9.2] --> r3[9.3] --> r4[9.4] --> r5[9.5]
  r4 --> r6[9.6]
  r1 --> r7[9.7]
  r4 --> r8[9.8] --> r9[9.9]
```

| PR | Change | Needs | Files it may touch |
|---|---|---|---|
| 9.1 | What a denial is, pure, and the collector counts it | none | `internal/audit/{denied.go,denied_test.go,testdata/}`, `internal/rbac/types.go`, `internal/collect/collect.go`, `internal/metrics/`, `hack/e2e-denied.sh`, `docs/` |
| 9.2 | The denials in both stores | 9.1 | `internal/store/` (`denials.go` new, the schema, `flush.go`, both stores, `copy.go`, `store.go`, the suite, `postgres_test.go`), `internal/collect/collect.go`, `internal/metrics/`, `internal/doctor/database.go`, `charts/` (the upgrade note), `hack/e2e-denied.sh`, `hack/e2e-copy.sh`, `docs/deploy.md`, `docs/internals/{store,security}.md` |
| 9.3 | A denial keeps a permission from `Unused` | 9.2 | `internal/store/store.go`, `internal/analyze/{analyze,tables,generate,prepared}.go` and `denied.go` new, `internal/report/`, `cmd/kuberbacguard/`, `hack/e2e-denied.sh`, `docs/internals/verdicts.md`, `docs/plan.md` (the observability table) |
| 9.4 | `report` and `mcp` list the denied requests | 9.3 | `internal/analyze/denied.go`, `internal/report/`, `internal/mcpserver/`, `docs/guides/`, `docs/mcp.md` |
| 9.5 | `check --since` | 9.4 | `cmd/kuberbacguard/check.go`, `internal/report/check.go`, `hack/e2e-denied.sh`, `docs/guides/ci-gate.md`, `docs/reference/cli.md` by `make docs-cli` |
| 9.6 | The page and the fleet card | 9.4 | `internal/ui/`, `hack/e2e-ui.sh` |
| 9.7 | The second opinion | 9.1 | `internal/audit/granter.go` new, `internal/collect/`, `internal/metrics/`, `internal/doctor/log.go`, `docs/` |
| 9.8 | Drift gauges on `serve` | 9.4 | `internal/ui/{summary,clusters,ui}.go`, `internal/metrics/`, `cmd/kuberbacguard/serve.go`, `docs/` |
| 9.9 | The chart: ServiceMonitor, the UI's metrics port, the guide's expressions | 9.8 | `charts/`, `hack/chart-check.sh`, `hack/chart-diff.expected`, `docs/guides/`, `docs/reference/helm-values.md` |

The rules for every box are phase 6's: the baseline first, what trunk does in every live box, one cluster at a time, and the owner ticks the boxes after the merge.

#### 9.1 What a denial is, and a counter

- [ ] Depends on: nothing. Branches from trunk.
- [ ] The change: `rbac.Denial`, `audit.Denied` and its table, with the bounds of the key. The collector calls it for every request the normalizer does not drop and counts `kuberbacguard_denied_requests_total`. Nothing is stored. `eventsDenied` and `kuberbacguard_events_total` keep their meaning.
- [ ] You see: the counter on `/metrics`, split by `why` and by who was denied.
- [ ] Unit: every row of [what counts](#what-counts-as-a-denial), each from an event of the run above kept as a fixture. A denied request and the same request allowed give equal keys, for a resource, a subresource, a path and an impersonated user. A resource that no rule names is marked as such, for the flush of 9.2 to fold, and a value that is no name drops the shape. Property, over generated events: `Denied` gives no denial of `why` other than `escalation` for an event that credits its request, and the accesses `Normalize` returns are the merge base's for every event.
- [ ] Fuzz: `FuzzEventFlush` passes with `Denied` called on every event, and no returned key holds a byte that `audit.Text` would escape.
- [ ] Live, on kind: `hack/e2e-denied.sh`, new, with a cluster of its own. It sends the probes of the table above and reads the counter: 1 more for each row that counts, and 0 more for admission, the 401, both access reviews and the second stage of the watch. Trunk has no such metric.
- [ ] Perf: collecting a log of 200,000 events, one in ten denied, merge base measured first. Fails above the baseline plus 5% in time, or 2 MiB in peak memory.

#### 9.2 The denials in both stores

- [ ] Depends on: 9.1.
- [ ] The change: the table, the flush that carries denials inside a savepoint, the two limits, the total row, `Reader.Denials`, `copy`, the grants of the guide, and `kuberbacguard_denied_shapes_first_seen_total` and `_dropped_total`. A shape that no rule names is stored under its own key when usage holds that key, and folded when not. `doctor` names a missing grant. No command reads the rows yet, and `UsageAfter` does not change.
- [ ] You see: the two counters. Every report is the merge base's. On Postgres with the guide's logins, until the grant: `the denied requests of cluster "prod" are not kept: permission denied for table denials: GRANT SELECT, INSERT, UPDATE, DELETE ON denials TO krg_collector (docs/deploy.md)`, once, while the collector counts as before.
- [ ] Unit, the suite, on both stores: rows round-trip. Deltas from two writers merge to one row in any order. `FlushIsOneTransaction` holds with denials in the batch: a flush that fails stores no denial, and one read again adds nothing twice. A database that refuses `denials` commits the flush without them. A denial of a resource that no rule names keeps its key when usage holds it, and is stored as `*` when not. A subject past 500 shapes loses its own oldest, and a cluster past 20,000 the oldest of all. The total counts what was dropped. A flush answers how many shapes were new, and how many of those usage holds, with the use in the same batch too. Another cluster's identity is refused. A store of 0.6.0 opens, a reader finds no denials in it, and the owner's start adds the table. `StoresAgree` compares the rows. A copy carries them either way, and is refused by a target that holds one.
- [ ] Unit, the guide's logins, by `TestPostgresLoginsOfTheDeploymentGuide`: `krg_collector` writes and evicts, `krg_report` and `krg_ui` read and cannot write, and with 0.6.0's grants the collector keeps none and names the grant. The retired cluster's SQL leaves no row.
- [ ] Live: `hack/e2e-denied.sh`. After the probes the table holds one row for each that counts, with the counts of the counter. The watch is one row with count 1. Then the cut of the run above: `first_seen_total{was="allowed"}` goes from 0 to 1 within one flush. Two webhook collectors on the Postgres of `hack/pg.sh`: the rows' counts are the requests sent, not twice that. The upgrade, as in 7.4: the chart of 0.6.0 with the guide's logins, then this chart, before and after the grant. Trunk has no table.
- [ ] Perf: flush p50 into 20,000 usage rows on both stores with no denial in the batch, merge base first. Fails above the baseline plus 5%. The same with 500 denials in the batch, recorded here. A flush that evicts 500 rows of a cluster at its limit, recorded here. Collector `memory.peak` with 5,000 pending shapes: fails above 8 MiB more.
- [ ] Waits for the operator's review: a new table, two metrics, and on Postgres a grant that includes `DELETE`.

#### 9.3 A denial keeps a permission from Unused

- [ ] Depends on: 9.2. Ships in the release of 9.2, so that Postgres needs its grants once.
- [ ] The change: `UsageAfter` reads the denials, and every reader passes them as `Options.Denials`: `report`, `generate`, `check`, `mcp`, both loaders of `serve`. The implied kind `denied`, its two reasons, and the row of the observability table. A reader whose login may not read the table stops with the grant in the error.
- [ ] You see: a permission that was cut, denied and put back within minutes reads `Unobservable` with the count and the time, where the merge base reads `Unused`.
- [ ] Property (`TestDenialsOnlyAddDoubt`), on generated clusters whose requests, allowed and denied, went through the collector and a store: with the denials every permission has the verdict it has without them, or went from `Unused` or `Excepted` to `Unobservable`. Nothing becomes `Unused`, `Used` or `Redundant`. No removal is new. Following the report, or a plan of `generate`, still allows each recorded request, and now each request that was denied in the window and that the RBAC grants today. Taking the rule out fails it. The safety test of phase 1 and the five properties of phase 5 hold with denials given, the fourth with one more way for a request to be needed: it was asked for and denied in the window.
- [ ] Unit: each row of [verdicts and denials](#verdicts-and-denials) in the report, the plan and the check at once. A denial older than the judged window changes nothing. A grant to a group, with the requester in it on one denial of two. A wildcard used for pods and denied for Secrets is narrowed to both. A denied impersonation of a ServiceAccount doubts a grant of `impersonate` in its namespace. `escalation` changes no verdict, and neither does a folded shape. With no denials every report has the merge base's bytes.
- [ ] Live: `hack/e2e-denied.sh`, the loop. A ServiceAccount has `get` and `list` on ConfigMaps and only ever gets. `list` is cut, asked for and denied three times, and put back before the collector reads the RBAC again, so the history dates nothing. The merge base reads `list` `Unused` and `generate` drops it. This PR reads it `Unobservable` and keeps it in the plan. The same with the collector's read between the cut and the revert: both builds read `Unobservable`, and this one gives the denial as a second reason.
- [ ] Perf: `report` wall time on the store of the live check, and on 15,400 objects with 20,000 usage rows and 20,000 denials, merge base first. Fails above the baseline plus 10%.
- [ ] Waits for the operator's review: it changes verdicts and reasons, and on Postgres a reader needs its grant.

#### 9.4 `report` and `mcp` list the denied requests

- [ ] Depends on: 9.3.
- [ ] The change: `DeniedRow`, its classes and states, the section in Markdown and JSON, the lines under it, the tool `denied`, and the rows in `summary` and `explain_subject`.
- [ ] You see: the section of [what the operator sees](#what-the-operator-sees-in-phase-9).
- [ ] Unit: each class and each state from a store built for it, with the database's clock replaced. `lost` needs a use of the equal key before the last denial, and for `impersonate` the key without its namespace. A request allowed after its last denial is `granted`, whatever RBAC holds now. A grant dated 5 seconds before the last denial is `granted`, one dated 15 seconds before it `unexplained`. A row of a hidden identity is in `hidden` alone, and shown with `--include-system`. A store without the table says that denials are not kept. Golden files of both formats. `mcp` answers with the report's rows, in pages.
- [ ] Live: `hack/e2e-denied.sh`. After the cut the report's first section names the ServiceAccount, the request, the time it was last allowed, and a rule that allows it. Applying that rule makes the next request pass, and the row `granted`. The scheduler's denials of the cluster's start are `granted` and hidden.
- [ ] Perf: `report` wall time, merge base first. Fails above the baseline plus 10%.
- [ ] Waits for the operator's review: a new section, and new fields in the JSON of `report` and `mcp`.

#### 9.5 `check --since`

- [ ] Depends on: 9.4.
- [ ] The change: the flag, its findings, and each reason for exit code 2.
- [ ] You see: `check --since 10m` exits with 1 and names the request after a cut that breaks a workload, with 0 after one that breaks nothing, and with 2 while the log is behind.
- [ ] Unit: each row of the table of findings, with and without `--strict`. Each reason for exit code 2, among them a period longer than denials have been kept, and a total row that trails the window. `--since` with `--after` is a usage error. Golden files of the three formats.
- [ ] Live: `hack/e2e-denied.sh`. Of the six changes of `hack/e2e-check.sh`, applied one after the other while the demo workload runs: `check --since` fails on the changes that `check --after` failed on before they were applied, and on no other.
- [ ] Waits for the operator's review: a new flag and its exit codes.

#### 9.6 The page and the fleet card

- [ ] Depends on: 9.4.
- [ ] The change: `View.denied`, the strip, the list in the panel with the rule to copy, the chip, and `Summary.denied` on the card. No new control.
- [ ] Unit: a view with no denied row has the merge base's bytes. The front-end model, run with node: the strip follows the open rows of class `lost` and `new`, a permission that a denial keeps offers no Except action, and the card's count is the report's. A namespace with markup in it is shown as text.
- [ ] Live, in headless Chrome on the store of 9.4's live check: the strip, the panel and the chip, in both themes, and `ALL_CLUSTERS=1 hack/e2e-ui.sh`.
- [ ] Perf: page weight, fails above 2 KB gzipped more than the merge base. First request for a preset: the step of 6.5.
- [ ] Waits for the operator's review: new text on the page.

#### 9.7 The second opinion

- [ ] Depends on: 9.1. Needs no store.
- [ ] The change: `audit.Granter`, the rules the collector keeps of its last two reads, the check once per shape and read, the counter, the log line, and the line of `doctor`.
- [ ] You see: `kuberbacguard_authorizer_checks_total{result="agreed"}` grows, and `disagreed` stays at 0.
- [ ] Unit: the reason's sentence for each kind of binding and subject, names with a slash or a quote in them, and a reason that is not RBAC's. Each result from two reads built for it: a rule cut between the reads is `changed`, and a matcher with one line of `RuleAllows` taken out is `disagreed`.
- [ ] Differential, on the generated clusters of the phase 1 safety test: the reference authorizer names a binding for each request, and the check agrees on every one.
- [ ] Live: `hack/e2e.sh` and `hack/e2e-names.sh` end with `disagreed` at 0 and `agreed` above 1,000. After a cut in `hack/e2e-denied.sh`, `changed` grows and `disagreed` does not.
- [ ] Perf: collector `memory.peak` against a fake API that serves 15,400 objects, in the chart's limits, merge base first. Fails above 16 MiB more. Collecting 200,000 events: fails above the baseline plus 5%.

#### 9.8 Drift gauges on `serve`

- [ ] Depends on: 9.4, for the denied rows.
- [ ] The change: `/metrics` on `--health-listen`, the gauges of [drift](#drift), and the count of new permissions in the summary.
- [ ] Unit: each gauge is the number the fleet card shows for the same store. A held cluster has `kuberbacguard_view_held` 1 and no series of `kuberbacguard_permissions`. A scrape reads no store and lists no RBAC, by counters on both. A permission dated 23 hours before the window's end is new within `1d`, and one dated 25 hours before it is not. With 300 clusters in the database the answer has 38 series for each.
- [ ] Live: `ALL_CLUSTERS=1 hack/e2e-ui.sh`, extended: the gauges of each cluster equal `GET /api/v1/clusters`. After a rule is added on one cluster, `kuberbacguard_permissions_new{within="1d"}` grows there and not on the other.
- [ ] Perf: a scrape with 200 clusters, recorded here. Fails above 50 ms.
- [ ] Waits for the operator's review: a new endpoint without sign-in on the health port.

#### 9.9 The chart

- [ ] Depends on: 9.8.
- [ ] The change: `metrics.serviceMonitor`, the health port in the metrics Service and in the NetworkPolicy's `metricsFrom`, and a guide page with the expressions: a request that used to be allowed is denied, a ServiceAccount is denied something new, the unused share, new critical grants in 7 days, a collector that stopped, and `disagreed` above 0.
- [ ] Live: `make chart-check` and `make chart-diff` with Helm 4. The default rendering has the merge base's bytes, and the lines that `serviceMonitor.enabled` adds are in `hack/chart-diff.expected`. On kind with the Prometheus operator's CRD alone, both targets are rendered and accepted.

### Review gates of phase 9

9.2, 9.3, 9.4, 9.5, 9.6 and 9.8 change what the operator sees or needs, and wait for review before merge. 9.1 and 9.7 add counters. 9.9 renders nothing new by default.

Releases. 9.1 may ship alone. 9.2 and 9.3 ship in one release, with one upgrade note that holds the grants. 9.2 carries `copy`, so no release has verdicts that read denials which `copy` drops. 9.4 to 9.6 may follow, and 9.7 to 9.9 at any time.

### Open questions of phase 9

Each has a recommendation, and the plan above assumes it.

| Question | Recommendation |
|---|---|
| A denial makes a permission `Unobservable`, not a new verdict and not `Used` | `Unobservable`. The enum stays closed. `Used` would say that a grant was exercised, and none was |
| The doubt lasts for the judged window, as a use does | Yes. A permission asked for once a quarter needs an exception, as one used once a quarter does |
| `check --since` as the gate after a change, under that name | Yes. The alternative is a command of its own, with the same inputs and exit codes |
| An impersonated denial counts for the verdict, and the list says how many were | Yes. Dropping them blinds every cluster behind an impersonating proxy |
| The limits of 500 shapes for a subject and 20,000 for a cluster, and `DELETE` on `denials` for the collector's login | Yes. Without eviction a scanner fills the table once and new shapes are never kept |
| A resource or a path that no rule names is kept as `*` | Yes. It bounds the text that a requester with a bare token can put into a report and into an assistant's context. The cost: a denial for a resource that no role has named since the collector started, and that was never allowed, loses its name. That includes a permission that was never used, cut, and asked for after the collector restarted |
| Control-plane identities are hidden in the list, as in `report` | Yes, with their count in one line. A fresh kind cluster has 64 such events |
| `escalation` rests on a sentence of the API server's message | Accept, with the real event as the test's fixture. If the sentence changes, the row is lost and nothing else is |
| The second opinion: a counter and a log line, or a doubt on the binding as well | The counter first. It was 0 of 2,326. Decide on a doubt when a real cluster shows one |
| Remember what was removed, so that `new` can say "after a cut at 10:35" | Not in this phase. The fold sees every removal, so it is one list in the history's body when it is wanted. It would also give gross removals to the drift numbers. Decide after 9.4 has run on a real cluster: if `new` rows are few and plain, it is not needed |
| A trend on the page without Prometheus | No. It needs a table of daily counts |
| A ServiceMonitor in the chart, and alert rules as text in the guide | Yes to both, and no PrometheusRule template |
| `/metrics` of `serve` on the health port, without sign-in | Yes. Counts and cluster names, behind the NetworkPolicy's `metricsFrom` |
| The strip on the page | Dismissible per row, and back when the count grows. Decide its words in 9.6's review |

### Unproven in phase 9

- One cluster: kind, Kubernetes 1.35.0, `Node,RBAC`, 13 minutes, 4,763 events. No webhook authorizer was run, so `why: other` for one is reasoned from the union authorizer's code. No EKS, GKE or AKS log was read: what an access entry's denial carries, and whether CloudWatch keeps `responseStatus`, is not known. Kubernetes 1.31 was not run.
- Constrained impersonation, whose denial may name another kind in `details`, was not tried.
- The sentence of the escalation check was read on 1.35.0 only.
- How many denied shapes a real cluster has, and how many are standing. The test cluster had none but its own start and the probes. The limits and the order of the list rest on that guess.
- Whether `first_seen_total{was="allowed"}` is quiet enough to page on. Every shape is new at the first flush after the upgrade. A role that a Helm upgrade deletes and creates again can deny a request for a moment, and the counter cannot wait for the next request as the list does.
- How far the authorizer's cache lags behind a new binding. The cut was denied 0.36 s after its patch. The 10 s of the state `granted` are a guess.
- The savepoint inside the flush, on both stores and with both drivers, and what a flush with denials costs.
- The memory of the rules the collector keeps for 9.7, at 15,400 objects in the chart's limits.
- The agreement of 2,326 of 2,326 is the built-in roles of kind and six roles of the probe. No aggregated role with a custom child, no `resourceNames` rule with a subresource and no non-ASCII name was in it.
- No box of 9.1 to 9.9 was run.

### Out of scope for phase 9

- Routing, grouping and silencing of alerts.
- Denied checks from the bodies of SubjectAccessReviews, which the [later phases](#later-phases) credit the kubelet's checks from.
- What admission, a webhook or Pod Security refuses.
- A memory of removed permissions, and with it the cause of a denial and gross removals.
- Who wrote a change, and whether git owns the object.
- Parsing the rules out of the escalation message.
- Reading again a log the store already holds.
- A verdict that the `reason` annotation corrects.
- Crediting a Google Group on GKE from the group the reason names. It stays with the GKE source in the [later phases](#later-phases).

## Later phases

- Phase 2 follow-up: credit kubelet checks (`nodes/*`) from the bodies of SubjectAccessReviews. A self-managed cluster needs an audit policy rule at `level: Request` for `subjectaccessreviews` only. The EKS and GKE policies already log them with bodies (inferred from the policies).
- Managed clusters, deferred from phase 3: push paths for large clusters, folding EKS role sessions into their role, crediting a Google Group on GKE from the group named in the `authorization.k8s.io/reason` label, and a UI export in place of the dropped HTML report.
- **AKS** (designed in the phase 3 draft, deferred). Read the diagnostic setting `kube-audit` from a storage account, container `insights-logs-kube-audit`, one append blob per hour at `resourceId=<CLUSTER RESOURCE ID>/y=/m=/d=/h=/m=00/PT1H.json`, with List Blobs and ranged Get Blob; `properties.log` holds the Event JSON, so the decoder and the file source's byte-offset cursor apply. Not the `AKSAudit` table: it has no impersonated user, so an impersonated subject's grant would read `Unused`. Not `kube-audit-admin`: it drops `get` and `list` (refuse to start when only that container exists). Not Log Analytics, where Microsoft warns of "substantial cost" for `kube-audit`. Delivery "usually 3 to 10 minutes", "not completely lossless". The policy is not published, so a capture's probe finds the observability rows. Usernames are Entra UPNs, or object IDs for other tenants; groups are Entra object IDs. Credentials: Entra Workload ID (`azure.workload.identity/client-id`, pod label `azure.workload.identity/use: "true"`), role `Storage Blob Data Reader` on the container. `azidentity` with REST adds 1.26 MiB (`azblob` 4.44). Review fixes to carry: keep a blob open until 24 hours after its `Last-Modified`, not by the hour in its path, which is the generation time (Opus 7); uppercase the resource ID in the prefix, list by day, and keep a watermark so `--since 168h` and outages over 24 hours are read or recorded as gaps (Gemini 2); a shrunken blob reread from the start may double-count, which is safe (Opus 12).
- **GKE** (designed in the phase 3 draft, deferred). Cloud Logging `entries.list` over REST, `resource.type="k8s_cluster"`: creates, updates and deletes in `cloudaudit.googleapis.com%2Factivity` (400 days), reads and status updates in `%2Fdata_access` (30 days), which is off by default and needs `ADMIN_READ`, `DATA_READ` and `DATA_WRITE` on. The record is a `LogEntry` with an `AuditLog`, so a pure mapper rebuilds the Event: verb from the last segment of `methodName`; object from `resourceName` parsed by `RequestInfoFactory` fed a synthetic `GET`, since a create's `resourceName` includes the object name (Gemini 6); user from `principalEmail`; groups derived from the username for both the user and the impersonated user (Gemini 5); impersonation from `authoritySelector`; stage from `operation.first`/`last`; decision from the label or `authorizationInfo[].granted`; bodies left out by the `fields` mask. Entries carry no groups, so Group-bound grants read `Unobservable`. Read in one pass over `receiveTimestamp` windows instead of two passes over `timestamp` (Gemini 4, Opus 9), `pageSize` 1000 (Gemini 6), within 60 requests a minute. `gke:*` coverage classes need a `RecordSeen` callback (Gemini 5), added only once a capture proves `permissionType` (Opus 13, Gemini 7). Credentials: Workload Identity Federation, `roles/logging.privateLogViewer`. REST with `x/oauth2/google` adds 0.19 MiB. Sources: [GKE audit logging](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging), [the GKE policy](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/audit-policy), [entries.list](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list), [AKS resource logs and the blob path](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/resource-logs), [the AKSAudit table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksaudit), Falco's [k8saudit-gke](https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit-gke/pkg/k8sauditgke/convert.go) and [k8saudit-aks](https://github.com/falcosecurity/plugins/blob/main/shared/go/azure/eventhub/processor.go).
- Phase 5 follow-up: a "Generate roles" button in the web UI (done: `GET /api/v1/plan` gives the plan of `generate --subject` at the page's idle threshold, shown in a dialog to copy or download). The Postgres store and the multi-cluster view are [phase 6](#phase-6-postgres-store-and-multi-cluster-view).
- Web UI, deferred from the review of the built UI: last-use time per permission in the view (needs a schema change to keep it per permission); interning the repeated strings of the view JSON; fewer allocations in the analyze hot loop, and listing the Kubernetes resources in parallel.

## Out of scope for phase 1

Denied requests (missing permissions), Pod Security, network policy, cloud IAM mapping (IRSA, Workload Identity), and any write to the cluster.

## Review record

Interrogated by three adversaries (Claude Fable 5.2, Claude Opus 5.5, Gemini 4 Neon) on kind v1.37. Verified findings folded in above: exec implied `create`, impersonation attribution, kubelet SubjectAccessReview checks, `resourceNames` and object names, missing unobservable verbs, query strings on non-resource URLs, double-stage counting, log rotation, `RuleAllows` not importable, the `system:` prefix excluding every ServiceAccount, aggregated child roles, AKS `kube-audit-admin` dropping reads, and the original e2e never issuing `get`. Rejected: treating `decision=allow` with a `403` as unused, because the authorizer did need the grant.
