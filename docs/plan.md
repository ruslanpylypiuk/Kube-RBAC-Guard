# KubeRBACGuard plan

## Goal

Record what each Kubernetes RBAC subject actually does over an observation window, then report which granted permissions were never exercised and are candidates for removal. Later phases add dangerous-permission scoring, more log sources, generated least-privilege roles ([phase 5](#phase-5-generated-least-privilege-roles)) and a Postgres store with a multi-cluster view ([phase 6](#phase-6-postgres-store-and-multi-cluster-view)). Phase 1 builds the smallest foundation those later phases plug into without a rewrite.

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
2. **Count only `decision=allow`.** A denied request did not use a grant. Denied events go into `Window.eventsDenied`. A `403` with `decision=allow` (admission rejected it later) still counts, because the authorizer needed the grant.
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
| every permission, when the whole log went unread for more than half of the window | Unused would rest more on what was not read than on what was. A shorter whole-log gap stays a Confidence line |
| resources `nodes/metrics`, `nodes/stats`, `nodes/log`, `nodes/spec`, `nodes/checkpoint`, `nodes/pods`, `nodes/configz`, `nodes/healthz` | The kubelet checks them with a SubjectAccessReview that has no body at Metadata level. `nodes/proxy` is partly observable (through the API server) and is treated as Unobservable when not seen |
| `list` on a resource the same subject watched, when no such `list` was seen | Clients list before they watch, at startup and when a watch expires, so a window without a restart shows the watch alone. Seen on k3s: Traefik watched Secrets 886 times and never listed them. The `list` may be in another rule than the `watch`. Narrowing a wildcard keeps `list` for each watched resource, and a grant that holds such a `list` is not Redundant |
| a `resourceNames` rule when the collector ran without an RBAC snapshot, or learned the rule's pattern at or after the window's first event | Object names were not recorded for the whole window |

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

The `reason` annotation names only the first binding the authorizer matched, so it is not used for attribution.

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
- Rejected batches (`400`, `413`) are retried by the API server like any error (its webhook backend retries every error, about five attempts over about 80 seconds) and then dropped, so the report lists the distinct rejected batches under Confidence; the webhook remembers recently rejected bodies so retries of one batch count once. A webhook collector that starts more than a minute after its last stored event records a gap, because the API server stops retrying after about two minutes.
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
| `basic` | HTTP Basic against an htpasswd file of bcrypt hashes only (other hash types refused at start). A verified credential is cached for 5 minutes by its SHA-256, so bcrypt runs once per user, not per request. At most two bcrypt checks run at once; others wait, so failed logins cost CPU only one core's worth and lock nobody out. | Small teams behind an Ingress with TLS. |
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
                        {kind: permission, ruleIndex, verb, apiGroup, resource} one permission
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

Goal: several collectors write one database, and one page shows every cluster in it. A second store, Postgres, sits behind the interface the SQLite store already implements. The audit pipeline, the analysis and the report do not change. One cluster on SQLite stays the default and gets no new step.

Status: planned, not built. This is its own phase and not the rest of phase 5, because phase 5 is a finished design about generated roles and shares nothing with a store but its number.

### What Postgres is for

| Need | SQLite today | With Postgres | Kept |
|---|---|---|---|
| Webhook mode that survives a pod or node loss | One replica on one ReadWriteOnce volume. While the pod moves, the API server retries for about two minutes and then drops batches, which leaves a gap | Two or more replicas behind the Service, each committing to the same database | Yes. Phase 2 left it for this store |
| One page for a fleet | One database file per cluster, on a volume in that cluster | Every cluster's collector writes one database, and one `serve` reads it | Yes |
| A collector with no volume | The PVC pins the pod to a zone and needs a storage class | The pod is stateless | Yes, it comes free |
| The UI outside the collector's pod | A second container that shares the volume, the group and the `-shm` file | Its own Deployment | Yes, the central page needs it |
| File mode on several control-plane nodes | Not possible | Possible, but cut | No |
| A collector that cannot reach or may not hold a database login (`store.Remote`) | n/a | n/a | No, later |

Cut, and why:

- **File mode on several control-plane nodes.** Webhook mode already takes every API server's events in one place, and this phase makes it highly available. A DaemonSet of file collectors would need a source ID per node, since all of them tail the same path, and a rule for a collector that falls behind: the cluster's window would move on with the others, and a client pinned to the lagging server would read as idle with no gap recorded. That is a false `Unused`. It stays one API server per file collector.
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

### Data shapes added

```
--db            a path: SQLite, as today, default kuberbacguard.db
                postgres://user@host:5432/name?...  or postgresql://: Postgres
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

StoredSnapshot  {cluster, takenAt, checkedAt, rbac Snapshot, workloads []Workload, workloadsRead}
                takenAt     when this body was first stored
                checkedAt   when a collector last read the API and found this body still true
                both are the database's clock, and readers ask the database for the age
ClusterInfo     {name, start, end, sources[], rbacCheckedAt, rbacAge}     one cheap query, no analysis

table snapshots cluster PK, taken_at, checked_at, sha256, rbac (gzipped JSON), workloads (gzipped JSON), workloads_read
table meta      min_version     a binary that knows less refuses to open the store. Postgres only
usage, Postgres key_hash BYTEA = SHA-256 of the length-prefixed key fields, computed in Go
                PRIMARY KEY (cluster, key_hash); every key column kept, with COLLATE "C"
cursors         position BYTEA where SQLite has BLOB

collect         --publish-snapshot      also list workloads, and store both at every --snapshot-refresh
report, generate  --rbac live|stored    stored: refuse a snapshot older than --max-rbac-age
serve           --all-clusters          every cluster in the store, RBAC from stored snapshots
                --max-rbac-age 15m      three collector refreshes
                --clusters-in-memory 3  whole inputs and views held for this many clusters
copy            --from <db> --to <db> --cluster <name>

GET /api/v1/clusters        {clusters: [ClusterInfo + stale + summary?], all: bool}
                            summary {identities, removable, critical, high, excepted} of the default view,
                            absent until it was computed
?cluster=<name>             on /api/v1/view, /api/v1/plan and /api/v1/exceptions. With --all-clusters it is
                            required. Without, it may be left out and must name the served cluster
View            += rbac {source: live|stored, at, stale?: reason}
analyze.Options += RBACStale string     the reason, set by the caller, so Analyze still needs no clock
```

### Store boundary

`collect`, `report`, `generate` and `serve` name `*store.SQLite` today, and `internal/ui` reads a missing table from an error string. They move to three interfaces, one per capability, which is the split the SQLite store already has: the collector's handle, the read-only handle and the exception writer. On Postgres each capability is also a database role, so the UI's login cannot change a count. SQLite could only promise that with a Go type.

The merge is the part that must not differ. `MergeUsage` is cut out of the SQLite `flush` and joins `MergeWindow`. Both are pure. One `flush` in shared code runs the same steps for both stores:

1. Begin, and lock the cluster.
2. Read the stored rows of the delta's keys.
3. `MergeUsage` each, and write them.
4. Read the window, `MergeWindow`, and write it.
5. Write the cursor, and commit.

A store supplies statements, never merge logic. SQLite keeps one read and one write per key, which costs 11.6 ms in process. Postgres reads all keys in one statement and writes all rows in one, by `key_hash`. One conformance suite (`internal/store/storetest`) runs every behaviour test against both, and a differential test applies random flush sequences to both and compares `Usage`, the window and the cursors.

Limits the probes found, and the rule for each:

| Limit | Rule |
|---|---|
| The key is too long for a Postgres index | `key_hash` is the primary key on Postgres. Rejected: a cap on the URL in the normalizer, which would change keys for SQLite users too |
| Postgres text refuses NUL | An event with a NUL in its user, a group or its object fields counts as malformed, in `internal/audit`, so both stores hold the same keys. No RBAC subject or object carries one |
| Order depends on the database's collation | Key columns are `COLLATE "C"`, so `Usage` returns rows in the order SQLite does |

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

Every merge is a sum, a minimum, a maximum, a union or an intersection, so any serial order gives the same rows. The lock orders nothing. It only stops two flushes from reading the same row before either writes.

The cursor is written in the same transaction as before. A commit whose answer is lost stops the collector, as any flush error does. The restart reads the cursor from the store and so learns whether the commit landed. A webhook batch in that state was not acknowledged and is sent again. If the commit had landed it counts twice, which is today's rule for a crash after a commit.

Errors: serialization failure, deadlock and lock timeout (`40001`, `40P01`, `55P03`) report `Temporary`, so the collector's rule of three busy tries applies. `lock_timeout` is 10s, the same wait as SQLite's `busy_timeout`. A lost connection is permanent for the process.

### What several writers of one cluster share

Webhook replicas are the writers of one cluster in this phase. Each has its own memory, and three things in it assumed one writer.

| State | Today | With two writers | Rule |
|---|---|---|---|
| Window start, end, counters, sources, gaps, seen | min, max, sum, union | Right in any order. A gap one replica records stands for the cluster, which errs toward doubt | Unchanged |
| `namedResources` | The newest flush's list wins | Replica A learns a `resourceNames` pattern up to one refresh (5m) before B. B still keys requests without names. If A's `since` stands, a named grant used only through B in that stretch reads `Unused` | A pattern's `since` is the latest of the `since` every flush reported for it and the `end` of every flush that came without it. A pattern new to the window starts no earlier than the stored `end`. A pattern is never dropped. One collector gets today's result |
| The quiet-gap clock (`lastEvent`) | Process memory, started from the stored `end` | An API server keeps one connection, so a replica can get nothing for 10 minutes while the other is busy, and would record a silence that did not happen | Before it records a quiet gap, the collector reads the cluster's window again and measures the silence from the later `end` |
| Stage pairs and the redelivery set | Process memory, saved as the cursor's `pending` | A request whose two stages reach different replicas, or a batch sent again to the other replica, counts twice | Accepted and documented. It raises a count and cannot make an `Unused` |

Both rules live in `MergeWindow` and the collector, so they also hold for two collectors on one SQLite file. A property test merges random deltas in every order and expects one window.

A pull source keeps one collector. Two collectors on one EKS log count every record twice and skip none, so the chart keeps one replica and `Recreate` for `eks` and `file`.

`Collector.Run` reads the whole usage table at start to learn the window, and drops the rows. It reads the window alone through the new `Window`, and `Usage` leaves the collector's interface.

### Selecting the backend

| Option | Verdict |
|---|---|
| `--db` takes a path or a `postgres://` URL | Chosen. One flag, the default is unchanged, and nothing new to forget for SQLite |
| `--store postgres` with a flag per part | Rejected. Six flags, and a password flag someone will ask for |
| `DATABASE_URL` only | Rejected. It invites the password into the URL |

The password never rides on a command line. A URL with one is refused, with a message that names `--db-password-file` and `PGPASSWORD`. The file is read at every new connection, so a rotated Secret needs no restart. Other `PG*` variables, such as `PGSSLROOTCERT`, work as the driver reads them. The tool sets `sslmode=verify-full` when the URL names none. `lib/pq` defaults to `require`, which encrypts without checking the certificate, and its changelog says the default may weaken to `prefer`.

Driver: `lib/pq`. It costs a tenth of `pgx` in the binary and brings no module of its own. Both stores then go through `database/sql`, which is what lets them share `flush`. `pgx` would save one round trip a statement and add pipelining. A flush is seven statements every 10 seconds, so that is not worth 3 MiB. The choice is cheap to reverse: the driver is named in one file, with its error type and its array helper.

Each collector holds one connection, and `serve` at most four. A fleet near `max_connections` puts PgBouncer in transaction mode in front, which works because the lock lives in a transaction and the store keeps no session state.

Migrations:

- One schema text for both stores, rendered per dialect: `BYTEA`, the collation and the usage key differ. The list of added columns is shared. The suite compares the columns both stores end up with.
- Postgres migrates in one transaction under an advisory lock taken as its own statement, because many collectors start at once.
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

The false-`Unused` rule for stored RBAC. A grant can change after the snapshot was taken. Then a narrowed rule drops a permission added since, a binding that gained a subject reads as removable, and a grant reads `Redundant` beside a grant that is gone. Fresh usage does not help, because it shows what was used and not what is granted now. The rule:

- Every view rests on RBAC with an age. For stored RBAC the database computes `now() - checked_at`, so clock skew between a cluster and the central host does not count.
- Past `--max-rbac-age` (15m, three refreshes) the caller sets `Options.RBACStale` to a reason such as "RBAC was last read 2h 10m ago: the collector of this cluster has stopped reporting". `analyze` treats it as it treats a log unread for more than half the window: `Unused` and `Redundant` read `Unobservable` with that reason, and there is no narrowed rule, no removal, no "Remove first" or "Narrow first" row and no plan. A test asserts that a stale view proposes nothing.
- The page still draws the map, dated, with the reason in the amber strip. `report --rbac stored` and `generate --rbac stored` refuse a stale snapshot and exit.
- The same rule covers live reads. `serve` already keeps its last good view while API reads fail, with a warning and no bound. After 15 minutes of failed reads that view stops reading `Unused` too.

`report` and `generate` read RBAC fresh by default, as today. The state-ownership row becomes: the cluster owns RBAC, a collector may store a copy with the time the database saw it, and a reader of the copy checks its age before it trusts it.

The observability table gains a row:

| Match | Why |
|---|---|
| every permission, when the RBAC the view rests on was read more than `--max-rbac-age` ago | The grant may have changed since, so nothing is proposed |

### What the operator sees

- **One cluster.** The page is the same as today, with no switcher.
- **`serve --all-clusters`, a switcher.** The cluster's name in the header opens the list of clusters, each with a dot for a stale one. The choice is in the hash (`cluster=prod-eu`) beside the idle threshold and the camera.
- **`serve --all-clusters`, a fleet overview.** The landing screen, in the map's own language and not a table. The operator rejected tables in phase 2b. One ring per cluster, its arc the share of never-used permissions that can go, a small triangle when a Critical or High one is among them, dimmed when stale. Hover shows the card: observed since, last event, sources, RBAC age, removal candidates, dangerous, excepted. A click opens that cluster's map.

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
| Default values | Byte for byte what trunk renders. `make chart-check` compares against a stored rendering |
| `database.url` set | No PVC. The UI, if enabled, is its own one-replica Deployment. `eks` and `file` keep one replica and `Recreate` |
| `webhook.replicas` 2 or more | A rolling update, a PodDisruptionBudget and a spread over nodes. Refused without `database.url` |
| `central.enabled` | Only the UI Deployment, its Service and NetworkPolicy. No collector, no ClusterRole, no ServiceAccount token |

`docs/deploy.md` gains Postgres (the database, the two roles and their grants, the URL, the password, TLS, PgBouncer), webhook HA, the central page, and moving a cluster from SQLite.

Capacity, inferred from the measured flush times: a cluster's flushes run one at a time, so at 11 ms a round trip a cluster commits about 6 flushes a second. Up to `maxConcurrentBatches` (4) batches share a commit, which is about 25 batches a second. An API server sends at most 10 a second by default. Keep the database within about 2 ms of a webhook collector.

Trust: every collector login can write every cluster's rows, and so could turn another cluster's used grant into `Unused`. One database is one trust domain.

What stays as it is for one cluster on SQLite:

- No new flag is required, and every default is today's.
- The PVC, the second container and live RBAC stay.
- The binary grows 0.36 MiB.
- `go test ./...` needs no Postgres. The Postgres half of the suite runs when `KRG_TEST_POSTGRES` is set, as it is in CI.
- The SQLite flush keeps its statements. Its benchmark guards the time.

### PRs

Landing order: 6.1, 6.6, 6.2, 6.3, 6.4, 6.5, 6.7, 6.8, 6.9, 6.10.

```mermaid
flowchart LR
  trunk --> p61[6.1] --> p62[6.2] --> p63[6.3]
  trunk --> p66[6.6]
  p63 --> p64[6.4] & p65[6.5] & p610[6.10]
  p65 & p66 --> p67[6.7]
  p67 --> p68[6.8]
  p64 & p67 --> p69[6.9]
```

6.1 and 6.6 branch from trunk and touch no common file. 6.2 and 6.3 wait for 6.1, because all three edit `internal/store` and the collector. 6.4, 6.5 and 6.10 branch from 6.3 and are independent of each other. 6.7 waits for 6.5 and 6.6. 6.9 waits for 6.4 and 6.7.

| PR | Change | Depends on | Files it may touch |
|---|---|---|---|
| 6.1 | One store boundary, no behaviour change | none | `internal/store/`, `internal/collect/`, `internal/ui/{ui,exceptions}.go`, `cmd/kuberbacguard/` |
| 6.2 | A window merge that is right for several writers | 6.1 | `internal/store/merge.go`, `internal/collect/` |
| 6.3 | The Postgres store behind `--db` | 6.1, 6.2 | `go.mod`, `go.sum`, `internal/store/`, `internal/audit/`, `cmd/kuberbacguard/`, `.github/workflows/ci.yaml`, `Makefile` |
| 6.4 | Chart: Postgres and webhook HA | 6.3 | `charts/`, `hack/chart-check.sh`, `hack/e2e-incluster.sh`, `hack/k3s/`, `docs/deploy.md` |
| 6.5 | Stored RBAC and workloads | 6.3 | `internal/store/`, `internal/collect/`, `internal/kube/`, `cmd/kuberbacguard/{collect,report,generate}.go` |
| 6.6 | RBAC has an age, and stale RBAC proposes nothing | none | `internal/analyze/`, `internal/report/`, `internal/ui/ui.go`, `internal/ui/web/`, `cmd/kuberbacguard/serve.go`, `docs/plan.md` (the observability table) |
| 6.7 | `serve --all-clusters` and the switcher | 6.5, 6.6 | `internal/ui/`, `cmd/kuberbacguard/serve.go`, `internal/store/clusters.go`, `hack/e2e-ui.sh` |
| 6.8 | Fleet overview | 6.7 | `internal/ui/` |
| 6.9 | Chart: `publishSnapshot` and the central install | 6.4, 6.7 | `charts/`, `hack/chart-check.sh`, `hack/e2e-central.sh`, `docs/deploy.md`, `docs/architecture.md`, `README.md` |
| 6.10 | `copy` between stores | 6.3 | `cmd/kuberbacguard/{main,copy}.go`, `internal/store/`, `docs/deploy.md` |

A PR is done when its unit, live and perf boxes are all checked. Each perf box names a baseline to measure on trunk first with the probe the PR adds. The numbers given here are this plan's own runs, or the last ones the docs record.

#### 6.1 One store boundary, no behaviour change

- [ ] Depends on: nothing. Branches from trunk.
- [ ] Files: `internal/store/` (`store.go`, `merge.go`, `sqlite.go`, `exceptions.go`, `clusters.go`, `storetest/`), `internal/collect/collect.go`, `internal/ui/{ui,exceptions}.go`, `cmd/kuberbacguard/{collect,report,serve}.go`.
- [ ] The change: the three interfaces and their `Open` functions, `MergeUsage` cut out of `flush`, `Window`, a typed "no schema yet" error in place of the string match, and the behaviour tests of `sqlite_test.go` moved into a suite that takes any store. The collector reads the window, not the usage table, at start.
- [ ] You see: nothing new. No command names `*store.SQLite`.
- [ ] Unit: the suite passes against SQLite with every moved test, and `go test ./...` is green with no test deleted. `MergeUsage` table test: counts add, first and last seen widen, groups union, common groups intersect.
- [ ] Live: `make e2e` on kind passes the phase 1 predicate, 11 of 11, and `make e2e-k3s-ui` passes unchanged.
- [ ] Perf: Flush p50 into 20,000 stored rows, by `go test -bench Flush -count 5 ./internal/store/storetest`, which this PR adds. Trunk measured here: 11.6 ms at 400 keys, 124.7 ms at 5,000. Fails above 15 ms or 160 ms. Binary: trunk 36.57 MiB, fails above 36.67 MiB.

#### 6.2 A window merge that is right for several writers

- [ ] Depends on: 6.1.
- [ ] Files: `internal/store/merge.go` and its tests, `internal/collect/collect.go` and `window_test.go`.
- [ ] The change: the `namedResources` rule and the quiet-gap reread from [what several writers share](#what-several-writers-of-one-cluster-share).
- [ ] You see: two collectors on one database give the report one collector gives on the same events.
- [ ] Unit: a property test merges random window deltas in every order and gets one window. A pattern one writer has and the other lacks is never dated before the other's last flush, and a test that fails on trunk shows a named grant used only through the second writer reading `Unobservable`, not `Unused`. One writer gets today's `namedResources`. A collector that saw nothing for 10 minutes while the store's `end` moved records no quiet gap, and records one when the store was silent too.
- [ ] Live: split `internal/audit/testdata/kind-events.jsonl` into two files by audit ID, so both stages of a request stay in one file. Two `collect --mode file --no-snapshot --quiet-gap 0` processes read one file each into one SQLite database at the same time. Pass: `report --format json` equals the report of one collector on the whole log, `sources` apart.
- [ ] Perf: the 6.1 benchmark, same failing numbers. `Window` reads in a 10,000-event run with no silence: 1, at start. Fails at 2.

#### 6.3 The Postgres store behind `--db`

- [ ] Depends on: 6.1, 6.2.
- [ ] Files: `go.mod`, `go.sum`, `internal/store/{postgres.go,schema.go,store.go,storetest/}`, `internal/audit/` (the NUL rule), `cmd/kuberbacguard/` (`--db` help, `--db-password-file`), `.github/workflows/ci.yaml` (a `postgres:18` service and `KRG_TEST_POSTGRES`), `Makefile`.
- [ ] The change: `store.Open` and its two siblings accept a `postgres://` URL. The row lock, the two set-based statements, `key_hash`, the collation, the migration lock, `meta.min_version`, the error classes, the password and TLS rules.
- [ ] You see: `collect --db postgres://krg@host/krg` collects, and `report --db` the same URL prints the report SQLite prints.
- [ ] Unit: the whole suite against Postgres. The differential test: 200 random flush sequences into both stores give equal `Usage`, windows and cursors, in the same order. The contention test from the prototype, committed: four writers, shared and own keys, no lost count, event, gap or cursor, and eight writers racing the first flush. Keys with a 3 KB URL, non-ASCII names and mixed case read back the same from both. An event with a NUL counts as malformed. A URL with a password is refused, a missing `sslmode` becomes `verify-full`, and a store whose `min_version` is above the binary's is refused. Two migrations at once leave one schema.
- [ ] Live: the two-collector scenario of 6.2 into a real Postgres. Pass: the JSON report equals the SQLite one. Kill one collector with `-9` mid-run and restart it: counts equal an uninterrupted run. Rotate the password file and end the connection with `pg_terminate_backend`: the next flush commits.
- [ ] Perf: statements per Flush, counted by a `database/sql` driver wrapper in the suite: 7 at 50 keys and at 5,000. Fails at 8, or when the count grows with the keys. Flush p50 on a loopback Postgres: fails above 15 ms at 400 keys or 150 ms at 5,000 (prototype 5.2 and 53.7 ms, and 57 and 698 ms with two statements a key). SQLite: the 6.1 numbers. Binary: trunk 36.57 MiB, fails above 37.17 MiB.

#### 6.4 Chart: Postgres and webhook HA

- [ ] Depends on: 6.3.
- [ ] Files: `charts/kuberbacguard/`, `hack/chart-check.sh`, `hack/e2e-incluster.sh`, `hack/k3s/` (a one-pod Postgres for the test), `docs/deploy.md`, `Makefile`.
- [ ] The change: `database.*`, `webhook.replicas`, no PVC with a URL, the UI as its own Deployment with a URL.
- [ ] You see: `helm install --set mode=webhook --set webhook.replicas=2 --set database.url=...` runs two collectors, and losing one loses no event.
- [ ] Unit: `make chart-check`. Default values render byte for byte what trunk renders. Replicas above 1 without a URL is refused. A URL renders no PVC and no password anywhere. `eks` and `file` stay one replica with `Recreate`.
- [ ] Live, on k3s: webhook mode, two replicas, Postgres as one pod in the cluster. Run the `demo/excess` scenario and delete one replica while its watch is open. Pass: the phase 1 predicate, 11 of 11, from `report --db`, no gap in the window, and every batch answered `200` in the end. `make e2e-k3s-incluster` with default values passes unchanged in file and webhook mode.
- [ ] Perf: `kuberbacguard_flush_duration_seconds` p99 and the count of `429` answers under the e2e load. Baseline: trunk webhook mode on SQLite on the same k3s, measured first. Fails above 250 ms, or on any `429` the baseline did not have. Collector peak memory (`memory.peak`): the docs record 36 to 39 MiB for realistic batches. Fails above 48 MiB.

#### 6.5 Stored RBAC and workloads

- [ ] Depends on: 6.3.
- [ ] Files: `internal/store/` (`snapshots.go`, the schema, the suite), `internal/collect/collect.go`, `internal/kube/`, `cmd/kuberbacguard/{collect,report,generate}.go`.
- [ ] The change: the `snapshots` table in both stores, `PutSnapshot` and `Snapshot`, `collect --publish-snapshot`, and `--rbac stored` with `--max-rbac-age` on `report` and `generate`.
- [ ] You see: `report --rbac stored` prints the report with no route to the cluster.
- [ ] Unit: a snapshot round-trips through both stores with creation times, labels and annotations intact. An unchanged snapshot moves `checkedAt` and does not rewrite the body. Of two writers the later `checkedAt` wins. The age comes from the database's clock: a test with a skewed process clock reads the same age. `report --rbac stored` refuses a snapshot older than the limit, and a cluster with none.
- [ ] Live, on k3s: a collector with `--publish-snapshot`. Pass: `report --rbac stored --format json` is byte for byte `report --rbac live` taken in the same minute. Stop the cluster, wait past `--max-rbac-age 1m`: the stored report is refused with the age in the message.
- [ ] Perf: collector peak memory with and without `--publish-snapshot` on the k3s e2e cluster, trunk measured first. Fails above 16 MiB more. Stored bytes of the snapshot, recorded here. Body writes over an hour with RBAC unchanged: 1. Fails at 2.

#### 6.6 RBAC has an age, and stale RBAC proposes nothing

- [ ] Depends on: nothing. Branches from trunk.
- [ ] Files: `internal/analyze/{analyze,tables}.go`, `internal/report/`, `internal/ui/ui.go`, `internal/ui/web/`, `cmd/kuberbacguard/serve.go`, `docs/plan.md` (the observability table).
- [ ] The change: `Options.RBACStale`, `View.rbac`, `serve --max-rbac-age`, and the reason in the page's amber strip.
- [ ] You see: when the API has been unreachable for 15 minutes the map stays, dated, and nothing on it is a removal candidate.
- [ ] Unit: with the reason set, no permission reads `Unused` or `Redundant`, and the result holds no removal, no narrowed rule, no "Remove first" or "Narrow first" row and no plan, over the 500 clusters of the phase 5 property test. `Used` and `Excepted` are unchanged, and without the reason every golden report is unchanged. The view carries the age, and `/api/v1/plan` answers `409` with the reason.
- [ ] Live, on k3s: `serve --refresh 10s --max-rbac-age 1m` on the host. Stop the cluster with `k3d cluster stop`. Pass: after a minute `get secrets` of `demo/excess` reads `Unobservable` with the reason, the header says 0 removal candidates, and the strip gives the age. Start the cluster: within a refresh it reads `Unused` again.
- [ ] Perf: first request for a preset, by a timing step this PR adds to `hack/e2e-ui.sh`, against the k3s database, trunk measured first (the plan records 5, 4, 4 and 5 ms). Fails above 10 ms.
- [ ] Waits for the operator's review: it changes what the page says after 15 minutes of failed reads.

#### 6.7 `serve --all-clusters` and the switcher

- [ ] Depends on: 6.5, 6.6.
- [ ] Files: `internal/ui/{ui,exceptions,plan}.go`, `internal/ui/web/`, `cmd/kuberbacguard/serve.go`, `internal/store/clusters.go`, `hack/e2e-ui.sh`.
- [ ] The change: `--all-clusters`, `GET /api/v1/clusters`, `?cluster=`, inputs and views cached per cluster with `--clusters-in-memory`, stored snapshots as the RBAC of every cluster, and the switcher.
- [ ] You see: one page, and the cluster's name in the header changes the map.
- [ ] Unit: `?cluster=` is required with `--all-clusters` and checked without. An unknown cluster answers `404`. An exception written for one cluster is absent from another and makes only its own views stale. A fourth cluster opened with three in memory drops the least recent, and the next request for the dropped one rebuilds it. A cluster with no snapshot, or a stale one, gives a view with nothing `Unused`. `--all-clusters` with `--kubeconfig` or `--snapshot-file` is refused.
- [ ] Live, one cluster at a time: collect on k3s as cluster `a` with `--publish-snapshot` into Postgres and delete the cluster. Do the same on kind as cluster `b`, with a second demo ServiceAccount, and delete it. With no cluster running, `serve --all-clusters --max-rbac-age 24h` on the host. Pass: `/api/v1/clusters` lists `a` and `b`, each view passes its demo predicate, an exception in `a` leaves `b` unchanged. In headless Chrome the switcher changes the map and the hash. Without `--all-clusters` the page has no switcher and its header screenshot equals trunk's.
- [ ] Perf: one cluster, trunk measured first: first request for a preset (5 ms recorded), cold page bytes, UI peak memory (16 MiB recorded). Fails above 10 ms, above 5% more bytes, or above 20 MiB. Central: 20 copies of the k3s cluster under 20 names, `--clusters-in-memory 3`, every view opened once. Fails above 100 MiB, or when `/api/v1/clusters` takes over 50 ms.
- [ ] Waits for the operator's review: new flag, new control in the header.

#### 6.8 Fleet overview

- [ ] Depends on: 6.7.
- [ ] Files: `internal/ui/ui.go` (summaries), `internal/ui/web/`, their tests.
- [ ] The change: the landing screen of `--all-clusters`, and the background summaries behind it. It starts with a throwaway prototype of two or three variants behind one switcher, on the two-cluster store of 6.7, for the operator to pick from.
- [ ] You see: every cluster as one ring, which one needs attention, and which one has stopped reporting.
- [ ] Unit: a summary equals the counts of that cluster's default view. Summaries are computed one at a time and survive the eviction of the inputs. A stale cluster has no counts and says why. The front-end model, run with node: ordering, the stale state, the card's numbers.
- [ ] Live, in headless Chrome on the store of 6.7: two rings. The card's numbers equal each cluster's own header. With `--max-rbac-age 1m` both dim and show the age. A click opens the map, Escape returns, and a keyboard-only pass reaches every cluster.
- [ ] Perf: time until every summary of 20 clusters is filled. Fails above 20 times one view build, measured first in 6.7. Page weight: fails above 10 KB gzipped more than 6.7.
- [ ] Waits for the operator's review: a new screen.

#### 6.9 Chart: `publishSnapshot` and the central install

- [ ] Depends on: 6.4, 6.7.
- [ ] Files: `charts/kuberbacguard/`, `hack/chart-check.sh`, `hack/e2e-central.sh`, `docs/deploy.md`, `docs/architecture.md`, `README.md`, `Makefile`.
- [ ] The change: `publishSnapshot`, `central.enabled`, and the docs for both.
- [ ] You see: a UI-only release that lists every cluster writing to the database.
- [ ] Unit: `make chart-check`. `central.enabled` renders no collector, no ClusterRole and no token mount. `publishSnapshot` adds `list` on pods, ReplicaSets and Jobs and no other verb. Default values still render what trunk renders.
- [ ] Live, `make e2e-central`, one cluster at a time, Postgres as one container on the host: k3s `a` with the chart and `publishSnapshot`, the scenario, cluster deleted. k3s `b` the same, plus a release with `central.enabled`. Pass through a port-forward: both clusters listed, `b` passes its predicate, `a` reads nothing `Unused` and gives its RBAC age, and `kubectl auth can-i --list` for the central pod's ServiceAccount shows no grant of the chart's.
- [ ] Perf: the central pod's `memory.peak` with the two clusters. Baseline: the per-cluster UI's 16 MiB, measured again first. Fails above 40 MiB.

#### 6.10 `copy` between stores

- [ ] Depends on: 6.3.
- [ ] Files: `cmd/kuberbacguard/{main,copy}.go`, `internal/store/` (one export read, one import write, the suite), `docs/deploy.md`.
- [ ] The change: `kuberbacguard copy --from <db> --to <db> --cluster <name>`. One read transaction on the source takes the usage, the window, the cursors and the exceptions. One write transaction stores them. A target that already holds the cluster is refused, so a second run cannot double a count, and a failed run leaves nothing.
- [ ] You see: a cluster moves to Postgres with its weeks of observation and its exceptions.
- [ ] Unit: a copy either way gives equal `Usage`, window, cursors and exceptions. A target that holds the cluster is refused and unchanged. A write that fails halfway leaves the target empty.
- [ ] Live, on k3s, file mode on SQLite: run the first half of the scenario, `copy` to Postgres, point the collector at Postgres, run the second half. Pass: the predicate holds on Postgres and every count equals an uninterrupted SQLite run, because the cursor travelled with its counts. A second `copy` is refused.
- [ ] Perf: time and peak memory to copy a cluster of 20,000 rows from SQLite to a loopback Postgres. A new command has no trunk baseline, so the bound is absolute: fails above 2 s or 100 MiB.

### Review gates

6.6, 6.7 and 6.8 change what the operator sees and wait for review before merge. 6.4 and 6.9 add chart values whose defaults render what trunk renders. 6.3 widens what `--db` accepts and changes no existing run.

### Open product questions

No run settles these. Each has a recommendation, and the plan above assumes it.

| Question | Recommendation |
|---|---|
| The overview's form: rings, a list, or the switcher alone | Rings, in the map's language. Decide in the prototype round of 6.8. If the fleet is three clusters, stop after 6.7 |
| Should stale RBAC also silence today's one-cluster page after 15 minutes of failed API reads | Yes. It is the same hazard, and one rule is easier to trust than two. If not, 6.6 limits the rule to stored snapshots |
| 15 minutes as the age limit, and a stale cluster still drawn | Yes to both. Three missed refreshes is a collector that is down, and a dated map still answers who can do what |
| One exception for the same identity in every cluster | No. It would hide findings in clusters its author never opened. Revisit when someone excepts the same add-on a third time |
| Who may see or except which cluster | One allow list for the page, as today. Run one central page per trust domain |
| Collectors of different owners in one database | One database per trust domain, written in the docs. Row-level security by database role later, if a fleet needs it |
| Is `copy` wanted | Yes, if a cluster with more than a week of observation moves. Otherwise cut 6.10. A fresh window on Postgres is a week of waiting, not a defect |
| File mode on several control-plane nodes | Cut. Confirm that webhook HA covers every cluster with more than one API server |

### Unproven

- A real network. The delays came from a local proxy, and no managed Postgres, PgBouncer or version other than 18.7 was tried.
- Webhook HA end to end. That an API server stays on one replica, that the quiet-gap reread removes the false silence, and what a batch sent again to the other replica does are reasoned from the code. No cluster was run.
- The `namedResources` rule and the stale-RBAC rule are designed, not prototyped.
- The size of a stored snapshot, and the collector's memory when it lists workloads on a large cluster.
- `lib/pq` when a password rotates and when a connection dies during a commit.
- The `serve` baselines were not measured again, because they need the k3s database. The perf boxes of 6.6 and 6.7 cite the last recorded values.
- Each latency row is one run of 2 to 30 flushes, with a load average of 2.5 on 10 cores. The decisions rest on gaps of ten times or more.

### Out of scope for phase 6

- File mode on several control-plane nodes, and `store.Remote`.
- A kube context per cluster in `serve`.
- Exceptions across clusters, per-viewer or per-cluster access, and row-level security.
- More than one `serve` replica.
- Comparing clusters, such as the same role drifting between two.
- Any change to the SQLite schema's primary key.

### Review record (6)

None yet. Phases 1 to 4 were interrogated by two or three models before the build. This section has not been.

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
