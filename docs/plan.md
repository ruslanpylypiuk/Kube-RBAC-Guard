# KubeRBACGuard plan

## Goal

Record what each Kubernetes RBAC subject actually does over an observation window, then report which granted permissions were never exercised and are candidates for removal. Later phases add dangerous-permission scoring, more log sources and generated least-privilege roles. Phase 1 builds the smallest foundation those later phases plug into without a rewrite.

The worst failure is a false `Unused`: it tells someone to delete a permission that is in use. Every design choice below prefers `Unobservable` over a guess.

## Source of truth: the API server audit log

Usage can only be observed from the API server's audit log. Polling RBAC objects shows what is granted, never what is used. Every audit event carries the subject (`user`, `impersonatedUser`), the request (`verb`, `objectRef.apiGroup`, `resource`, `subresource`, `namespace`, `name`, or `requestURI` for non-resource URLs) and the authorizer decision (`authorization.k8s.io/decision`, `authorization.k8s.io/reason`).

The required audit policy is `level: Metadata` with `omitStages: [RequestReceived]`. It records no request or response bodies, so it captures no secrets.

| Cluster | How to get the log | Phase |
|---|---|---|
| kind, k3s, kubeadm | `--audit-log-path` file, tailed across rotation | 1 |
| Any self-managed cluster | `--audit-webhook-config-file` pointing at our receiver | 2 |
| EKS | CloudWatch Logs `/aws/eks/<cluster>/cluster`, stream `kube-apiserver-audit-*` | 3 |
| AKS | Diagnostic setting `kube-audit` (table `AKSAudit`). Not `kube-audit-admin`, which drops `get` and `list` | 3 |
| GKE | Cloud Logging `cloudaudit.googleapis.com/activity` and `data_access` | 3 |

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

`Verdict` is a closed enum, not a set of booleans. `Unobservable` means absence from the log proves nothing for this grant (see the observability table). `Redundant` means every request this grant allowed was also allowed by another grant the subject holds.

## Event normalization (pure, table-driven)

One audit event becomes zero or more `AccessKey`s. Each rule below comes from a run during review.

1. **Count each request once.** Watch, exec, log and proxy emit `ResponseStarted` and `ResponseComplete` with the same `auditID`. Open watches emit only `ResponseStarted`. Count `ResponseStarted` and `Panic`, plus a `ResponseComplete` whose `auditID` was not seen as `ResponseStarted` (bounded LRU of recent IDs).
2. **Count only `decision=allow`.** A denied request did not use a grant. Denied events go into `Window.eventsDenied`. A `403` with `decision=allow` (admission rejected it later) still counts, because the authorizer needed the grant.
3. **Impersonation.** When `impersonatedUser` is present, the request was authorized as that user, so it is the subject, with its groups. The impersonator gets one extra access per impersonated attribute: `impersonate` on `users`, `groups`, `serviceaccounts` (with namespace and name) or `userextras/<key>`.
4. **Implied checks.** Some requests pass a second authorization that is never logged when it succeeds. A data table adds the implied access:

   | Observed | Also counts as |
   |---|---|
   | `get pods/exec`, `pods/attach`, `pods/portforward` | `create` on the same subresource |

5. **Non-resource URLs.** Strip the query string (`/healthz?verbose=` becomes `/healthz`). This also bounds key cardinality (`/openapi/v3/...?hash=`).
6. **Subjects.** `system:serviceaccount:<ns>:<name>` parses to a ServiceAccount. Anything else is a User. Groups come from the event, because user group membership lives outside the cluster.

## Observability table

A grant is `Unobservable` when its verb or resource can be exercised without leaving an event credited to the subject. It is reported, with the reason, but never proposed for removal. This is a data table so later phases can extend it.

| Match | Why |
|---|---|
| verbs `bind`, `escalate`, `use`, `approve`, `sign`, `attest`, `request-serviceaccounts-token-audience`, `impersonate-on:*` | Checked inside another request, never logged as a request verb |
| resources `nodes/metrics`, `nodes/stats`, `nodes/log`, `nodes/spec`, `nodes/checkpoint`, `nodes/pods`, `nodes/configz`, `nodes/healthz` | The kubelet checks them with a SubjectAccessReview that has no body at Metadata level. `nodes/proxy` is partly observable (through the API server) and is treated as Unobservable when not seen |
| a `resourceNames` rule when the collector ran without an RBAC snapshot | Object names were not recorded |

## Object names

Most rules have no `resourceNames`, and keying every object name would explode cardinality on churny resources such as pods. Stock kind still has 16 of 92 roles with `resourceNames`, so dropping names is not an option either. The collector loads the RBAC snapshot at start and refreshes it every 5 minutes. It keeps `objectRef.name` in the key only for `(apiGroup, resource)` pairs named in some `resourceNames` rule. Without API access it keeps no names, and `resourceNames` grants report `Unobservable`.

## Architecture

```
 sources (pluggable)         normalize (pure)               storage              analysis (pure)           output
 ┌──────────────┐  event,  ┌──────────────────┐ AccessKey ┌──────────────┐ Usage  ┌──────────────────┐Finding┌──────────┐
 │ file tail    │  cursor  │ dedupe, filter,  │ + cursor  │ Store        │ ─────▶ │ expand grants,   │ ────▶ │ JSON     │
 │ webhook (P2) │ ───────▶ │ impersonation,   │ ────────▶ │ Flush(deltas,│        │ match rules,     │       │ Markdown │
 │ cloud (P3)   │          │ implied checks   │  batched  │ window,      │        │ classify verdict │       │ HTML (P3)│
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
- [x] PR 8: `helm lint` and `helm template` for both modes pass. The rendered ClusterRole has only `get, list, watch` on the four RBAC resources. (`make chart-check`.)
- [x] PR 9, live on k3s. File mode: the DaemonSet pod tails `/var/log/kubernetes/audit.log` on the server node. Webhook mode: k3s is started with `--audit-webhook-config-file` pointing at the chart's NodePort on `127.0.0.1`. Both modes pass the same predicate as phase 1 (`make e2e-k3s`). Restarting the collector pod mid-run in file mode leaves the verdicts unchanged. (`make e2e-k3s-incluster`: the file-mode collector is stopped, the scenario's watch runs while none is up, and the restarted pod must count it from its cursor.)

Built as planned, with these differences:

- Redeliveries are dropped by a separate bounded set of `(request, stage)` in `source.Webhook`, not the normalizer's LRU. That LRU pairs a request's stages, so it would count a redelivered single-stage event again.
- A request is identified by auditID plus requestReceivedTimestamp, user, impersonated user, verb and requestURI (`audit.RequestID`), in both the webhook set and the normalizer's stage pairing. The API server takes auditID verbatim from a client's `Audit-ID` header, so auditID alone let one request hide another and report a used grant as `Unused`.
- A failed flush stops the collector for good (it answers `500` to every waiting batch and exits), so a later flush can never commit a batch that was refused. Batches answered `500` therefore appear in `kuberbacguard_webhook_batches_total{code="500"}` only; the window records batches received and rejected.
- Rejected batches (`400`, `413`) are retried by the API server like any error (its webhook backend retries every error, about five attempts over about 80 seconds) and then dropped, so the report lists the distinct rejected batches under Confidence; the webhook remembers recently rejected bodies so retries of one batch count once. A webhook collector that starts more than a minute after its last stored event records a gap, because the API server stops retrying after about two minutes.
- The webhook reads at most 4 batches at once (others wait 5s, then get `429`, which the API server retries), caps a body at 2 MiB, and decodes one event at a time, so memory is bounded by cap times concurrency, not by events per batch. Refusals are recorded in the window and listed under Confidence. Measured peaks are in [deploy.md](deploy.md#memory).
- File mode keeps the store on one ReadWriteOnce volume, so it supports a single API server. Several API servers use webhook mode.

Out of scope for phase 2: high availability for webhook mode (needs `store.Postgres`, phase 5), and authentication of webhook callers beyond TLS and a NetworkPolicy example.

## Phase 2b: web UI

Goal: an operator opens a page and sees every Role and ClusterRole in the cluster, which of its permissions were used in the window and which were not, and drills from the cluster down to a single rule. Read-only. Sign-in with the common schemes. Nothing in the collector changes.

### Data shape: the role view

The report is subject-centric. The UI is role-centric, and it must also show roles nobody is bound to, which the report never lists. A pure function builds it from the same inputs as the report:

```
view.Build(snap rbac.Snapshot, res analyze.Result) View

View        cluster, window, confidence[], summary, roles[]
RoleView    ref{kind,namespace?,name}, system bool, aggregated bool, bound bool
            verdictCounts{used,unused,unobservable,redundant}
            rules[]     RuleView
            bindings[]  {binding ObjectRef, subjects[] Subject}
RuleView    index, rule, verdict, permissions[] {verb, apiGroup, resource, verdict, count, usedBy[] Subject}
            suggestion? (narrowed rule, target role when aggregated)
```

A permission of a role is `Used` if any subject bound to the role used it, `Unobservable` if the observability table says so, otherwise `Unused`. A role with no bindings has every rule `Unbound` in the view, a display state only, never a removal verdict (aggregated children are unbound by design). Roles the default exclusion list hides are present with `system: true` and hidden by the UI's default filter, so the toggle is client-side and needs no second analysis.

### Server: `kuberbacguard serve`

- New subcommand. It reads the SQLite file read-only (`mode=ro`; WAL lets it read while `collect` writes) and the RBAC snapshot from the API (or `--snapshot-file`), runs `analyze.Analyze` with `IncludeSystem: true` and `view.Build`, and caches the result for `--refresh` (default 30s) behind one in-flight computation.
- Routes: `GET /` (embedded static UI), `GET /api/v1/view`, `GET /api/v1/report?format=json|markdown` (the existing report, for download), `/auth/*`, `GET /healthz`. Everything but `/healthz` and `/auth/*` requires a session.
- The front end is embedded with `go:embed`, vanilla ES modules and CSS, no build step, no CDN: the CSP is `default-src 'self'`, and clusters are often air-gapped.
- In the chart it runs as a second container in the collector's pod, sharing the PVC and the ServiceAccount. A crash or OOM in the UI then never stops collection, and the RWO volume needs no second pod. `ui.enabled: false` by default.

### Authentication: `--auth`

| Mode | How | When |
|---|---|---|
| `none` | No sign-in. Refused unless `--listen` is a loopback address. | Default. `kubectl port-forward` reaches the pod's loopback, so Kubernetes RBAC on `pods/portforward` is the gate. Also local use. |
| `basic` | HTTP Basic against an htpasswd file of bcrypt hashes only (other hash types are rejected at start). Failed attempts are rate-limited per client. | Small teams behind an Ingress with TLS. |
| `oidc` | Authorization Code with PKCE, `state` and `nonce`, ID token verified against the issuer's JWKS. Works with Dex, Keycloak, Google, Entra ID, Okta. Access limited by `--oidc-allowed-groups` and `--oidc-allowed-emails` (empty both means any authenticated user, logged as a warning). | SSO. |
| `proxy` | Trusts `X-Forwarded-User` / `X-Forwarded-Groups` only from `--proxy-trusted-cidrs`. Same allow lists. | Behind oauth2-proxy, Pomerium, an Istio/Envoy ext-authz. |

Sessions (oidc): an AES-GCM sealed cookie holding subject, groups and expiry, key from a Secret, `HttpOnly; Secure; SameSite=Lax`, 8h lifetime, no server-side state, so restarts don't sign users out. Logout is a `POST` with an Origin check. Responses carry CSP, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on the API. Every authenticated user sees everything: the view has no per-user filtering, and who may see the cluster's RBAC map is decided by the allow lists.

Out of scope: Kubernetes token sign-in (TokenReview), per-namespace views by the viewer's own permissions, writes of any kind (applying a suggested rule).

## Later phases

- Phase 2 follow-up: optional audit policy rule at `level: Request` for `subjectaccessreviews` only, which makes kubelet checks (`nodes/*`) observable.
- Phase 3: EKS CloudWatch, AKS `kube-audit` and GKE sources. HTML report.
- Phase 4: dangerous-permission catalogue as a data table (`secrets get/list/watch`, `pods/exec`, `pods/attach`, `nodes/proxy`, `escalate`, `bind`, `impersonate`, `serviceaccounts/token create`, `*` on `*`, workload create in `kube-system`, webhook configuration write, CSR approve). Each finding gets a risk score. Risky and unused is the first thing to remove.
- Phase 5: generate least-privilege Role YAML and a diff against the current role. Multi-cluster store in Postgres.

## Out of scope for phase 1

Denied requests (missing permissions), Pod Security, network policy, cloud IAM mapping (IRSA, Workload Identity), and any write to the cluster.

## Review record

Interrogated by three adversaries (Claude Fable 5.2, Claude Opus 5.5, Gemini 4 Neon) on kind v1.37. Verified findings folded in above: exec implied `create`, impersonation attribution, kubelet SubjectAccessReview checks, `resourceNames` and object names, missing unobservable verbs, query strings on non-resource URLs, double-stage counting, log rotation, `RuleAllows` not importable, the `system:` prefix excluding every ServiceAccount, aggregated child roles, AKS `kube-audit-admin` dropping reads, and the original e2e never issuing `get`. Rejected: treating `decision=allow` with a `403` as unused, because the authorizer did need the grant.
