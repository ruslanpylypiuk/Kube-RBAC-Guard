# Security model

KubeRBACGuard exists to reduce privilege, so it should hold little of its own. This page states what the tool can read, what it stores, how it handles credentials, and what the Helm chart exposes. It also states what the tool does not protect against, so that you can decide what to put around it.

To report a vulnerability, follow [SECURITY.md](../../SECURITY.md). To verify a release image or binary, follow [Verify a release](../deploy.md#verify-a-release).

## What the tool can do in your cluster

The tool never writes to the cluster. Every Kubernetes call it makes is a `list`, but for the two questions of [`doctor`](../guides/doctor.md), who am I and what may I do, which every authenticated user may ask and which store nothing.

| Reads | Who | Why | Code |
|---|---|---|---|
| Roles, ClusterRoles, RoleBindings, ClusterRoleBindings | `collect`, `report`, `check`, `generate`, `serve`, `mcp` | The RBAC snapshot | `LoadSnapshot` in [`internal/kube/snapshot.go`](../../internal/kube/snapshot.go) |
| Pods, ReplicaSets, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs | `report`, `check`, `generate`, `serve`, `mcp`, and `collect` with `--publish-snapshot` | To show which workload runs as each ServiceAccount, and to know [which did not run in the window](verdicts.md#workloads-that-did-not-run). Optional | `ListWorkloads` in [`internal/kube/workloads.go`](../../internal/kube/workloads.go) |

`serve --all-clusters` and `mcp --all-clusters` make no Kubernetes call. They read what the collectors stored.

The chart's ClusterRole grants exactly that and nothing else ([`templates/rbac.yaml`](../../charts/kuberbacguard/templates/rbac.yaml)). It has no `get`, no `watch`, and no write verb. By default it lists the RBAC, Deployments, StatefulSets, DaemonSets and CronJobs. Pods, ReplicaSets and Jobs are added only when the UI is enabled or `publishSnapshot` is set. `hack/chart-check.sh` compares the rendered ClusterRole of every mode with that exact rule, and checks that no rendering grants a verb other than `list`.

The tool does not read Secrets or ConfigMaps. The API server answers a `list` with whole objects, so the specification of every pod and workload, its environment variables included, passes through the tool's memory. Of a pod it keeps the name, the namespace, the ServiceAccount name, the owner reference, and when it started. Of a workload it keeps its name, its namespace, the ServiceAccount name of its pod template, how many replicas it asks for, and of a CronJob the schedule, whether it is suspended, when it was created and when it last ran (`Workload` in [`internal/rbac/workload.go`](../../internal/rbac/workload.go)). Nothing else is stored or shown.

The [central page](../deploy.md#central-page) (`central.enabled`) gets no ClusterRole at all, and its pod mounts no ServiceAccount token (`templates/ui-deployment.yaml`).

`generate` writes YAML and commands for you to run. It applies nothing itself.

## What the tool reads from the audit log

| Mode | Access | Scope |
|---|---|---|
| File | A read-only `hostPath` mount of the audit log directory on a control-plane node | Every file in that directory |
| Webhook | None. The API server sends events to it | Whatever the audit policy sends |
| EKS | `logs:FilterLogEvents` on the cluster's log group | The audit streams of that log group (`eksAuditStreamPrefix` in [`internal/source/eks.go`](../../internal/source/eks.go)) |

An audit log at Metadata level holds who did what to which object. It holds no request or response bodies. If your policy logs bodies for some requests, the tool does not keep them. The EKS reader skips them while decoding (`eventWithoutBodies` in [`internal/audit/decode.go`](../../internal/audit/decode.go)), and nothing after the normalizer carries a body.

## What the tool stores

The store holds metadata, not content.

- One row per distinct request shape: the subject, verb, API group, resource, subresource, namespace, and a count with first and last times. The groups the subject was seen in are stored with it.
- An object name only for resources that some rule restricts by `resourceNames` ([Object names](window.md#object-names)). Other object names are never stored.
- The observation window, the cursors, and the exceptions with their author and reason.
- For every role and binding its name, UID, and rules or subjects, with since when it holds each ([RBAC history](store.md#rbac-history)). `collect --no-snapshot` stores none.
- The namespace and name of every ServiceAccount the log shows created, with the time ([ServiceAccount creations](store.md#serviceaccount-creations)).
- With `collect --publish-snapshot`, the cluster's RBAC objects as the API returns them, labels and annotations included, and per workload its namespace, kind, name, ServiceAccount, and pod names.

That is still sensitive. It tells a reader which identities exist and what each can reach. Protect the database as you would protect an RBAC export.

## Trust boundaries

A verdict rests on two inputs: the audit log and the RBAC snapshot. Anyone who can change either can change a verdict. It helps to know in which direction.

| An attacker who can | Can make the tool | Cannot |
|---|---|---|
| Send events to the webhook port, with a client certificate where the webhook asks for one | Add counts, so that an unused permission reads `Used` and stays, or claim that a ServiceAccount is new, so that what it does not use reads `Unobservable` | Remove a count. No event lowers one, and none makes a permission read `Unused` |
| Send malformed or oversized batches | Raise the rejected and throttled counters, which the report shows | Exhaust memory. The body size and the number of concurrent batches are capped |
| Write to the database with the collector's access | Change any count, window, cursor, stored RBAC snapshot, RBAC history, or ServiceAccount creation | n/a |
| Write exceptions through the UI | Keep an unused permission from being proposed, under their own name | Change a count, hide a dangerous permission from the report, or except access nobody holds yet |
| Read the database or the UI | Learn who can do what, and who does it | Change anything |

Two consequences are worth stating plainly.

The webhook does not authenticate its sender by default. It serves TLS, which protects the events in transit and lets the API server verify the collector. Anyone who can reach the port can post events. A forged event can add usage, which makes a permission look needed when it is not. It can also stand in for records the log lacks, which hides a hole in it. One with an old date does not make the log cover the time since ([Start and end](window.md#start-and-end)). Two settings close that: `--tls-client-ca-file` (`webhook.tls.clientCASecret` in the chart) has the collector refuse a caller without a client certificate of that CA, and the chart's NetworkPolicy, described below, restricts who reaches the port.

The collector's database access is the trust anchor. Whoever can write usage rows decides the verdicts. That is why only `collect` holds that access, and why the UI does not.

## Database credentials

SQLite is a file. Access is file permissions. `openSQLite` creates it with mode `0660` so that the UI container, which runs as another user in the same group, can read it ([`internal/store/sqlite.go`](../../internal/store/sqlite.go)).

For Postgres, three rules are built into [`internal/store/postgres.go`](../../internal/store/postgres.go).

The URL carries no password. `pgConfig` refuses a URL that carries a password, in the user part or in a `password` or `sslpassword` query parameter. A URL on a command line is visible in the process list, in shell history, and in a pod spec. The error message names the fix and does not quote the URL. A URL that fails to parse is reported without quoting it either, because the parse error would include the password.

The password comes from a file or from the environment. `--db-password-file` names a file, and `pgConnector.Connect` reads it again for every new connection. A rotated Secret mounted as a file takes effect without a restart. Without the flag, the driver reads `PGPASSWORD`.

TLS verifies the server by default. When the URL names no `sslmode`, the tool sets `verify-full`, which checks the server's certificate and host name. The driver's own default encrypts without verifying, which does not stop an attacker in the path. A weaker mode must be written out in the URL, so it is a visible decision. Other `PG*` variables, such as `PGSSLROOTCERT`, work as the driver reads them.

### One role per command

The three store handles map to three levels of access ([Three handles](store.md#three-handles)).

| Command | Needs |
|---|---|
| `collect` | To create and alter the tables, and to read and write all of them |
| `report`, `check`, `generate`, `serve`, and `mcp` for reading | `SELECT` |
| `serve` and `mcp --allow-writes` for exceptions | `SELECT` on everything, and `INSERT` and `DELETE` on `exceptions` |

On Postgres the code does not create these roles and does not check them. The read-only handle is an ordinary connection that happens to run only reads. If you give `serve` the collector's login, the Go types still stop the UI code from writing usage, but the database would not stop anything else that obtained that login. Create a separate login for each command and grant it only its row of the table. A collector's login that does not own the tables never creates the table `history`, which it would then own. The deployment guide has [the SQL](../deploy.md#a-login-for-each-component).

## AWS credentials

EKS mode uses the AWS SDK's default credential chain (`NewEKS` in `eks.go`). In a cluster that is IRSA or EKS Pod Identity. The tool takes no access key flag. The only permission it needs is `logs:FilterLogEvents` on the cluster's log group. The deployment guide has the [IAM policy](../deploy.md#2-give-the-collector-read-access-to-that-log-group).

## Web UI

The UI shows who can do what in your cluster. Treat it as sensitive, and do not expose it without sign-in.

### Sign-in modes

[`internal/auth`](../../internal/auth) has four modes. Each is built to fail closed.

| Mode | Admits | Guards |
|---|---|---|
| `none` | Anyone who reaches the listener | `NewNone` refuses any listen address that is not loopback. The handler also refuses a `Host` header that is not loopback, which stops a page on another site from reaching it through DNS rebinding. With `kubectl port-forward`, Kubernetes RBAC on `pods/portforward` is the gate |
| `basic` | Users in an htpasswd file | Only bcrypt hashes are accepted. At most two bcrypt checks run at once, so password guessing cannot consume the CPU. An unknown user is checked against a dummy hash, so the response time does not reveal which users exist |
| `oidc` | Users your identity provider signs in, filtered by email or group | Authorization Code flow with PKCE and a nonce. The session is an AES-256-GCM sealed cookie with the `__Host-` prefix, `HttpOnly`, `Secure`, and `SameSite=Lax`. An unverified email never names the user |
| `proxy` | The user named in a header | The header is trusted only from the CIDRs in `--proxy-trusted-cidrs`. From any other address the request is refused |

The session key and the OIDC client secret are read from files (`--session-key-file`, `--oidc-client-secret-file`), not from flags.

### Response headers

`headers` in [`internal/ui/ui.go`](../../internal/ui/ui.go) sets these on every response.

| Header | Value | Stops |
|---|---|---|
| `Content-Security-Policy` | `default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'` | Loading script from elsewhere, and embedding the page in a frame |
| `X-Content-Type-Options` | `nosniff` | Content type guessing |
| `Referrer-Policy` | `no-referrer` | Leaking the UI's URL to other sites |
| `Cache-Control` on `/api/` and `/auth/` | `no-store` | A shared cache keeping a view |

The front end is embedded in the binary. The page loads nothing from another origin.

### Writes

The only write a browser can make is an exception. [Writing an exception](report-generate-ui.md#writing-an-exception) lists the checks: read-only mode, a signed-in user, a matching `Origin`, a size limit, strict JSON, and a target that some grant holds now. Names in RBAC objects and exception reasons are treated as untrusted text. A name with a control character is refused, so nobody can forge a line in the exception log.

`serve --read-only` turns every write off.

## AI assistants

`mcp` hands parts of the report to a local MCP client, and most clients send them to a model provider. [What leaves your machine](../mcp.md#what-leaves-your-machine) lists what that includes. The command opens no port. It speaks over the stdin and stdout of the process that started it, so it has no sign-in: whoever can start it can already read the database.

It only reads unless it was started with `--allow-writes`, which adds the exception tools ([Let it write exceptions](../mcp.md#let-it-write-exceptions)). The author of such an exception is what the assistant says, marked `(via MCP)`, and not a verified user as in the UI. To rule writes out in the database too, give it a login that can only `SELECT`.

`public` in [`cmd/kuberbacguard/mcp.go`](../../cmd/kuberbacguard/mcp.go) takes the database's URL and any network address out of an error before the client gets it.

## The Helm chart

### Pods

Every container in the chart runs with these settings ([`templates/_helpers.tpl`](../../charts/kuberbacguard/templates/_helpers.tpl), [`templates/deployment.yaml`](../../charts/kuberbacguard/templates/deployment.yaml), [`templates/daemonset.yaml`](../../charts/kuberbacguard/templates/daemonset.yaml)).

- `allowPrivilegeEscalation: false`
- `readOnlyRootFilesystem: true`
- `capabilities.drop: [ALL]`
- `seccompProfile.type: RuntimeDefault`

The image is built on a distroless static base with no shell (`Dockerfile`).

In webhook and EKS mode the pod runs as user 65532 with `runAsNonRoot: true`.

File mode is the exception. The API server writes its audit log as root with mode `0600`, so nothing but root can read it. The collector therefore runs as user 0 with every capability dropped, and mounts the log directory read-only. It is root in name, with no capability to use that for anything but reading files owned by root on that one mount. If your log is readable by another user, set `file.runAsUser` to it.

### Network

| Port | Listens on | Service | Authentication |
|---|---|---|---|
| Webhook, in webhook mode | All interfaces | NodePort | TLS for the server. None for the sender |
| Metrics and `/healthz` | All interfaces | ClusterIP | None |
| UI | `127.0.0.1` with `ui.auth.mode=none`, and with `proxy` when the proxy runs as a sidecar. Otherwise all interfaces | A Service only when `ui.auth.mode` is not `none` | The sign-in mode |
| UI health | All interfaces | None | None. It answers `ok` and nothing else |

The chart's NetworkPolicy is off by default (`networkPolicy.enabled`). When on, it admits ingress only from the peers you list for each port ([`templates/networkpolicy.yaml`](../../charts/kuberbacguard/templates/networkpolicy.yaml)). A port with an empty list gets no rule at all, so nothing reaches it. The template is written that way on purpose: a rule without a `from` would admit everyone.

Turn the policy on in webhook mode, and list only your control-plane nodes for the webhook port. The deployment guide explains [which addresses to list](../deploy.md#networkpolicy).

### Refused configurations

`kuberbacguard.validate` in `_helpers.tpl` makes `helm install` fail for settings that would be unsafe or would not work. The security-relevant ones follow.

- Webhook mode with neither a TLS Secret nor an explicit `webhook.insecureHTTP=true`.
- `basic` or `oidc` sign-in with no Secret for its credentials.
- `proxy` sign-in that trusts a `/0` range. Any pod could then set the user header and act as anyone.
- `proxy` sign-in that trusts addresses beyond loopback while the NetworkPolicy is off.
- `oidc` sign-in with no allowed emails, no allowed groups, and no explicit `allowAny=true`. It would admit nobody.
- `central.enabled` on a release that collects. The upgrade would remove its collector.

## What this does not cover

- The SQLite file is not encrypted at rest. Use an encrypted volume if you need that.
- A compromised control plane is out of scope. An attacker who can edit the audit log, the audit policy, or RBAC objects controls the tool's inputs.
- The metrics endpoint has no authentication. It exposes counters and timings and no subject names. Limit it with the NetworkPolicy.
- The tool keeps no record of who viewed a report. The UI logs exception writes with their author.
