<!-- Written by `make docs-cli` from the tool's -h output. Do not edit. -->

# Command line

`kuberbacguard` is one binary with a command for each job. This page lists every flag on the `main` branch. `kuberbacguard <command> -h` prints the flags of the version you run.

```
kuberbacguard <command> [flags]
```

## demo

Report on a built-in sample cluster, or show it in the web UI with --serve. [See a sample report](../getting-started.md#see-a-sample-report) says what to look for.

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--listen string` | `127.0.0.1:8080` | With `--serve`: loopback address for the web UI |
| `--serve` | | Open the sample cluster in the web UI instead of printing its report |

</div>

## doctor

Check that the cluster, the audit log, its policy and the database are ready, and explain what is not. [Check a setup](../guides/doctor.md) explains each check and lists the exit codes.

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--audit-log string` | | **file mode.** Path of the API server audit log, of which the last 8 MiB are read |
| `--audit-policy-file string` | | The audit policy the API server runs with (its `--audit-policy-file`), to check what it keeps out of the log |
| `--cluster string` | `default` | Cluster name used by collect |
| `--cluster-uid string` | | The cluster's identity, if collect was given one (default: the UID of ClusterRole cluster-admin) |
| `--context string` | | Kubeconfig context |
| `--db string` | `kuberbacguard.db` | Database of collect: a SQLite file, or a `postgres://user@host/db` URL without a password |
| `--db-password-file string` | | File holding the password of a `postgres://` `--db` (default: `PGPASSWORD`) |
| `--eks-cluster string` | | **eks mode.** EKS cluster name; also the default `--cluster` |
| `--insecure-http` | | **webhook mode.** The collector serves plain HTTP |
| `--kubeconfig string` | | Kubeconfig (default: standard loading rules, then in-cluster) |
| `--listen string` | `:8443` | **webhook mode.** Address the collector receives audit batches on |
| `--log-group string` | | **eks mode.** Log group of the control-plane logs (default `/aws/eks/<eks-cluster>/cluster`) |
| `--mode string` | | How the audit log is collected: file, webhook or eks, as in collect (default: file with `--audit-log`, eks with `--eks-cluster`) |
| `--region string` | | **eks mode.** AWS region of the cluster (default: `AWS_REGION` or the profile's region) |
| `--snapshot-file string` | | Check RBAC read from this file (`kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields`) instead of the API |
| `--tls-cert-file string` | | **webhook mode.** TLS certificate (PEM) |
| `--tls-client-ca-file string` | | **webhook mode.** CA (PEM) of the client certificates the collector accepts |
| `--tls-key-file string` | | **webhook mode.** TLS private key (PEM) |

</div>

## collect

Read the audit log and record which permissions each subject used. [Turn on the audit log](../getting-started.md#turn-on-the-audit-log) and the [deployment guide](../deploy.md) show it in use.

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--audit-log string` | | **file mode.** Path of the API server audit log (`--audit-log-path`) |
| `--audit-policy-file string` | | The audit policy the API server runs with (its `--audit-policy-file`), stored in `--db` for every report: what it may keep out of the log reads Unobservable; read once, at the start |
| `--class-quiet-gap duration` | `6h` | **eks mode.** A silence of get, list or watch requests this long while others arrive makes that verb's grants Unobservable; 0 turns it off |
| `--cluster string` | `default` | Cluster name recorded with every access |
| `--cluster-uid string` | | The cluster's identity, stored with its window; a flush under the same `--cluster` with another identity is refused (default: the UID of ClusterRole cluster-admin in the RBAC snapshot) |
| `--context string` | | Kubeconfig context |
| `--db string` | `kuberbacguard.db` | Database: a SQLite file, or a `postgres://user@host/db` URL without a password, which webhook and eks collectors of one cluster may share |
| `--db-password-file string` | | File holding the password of a `postgres://` `--db`, read for every connection, so a rotated password needs no restart (default: `PGPASSWORD`) |
| `--eks-cluster string` | | **eks mode.** EKS cluster name; also the default `--cluster` |
| `--flush-interval duration` | `10s` | How often counts and the cursor are saved |
| `--follow` | `true` | **file and eks mode.** Keep reading; false reads what is there and stops (eks: records that reach the log late are read by the next run) |
| `--insecure-http` | | **webhook mode.** Serve plain HTTP instead of TLS |
| `--kubeconfig string` | | Kubeconfig for the RBAC snapshot (default: standard loading rules, then in-cluster) |
| `--late duration` | `1h` | **eks mode.** How far behind the late pass reads; a record that reaches the log more than `--late` minus `--margin` after its time is not read; saved in the cursor |
| `--listen string` | `:8443` | **webhook mode.** Address to receive audit batches on |
| `--log-group string` | | **eks mode.** Log group of the control-plane logs (default `/aws/eks/<eks-cluster>/cluster`) |
| `--margin duration` | `2m` | **eks mode.** How long a record may take to become searchable after it reached the log; saved in the cursor |
| `--max-body-bytes int` | `2097152` | **webhook mode.** Largest accepted batch; larger ones get 413 |
| `--max-concurrent-batches int` | `4` | **webhook mode.** Batches read at once; more wait up to 5s, then get 429 |
| `--metrics-listen string` | `127.0.0.1:9090` | Address for `/metrics` and `/healthz`; empty disables them |
| `--mode string` | `file` | Event source: file (tail `--audit-log`), webhook (receive the API server audit webhook on `--listen`) or eks (read an EKS cluster's audit log from CloudWatch Logs) |
| `--no-snapshot` | | Do not read RBAC; object names are not recorded, resourceNames grants report Unobservable, and no history of the RBAC is kept |
| `--poll-interval duration` | | **file mode.** How often the log is checked for new lines (default 1s); eks mode: how often CloudWatch Logs is searched (default 30s) |
| `--publish-snapshot` | | At every `--snapshot-refresh` also list pods and the workloads that own them, CronJobs among them, and store the RBAC and the workloads in `--db`, for report and generate `--rbac stored` |
| `--quiet-gap duration` | `10m` | A silence of the whole log at least this long is recorded as a gap; in file and webhook mode it is time nothing was written, which the log does not cover; 0 turns it off |
| `--region string` | | **eks mode.** AWS region of the cluster (default: `AWS_REGION` or the profile's region) |
| `--reset-cursor` | | **eks mode.** Replace the saved `--settle`, `--late` and `--margin`; both passes restart at the older position, so up to `--late` of records may be counted twice |
| `--settle duration` | `5m` | **eks mode.** How far behind the log's clock the head pass reads; saved in the cursor |
| `--since duration` | `168h` | **eks mode.** History read at the first start |
| `--snapshot-refresh duration` | `5m` | How often the RBAC is reread, for its object names and its history; at 1h or more, an object that changed between two reads is dated as a whole by the later one |
| `--start string` | `beginning` | **file mode.** Where to start without a saved cursor: beginning or end |
| `--tls-cert-file string` | | **webhook mode.** TLS certificate (PEM) |
| `--tls-client-ca-file string` | | **webhook mode.** Accept batches only from a caller whose client certificate this CA (PEM) signed; empty accepts any caller |
| `--tls-key-file string` | | **webhook mode.** TLS private key (PEM) |

</div>

## report

Compare recorded usage with the cluster's RBAC. [Review a report](../guides/review-a-report.md) shows it in use.

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--audit-policy-file string` | | The audit policy the API server runs with (its `--audit-policy-file`): what it may keep out of the log reads Unobservable; added to those that collect `--audit-policy-file` stored |
| `--cluster string` | `default` | Cluster name used by collect |
| `--context string` | | Kubeconfig context |
| `--db string` | `kuberbacguard.db` | Database written by collect: a SQLite file, or a `postgres://user@host/db` URL without a password |
| `--db-password-file string` | | File holding the password of a `postgres://` `--db` (default: `PGPASSWORD`) |
| `--fail-on string` | | Exit with 1 when Remove first lists a never-used permission rated critical, high or medium, or worse, and with 2 when there is no answer (default: never) |
| `--format string` | `markdown` | Output format: json or markdown |
| `--idle duration` | | Count a permission as used only if it was used within this much covered time before the window's end, such as 168h (default the whole window) |
| `--ignore-exceptions` | | Treat permissions that exceptions keep as Unused, as if no exception existed |
| `--include-system` | | Report control-plane subjects that are hidden by default |
| `--kubeconfig string` | | Kubeconfig for the RBAC snapshot (default: standard loading rules) |
| `--max-audit-lag duration` | `15m` | Propose nothing when the audit log ends this long before RBAC was read from the API: grants and requests since then are not in it |
| `--max-rbac-age duration` | `15m` | With `--rbac stored`: refuse RBAC that the collector last read from the API longer ago than this, by the database's clock |
| `--out string` | `stdout` | Output file |
| `--rbac string` | `live` | Where RBAC is read from: live (the API) or stored (`--db`, where collect `--publish-snapshot` keeps it, with no route to the cluster) |
| `--snapshot-file string` | | Read RBAC from this file (`kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields`) instead of the API |

</div>

## check

Replay recorded usage against changed RBAC manifests, to fail a pull request that would break a workload. [Check a pull request](../guides/ci-gate.md) shows it in use and lists the exit codes.

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--after path` | | Path of the RBAC manifests to check, as they will be applied: a file, a directory, or - for stdin; repeat it for more |
| `--audit-policy-file string` | | The audit policy the API server runs with (its `--audit-policy-file`): what it may keep out of the log reads Unobservable; added to those that collect `--audit-policy-file` stored |
| `--cluster string` | `default` | Cluster name used by collect |
| `--context string` | | Kubeconfig context |
| `--db string` | `kuberbacguard.db` | Database written by collect: a SQLite file, or a `postgres://user@host/db` URL without a password |
| `--db-password-file string` | | File holding the password of a `postgres://` `--db` (default: `PGPASSWORD`) |
| `--deleted path` | | Path of manifests whose RBAC objects the change deletes, unless `--after` has them too; repeat it for more |
| `--fail-on string` | | Also fail on a new permission that the catalogue of dangerous ones rates critical, high or medium, or worse (default: list them only) |
| `--format string` | `text` | Output format: text, markdown (for a comment on a pull request) or json |
| `--idle duration` | | Count a permission as used only if it was used within this much covered time before the window's end, such as 168h (default the whole window) |
| `--ignore-exceptions` | | Treat permissions that exceptions keep as Unused, as if no exception existed |
| `--kubeconfig string` | | Kubeconfig for the RBAC snapshot (default: standard loading rules) |
| `--max-audit-lag duration` | `15m` | Give no answer when the audit log ends this long before RBAC was read from the API, or this long ago with `--snapshot-file`: requests since then are not in it |
| `--max-rbac-age duration` | `15m` | With `--rbac stored`: refuse RBAC that the collector last read from the API longer ago than this, by the database's clock |
| `--namespace string` | | Namespace of the Roles and RoleBindings that name none, as in kubectl apply -n |
| `--out string` | `stdout` | Output file |
| `--rbac string` | `live` | Where RBAC is read from: live (the API) or stored (`--db`, where collect `--publish-snapshot` keeps it, with no route to the cluster) |
| `--snapshot-file string` | | Read RBAC from this file (`kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields`) instead of the API |
| `--strict` | | Also fail when the change takes away what the log cannot say is unused, and on a binding that would not apply or has no role |

</div>

## generate

Least-privilege roles and bindings for an identity, and the steps to move it to them. [Generate least-privilege roles](../guides/generate-roles.md) shows it in use.

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--all` | | Plan for every User and ServiceAccount that holds a permission the plan takes away |
| `--audit-policy-file string` | | The audit policy the API server runs with (its `--audit-policy-file`): what it may keep out of the log reads Unobservable; added to those that collect `--audit-policy-file` stored |
| `--cluster string` | `default` | Cluster name used by collect |
| `--context string` | | Kubeconfig context |
| `--db string` | `kuberbacguard.db` | Database written by collect: a SQLite file, or a `postgres://user@host/db` URL without a password |
| `--db-password-file string` | | File holding the password of a `postgres://` `--db` (default: `PGPASSWORD`) |
| `--format string` | `yaml` | Output format: yaml (kubectl applies it; the diff and the steps are comments) or json |
| `--idle duration` | | Count a permission as used only if it was used within this much covered time before the window's end, such as 168h (default the whole window) |
| `--ignore-exceptions` | | Treat permissions that exceptions keep as Unused, as if no exception existed |
| `--kubeconfig string` | | Kubeconfig for the RBAC snapshot (default: standard loading rules) |
| `--max-audit-lag duration` | `15m` | Propose nothing when the audit log ends this long before RBAC was read from the API: grants and requests since then are not in it |
| `--max-rbac-age duration` | `15m` | With `--rbac stored`: refuse RBAC that the collector last read from the API longer ago than this, by the database's clock |
| `--out string` | | Output file (default stdout; the steps then read the YAML as plan.yaml) |
| `--rbac string` | `live` | Where RBAC is read from: live (the API) or stored (`--db`, where collect `--publish-snapshot` keeps it, with no route to the cluster) |
| `--snapshot-file string` | | Read RBAC from this file (`kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields`) instead of the API |
| `--subject string` | | The identity to plan for: `ServiceAccount:<namespace>/<name>` or `User:<name>` |

</div>

## serve

Serve the web UI and its API. [Web UI](../deploy.md#web-ui) covers sign-in, exceptions, and the [central page](../deploy.md#central-page).

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--all-clusters` | | Serve every cluster in the database, with a switcher in the page, each by the RBAC its collector stored with `--publish-snapshot`; no Kubernetes API is asked |
| `--audit-policy-file string` | | The audit policy the API server runs with (its `--audit-policy-file`): what it may keep out of the log reads Unobservable; added to those that collect `--audit-policy-file` stored; read once, at the start |
| `--auth string` | `none` | Sign-in: none (loopback `--listen` only), basic, oidc or proxy |
| `--cluster string` | `default` | Cluster name used by collect |
| `--clusters-in-memory int` | `3` | **all-clusters.** How many clusters keep their views in memory; the one asked for least recently is read again when it is opened |
| `--context string` | | Kubeconfig context |
| `--db string` | `kuberbacguard.db` | Database written by collect: a SQLite file, or a `postgres://user@host/db` URL without a password; serve writes only its exceptions table, and it may not exist yet |
| `--db-password-file string` | | File holding the password of a `postgres://` `--db`, read for every connection (default: `PGPASSWORD`) |
| `--external-url string` | | **oidc.** The UI's public origin, such as `https://rbac.example.com` |
| `--health-listen string` | `:8081` | Address for `/healthz`; empty disables it |
| `--htpasswd-file string` | | **basic.** Htpasswd file with bcrypt hashes (`htpasswd -B`) |
| `--kubeconfig string` | | Kubeconfig (default: standard loading rules, then in-cluster) |
| `--listen string` | `127.0.0.1:8080` | Address for the UI and `/api/v1/view` |
| `--max-audit-lag duration` | `15m` | Propose nothing when the audit log ends this long before RBAC was read from the API: grants and requests since then are not in it |
| `--max-rbac-age duration` | `15m` | Propose nothing once RBAC was last read from the API this long ago; a request then waits for a read |
| `--oidc-allow-any` | | **oidc.** Admit every user of the issuer when no allow list is set |
| `--oidc-allowed-emails string` | | **oidc.** Comma-separated emails allowed in (email_verified required) |
| `--oidc-allowed-groups string` | | **oidc.** Comma-separated groups allowed in |
| `--oidc-client-id string` | | **oidc.** Client ID |
| `--oidc-client-secret-file string` | | **oidc.** File holding the client secret |
| `--oidc-groups-claim string` | `groups` | **oidc.** ID token claim with the user's groups |
| `--oidc-issuer-url string` | | **oidc.** Issuer URL |
| `--oidc-scopes string` | `openid,email,profile` | **oidc.** Comma-separated scopes; add groups for a groups claim |
| `--proxy-trusted-cidrs string` | `127.0.0.0/8,::1/128` | **proxy.** Comma-separated CIDRs the proxy connects from |
| `--proxy-user-header string` | `X-Forwarded-Email` | **proxy.** Request header that names the signed-in user |
| `--read-only` | | Refuse to add or remove exceptions, and offer no such action in the page |
| `--refresh duration` | `5m` | How often the view is rebuilt from the store and the API |
| `--session-key-file string` | | **oidc.** File holding 32 random bytes, base64-encoded (`openssl rand -base64 32`) |
| `--session-ttl duration` | `8h` | **oidc.** How long a sign-in lasts |
| `--snapshot-file string` | | Read RBAC from this file (`kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields`) instead of the API; the view then has no workloads |

</div>

## mcp

Answer an AI assistant's questions about the report, over stdin and stdout (MCP). [Ask an AI assistant](../mcp.md) covers the setup and what the assistant sees.

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--all-clusters` | | Answer for every cluster in the database, each by the RBAC its collector stored with `--publish-snapshot`; no Kubernetes API is asked |
| `--allow-writes` | | Let the client add and remove exceptions; it can otherwise only read |
| `--audit-policy-file string` | | The audit policy the API server runs with (its `--audit-policy-file`): what it may keep out of the log reads Unobservable; added to those that collect `--audit-policy-file` stored |
| `--cluster string` | `default` | Cluster name used by collect |
| `--context string` | | Kubeconfig context |
| `--db string` | `kuberbacguard.db` | Database written by collect: a SQLite file, or a `postgres://user@host/db` URL without a password |
| `--db-password-file string` | | File holding the password of a `postgres://` `--db` (default: `PGPASSWORD`) |
| `--idle duration` | | Count a permission as used only if it was used within this much covered time before the window's end, such as 168h (default the whole window) |
| `--ignore-exceptions` | | Treat permissions that exceptions keep as Unused, as if no exception existed |
| `--include-system` | | Show control-plane subjects that are hidden by default |
| `--kubeconfig string` | | Kubeconfig for the RBAC snapshot (default: standard loading rules) |
| `--max-audit-lag duration` | `15m` | Propose nothing when the audit log ends this long before RBAC was read from the API: grants and requests since then are not in it |
| `--max-rbac-age duration` | `15m` | With `--rbac stored`: refuse RBAC that the collector last read from the API longer ago than this, by the database's clock |
| `--rbac string` | `live` | Where RBAC is read from: live (the API) or stored (`--db`, where collect `--publish-snapshot` keeps it, with no route to the cluster) |
| `--snapshot-file string` | | Read RBAC from this file (`kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields`) instead of the API |

</div>

## copy

Copy one cluster's usage, window, cursors, exceptions, RBAC history and ServiceAccount creations to another database. [From SQLite to Postgres](../deploy.md#from-sqlite-to-postgres) shows it in use.

<div class="kbg-flags" markdown>

| Flag | Default | Description |
|---|---|---|
| `--cluster string` | `default` | Cluster name used by collect |
| `--from string` | | Database to copy the cluster from: a SQLite file, or a `postgres://user@host/db` URL without a password |
| `--from-password-file string` | | File holding the password of a `postgres://` `--from` (default: `PGPASSWORD`) |
| `--to string` | | Database to copy the cluster to, created as collect creates it; one that holds anything of the cluster is refused |
| `--to-password-file string` | | File holding the password of a `postgres://` `--to` (default: `PGPASSWORD`) |

</div>

## version

Print the version.
