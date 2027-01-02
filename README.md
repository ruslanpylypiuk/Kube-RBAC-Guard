<div align="center">

<img src="assets/icon.svg" width="150" alt="KubeRBACGuard logo: the Kubernetes logo on a shield over two crossed swords">

# KubeRBACGuard

**Find the Kubernetes RBAC permissions nobody uses, from what your cluster actually did.**

**[Documentation](https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/)**

<pre>
✅ Built on audit logs          ✅ Read-only, no cluster writes    ✅ Single static binary
✅ File or webhook collection   ✅ Helm chart + Prometheus         ✅ Narrower-rule suggestions
✅ kind, k3s, kubeadm           ✅ JSON and Markdown reports       ✅ Never guesses "Unused"
✅ EKS audit log from CloudWatch Logs, read-only
</pre>

---

[![CI](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/actions/workflows/ci.yaml/badge.svg)](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/actions/workflows/ci.yaml)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/ruslanpylypiuk/Kube-RBAC-Guard/badges/coverage.json)](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/actions/workflows/ci.yaml?query=branch%3Amain)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ruslanpylypiuk/Kube-RBAC-Guard/badge)](https://scorecard.dev/viewer/?uri=github.com/ruslanpylypiuk/Kube-RBAC-Guard)
[![Docs](https://img.shields.io/badge/Docs-website-f2b53a)](https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-1.35%2B-326CE5?logo=kubernetes&logoColor=white)

<p align="center">
  <a href="#quick-start">Quick start</a> •
  <a href="#how-it-works">How it works</a> •
  <a href="#workflows">Workflows</a> •
  <a href="#run-it-in-your-cluster">Run in a cluster</a> •
  <a href="#configuration">Configuration</a> •
  <a href="#safety-first-verdicts">Safety</a> •
  <a href="#roadmap">Roadmap</a> •
  <a href="docs/architecture.md">Architecture</a> •
  <a href="https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/">Docs</a>
</p>

<img src="docs/images/ui-map.png" width="100%" alt="The web UI in its dark theme: a map of one cluster's workloads by namespace. Each has a ring that shows its share of unused permissions, and a triangle marks dangerous access.">

<sub>Every workload of a cluster. The amber part of a ring is the share of its permissions that went unused, and a triangle marks dangerous access.</sub>

<img src="docs/images/ui-finding.png" width="100%" alt="A StatefulSet is selected. The map shows its ServiceAccount, the ClusterRole it is bound to, and the verbs on each resource, with unused ones in amber and excepted ones in grey. The panel lists its dangerous permissions with the action for each.">

<sub>One workload: how it gets each permission, what it used, and which dangerous ones to remove.</sub>

&nbsp;

</div>

# Least privilege, based on evidence

Roles accumulate permissions. Nobody removes them, because nobody can prove which ones are unused. KubeRBACGuard records every request the API server authorizes over an observation window, compares that usage with every Role, ClusterRole and binding, and tells you rule by rule what can go.

✅ **Evidence, not guesses -** Every verdict comes from requests the API server actually authorized.</br>
✅ **Safe by design -** Permissions the audit log cannot observe are reported as such, never marked for removal.</br>
✅ **Worst first -** Unused permissions that would let an attacker read Secrets, run code or become another identity lead the report and the UI, each with an action that breaks nobody else. Where the log cannot tell, it says why instead.</br>
✅ **Actionable -** Partly used rules get the narrower rule that still allows everything observed.</br>
✅ **Cheap to run -** One counter per subject and action, not one row per event. 2,500 events become a few hundred rows.</br>
✅ **See it -** A web UI maps every workload; hover one to see what its ServiceAccount can do and what it never used, and except a rarely used permission for a week, a month or for good.</br>

&nbsp;

# Quick start

Install the CLI on Linux or macOS from a [release](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases):

```bash
VERSION=0.6.0
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
FILE=kuberbacguard_${VERSION}_${OS}_${ARCH}.tar.gz
URL=https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases/download/v$VERSION
curl -fsSLO "$URL/$FILE" -O "$URL/checksums.txt" -O "$URL/checksums.txt.sigstore.json"

grep " $FILE\$" checksums.txt | sha256sum -c   # on macOS: shasum -a 256 -c
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/.github/workflows/release.yaml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

tar -xzf "$FILE" kuberbacguard && sudo install kuberbacguard /usr/local/bin/
```

Or with Go 1.27: `go install github.com/ruslanpylypiuk/Kube-RBAC-Guard/cmd/kuberbacguard@latest`. After the plugin is accepted into the krew index: `kubectl krew install rbac-guard`. [Windows, and more on each way](docs/getting-started.md#install)

See what it finds, on a sample cluster built into the binary. You need no cluster and no audit log:

```bash
kuberbacguard demo           # print the report
kuberbacguard demo --serve   # or open it in the web UI on http://127.0.0.1:8080
```

Then point it at your API server's audit log, use the cluster for a while, then ask what went unused:

```bash
kuberbacguard collect --audit-log /var/log/kubernetes/audit.log --cluster prod --db rbac.db
# ...observation window: hours, days or weeks. Ctrl-C stops it; restarting resumes from its cursor.
kuberbacguard report --cluster prod --db rbac.db --format markdown
```

```
### ServiceAccount:demo/excess

#### RoleBinding demo/excess → Role demo/excess

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,list,watch,create,delete on pods` | Used | 6 | get, list, watch | Replace Role demo/excess rule 0 with `get,list,watch on pods` |
| 1 | `get on secrets` | Unused | 0 |  | Remove Role demo/excess rule 1 |
| 2 | `get,create on pods/exec` | Used | 2 | create, get |  |

- Rule 0 unused permissions: create pods, delete pods.
```

&nbsp;

✅ Works on any cluster where you control the API server flags</br>
✅ Needs only read access to the audit log and `list` on RBAC objects</br>
✅ Survives restarts and log rotation without losing or double-counting requests</br>

<details>
  <summary>Try it on a local cluster with audit logging</summary>

&nbsp;

You need Go 1.27, Docker and [k3d](https://k3d.io/) or [kind](https://kind.sigs.k8s.io/).

```bash
git clone https://github.com/ruslanpylypiuk/Kube-RBAC-Guard
cd Kube-RBAC-Guard

# 1) Start k3s with audit logging (the log lands in .k3s-audit/)
make k3s-up

# 2) Build and record
make build
bin/kuberbacguard collect --audit-log .k3s-audit/audit.log --context k3d-krg-k3s --cluster dev --db rbac.db

# 3) In another shell, use the cluster. Then stop collect and report
bin/kuberbacguard report --context k3d-krg-k3s --cluster dev --db rbac.db

# 4) Or run the whole scenario end to end
make e2e-k3s
```

`make kind-up` and `make e2e` do the same on kind.

</details>

&nbsp;

---

# How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/how-it-works-dark.svg">
    <img src="docs/diagrams/how-it-works-light.svg" alt="The API server's audit log or audit webhook feeds collect, which commits counts and a cursor to SQLite. report reads that usage and a read-only RBAC snapshot, and outputs Used, Unused, Unobservable and Redundant verdicts as Markdown or JSON." width="100%">
  </picture>
</p>

<sub>Edit the diagram in <a href="https://excalidraw.com">Excalidraw</a> from <a href="docs/diagrams/how-it-works.excalidraw"><code>docs/diagrams/how-it-works.excalidraw</code></a>, or change the scene in <a href="hack/diagrams/render.mjs"><code>hack/diagrams/render.mjs</code></a> and run <code>npm run render</code> there.</sub>

1. **Collect.** The audit log, at `Metadata` level, records who did what and whether RBAC allowed it, without request bodies or secrets. `collect` reads it from the log file or receives it as the API server's audit webhook.
2. **Report.** `report` reads the live RBAC objects, expands every binding into the rules it grants, and matches each recorded request against them with the API server's own rule-matching code.

Every rule gets one verdict:

| Verdict | Meaning |
|---|---|
| **Used** | At least one request in the window needed it |
| **Unused** | No request needed it. A removal candidate |
| **Unobservable** | The audit log cannot show whether this permission is needed, so its absence proves nothing. Never suggested for removal |
| **Redundant** | Everything it allowed was also allowed by another grant the subject holds; a group's grant counts only if the subject was in the group on every such request |

[Read the architecture](docs/architecture.md) • [How each verdict is decided](docs/internals/verdicts.md)

&nbsp;

---

# Workflows

<p align="center">
  <a href="#record-usage">Record usage</a> •
  <a href="#generate-a-report">Report</a> •
  <a href="#generate-least-privilege-roles">Generate roles</a> •
  <a href="#check-a-pull-request">Check a pull request</a> •
  <a href="#run-it-in-your-cluster">Run in a cluster</a> •
  <a href="#test-locally">Test locally</a>
</p>

## All workflows

```bash
# kuberbacguard [command] [flags]
kuberbacguard  demo     --serve                                            # a sample cluster in the web UI
kuberbacguard  doctor   --audit-log /var/log/kubernetes/audit.log         # is everything there that a report needs?
kuberbacguard  collect  --audit-log /var/log/kubernetes/audit.log         # tail a log file
kuberbacguard  collect  --mode webhook --listen :8443 --tls-cert-file ...  # receive the audit webhook
kuberbacguard  report   --format markdown                                  # or --format json
kuberbacguard  generate --subject ServiceAccount:demo/excess --out plan.yaml  # its own least-privilege roles
kuberbacguard  check    --after deploy/rbac/ --fail-on critical            # would this change refuse a recorded request?
kuberbacguard  serve    --listen 127.0.0.1:8080                            # web UI, /api/v1/view and exceptions
kuberbacguard  serve    --all-clusters --db postgres://krg_ui@db/krg       # the same for every cluster in one database
```

&nbsp;

----

## Record usage

The API server needs an audit policy that logs every request at `Metadata` level. Bodies are never recorded.

```yaml
# audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  - level: Metadata
```

```bash
# 1) Enable it on the API server
#    --audit-policy-file=/etc/kubernetes/audit-policy.yaml
#    --audit-log-path=/var/log/kubernetes/audit.log

# 2) Record for the observation window, with metrics on :9090
kuberbacguard collect --audit-log /var/log/kubernetes/audit.log --cluster prod --db rbac.db \
  --metrics-listen :9090

# 3) Check what it has seen so far
curl -s localhost:9090/metrics | grep kuberbacguard_events_total

# 4) Check that the log leaves nothing out, and that the RBAC and the database can be read
kuberbacguard doctor --audit-log /var/log/kubernetes/audit.log --cluster prod --db rbac.db \
  --audit-policy-file /etc/kubernetes/audit-policy.yaml
```

`doctor` prints a line for each thing a report depends on, and what to do about it. [Check a setup](docs/guides/doctor.md)

If your policy leaves requests out on purpose, give it to `collect` as well, with `--audit-policy-file`. What it may hide then reads Unobservable, not Unused. [A policy that leaves requests out](docs/deploy.md#a-policy-that-leaves-requests-out)

Pick a window that covers your slowest cycle. What the ServiceAccount of a monthly CronJob did not use in a one-week window reads Unobservable, if the login may list CronJobs. A person or a script that needs a permission once a month leaves no such trace, and it reads Unused.

&nbsp;

----

## Generate a report

```bash
# Markdown for people, grouped by subject, binding and role
kuberbacguard report --cluster prod --db rbac.db --format markdown --out report.md

# JSON for pipelines
kuberbacguard report --cluster prod --db rbac.db --format json | jq '.summary'

# Only the dangerous permissions nobody used, most dangerous first
kuberbacguard report --cluster prod --db rbac.db --format json | jq '.risks.remove'

# Offline, from an exported snapshot instead of the live API
kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields > rbac.yaml
kuberbacguard report --cluster prod --db rbac.db --snapshot-file rbac.yaml

# Include control-plane subjects, hidden by default
kuberbacguard report --cluster prod --db rbac.db --include-system

# Judge by the last 7 days alone, as the web UI does
kuberbacguard report --cluster prod --db rbac.db --idle 168h
```

Without `--idle`, `report` and `generate` read the whole stored window. A permission that is new inside it then reads `Unobservable` for good, and a confidence line counts what that keeps from `Unused`. With `--idle 168h` it is judged once it has been held for 7 days. [Judge the last days alone](docs/guides/review-a-report.md#judge-the-last-days-alone)

`report` and `generate` propose nothing when the audit log ends more than `--max-audit-lag` (default 15m) before RBAC was read: a grant added or first used since then is not in the log, so it would read `Unused`. The report says so first, and every permission that would read `Unused` reads `Unobservable`. Run `collect` to catch up, or raise the limit to accept the lag; in EKS mode, raise it with `--settle`. `serve` applies the same limit at each read. A snapshot from `--snapshot-file` has no time it was read at, so no lag is checked, and the report's confidence lines name the log's end instead.

&nbsp;

----

## Generate least-privilege roles

`generate` gives one identity the end state: a ClusterRole and a Role per namespace of its own, with a binding each, that grant what it used, what it may use that the audit log cannot show, and what exceptions keep. Never a wildcard it did not need in full, never anything it does not hold now. The diff against what it holds and the ordered steps to switch over are comments at the head of the YAML.

```bash
# One identity: ServiceAccount:<namespace>/<name> or User:<name>
kuberbacguard generate --cluster prod --db rbac.db --subject ServiceAccount:demo/excess --out plan.yaml

# Every User and ServiceAccount that holds a permission it would lose, as JSON with the steps
kuberbacguard generate --cluster prod --db rbac.db --all --format json
```

```yaml
# == ServiceAccount:demo/excess: kbg-sa-demo.excess
# Creates Role and RoleBinding in demo (2 rules).
# Leaves:
#   RoleBinding demo/excess (Role demo/excess): subjects[0]; deleted at the end, as it binds no one else
# Drops, never used:
#   RoleBinding demo/excess → Role demo/excess rule 0: create,delete pods
#   RoleBinding demo/excess → Role demo/excess rule 1: get secrets
# Steps:
#   1. Create its roles and bindings. They grant nothing it does not hold now.
#        kubectl apply -f plan.yaml -l 'kuberbacguard.io/plan=kbg-sa-demo.excess'
#   ...
#   3. Take it out of the bindings it leaves. Each patch first tests the entry at its index, ...
#   6. Once it works as before, delete the bindings it left, which now bind no one.
---
apiVersion: "rbac.authorization.k8s.io/v1"
kind: "Role"
...
```

The steps create first, check, take the identity out of its old bindings with patches that refuse a binding changed since the snapshot, check again, and delete bindings only once nothing breaks. No existing role is edited, so roles other identities use stay as they are. Kubernetes' own bindings, grants through a group and control-plane identities are left alone, each with the reason. See [phase 5 in the plan](docs/plan.md#phase-5-generated-least-privilege-roles) for what goes into the rules.

&nbsp;

----

## Check a pull request

`check` replays the recorded requests against changed RBAC manifests, so a role edit that would break a workload fails in CI and not in production.

```bash
kubectl kustomize deploy/prod | kuberbacguard check --cluster prod --db rbac.db --after - --fail-on critical
```

It exits with 1 if a recorded request would be refused, or if the change grants a new permission that is rated Critical, and with 2 if the log cannot tell. `--format markdown` writes a comment for the pull request. [Set it up in GitHub Actions](docs/guides/ci-gate.md)

&nbsp;

----

## AI assistants (MCP)

`kuberbacguard mcp` lets Claude Desktop, Claude Code, Cursor, or another [MCP](https://modelcontextprotocol.io) client answer questions from the same report. It is optional, opens no port, and only reads unless you pass `--allow-writes`.

```bash
claude mcp add kuberbacguard -- kuberbacguard mcp --db "$PWD/kuberbacguard.db"
# then ask: "Which ServiceAccounts can read Secrets and never did?"
```

The assistant sees the names in your RBAC and who did what, and most assistants send that to a model provider. [Set it up, and read what leaves your machine](docs/mcp.md)

&nbsp;

----

## Run it in your cluster

The Helm chart runs the collector in one of three modes:

| Mode | Runs as | Use when |
|---|---|---|
| `file` | DaemonSet on control-plane nodes, reading the audit log through a read-only `hostPath` | One API server whose flags you control (k3s, kubeadm) |
| `webhook` | Deployment behind a Service. The API server's audit webhook posts to it over TLS, and each batch is acknowledged only after it is committed | Several API servers, or no access to the log files |
| `eks` | Deployment reading the cluster's audit log from CloudWatch Logs with `logs:FilterLogEvents` only, through IRSA or EKS Pod Identity. A first start reads the last 7 days | EKS. [Set it up](docs/deploy.md#eks) |

```bash
# 1) Install in file mode
helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 \
  -n kuberbacguard --create-namespace \
  --set mode=file --set cluster=prod

# 2) Read the report from inside the collector pod
POD=$(kubectl -n kuberbacguard get pod -l app.kubernetes.io/instance=kbg -o name | head -1)
kubectl -n kuberbacguard exec "$POD" -- kuberbacguard report \
  --db /data/kuberbacguard.db --cluster prod --format markdown > report.md
```

Webhook mode needs a serving certificate and a webhook kubeconfig on each API server. EKS mode needs control-plane `audit` logging turned on and one IAM permission. [Read the deployment guide](docs/deploy.md)

`--set ui.enabled=true` adds a web UI next to the collector, reached with `kubectl port-forward` by default, or through an Ingress with basic auth, OIDC (Dex, Keycloak, Google, Entra ID, Okta) or an authenticating proxy. [Set up the web UI](docs/deploy.md#web-ui)

The page proposes nothing from RBAC it could not read lately. When RBAC was last read with success longer ago than `serve --max-rbac-age` (default 15m), a request waits for a read. If that read fails as well, the map stays as last read, every permission that would read `Unused` reads `Unobservable`, the page says first why nothing is proposed and "not judged" in place of each count, and `/api/v1/plan` answers `409`. `serve` refuses a `--refresh` longer than `--max-rbac-age`. RBAC read from `--snapshot-file` has no age.

### Several clusters, one page

`serve --all-clusters` shows every cluster in one database. The page opens on a card per cluster, the ones that need attention first, and each opens that cluster's map. It asks no Kubernetes API: each cluster's collector stores its RBAC beside its counts (`collect --publish-snapshot`). In the chart, `publishSnapshot=true` turns that on for a collector that writes Postgres, and `central.enabled=true` installs the page as a release of its own:

```bash
helm install central oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 \
  -n kuberbacguard-central --create-namespace --set central.enabled=true \
  --set database.url=postgres://krg_ui@db.example.com:5432/kuberbacguard \
  --set database.passwordSecret.name=central-db
```

That release has no collector, no ClusterRole and no ServiceAccount token. A cluster whose collector stopped more than 15 minutes ago stays on the page and is held: nothing in it reads `Unused`, and nothing is proposed for removal. [Set up the central page](docs/deploy.md#central-page)

&nbsp;

----

## Test locally

```bash
make test                  # unit tests
make chart-check           # helm lint and template assertions
make lint                  # golangci-lint, gofmt, go mod tidy, shellcheck, actionlint, kubeconform (needs helm and shellcheck)
make vulncheck             # govulncheck on the code paths the binary reaches
make cover                 # unit tests with coverage across packages; CI fails below the floor in ci.yaml
make fuzz                  # each fuzz target for 30s (FUZZTIME=...); ./hack/fuzz.sh -l lists them
make e2e-k3s               # grant, use some, collect, assert the report
make e2e-k3s-ui            # the same, then serve the database and check the UI's view against the report
make e2e-k3s-incluster     # the same with the chart installed, in file mode with the UI and in webhook mode
make e2e-central           # two clusters on kind collect into one Postgres, and the central page shows both
```

&nbsp;

---

# Configuration

The chart's main values, with their defaults:

```yaml
# file: DaemonSet tailing the audit log. webhook: Deployment receiving the audit webhook.
# eks: Deployment reading the EKS audit log from CloudWatch Logs.
mode: file

# Cluster name recorded with every access. Pass the same name to `report`.
cluster: default

# How often counts and the resume cursor are committed, and how often RBAC is re-read.
flushInterval: 10s
snapshotRefresh: 5m

# Postgres instead of SQLite on the volume, without a password in the URL.
database:
  url: ""

# Store the cluster's RBAC in the database, for the central page.
publishSnapshot: false

# The central page: a release that runs only the UI, for every cluster in database.url.
central:
  enabled: false

file:
  # Host directory with the audit log, mounted read-only.
  auditLogDir: /var/log/kubernetes
  # Without a saved cursor, start at the beginning or the end of the log.
  start: beginning

webhook:
  # Larger batches get 413. The API server sends about 0.5 MiB per 400-event batch.
  maxBodyBytes: 2097152
  # Batches decoded at once. Another waits 5s, then gets 429 and is retried.
  maxConcurrentBatches: 4
  tls:
    secretName: ""

eks:
  clusterName: ""
  region: ""
  # History read at the first start, and the two read passes for records
  # that reach CloudWatch Logs late. The passes are saved in the cursor.
  since: 168h
  settle: 5m
  late: 1h
  margin: 2m

# IRSA: eks.amazonaws.com/role-arn. EKS Pod Identity needs none.
serviceAccount:
  annotations: {}

# An empty peer list admits nobody to that port.
networkPolicy:
  enabled: false
  webhookFrom: []
  metricsFrom: []

# Measured peak under the worst allowed webhook load: 87-93 MiB.
goMemLimit: 100MiB
resources:
  limits:
    cpu: 200m
    memory: 128Mi
```

[See all values](charts/kuberbacguard/values.yaml)

&nbsp;

---

# Safety-first verdicts

A false "Unused" would tell you to delete a permission that is in use. Each case below was reproduced on a real cluster during design review, and the tool handles it explicitly:

| Case | What the audit log shows | What KubeRBACGuard does |
|---|---|---|
| `kubectl exec` | Only `get pods/exec`, though `create` is also checked | Counts the implied `create` as used |
| Server-side apply of a new object | Only `patch`, though `create` is also checked | Counts the implied `create` as used |
| Impersonation (`--as`) | The impersonator as the user | Credits the impersonated user, and the impersonator's `impersonate` grant separately |
| `bind`, `escalate`, `approve`, `sign`, `use`, and any verb other than get, list, watch, create, update, patch, delete, deletecollection, impersonate | Never logged as request verbs | Unobservable |
| Kubelet endpoints (`nodes/metrics`, `nodes/log`, ...) | A SubjectAccessReview with no body | Unobservable |
| Non-resource URLs such as `/metrics` behind kube-rbac-proxy, controller-runtime, the scheduler or controller-manager | A SubjectAccessReview from that server, without the path | Unobservable unless the subject requested the URL itself |
| A binding or role created inside the window | Nothing from before it existed | Unobservable, with how long it existed |
| A rule or a subject added inside the window to an older role or binding | Nothing from before it was added, and Kubernetes does not date it | Unobservable, by the date of the collector's read that found it. What the role or binding granted before is judged as usual. [What no read shows](docs/internals/verdicts.md#when-a-grant-last-changed) |
| The log unread for more than half of the window | Nothing from the gaps | Unobservable. A shorter gap is a Confidence line |
| Controllers and other clients that watch | Only `watch`, if none restarted in the window, though they `list` first at startup | Never calls `list` unused where the same identity watches. Keeps it when narrowing |
| Rules with `resourceNames` | Object names | Matched by name. Unobservable if names were not recorded all window |
| Watches, exec, webhook retries | Two stages per request, redelivered batches | Counted once, keyed on more than the client-supplied `Audit-ID` |

[Every rule that prevents a false Unused](docs/internals/verdicts.md#rules-that-prevent-a-false-unused) • [Read the design review](docs/plan.md#review-record)

&nbsp;

---

# Supported clusters

| Cluster | Audit source | Status |
|---|---|---|
| kind, k3s, k3d, kubeadm | Log file or webhook | ✅ Tested |
| EKS | CloudWatch Logs `/aws/eks/<cluster>/cluster` | ✅ Tested on EKS 1.35 with the collector outside the cluster. Running it in the cluster with its own IAM role is not tested yet |
| AKS | Diagnostic setting `kube-audit` (not `kube-audit-admin`, which omits reads) | Later |
| GKE | Cloud Logging, with Data Access logs on | Later |

&nbsp;

# Roadmap

- [x] **Phase 1.** Audit log collection, rule matching, verdicts, narrowing suggestions, JSON and Markdown reports
- [x] **Phase 2.** In-cluster collection in file and webhook mode, Helm chart, Prometheus metrics
- [x] **Phase 2b.** Web UI: `serve` with sign-in, an interactive map of who uses what, and exceptions
- [ ] **Phase 3.** EKS log source from CloudWatch Logs (done). Still to do: a run in an EKS cluster with its own IAM role. AKS and GKE later
- [x] **Phase 4.** Dangerous-permission catalogue, so risky and unused grants come first, each with the safe action
- [x] **Phase 5.** Generated least-privilege Roles with `generate` and the web UI's "Generate roles" button
- [x] **Phase 6.** Postgres store that several collectors and clusters share, webhook HA in the Helm chart, `copy` between SQLite and Postgres, RBAC stored per cluster (6.13), one page for every cluster in the database (6.14), a fleet overview as its landing screen (6.15), and the chart for it (6.16), all done ([plan](docs/plan.md#phase-6-postgres-store-and-multi-cluster-view))
- [ ] **Phase 7.** A date for every rule and every binding subject, so a permission added while a collector reads the cluster's RBAC does not read `Unused`. Done: the collector records when it first read each rule and subject, and one that is new inside the window reads `Unobservable` by itself. `--idle` on `report` and `generate` judges it once it is older than the threshold, and the web UI says from which day it can be judged ([plan](docs/plan.md#phase-7-date-rules-and-binding-subjects), with [what remains after it](docs/plan.md#what-remains-after-phase-7))
- [x] **Phase 8.** `check`, a gate for pull requests that change RBAC: it replays the recorded requests against the proposed manifests ([plan](docs/plan.md#phase-8-a-gate-for-rbac-changes))
- [ ] **Phase 9.** Designed, not built: denied requests kept and shown, so a cut that breaks a workload is seen soon after it ships, and Prometheus gauges for how a cluster's RBAC drifts ([plan](docs/plan.md#phase-9-denied-requests-and-drift))

&nbsp;

# Documentation

Read it at [ruslanpylypiuk.github.io/Kube-RBAC-Guard](https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/), with search, or here in the repository:

| Document | What's in it |
|---|---|
| [Documentation index](docs/README.md) | Every page, by what you want to learn |
| [Quick start](docs/getting-started.md) | Install the tool, record usage, read the report, and open the web UI |
| [Architecture](docs/architecture.md) | Components, the path from an audit event to a verdict, state ownership, deployment shapes |
| [Verdicts](docs/internals/verdicts.md) | How each verdict is decided, and every rule that prevents a false `Unused` |
| [Audit sources and cursors](docs/internals/sources.md) | The log file, webhook and EKS sources: resuming, rotation, late records, and how a gap is recorded |
| [The observation window](docs/internals/window.md) | Start and end, gaps and quiet time, object names, cluster identity, several collectors of one cluster |
| [The store](docs/internals/store.md) | Schema, SQLite and Postgres, the flush transaction, merge rules, concurrency |
| [Report, generated roles, and the web UI](docs/internals/report-generate-ui.md) | What `report`, `generate`, `check` and `serve` add on top of the analysis |
| [Security model](docs/internals/security.md) | What the tool can read and store, credentials, the web UI, the chart's RBAC and network surface |
| [Glossary](docs/glossary.md) | Window, cursor, gap, grant, and the other terms |
| [Contributing](docs/contributing.md) | Building, test layout, Postgres and fuzz tests, end-to-end scripts, CI checks |
| [Deployment](docs/deploy.md) | File, webhook and EKS mode setup, TLS, the EKS IAM policy, NetworkPolicy, the web UI and its sign-in modes, measured memory |
| [Plan and review record](docs/plan.md) | Data shapes, phases, adversarial review findings |

&nbsp;

### How it is built

KubeRBACGuard is written with the help of AI coding tools, such as Claude and Antigravity. A human designs the architecture. Every change is reviewed by hand and by LLM-as-a-judge review before it merges.

&nbsp;

### Acknowledgments

The RBAC rule matcher is adapted from [Kubernetes](https://github.com/kubernetes/kubernetes) (Apache-2.0), with attribution in the source, so matching behaves exactly like the API server.

The Kubernetes logo is a registered trademark of The Linux Foundation, used unmodified from [cncf/artwork](https://github.com/cncf/artwork). KubeRBACGuard is not affiliated with or endorsed by the CNCF or The Linux Foundation.

### License

KubeRBACGuard is released under the [Apache 2.0](LICENSE) license.
