# Quick start

This page takes you from an audit log to a list of permissions you can remove. You record what a cluster does, read the report, and generate the roles that keep only what was used.

You need a cluster whose API server flags you control, such as kind, k3s, or kubeadm, and permission to `list` RBAC objects. On EKS, AWS writes the audit log for you. Follow the [EKS part of the deployment guide](deploy.md#eks) instead.

To try it on your own machine first, start with [a local cluster](#try-it-on-a-local-cluster).

## Install

```bash
go install github.com/ruslanpylypiuk/Kube-RBAC-Guard/cmd/kuberbacguard@latest
```

You need Go 1.27.

> [!NOTE]
> `generate` and `serve --all-clusters` came after release 0.2.0. Until the next release, install `@main` instead of `@latest` to use them.

If you do not want a local binary, [run the collector in the cluster](#run-it-in-the-cluster) with the Helm chart.

## Turn on the audit log

The API server needs a policy that logs every request at `Metadata` level. That level records who did what. It never records request bodies, so no Secret ends up in the log.

```yaml
# audit-policy.yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  - level: Metadata
```

Start the API server with these two flags:

```
--audit-policy-file=/etc/kubernetes/audit-policy.yaml
--audit-log-path=/var/log/kubernetes/audit.log
```

## Record usage

```bash
kuberbacguard collect --audit-log /var/log/kubernetes/audit.log --cluster prod --db rbac.db
```

Leave it running while people and workloads use the cluster. If you stop it, the next run resumes where it left off.

> [!IMPORTANT]
> Choose a time that covers your slowest cycle. A permission that only a monthly CronJob uses reads `Unused` after one week.

## Read the report

```bash
kuberbacguard report --cluster prod --db rbac.db --format markdown
```

The report lists every rule each subject holds, with a verdict:

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,list,watch,create,delete on pods` | Used | 6 | get, list, watch | Replace Role demo/excess rule 0 with `get,list,watch on pods` |
| 1 | `get on secrets` | Unused | 0 | | Remove Role demo/excess rule 1 |
| 2 | `get,create on pods/exec` | Used | 2 | create, get | |

`Unused` means that no request needed the rule while the log was recorded. `Unobservable` means that the audit log cannot show whether something needs it, so the report never tells you to remove it. [Verdicts](internals/verdicts.md) explains how each one is decided.

To see only the dangerous permissions that nobody used, most dangerous first, ask for JSON:

```bash
kuberbacguard report --cluster prod --db rbac.db --format json | jq '.risks.remove'
```

## Generate the roles that remain

`generate` writes the roles one identity needs, with a binding for each. The file starts with the difference from what the identity holds now and the steps to switch over, as comments.

```bash
kuberbacguard generate --cluster prod --db rbac.db --subject ServiceAccount:demo/excess --out plan.yaml
```

KubeRBACGuard never writes to your cluster. Read `plan.yaml`, then run its steps yourself. [Generate least-privilege roles](guides/generate-roles.md) walks through the file.

## Open the web UI

```bash
kuberbacguard serve --cluster prod --db rbac.db
```

Open <http://127.0.0.1:8080>. The map shows every workload by namespace. The amber part of a ring is the share of its permissions that went unused, and a triangle marks a dangerous one.

![The map of one cluster: workloads grouped by namespace, each with a ring that shows its share of unused permissions, and triangles on the ones with dangerous access.](images/ui-map.png)

Click a workload to see how it gets each permission, which ones it used, and what to remove.

![A ServiceAccount is selected: the map shows its RoleBinding and Role with used verbs in green and unused ones in amber, and the panel lists its dangerous permissions with the action for each.](images/ui-finding.png)

If several clusters share one database, `serve --all-clusters` serves them all. Each cluster's collector must run with `--publish-snapshot`. The page opens on a card per cluster, with the ones that need attention first: clusters that have stopped reporting, then clusters whose data is too old to propose anything, then clusters with something to review. A card opens the cluster's map, and Escape returns. On the map, the cluster's name in the header is a switcher, which says how old each cluster's data is.

![The cluster switcher is open: each cluster in the database with the age of its RBAC and audit log, and a mark on the ones where nothing is proposed.](images/ui-clusters.png)

## Run it in the cluster

The Helm chart runs the collector next to the API server and keeps the database on a volume.

```bash
helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard \
  -n kuberbacguard --create-namespace \
  --set mode=file --set cluster=prod --set ui.enabled=true
```

The [deployment guide](deploy.md) covers the webhook and EKS modes, Postgres, and sign-in for the web UI.

## Try it on a local cluster

You need Go 1.27, Docker, and [kind](https://kind.sigs.k8s.io/) or [k3d](https://k3d.io/).

<!-- tabs -->

#### kind

```bash
git clone https://github.com/ruslanpylypiuk/Kube-RBAC-Guard
cd Kube-RBAC-Guard
make kind-up    # a kind cluster with audit logging on
make e2e        # builds the tool, grants permissions, uses some, and checks the report
make kind-down
```

#### k3d

```bash
git clone https://github.com/ruslanpylypiuk/Kube-RBAC-Guard
cd Kube-RBAC-Guard
make k3s-up     # a k3s cluster in Docker with audit logging on
make e2e-k3s    # builds the tool, grants permissions, uses some, and checks the report
make k3s-down
```

<!-- /tabs -->

## Next steps

- [Review a report](guides/review-a-report.md) helps you decide what to remove.
- [How it works](how-it-works.md) explains the verdicts, and why some permissions read `Unobservable`.
- [Security model](internals/security.md) lists what the tool can read and what it stores.
- [Glossary](glossary.md) defines the terms the report uses.
