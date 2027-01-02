# Quick start

This page takes you from an install to a list of permissions you can remove. You look at a sample report first, which needs no cluster. Then you record what your own cluster does, read its report, and generate the roles that keep only what was used.

## Install

<!-- tabs -->

#### Release binary

Linux and macOS, on amd64 and arm64. Set `VERSION` to one from the [releases page](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases).

```bash
VERSION=0.6.0
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
FILE=kuberbacguard_${VERSION}_${OS}_${ARCH}.tar.gz
URL=https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases/download/v$VERSION
curl -fsSLO "$URL/$FILE" -O "$URL/checksums.txt" -O "$URL/checksums.txt.sigstore.json"

# The archive is the one in the release (on macOS: shasum -a 256 -c)
grep " $FILE\$" checksums.txt | sha256sum -c

# The checksums come from the release workflow at that tag. Needs cosign 3 or later
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/.github/workflows/release.yaml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

tar -xzf "$FILE" kuberbacguard
sudo install kuberbacguard /usr/local/bin/
```

On Windows, download `kuberbacguard_<version>_windows_amd64.zip` from the releases page and compare the output of `Get-FileHash` with its line in `checksums.txt`.

[Verify a release](deploy.md#verify-a-release) also shows how to check the build provenance.

#### kubectl plugin

After the plugin is accepted into the [krew](https://krew.sigs.k8s.io/) index:

```bash
kubectl krew install rbac-guard
kubectl rbac-guard demo
```

Every command on this page then starts with `kubectl rbac-guard` in place of `kuberbacguard`. The index does not have the plugin yet. Until it does, install it from the manifest of a release:

```bash
kubectl krew install --manifest-url https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases/latest/download/rbac-guard.yaml
```

#### Go

You need Go 1.27.

```bash
go install github.com/ruslanpylypiuk/Kube-RBAC-Guard/cmd/kuberbacguard@latest
```

<!-- /tabs -->

If you do not want a local binary, [run the collector in the cluster](#run-it-in-the-cluster) with the Helm chart.

## See a sample report

```bash
kuberbacguard demo
```

The command reports on a small made-up cluster that is built into the binary. It needs no cluster and no network, and it leaves nothing behind. Look for these in the output:

| In the report | What it shows |
|---|---|
| `ServiceAccount:ci/deployer` under "Remove first" | A CI account that can read every Secret in the cluster and never did |
| `ServiceAccount:shop/storefront` | A `Used` rule with nothing to remove |
| `ServiceAccount:platform/cert-operator`, rule 2 | `bind` and `escalate`, which read `Unobservable` because the audit log never shows them |
| `ServiceAccount:payments/refund-report`, rule 1 | A grant from two days ago, which is too new to judge |
| `old-backup` under "Removable bindings" | A binding that nothing uses any more |

To see the same cluster in the [web UI](#open-the-web-ui), run this and open the address it prints:

```bash
kuberbacguard demo --serve
```

Try a generated role or an exception there. Everything is deleted when you stop it with Ctrl-C.

When you go on to your own cluster, `kuberbacguard doctor` checks each part of the setup and says what is missing. [Record usage](#record-usage) has the command.

## Turn on the audit log

The rest of this page is about your own cluster. You need one whose API server flags you control, such as kind, k3s, or kubeadm, and permission to `list` RBAC objects. On EKS, AWS writes the audit log for you. Follow the [EKS part of the deployment guide](deploy.md#eks) instead. To practise on your own machine, start with [a local cluster](#try-it-on-a-local-cluster).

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

After a few minutes, check that the log arrives and leaves nothing out. `doctor` takes the same flags, and the policy the API server runs with:

```bash
kuberbacguard doctor --audit-log /var/log/kubernetes/audit.log --cluster prod --db rbac.db \
  --audit-policy-file /etc/kubernetes/audit-policy.yaml
```

[Check a setup](guides/doctor.md) explains each line it prints.

If the policy has to leave requests out, give it to `collect` too, with the same flag. What it may hide then reads `Unobservable`, not `Unused`. [A policy that leaves requests out](deploy.md#a-policy-that-leaves-requests-out)

> [!IMPORTANT]
> Choose a time that covers your slowest cycle. After one week the tool cannot say what a monthly CronJob needs: it reads `Unobservable`. What a person needs once a month reads `Unused`.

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

![A StatefulSet is selected: the map shows its ServiceAccount, the ClusterRole it is bound to, and the verbs on each resource, with unused ones in amber and excepted ones in grey, and the panel lists its dangerous permissions with the action for each.](images/ui-finding.png)

If several clusters share one database, `serve --all-clusters` serves them all. Each cluster's collector must run with `--publish-snapshot`. The page opens on a card per cluster, with the ones that need attention first: clusters that have stopped reporting, then clusters whose data is too old to propose anything, then clusters with something to review. A card opens the cluster's map, and the "All clusters" button on it returns. On the map, the cluster's name in the header is a switcher, which says how old each cluster's data is.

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
