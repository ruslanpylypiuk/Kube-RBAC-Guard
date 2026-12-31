# Helm chart values

The chart is at `oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard`. The [deployment guide](../deploy.md) shows how to use these values together.

## The values you set first

| Value | Default | Set it to |
|---|---|---|
| `mode` | `file` | Where the audit log comes from: [`file`](../deploy.md#file-mode), [`webhook`](../deploy.md#webhook-mode), or [`eks`](../deploy.md#eks) |
| `cluster` | `default` | The cluster's name, one of its own for [each cluster](../deploy.md#one-cluster-per-name). Pass the same name to `report` |
| `file.auditLogDir` | `/var/log/kubernetes` | The host directory that holds the audit log |
| `webhook.tls.secretName` | empty | The TLS Secret of the webhook. Webhook mode needs it, unless `webhook.insecureHTTP` is set |
| `eks.clusterName`, `eks.region` | empty | The EKS cluster to read. EKS mode needs both |
| `database.url` | empty | A [Postgres](../deploy.md#postgres) URL without a password. Empty keeps SQLite on a volume |
| `ui.enabled` | `false` | `true` to run the [web UI](../deploy.md#web-ui) |
| `ui.auth.mode` | `none` | How people sign in: `none`, `basic`, `oidc`, or `proxy` |
| `auditPolicy.configMap.name` | empty | The ConfigMap that holds the API server's [audit policy](../deploy.md#a-policy-that-leaves-requests-out) |
| `publishSnapshot` | `false` | `true` to store the cluster's RBAC for the [central page](../deploy.md#central-page) |
| `central.enabled` | `false` | `true` for a release that runs only the central page |

> [!NOTE]
> These are the values on the `main` branch. `helm show values oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard` prints the values of the latest release.

## All values

[`values.yaml`](../../charts/kuberbacguard/values.yaml) holds every value with its default.

```yaml title="charts/kuberbacguard/values.yaml"
--8<-- "values.yaml"
```
