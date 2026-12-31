# Check a setup before you trust its report

`Unused` means that the audit log shows no use. That is only worth something if a use would have been logged, counted, and compared with the right cluster. `kuberbacguard doctor` checks each of these on your setup and says what to do about what it finds. It writes nothing, neither to the cluster nor to the database.

> [!NOTE]
> `doctor` is on the `main` branch and not in version 0.4.0. Until the next release, install with `go install github.com/ruslanpylypiuk/Kube-RBAC-Guard/cmd/kuberbacguard@main`.

Run it before the first `collect`, again when the collector has run for a few minutes, and after each change of the audit policy, the log's place, or the database.

## Run it

Pass the flags you give `collect`, and the audit policy that the API server runs with:

```bash
kuberbacguard doctor --cluster prod --db rbac.db \
  --audit-log /var/log/kubernetes/audit.log \
  --audit-policy-file /etc/kubernetes/audit-policy.yaml
```

```
PASS  API              it answers, and knows this identity as kubernetes-admin
PASS  permissions      kubernetes-admin may list the RBAC, and the workloads
PASS  managedFields    all 156 RBAC objects have them, so a grant that is too new to judge is told apart
PASS  audit log        /var/log/kubernetes/audit.log: 1373 events at its end, the last one 0s ago
PASS  decisions        1337 of 1337 requests carry the authorizer's decision
PASS  event times      in order, and none in the future
PASS  policy in force  each of the 1373 events in the sample was logged as this policy says
PASS  audit policy     it logs every request, reads and writes, with its outcome (8 rules)
PASS  database         rbac.db can be read
PASS  recorded usage   1258 requests of cluster "prod", over 39s, up to 1s ago

10 passed, 0 to look at, 0 failed
```

| Exit code | Means |
|---|---|
| 0 | No check failed. There may be warnings |
| 1 | A check failed: there would be no answer, or a wrong one |
| 2 | The flags are wrong |

### In the chart's pod

Flags you leave out come from the collector that runs in the same container. So this checks what the chart rendered, mounted, and granted, with the ServiceAccount of the collector:

```bash
POD=$(kubectl -n kuberbacguard get pod -l app.kubernetes.io/instance=kbg -o name | head -1)
kubectl -n kuberbacguard exec -i "$POD" -- kuberbacguard doctor \
  --audit-policy-file /dev/stdin < audit-policy.yaml
```

### On EKS

AWS sets the audit policy, so there is no file to pass, and the check of the policy stays a warning. The identity needs `logs:FilterLogEvents`, as the [collector](../deploy.md#eks) does.

```bash
kuberbacguard doctor --eks-cluster prod --region eu-west-1 --db rbac.db
```

### For `report` alone

Without a flag that names the audit log, `doctor` checks the database for what `report`, `check`, `generate` and `mcp` need, and not for what `collect` needs. Use the login that these run with.

```bash
kuberbacguard doctor --cluster prod --db 'postgres://krg_report@db.example.com:5432/kuberbacguard'
```

## What it checks

`FAIL` means there would be no answer or a wrong one. `WARN` means that an answer is weaker, or that something was not checked.

| Check | What it means when it does not pass |
|---|---|
| `API`, `permissions` | The identity cannot `list` Roles, ClusterRoles, RoleBindings, or ClusterRoleBindings in every namespace. The line under it has the ClusterRole to create. A missing `list` on Deployments, StatefulSets, DaemonSets, or CronJobs is a warning: a report then cannot tell [which workloads did not run](../internals/verdicts.md#workloads-that-did-not-run). So is one on pods, ReplicaSets, or Jobs, which the chart grants only with `ui.enabled` or `publishSnapshot`: a report then does not say whose pods started before the window |
| `managedFields` | The RBAC does not say [when it was last changed](../internals/verdicts.md#when-a-grant-last-changed), so nothing reads `Unused`. A file for `--snapshot-file` needs `--show-managed-fields` |
| `audit log` | The log cannot be read, holds no event, or ended more than 15 minutes ago. `doctor` reads the last 8 MiB of the file, or the last 15 minutes from CloudWatch Logs |
| `decisions` | The events do not carry `authorization.k8s.io/decision`, so no request can be credited to a permission |
| `event times` | An event is dated in the future. The [window](../internals/window.md) would end there, and what is used today would look idle |
| `policy in force` | An event in the log is not as the given policy would have logged it. The API server runs with another policy, or was not restarted after a change |
| `audit policy` | The policy keeps requests out of the log. See [below](#when-the-policy-leaves-requests-out) |
| `certificate`, `callers`, `webhook` | In [webhook mode](../deploy.md#webhook-mode): the certificate is unusable or expires within 14 days, anyone may send events, or nothing listens. Run it in the collector's pod |
| `database` | The database cannot be reached or read, or a Postgres login lacks a grant. The line under it is the `GRANT` to run |
| `recorded usage` | Nothing is recorded for this `--cluster`, it was recorded from another cluster than the one whose RBAC was read, or what `report` would warn of |
| `chart values` | In a pod: the Go memory limit is not below the container's, or the cluster is named `default` in a database that others can share |

## When the policy leaves requests out

`doctor` reads the policy as the API server does: the first rule that matches a request decides. A rule with `level: None` drops what it matches, and so does having no rule that matches. A rule or a policy that omits the stage `ResponseComplete` drops the outcome of everything but watches and streams.

```
WARN  audit policy  it logs reads and writes, but not what these of its 8 rules match: rules[2] (level None)
```

A permission that only such requests use reads `Unused`, because the log shows nobody using it. Give the rule `level: Metadata`, restart the API server, and start a new observation.

If a rule must stay, for example to keep lease renewals out, give the policy to the collector. What the rule may hide then reads `Unobservable`, with the rule in the reason, and is not proposed for removal:

```bash
kuberbacguard collect --cluster prod --db rbac.db \
  --audit-log /var/log/kubernetes/audit.log \
  --audit-policy-file /etc/kubernetes/audit-policy.yaml
```

The chart takes it [from a ConfigMap](../deploy.md#a-policy-that-leaves-requests-out). `report`, `generate`, `check`, `serve` and `mcp` have the same flag, for a database whose collector was not given the policy.

> [!WARNING]
> A log that shows some requests is no proof that it shows all. Without `--audit-policy-file`, `doctor` cannot tell what is missing.
