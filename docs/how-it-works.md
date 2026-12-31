# How it works

Roles accumulate permissions. Nobody removes them, because nobody can prove which ones are unused. KubeRBACGuard collects that proof from the API server's audit log, over a period you choose, and compares it with every Role, ClusterRole, and binding.

![The API server's audit log or audit webhook feeds collect, which commits counts and a cursor to SQLite. report reads that usage and a read-only RBAC snapshot, and writes the verdicts as Markdown or JSON.](diagrams/how-it-works-light.svg#gh-light-mode-only)
![The API server's audit log or audit webhook feeds collect, which commits counts and a cursor to SQLite. report reads that usage and a read-only RBAC snapshot, and writes the verdicts as Markdown or JSON.](diagrams/how-it-works-dark.svg#gh-dark-mode-only)

1. **Collect.** At `Metadata` level the audit log records who did what and whether RBAC allowed it, without request bodies or Secrets. `collect` reads it from the log file, receives it as the API server's audit webhook, or reads an EKS cluster's log from CloudWatch Logs. It stores one counter per subject and action, in SQLite or Postgres.
2. **Report.** `report` reads the cluster's RBAC, expands every binding into the rules it grants, and matches the recorded requests against them with the API server's own rule-matching code. Each rule gets a verdict.
3. **Act.** `generate` writes least-privilege roles for one identity and the steps to switch to them. The [web UI](getting-started.md#open-the-web-ui) shows the same verdicts as a map. You apply the changes yourself, since KubeRBACGuard never writes to your cluster.

## The five verdicts

| Verdict | What it means | Proposed for removal |
|---|---|---|
| `Used` | The log shows at least one request that this permission allowed | No |
| `Unused` | The permission was held and observable for the whole window, and no request used it | Yes |
| `Unobservable` | No use was recorded, and the log could have missed one. The report says why | No |
| `Excepted` | It would read `Unused`, and an [exception](glossary.md#exception) someone made keeps it | No |
| `Redundant` | Every request this grant allowed was also allowed by another grant that stays | Yes, while the other grant stays |

The window is the time you recorded. A permission that is used less often than the window is long reads `Unused`, although something needs it. Choose a window that covers your slowest cycle. For a CronJob the tool knows better, as the table below says.

## Why `Unobservable` exists

A false `Unused` tells you to delete a permission that is in use. The audit log has blind spots that would cause one, and the tool handles each that it knows of.

| Case | What the audit log shows | What KubeRBACGuard does |
|---|---|---|
| `kubectl exec` | Only `get pods/exec`, though `create` is also checked | Counts the implied `create` as used |
| Server-side apply of a new object | Only `patch`, though `create` is also checked | Counts the implied `create` as used |
| Impersonation (`--as`) | The impersonator as the user | Credits the impersonated user, and the impersonator's `impersonate` grant separately |
| Verbs such as `bind`, `escalate`, `approve`, `sign`, and `use` | Nothing. They are checked inside other requests | Reads `Unobservable` |
| Kubelet endpoints, such as `nodes/metrics` and `nodes/log` | A SubjectAccessReview with no body | Reads `Unobservable` |
| Non-resource URLs, such as `/metrics` behind kube-rbac-proxy | A SubjectAccessReview from that server, without the path | Reads `Unobservable`, unless the subject requested the URL itself |
| A binding or role created inside the window | Nothing from before it existed | Reads `Unobservable`, with how long it existed |
| A rule or a subject added inside the window to an older role or binding | Nothing from before it was added, and Kubernetes does not date it | Reads `Unobservable`, by the time of the object's last change. [Some changes are missed](internals/verdicts.md#when-a-grant-last-changed) |
| A CronJob that did not run in the window, one that is suspended, or a ServiceAccount whose workloads are all scaled to zero | Nothing of what the next run needs | Reads `Unobservable`, and names [the workload](internals/verdicts.md#workloads-that-did-not-run) |
| A Deployment whose pods started before the window | Nothing of what it calls only at startup | Reads `Unused`, with a note to restart it before you act |
| A log that went unread for more than half of the window | Nothing from the gaps | Reads `Unobservable`. The report lists a shorter gap |
| Controllers and other clients that watch | Only `watch`, if none restarted in the window, though they `list` first at startup | Never calls `list` unused where the same identity watches |

[Verdicts](internals/verdicts.md#rules-that-prevent-a-false-unused) has every rule, and [what the rules do not cover](internals/verdicts.md#what-the-rules-do-not-cover).

## What it needs from your cluster

- An audit log that records every request at `Metadata` level. On a self-managed cluster you [turn it on](getting-started.md#turn-on-the-audit-log). On EKS, AWS writes it once you [enable audit logging](deploy.md#1-turn-on-audit-logging).
- `list` on Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings.
- `list` on Deployments, StatefulSets, DaemonSets, and CronJobs, to know which did not run in the window. Everything works without it, but then what a monthly CronJob needs can read `Unused`, and the report says so.
- `list` on pods, ReplicaSets, and Jobs, to name each ServiceAccount's running workloads in the web UI, and to note whose pods started before the window. The report says when it could not list them.

As a ClusterRole for the login that runs `report`, `generate`, `check`, `mcp` or `serve`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kuberbacguard
rules:
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [roles, clusterroles, rolebindings, clusterrolebindings]
    verbs: [list]
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets]
    verbs: [list]
  - apiGroups: [batch]
    resources: [cronjobs]
    verbs: [list]
  # For the web UI, and for the note on pods that started before the window.
  - apiGroups: [""]
    resources: [pods]
    verbs: [list]
  - apiGroups: [apps]
    resources: [replicasets]
    verbs: [list]
  - apiGroups: [batch]
    resources: [jobs]
    verbs: [list]
```

The chart's ClusterRole has the first three rules, and the last three with `ui.enabled` or `publishSnapshot`.

## Next steps

- [Quick start](getting-started.md) takes you from an audit log to your first report.
- [Architecture](architecture.md) follows one audit event to a verdict, with the code that does each step.
- [Security model](internals/security.md) lists what the tool can read and what it stores.
