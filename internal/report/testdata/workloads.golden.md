# KubeRBACGuard report: fixture

Generated 2026-12-08T12:00:00Z.

| Window | Events seen | Counted | Denied | Ignored | Sources |
|---|---|---|---|---|---|
| 2026-12-01T00:00:00Z to 2026-12-08T00:00:00Z | 1200 | 1100 | 7 | 93 | file:/var/log/kubernetes/audit.log |

Ignored events: 3 without an authorizer decision (annotation authorization.k8s.io/decision), 90 later stages of requests already counted.

## Confidence

- Usage was observed from Dec 1 00:00 to Dec 8 00:00 UTC (7d). A permission used less often than that, such as by a disaster recovery runbook, shows as Unused.
- Only requests in the API server audit log count. The audit policy must log every request at Metadata level; anything it skips looks unused. Give the policy to collect with --audit-policy-file, and that reads Unobservable instead.
- Unobservable grants may be needed although the log shows no use: their use is not credited to the subject, or comes only at a restart or from a workload that did not run. They are never proposed for removal.
- A grant whose role or binding last changed inside the window, by its managedFields, reads Unobservable, and so does one whose ServiceAccount the log shows created in it. A change is missed when a later write put an older time back there, as kubectl apply --server-side and Flux can: a permission added that way still reads Unused. See https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/internals/verdicts/#when-a-grant-last-changed
- Of the cluster's workloads, statefulsets were not listed, so what a workload scaled to zero needs can read Unused. The login that reads the cluster needs list on them. A collector older than this version lists none.

22 grants: 12 used, 4 unused, 5 unobservable, 1 redundant. 0 control-plane subjects hidden.

## Dangerous permissions

### Remove first

Never used from Dec 1 00:00 to Dec 8 00:00 UTC (7d).

| Level | Subject | Grant | Permissions | Danger | Safe action |
|---|---|---|---|---|---|
| High | ServiceAccount:demo/excess | RoleBinding demo/excess → Role demo/excess rule 1 | `get secrets` | read-secrets | Drop these permissions from Role demo/excess rule 1. No other subject needs them there. |
| High | ServiceAccount:demo/excess | RoleBinding demo/excess → Role demo/excess rule 0 | `create pods` | create-workloads | Drop these permissions from Role demo/excess rule 0. No other subject needs them there. |

### Narrow first

Wildcards that reach dangers never used through them from Dec 1 00:00 to Dec 8 00:00 UTC (7d).

| Level | Subject | Grant | Permissions | Danger | Safe action |
|---|---|---|---|---|---|
| Critical | Group:system:masters | ClusterRoleBinding cluster-admin → ClusterRole cluster-admin rule 0 | `* *.*` | full-control | Replace the wildcard in ClusterRole cluster-admin rule 0 with what the subject uses, leaving these dangers out. No other subject needs the wildcard there. First rule out uses the log cannot show: verb * includes bind, checked when a binding is written, never logged as a request verb; verb * includes escalate, checked when a role is written, never logged as a request verb; and 15 more in the JSON report. |

### Review by hand

Whether these were used from Dec 1 00:00 to Dec 8 00:00 UTC (7d) is unknown, or everyone holds them.

| Level | Subject | Grant | Permissions | Danger | Why |
|---|---|---|---|---|---|
| Critical | User:erin | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 1 | `bind clusterroles.rbac.authorization.k8s.io, escalate clusterroles.rbac.authorization.k8s.io` | escalate-roles, bind-roles | verb bind is checked when a binding is written, never logged as a request verb; verb escalate is checked when a role is written, never logged as a request verb. |
| Critical | User:erin | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 2 | `* clusterroles.rbac.authorization.k8s.io` | escalate-roles, bind-roles | verb escalate is checked when a role is written, never logged as a request verb; verb bind is checked when a binding is written, never logged as a request verb. |
| Medium | ServiceAccount:web/app | RoleBinding web/app-tls → ClusterRole app-tls rule 0 | `get secrets` | read-secrets | object names for secrets were not recorded for the whole window, so resourceNames cannot be checked. |

- **bind-roles**: Binds a role it does not hold, cluster-admin included.
- **create-workloads**: Runs code as any ServiceAccount of the namespace and mounts its Secrets.
- **escalate-roles**: Writes a role that grants more than its author holds.
- **full-control**: Does anything to everything in reach.
- **read-secrets**: Reads every credential stored in a Secret in reach.

Left out: 0 rows of the 0 control-plane subjects hidden by default, 0 rows that Kubernetes manages, 0 rows that an exception keeps. These lists cover ways to become another identity, read credentials, run code and reach the host. They do not cover deleting things, nor custom resources that run code, such as an Argo CD Application.

## Removable bindings

Every grant below was unused in the window.

| Binding | Role | Action |
|---|---|---|
| RoleBinding shared/readers | Role shared/reader | Remove subjects User:carol |

## Bindings to missing roles

These bindings name a role that does not exist, so they grant nothing now. Whoever creates a role of that name grants it to their subjects at once. Delete each one unless its role is on the way.

| Binding | Missing role | Subjects |
|---|---|---|
| RoleBinding demo/dangling | Role demo/missing | User:ghost |

## Grants by subject

### Group:devs

#### ClusterRoleBinding devs-view → ClusterRole agg-view

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,list on deployments.apps` | Used | 6 | list | Replace ClusterRole view-apps rule 0 with `list on deployments.apps` |
| 1 | `get on services` | Unused | 0 |  | Remove ClusterRole view-core rule 0 |
| 2 | `get on endpoints` | Unused | 0 |  |  |

- Rule 0 unused permissions: get deployments.apps.
- Rule 0: aggregated ClusterRole agg-view copies this rule from the target roles; edit those, not the aggregated role.
- Rule 1: aggregated ClusterRole agg-view copies this rule from the target roles; edit those, not the aggregated role.
- Rule 2: rule of aggregated ClusterRole agg-view matches no child role; the aggregation controller overwrites manual edits.

### Group:monitors

#### ClusterRoleBinding monitors → ClusterRole monitoring

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get on nodes/metrics` | Unobservable | 0 |  |  |
| 1 | `get on /metrics, /healthz*` | Used | 107 | get |  |

- Rule 0 is unobservable: resource nodes/metrics is checked by the kubelet through a SubjectAccessReview.

### Group:system:authenticated

#### ClusterRoleBinding self-review → ClusterRole self-review

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `create on selfsubjectaccessreviews.authorization.k8s.io` | Unobservable | 0 |  |  |

- Rule 0 is unobservable: may be needed to grant it to others: a member wrote a role or binding in the window without escalate or bind on it, so the API server let it grant only what it holds, a check that is never logged; its member ServiceAccount ci/deployer may need it: its CronJob ci/release runs less often than the window: up to 31d pass between two runs, and the window is 7d (and 1 more member like it).
- Rule 0: built-in role that Kubernetes manages (label kubernetes.io/bootstrapping=rbac-defaults or annotation rbac.authorization.kubernetes.io/autoupdate=true), so it is never proposed for removal or narrowing.

### Group:system:masters

#### ClusterRoleBinding cluster-admin → ClusterRole cluster-admin

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `* on *.*` | Used | 1 | get |  |
| 1 | `* on *` | Unobservable | 0 |  |  |

- Rule 1 is unobservable: non-resource URL * may be checked by a server that delegates authorization (kube-rbac-proxy, controller-runtime metrics, kube-scheduler, kube-controller-manager) through a SubjectAccessReview, which the subject's audit records never show.

### ServiceAccount:ci/deployer

#### ClusterRoleBinding ci-deployer → ClusterRole deployer

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,update on *.apps` | Used | 5 | get, update |  |

### ServiceAccount:demo/excess

#### RoleBinding demo/excess → Role demo/excess

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,list,watch,create,delete on pods` | Used | 6 | get, list, watch | Replace Role demo/excess rule 0 with `get,list,watch on pods` |
| 1 | `get on secrets` | Unused | 0 |  | Remove Role demo/excess rule 1 |
| 2 | `get,create on pods/exec` | Used | 2 | create, get |  |

- Rule 0 unused permissions: create pods, delete pods.
- Rule 0: the pods of its Deployment demo/excess started before the window, so startup-only calls are not in the window; restart before acting.
- Rule 1: the pods of its Deployment demo/excess started before the window, so startup-only calls are not in the window; restart before acting.

### ServiceAccount:kube-system/coredns

#### ClusterRoleBinding dns → ClusterRole dns

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `list,watch on endpoints` | Used | 2 | watch |  |

### ServiceAccount:web/app

#### RoleBinding web/app-config → ClusterRole app-config

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get on configmaps [names: app-config]` | Used | 10 | get |  |

#### RoleBinding web/app-tls → ClusterRole app-tls

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get on secrets [names: tls]` | Unobservable | 0 |  |  |

- Rule 0 is unobservable: object names for secrets were not recorded for the whole window, so resourceNames cannot be checked.

### User:bob

#### RoleBinding shared/readers → Role shared/reader

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,list on configmaps` | Used | 4 | get | Replace Role shared/reader rule 0 with `get on configmaps` |

- Rule 0 unused permissions: list configmaps.

### User:carol

#### RoleBinding shared/readers → Role shared/reader

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,list on configmaps` | Unused | 0 |  | Replace Role shared/reader rule 0 with `get on configmaps` |

- Rule 0: this rule is used through other bindings of the same role, so it stays in the role; remove this subject from the binding instead.

### User:dave

#### ClusterRoleBinding dave-cm-all → ClusterRole cm-read-all

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,list on configmaps` | Used | 6 | get, list |  |

#### RoleBinding web/dave-cm → ClusterRole cm-get

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get on configmaps` | Redundant | 5 | get |  |

- Rule 0: every request this grant allowed was also allowed by ClusterRoleBinding dave-cm-all → ClusterRole cm-read-all rule 0; it can go only while that stays.

### User:erin

#### ClusterRoleBinding erin-rbac → ClusterRole rbac-manager

| # | Rule | Verdict | Requests | Observed verbs | Suggestion |
|---|---|---|---|---|---|
| 0 | `get,list on roles.rbac.authorization.k8s.io` | Used | 2 | get |  |
| 1 | `bind,escalate on clusterroles.rbac.authorization.k8s.io` | Unobservable | 0 |  |  |
| 2 | `* on rolebindings.rbac.authorization.k8s.io, clusterroles.rbac.authorization.k8s.io` | Used | 1 | create |  |

- Rule 1 is unobservable: verb bind is checked when a binding is written, never logged as a request verb; verb escalate is checked when a role is written, never logged as a request verb.

