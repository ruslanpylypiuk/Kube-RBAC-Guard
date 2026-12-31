## RBAC check: fixture

**Fails.** 4 recorded requests would be refused, for 3 permissions. 3 recorded requests may be refused, for 1 permission: the log does not tell which. 1 new grant is Critical. 3 grants lose permissions of which the log cannot say that nobody needs them. 2 bindings would not apply, or would grant nothing.

Replayed 155 requests of 10 subjects, recorded from Dec 1 00:00 to Dec 8 00:00 UTC (7d).
7 objects differ from the cluster's: ClusterRole agg-view changed; ClusterRole app-tls changed; ClusterRole view-core changed; ClusterRoleBinding ci-admin created; ClusterRoleBinding erin-rbac deleted; and 2 more.
The change also takes away 3 permissions that read Unused: no recorded request used them.

### Recorded requests it would refuse

| Subject | Request | Where | Requests | Last seen | Allowed today by |
|---|---|---|---|---|---|
| ServiceAccount:demo/excess | `create pods/exec` | demo | 1 | Dec 3 23:00 UTC | RoleBinding demo/excess → Role demo/excess rule 2 |
| ServiceAccount:web/app | `get secrets` | web | up to 3: still allowed for the objects that ClusterRole app-tls rule 0 names, and the log did not record which object was requested | Dec 2 23:00 UTC | RoleBinding web/app-tls → ClusterRole app-tls rule 0 |
| User:erin | `create rolebindings.rbac.authorization.k8s.io` | default | 1 | Dec 4 23:00 UTC | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 2 |
| User:erin | `get roles.rbac.authorization.k8s.io` | default | 2 | Dec 4 23:00 UTC | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 0 |

### New dangerous permissions

The subject does not hold these today.

| Level | Subject | Grant | Permissions | Danger |
|---|---|---|---|---|
| Critical | ServiceAccount:ci/deployer | ClusterRoleBinding ci-admin → ClusterRole cluster-admin rule 0 | `* *.*` | full-control |
| High | ServiceAccount:demo/excess | RoleBinding demo/excess → Role demo/excess rule 1 | `list secrets` | read-secrets |

- full-control: Does anything to everything in reach.
- read-secrets: Reads every credential stored in a Secret in reach.

### Taken away, and the log cannot say that nobody needs it

| Subject | Grant | Permissions | Why |
|---|---|---|---|
| User:erin | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 0 | `list roles.rbac.authorization.k8s.io` | may be needed to grant it to others: the subject wrote a role or binding in the window without escalate or bind on it, so the API server let it grant only what it holds, a check that is never logged |
| User:erin | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 1 | `bind clusterroles.rbac.authorization.k8s.io` | verb bind is checked when a binding is written, never logged as a request verb |
| User:erin | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 1 | `escalate clusterroles.rbac.authorization.k8s.io` | verb escalate is checked when a role is written, never logged as a request verb |
| User:erin | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 2 | `* rolebindings.rbac.authorization.k8s.io, * clusterroles.rbac.authorization.k8s.io` | may be needed to grant it to others: the subject wrote a role or binding in the window without escalate or bind on it, so the API server let it grant only what it holds, a check that is never logged |
| User:erin | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 2 | `bind clusterroles.rbac.authorization.k8s.io` | verb * includes bind, checked when a binding is written, never logged as a request verb |
| User:erin | ClusterRoleBinding erin-rbac → ClusterRole rbac-manager rule 2 | `escalate clusterroles.rbac.authorization.k8s.io` | verb * includes escalate, checked when a role is written, never logged as a request verb |

### Bindings that would not apply, or would grant nothing

| Binding | Why |
|---|---|
| RoleBinding web/dave-cm | It names another role than today. The API server refuses that update: the binding has to be deleted and created again. |
| RoleBinding web/dave-cm | It names Role web/cm-get, which neither the cluster nor the change has, so it grants nothing. |

### What this rests on

- Requests were recorded from Dec 1 00:00 to Dec 8 00:00 UTC (7d). One made less often than that, such as by a monthly CronJob or a disaster recovery runbook, may not be among them, and this check says nothing about it.
- Only requests in the API server audit log count. The audit policy must log every request at Metadata level; anything it skips was not replayed.
- Today's RBAC was read from a file: what changed in the cluster since it was written is not in it.
- The cluster's workloads were not read, so what a CronJob that did not run in the window or a workload scaled to zero needs can read Unused. Reading them takes list on pods, replicasets, jobs, cronjobs, daemonsets, deployments, statefulsets. A snapshot file has none.
