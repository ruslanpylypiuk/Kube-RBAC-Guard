# Verdicts

A verdict is what the tool concludes about one permission: was it used, and if no use was recorded, can the tool stand behind "unused"?

The tool treats the two possible mistakes differently. Keeping a permission that nobody needs costs you a missed cleanup. Calling a needed permission `Unused` can break a workload the day you act on it. So every rule on this page leans one way. When the audit log could have missed a use, the verdict is `Unobservable`, and nothing is proposed.

The analysis is `analyze.Analyze` in [`internal/analyze/analyze.go`](../../internal/analyze/analyze.go). It is a pure function of the RBAC snapshot, the usage rows, the window, and the options. The tables that say what the log cannot show are in [`internal/analyze/tables.go`](../../internal/analyze/tables.go).

## The five verdicts

| Verdict | Meaning | Proposed for removal |
|---|---|---|
| `Used` | The log shows at least one request that this permission allowed | No |
| `Unused` | The permission was held and observable for the whole window, and no request used it | Yes |
| `Unobservable` | No use was recorded, and the log could have missed one. The reason is stated | No |
| `Excepted` | It would read `Unused`, and an active exception keeps it | No |
| `Redundant` | Applies to a whole grant. Every request it allowed was also allowed by another grant that stays | Yes, while the other grant stays |

`rbac.Verdict` in [`internal/rbac/types.go`](../../internal/rbac/types.go) is a closed set. Its zero value is invalid and refuses to marshal, so a finding that was never given a verdict cannot reach a report as an empty string that a script might read as "fine".

## What gets a verdict

RBAC objects are not the unit of analysis. Three smaller units are.

- A grant is one rule that one binding gives one subject. `rbac.ExpandGrants` in [`internal/rbac/grants.go`](../../internal/rbac/grants.go) produces one grant per subject, per binding, per rule of the bound role. A binding to a role that does not exist grants nothing and produces no grant. Those bindings are listed separately as dangling.
- A permission is one element of a rule's cross product: one verb on one resource of one API group, or one verb on one non-resource URL (`expand`). The rule `verbs: [get, list]` on `resources: [pods, secrets]` holds four permissions.
- A finding is a grant with its verdict, the verdict of each of its permissions, and the reasons.

Verdicts are per permission because rules are usually only partly used. A rule that grants `get`, `list`, and `delete` on secrets to a subject that only ever reads them should be narrowed, not kept whole and not removed whole.

## Matching requests to grants

`newPass` matches each usage row to the grants that allowed it. Four checks apply, and each mirrors what the API server does.

| Check | Code | Mirrors |
|---|---|---|
| The grant's subject is the requester. For a group grant, the requester was seen in that group | `byUser` and `byGroup` in `newPass` | The authorizer's subject match |
| The binding's scope admits the request. A RoleBinding applies only to resource requests in its own namespace | `Grant.InScope` | RoleBinding scope |
| The rule allows the request | `rbac.RuleAllows` | The RBAC authorizer's `RuleAllows` |
| The same, for each permission of the rule alone | `tuple.rule` and `RuleAllows` | The same |

`RuleAllows` and its helpers in [`internal/rbac/match.go`](../../internal/rbac/match.go) are copied from Kubernetes v1.37.0, with attribution, because that package cannot be imported as a library. Only the input struct differs. A second implementation of wildcard, subresource, and `resourceNames` matching would disagree with the API server somewhere, and any disagreement in the strict direction is a false `Unused`.

Group membership comes from the audit events, not from the identity provider. Each usage row records the groups the requester had. A grant to a group is matched against the rows of every requester seen in that group.

## The order of the decision

`permissions` gives each permission its verdict by the first test that applies.

1. A request used it. The verdict is `Used`.
2. There is any reason the log could have missed a use. The verdict is `Unobservable`, with the reasons.
3. An active exception covers it. The verdict is `Excepted`.
4. The analysis is held. The verdict is `Unobservable`, with the hold reason.
5. Otherwise the verdict is `Unused`.

`Unused` is the last line. A permission reaches it only by passing every other test.

The order of steps 2 and 3 is deliberate. An exception never hides a reason. A permission the log cannot vouch for reads `Unobservable` whether or not someone excepted it, so removing the exception later cannot turn it into a removal candidate by surprise.

`classify` gives the grant the verdict of its most significant permission: `Used` if any permission was used, else `Unobservable` if any has a reason or is held, else `Excepted` if any is excepted, else `Unused`. A grant reads `Unused` only when every one of its permissions does.

## Rules that prevent a false Unused

The rules fall into six groups, by where the doubt comes from. Each rule names its code and the reason it exists.

### Counting: when in doubt, count

These rules act while events are read. They are in [`internal/audit/normalize.go`](../../internal/audit/normalize.go).

| Situation | Rule | Why |
|---|---|---|
| An event has no audit ID, so its stages cannot be paired | `Normalize` counts it at every counted stage | Counting twice raises a count. Skipping could hide the only use |
| The set of in-flight requests is full | The oldest ID is evicted, and that request's later stage counts again | The same |
| `get` on `pods/exec`, `pods/attach`, or `pods/portforward` | `impliedChecks` also counts `create` on the same subresource | The API server runs a second authorization for `create` on these connections and does not log it |
| A `patch` or `update` answered `201`, or one whose status code is missing | `createdObject` also counts `create` | Server-side apply and some updates create a missing object after a second check for `create`. The `201` is the only trace |
| An impersonated request | The request is credited to the impersonated user. The impersonator is credited with `impersonate` on each impersonated attribute (`impersonation`) | Both grants were needed. Crediting only one would make the other read `Unused` |
| A request path with percent-encoding or a query string | `NonResourcePath` decodes the path and drops the query | RBAC matches the decoded path. `/api/%76%31` is a use of `/api/v1` |
| A log line cut short by the log service | `audit.Decode` counts it as allowed when the user, verb, and resource survive | [Truncated lines](sources.md#truncated-lines) |
| Counts are stored but the cursor is not, or the reverse | Cannot happen. Both commit in one transaction | [Flush](store.md#flush) |

A request counts only when its `authorization.k8s.io/decision` annotation says `allow`. A request the authorizer refused used no permission.

### What the log never shows

Some permissions are checked without leaving an audit record credited to the subject. For these, zero recorded uses is the expected result whether or not the permission is needed. `tupleSpots`, `carriedSpots`, and `platformSpots` in `tables.go` find them.

| Permission | Table | Why the log does not show it |
|---|---|---|
| The verbs `bind`, `escalate`, `use`, `approve`, `sign`, `attest`, and `request-serviceaccounts-token-audience` | `unobservableVerbs` | Each is checked inside another request, such as writing a binding or approving a certificate. It is never the verb of a logged request |
| Constrained impersonation verbs (`impersonate:` and `impersonate-on:` prefixes) | `unobservableVerbs` | Checked inside an impersonated request. They are credited when the event names the constraint, and a literal verb in a rule stays unobservable |
| Any other verb that is not a request verb | `requestVerbs` | The audit log credits only `get`, `list`, `watch`, `create`, `update`, `patch`, `delete`, `deletecollection`, and `impersonate`. A custom verb is checked by some other component |
| `*` as the verb, on a resource where one of the verbs above applies | The `Scope` column of `unobservableVerbs` | The wildcard includes the unobservable verb. Only that part of the wildcard is marked |
| `nodes/metrics`, `nodes/stats`, `nodes/log`, `nodes/spec`, `nodes/checkpoint`, `nodes/pods`, `nodes/configz`, `nodes/healthz` | `unobservableResources` | The kubelet checks them with a SubjectAccessReview. At Metadata level that review has no body in the log, so the subject is not credited |
| `nodes/proxy` | `unobservableResources` | Access through the API server is logged. Direct access to the kubelet is not |
| Every non-resource URL | `delegatedURL` in `blindSpots` | A server that delegates authorization to the API server, such as kube-rbac-proxy or a controller's metrics endpoint, checks its own paths with a SubjectAccessReview. The log credits that review to the server, without the path |
| `update` on `*/finalizers`, `create` on `endpoints/restricted`, and three CertificateSigningRequest subresources | `carriedResources` | Admission or a controller checks them inside another write by the same subject |
| `update` and `patch` on `resourceclaims/binding`, and what `*` allows on `resourceclaims/driver` | `carriedResources` | Since Kubernetes 1.36 the API server checks them inside an update or patch of `resourceclaims/status`, with the verb of that request. A scheduler or a driver of dynamic resource allocation needs them |
| On EKS: the requests the EKS audit policy does not log | `platformRows` | The platform's policy logs them at level `None`. The rows apply only when the window has an `eks:` source |
| Every permission of a subject that wrote a role or a binding without `escalate` or `bind`, where it wrote it | `boundByItsGrants` | The API server lets it grant only what it holds, and does not log that check ([Granting what one holds](#granting-what-one-holds)) |

Two details show how the tables stay narrow, so that they do not turn everything `Unobservable`.

- A non-resource URL that was requested still reads `Used`. The rule only stops an unseen URL from reading `Unused`.
- A carried check runs only inside its carrier request, and the carrier is logged. So `carriedSpots` marks the permission only once the subject made a carrier write in the grant's scope. With no such write in the window, the check never ran, and `Unused` stands. A rule for every resource (`*`) includes these subresources. If it was used, it is still narrowed, to what was seen and to the subresources a carrier may need (`includesCarried`). If it was not, it is `Unobservable`.

### Granting what one holds

Kubernetes stops a subject from raising its own rights through RBAC. A create, update or patch of a Role or ClusterRole passes only if the subject holds every permission the role grants, or the verb `escalate` on it. A write of a RoleBinding or ClusterRoleBinding passes only if it holds every permission of the role it names, or the verb `bind` on that role. The check runs inside the write. The log shows the write and none of the permissions it rested on.

An operator that creates a Role with `get secrets` for its workload therefore needs `get secrets` itself, though it never reads a Secret. Without that permission its next write fails.

`boundByItsGrants` finds such writes in the window. Every permission the subject has where it wrote is then `Unobservable` if unused, and a used one is not narrowed, because the log does not say what the role contained:

- A write in namespace `a` concerns the subject's RoleBindings in `a` and its ClusterRoleBindings. A write of a ClusterRole or a ClusterRoleBinding concerns its ClusterRoleBindings alone.
- Permissions the subject has through a group concern the group's grants too.
- With `escalate` on the kind of role it wrote, or `bind` on every kind of role the binding can name, the subject needs none of the rest, and `Unused` stands. The log does not tell which role a write was about, so a rule with `resourceNames` does not count. Members of `system:masters` are not checked.
- With no such write in the window, `Unused` stands.

### Classes of request that went missing

`silences` in `tables.go` handles a log that delivers most requests and silently lacks one kind.

- A class gap that a source recorded inside the window makes every permission with that verb `Unobservable`, with the gap's times in the reason.
- A class with no event at all in the window, from anyone, does the same, whatever the source. An audit policy can log writes alone, or leave out watches, and a managed platform can drop a kind of request. The report then also warns first (`unseenWarning` in [`internal/report/report.go`](../../internal/report/report.go)). In a quiet cluster with a short window it can be that nobody made such a request. The log cannot tell the two apart.

A `*` verb is marked for the missing verb only (`silenceSpots`).

### Requests the audit policy leaves out

A class silence needs a verb that nobody is seen to use. A policy that drops the reads of one resource, or the requests of one user, leaves the rest of the log as it was. So the tool reads the policy, when it is given: to `collect` with `--audit-policy-file`, which stores it with the [window](window.md#the-audit-policy), or to the command that makes the report.

For each permission of a grant, `policies.ask` in [`internal/analyze/policy.go`](../../internal/analyze/policy.go) asks [`internal/auditpolicy`](../../internal/auditpolicy) which requests of it the policy may keep out of the log. The rules are read [as the API server reads them](../plan.md#phase-83-prove-the-log-is-complete): the first that matches decides, and no match means not logged. If there is such a request, the permission reads `Unobservable`, and the reason names the rule by its index:

```
the audit policy may keep get on secrets out of the log: rules[0] has level None
```

| Situation | Rule |
|---|---|
| The permission or the rule has wildcards, names, or a namespace | One request of each kind that the policy tells apart is asked about. One that may be lost is enough. A `*` is marked for the lost part only |
| `ResponseComplete` is in `omitStages` | The outcome is lost, so the request is not counted. Watches and streams still are, by `ResponseStarted` |
| The rule names a group (`userGroups`) | A ServiceAccount is in `system:authenticated`, `system:serviceaccounts` and that of its namespace, and in no other. Of a user, or of a member of a group, it is not known, so the rule may mean them, and so may the next one. The groups in the log do not settle it: the question is which requests the log lacks |
| The subject may be impersonated by another one, through a rule with the verb `impersonate` | The policy is asked about the requests of that one too: it sees who signed in, not whom they act as |
| The lost request would have been [evidence](#requests-that-seen-requests-imply) for another permission: a watch for `list`, a patch for `create`, a write of a role for [what it grants](#granting-what-one-holds), a carrier for the check inside it | The other permission reads `Unobservable` too |
| Several policies were in force in the window | Each is asked |
| The stored policy cannot be read by this version | Everything that would read `Unused` reads `Unobservable`, and `check` gives no answer |

The policy only ever adds a reason. It credits nothing, and no permission reads `Unused` because of it.

### Rules about the whole grant

Three reasons can apply to every permission of a grant at once.

| Rule | Code | Why |
|---|---|---|
| The binding, its subject, or the whole role is new inside the window | `dating.subject` and `dating.role` | The grant existed for only part of the window. "Unused for seven days" is false for a grant that is two hours old. One permission that is new in an old role is doubted alone, by `dating.rule` ([When a grant last changed](#when-a-grant-last-changed)) |
| The rule has `resourceNames`, and object names were not recorded for the whole window | `nameReason` | A named grant can only match rows that carry a name ([Object names](window.md#object-names)) |
| The grant's subject, namespace, or rule holds a NUL or bytes that are not UTF-8 | `textReason` | Usage keys are escaped to text, so no key can ever match such a grant ([Keys are text](store.md#keys-are-text)) |

### When a grant last changed

A rule added to a role that is a year old is as new as a role created today. Kubernetes dates neither a rule nor a subject. It dates the object, in `creationTimestamp`, and the last write of each of the object's managers, in `managedFields`. So a collector keeps [the history of the cluster's RBAC](store.md#rbac-history): since when each role holds each permission, and each binding each subject.

A binding can also be older than the ServiceAccount it names. RBAC does not know that, but the audit log holds the request that created the ServiceAccount, so the collector keeps [the time of it](store.md#serviceaccount-creations).

Every reader adds what it sees now to that history (`History.ReadBy` in [`internal/rbac/history.go`](../../internal/rbac/history.go)) and writes nothing. `dating` in [`internal/analyze/lifetime.go`](../../internal/analyze/lifetime.go) then gives each permission of a grant the latest of five dates: when the role was created, when the binding was created, since when the role holds the permission, since when the binding holds the subject, and when the log shows the subject created, if it is a ServiceAccount. A permission whose date is before the window's start is judged by its usage. Any other reads `Unobservable`, with the date in its reason and in `heldSince` of the JSON.

| Inside the window | Reads `Unobservable` |
|---|---|
| A permission was first read in a role | That permission. The role's others are judged by their usage |
| A subject was first read in a binding | What the binding gives that subject. Its other subjects are judged by their usage |
| The role or the binding was created | All it grants |
| The ServiceAccount was created, by the audit log | All that a binding gives it by name, whatever the age of the binding |
| A label or an annotation was written, as a Helm upgrade does, or a rule or a subject was removed | Nothing |
| The role or the binding was written while no collector read the cluster's RBAC, or it does not say when its rules or subjects were last written | All it grants |

`heldSince.by` says what the date is.

| `by` | The date is |
|---|---|
| `read` | The collector's read that found it new |
| `unread` | The first read after a stretch that no collector read, in which the object changed or may have |
| `own` | The object's own time: its creation, or `managedFields`. It is a whole second, and counts as the end of it |
| `log` | The audit log's record of the creation of the ServiceAccount |
| `reader` | None. The collector has not read it yet, because it came after the collector's last read |
| `none` | None. Nothing dates the object |

An unread stretch is a time longer than 3.5 refreshes between two reads, an hour at most. A reader finds one itself when the collector's last read is longer ago than that. Then every object that changed after that read is too new to judge, until the collector reads again.

A permission that was used reads `Used` whatever the date. A grant is judged again once the window starts after its date. An idle threshold starts the window that much covered log before its end, so the wait is one threshold: the web UI's presets do this, and so does `--idle` on `report`, `generate`, and `mcp`. The page [says from which day](report-generate-ui.md#permissions-too-new-to-judge) a permission can be judged. Without a threshold the window starts at the first record, and the wait does not end. `Analyze` counts the permissions that would read `Unused` if their date were older (`Result.Young`), whether that date is their own or that of the whole role or binding. When no threshold was given, a confidence line gives that number and names the flag. A role above 50,000 permissions that is first read inside the window, or changes in it, is dated as a whole.

**Before the collector's first read, and in an unread stretch,** only the objects' own times are known. A later write can put an older time back, and a permission added there then reads `Unused`. Two sequences are known to do it.

- A role first made by `kubectl apply --server-side` gets a rule from a client-side `kubectl apply`, and then the same file is applied server-side again.
- A role that Flux applies gets a rule from `kubectl edit` or `kubectl apply`, and then Flux applies the same rule from git.

While such a part is in the window, the report's `dating` holds the time of the first read (`from`), of the read since which there was no such stretch (`unbroken`), and the number of permissions that read `Unused` (`weak`). The last confidence line says the same, and so does a strip on the web UI's page. If you work this way, check when a permission was added before you remove it.

**Without a history,** as for RBAC from a file, or before a collector of this version has read the cluster, the object is dated as a whole. One new rule then makes every unused rule of its role `Unobservable`, and so does a new label. An object with no `managedFields`, or with no time on an entry that owns its `rules` or `subjects`, stays `Unobservable`. The first read of a collector dates such an object, and it is judged once the window starts after that read. Each unread stretch dates it again.

**What no history shows.** A permission that was gone and back between two reads, 5 minutes apart by default, keeps its older date. So does a subject. Two more things have no date:

- A ServiceAccount whose creation is not in the log a collector of this version read: it came before the log, in a gap, or with a generated name.
- A namespace created after a binding to its group, `system:serviceaccounts:<namespace>`.

Each can read `Unused` before it had a whole window to be used. Every report says so in a confidence line. No creation in the log is never proof that a ServiceAccount is old.

### Workloads that did not run

A window says little of a program that did not run in it. The cluster knows which those are, so `newDoubts` in [`internal/analyze/workloads.go`](../../internal/analyze/workloads.go) asks the CronJobs, Jobs, Deployments, StatefulSets and DaemonSets that run as a ServiceAccount.

| The ServiceAccount has | What it did not use in the window |
|---|---|
| A CronJob that runs less often than the window is long | Reads `Unobservable` |
| A CronJob that is suspended, or a suspended Job without an owner | Reads `Unobservable` |
| A CronJob that did not run in the window, or never ran | Reads `Unobservable` |
| Workloads scaled to zero, and none that runs | Reads `Unobservable` |
| A workload that runs, whose pods all started before the window | Reads `Unused`, with a note: calls it makes only at startup are not in the window. Restart it, and look again before you act |
| A workload scaled to zero beside one that runs | Reads `Unused`, with a note that names the one at zero |

The window here is the one that is judged: with `--idle 168h`, the last 7 days. The reason names the workload, and holds for every unused permission of the ServiceAccount, as [the date of a grant](#when-a-grant-last-changed) does. So a plan keeps the binding, `check` lists what it takes away as something the log cannot vouch for, and the web UI proposes nothing for it.

These rules only add doubt. A ServiceAccount without a workload is judged as before. A workload that was not listed takes no reason away.

**Groups.** Every ServiceAccount is in `system:serviceaccounts`, in `system:serviceaccounts:<namespace>`, and in `system:authenticated`. What those hold and nobody used gets the reason too, and it names the member.

**How often a CronJob runs** is the longest pause between two runs of its schedule (`pause` in [`schedule.go`](../../internal/analyze/schedule.go)). It is found by walking four years of the schedule, parsed by the library that the CronJob controller uses. A schedule that never comes, such as February 30, gives the reason as well.

**Whether it ran** is known from `status.lastScheduleTime`, which holds only the last run. If that one is after the log's end, or in a stretch that went unread, an earlier run counts only when a stretch that was read is at least as long as the longest pause, and the CronJob existed for all of it (`ranIn`).

**What it takes.** `list` on `cronjobs`, `deployments`, `statefulsets` and `daemonsets`, and on pods, ReplicaSets and Jobs. Without one of the first four, the rest is used. Pods lead to their workload only with all of the last three. Without them the first four still give their reasons, as in the pod of the [chart's default](../deploy.md#report), but nothing says whose pods started before the window. And a ServiceAccount whose Deployment is at zero reads `Unobservable` although a pod without one may run as it. With none of the first four and not all of the last three, or with `--snapshot-file`, no workload is known. A confidence line, and a note in each plan that takes something away, say which kinds are missing.

What the rules do not see:

- Only the workloads of now are known. One that was at zero for most of the window and runs again, or a CronJob that was deleted, leaves no trace.
- A workload of another kind, such as an Argo Rollout, is known by its pods. Without pods it is not known.
- A CronJob that ran did not take every path of its code. What another run may need reads `Unused`.
- A rule with a wildcard that was used in part reads `Used`. Only its suggestion goes, and the row does not say why.

### Rules about the whole window

Two reasons apply to every grant in the cluster. Both use `Window.Coverage`, which splits the window into covered, unread, and quiet time ([Gaps](window.md#gaps)).

The first is a log that went unread for too long. `unreadReason` makes everything `Unobservable` when the unread time is more than half of the time the log should hold, which is the window's span minus its quiet time. Past that point, an `Unused` verdict would rest more on what was not read than on what was.

A smaller unread gap does not change verdicts. Every restart of a collector leaves a short one, and turning the whole report `Unobservable` for each would make the tool useless. A smaller gap is reported two ways instead. The report's confidence lines list it. And `unreadNotes` adds a note to each subject that made requests both before and after the gap, since a use of its unused permissions inside the gap would not show.

The second is a log that covers less than the idle threshold. `shortReason` makes everything `Unobservable` when the covered time is shorter than `Options.Idle`. `Unused` claims no use for the whole threshold, and a log that covers less cannot show that. Only covered time counts, so a cluster that was off for most of the window does not qualify by its calendar span. The web UI sets `Idle` from its 3, 7, and 30 day presets, and `report`, `generate`, and `mcp` from `--idle`. Without the flag they set no threshold and analyze the stored window as it is.

### Requests that seen requests imply

Some requests happen rarely by design, and a healthy workload can go a whole window without making them. `noteWatch`, `noteUpkeep` and `noteApply` recognize three such patterns from the requests that were seen.

| Seen in the window | Implied | Why |
|---|---|---|
| A `watch` on a resource | `list` on the same resource | Clients list before they watch, at startup and when a watch expires. A window with no restart shows the watch alone. Remove `list`, and the workload fails at its next restart |
| A `get` and an `update` of the same object by the same subject | `create` on that resource | Leader election and create-or-update logic get an object, update it, and create it only when it is missing. Remove `create`, and the workload fails the next time the object is deleted or the cluster is rebuilt |
| A `patch` of an object | `create` on that resource, under the object's name | A server-side apply is a `patch` that creates the object when it is missing, after a second check for `create`. `kubectl apply`, Helm and `CreateOrPatch` get the object and then create or patch it. The recorded usage does not tell an apply from another patch, so any patch counts |

An implied permission reads `Unobservable` with that explanation (`impliedReasons`), and a narrowed rule keeps it.

### Hold: the inputs are too old to act on

A verdict compares two inputs read at different times: the audit log and the RBAC snapshot. If they are far apart, a permission first used after the log ended has no request in the log and would read `Unused`.

`Options.Hold` carries the reasons to propose nothing. With a hold, every permission that would read `Unused` reads `Unobservable`, no grant is marked `Redundant`, and no rule edit or plan is produced. The callers set it, because the analysis has no clock.

| Hold | Set by | Condition |
|---|---|---|
| Audit lag | `report.AuditLag`, called by `report`, `check`, `generate`, and `serve` | The window ends more than `--max-audit-lag` (15 minutes by default) before RBAC was read |
| Stale RBAC | `Config.held` in [`internal/ui/ui.go`](../../internal/ui/ui.go) | The UI's last good RBAC read is older than `--max-rbac-age` (15 minutes by default), and reads have failed since. With `--all-clusters`, the RBAC a collector stored is older than that, or is dated after the database's own time |

With `--rbac stored`, RBAC was read when the collector last read it from the API, by the database's clock. `report` and `generate` refuse RBAC older than `--max-rbac-age` and write nothing ([Where RBAC comes from](report-generate-ui.md#where-rbac-comes-from)).

RBAC read from `--snapshot-file` has no known read time, so neither check runs. The report says so in a confidence line (`report.FromFile`). The file must hold `managedFields`, which `kubectl get` leaves out unless you pass `--show-managed-fields`. Without them no object is dated, so nothing reads `Unused`, and the report's first warning gives the command to use.

## No report at all

In two cases the tool refuses to produce verdicts, because every permission would read `Unused` for a reason that has nothing to do with usage. Both are in `inputs.load` in [`cmd/kuberbacguard/report.go`](../../cmd/kuberbacguard/report.go).

- The store has no events for the cluster name. This is nearly always a wrong `--cluster`, and the error lists the names the database does hold.
- Events were seen and none credited a request (`report.NothingCounted`). This is what a log without the authorizer's decision annotation looks like, or a log read from the wrong place.

The UI shows the same message instead of a view (`Loader.Fetch`).

## What is never proposed

Some findings keep their verdict and still produce no proposal.

- Built-in roles and bindings get no proposal. A role or binding with the label `kubernetes.io/bootstrapping=rbac-defaults` or the annotation `rbac.authorization.kubernetes.io/autoupdate=true` is managed by Kubernetes. The API server restores it at restart, and cluster components depend on it. `suggest` proposes no edit to it, and `removals` leaves its bindings out.
- A rule that other bindings use stays. One role can be bound many times. `locate` groups every grant that reaches the same physical rule, including through aggregated ClusterRoles. `suggest` proposes removing a rule only when every grant at that location reads `Unused`. If one subject never uses a rule that another subject needs, the finding says to remove the first subject from its binding, and the rule stays in the role.
- Control-plane identities are hidden by default. `exclusions` in `tables.go` lists them: the system components, nodes, ServiceAccounts in `kube-system`, and members of `system:masters`. Hiding changes no verdict. `--include-system` shows them.

## Excepted

An exception is a person's statement that a permission is needed although the log shows no use, such as one used only by a disaster recovery runbook. `rbac.Exception` in [`internal/rbac/exception.go`](../../internal/rbac/exception.go) has a target, an optional end time, a reason, and an author.

The target names a subject and one of four scopes: one permission of one rule, one rule, one binding, or everything the subject holds.

`except` applies exceptions with two limits.

- An exception changes a verdict only from `Unused` to `Excepted`. It never touches `Used` or `Unobservable`.
- The caller drops lapsed exceptions before the analysis (`rbac.ActiveExceptions`). A lapsed exception stops protecting, and the permission becomes a candidate again.

When several exceptions cover one permission, the one that lasts longest is reported, so you can see when the permission next becomes a candidate.

A narrowed rule keeps every excepted permission. `--ignore-exceptions` on `report` and `generate` shows the verdicts as they would be without any.

## Redundant

A subject often holds the same permission twice: through its own binding and through a group, or through two roles that overlap. `markRedundant` finds grants that could go without the subject losing anything.

A grant is marked `Redundant` only if all of the following hold.

- It reads `Used`, and none of its permissions has a reason. An `Unobservable` part could be the only source of something the log cannot see.
- Every usage row it matched is also allowed by another grant.
- That other grant is not itself marked `Redundant`. Grants are visited least-used first, and a grant is marked only while its covers are still standing, so every request keeps at least one grant.
- If the other grant is to a group, the subject was in that group on every request of that key (`CommonGroups`), not on some. Group membership can differ between tokens of the same user. A group the user was in only some of the time does not cover the rest.

Nothing is marked `Redundant` while the analysis is held.

## From verdicts to proposals

`suggest` turns verdicts into rule edits.

- `RemoveRule` when every grant at the rule's location reads `Unused`.
- `NarrowRule` otherwise, when narrowing changes something. `narrow` keeps every permission that is `Unobservable` or `Excepted` exactly as written, wildcards included. It replaces each used permission with the request shapes that were seen, and for a `*` resource with the checks those requests may have carried, such as `update` on `*/finalizers`. It keeps implied requests. It drops the rest.

A narrowed rule therefore never loses anything the tool could not observe. [Report, generated roles, and the web UI](report-generate-ui.md) describes how proposals are shown and applied.

## What the rules do not cover

The rules above remove the doubts the tool can detect. These are the ones it cannot, and what it tells you instead.

| Limit | What the tool does |
|---|---|
| A permission used less often than the window is long, by a person, by a script outside the cluster, or on a path of the code that is rarely taken | The first confidence line of every report states the window's length and this exact risk. Use an exception for a known rare use. For a CronJob there is [a rule](#workloads-that-did-not-run) |
| The audit policy skips some requests on a self-managed cluster, and was not given | A confidence line states that the policy must log every request at Metadata level, and how to [give it](#requests-the-audit-policy-leaves-out). Only the EKS policy is in `platformRows` |
| The audit policy was given for a later part of the window only | A confidence line says since when it is known |
| A subject may act as anyone by a wildcard (`*` on `*`, as a GitOps controller has), and the policy leaves out its requests | A confidence line names the subject. No verdict of others changes: every permission in the cluster would be in doubt |
| An unread gap shorter than half of the window | A confidence line, and a note on each subject active on both sides of the gap. No verdict changes |
| Webhook batches that were rejected or throttled on every attempt | A confidence line with the count. No gap, and no verdict changes |
| EKS records that arrived later than `--late` minus `--margin` | A warning in the collector's log when records approach the bound |
| Fewer than half of the requests lacked an authorizer decision | Counted in the window. A warning appears only above half (`report.Uncredited`) |
| A role or binding changed inside the window while no collector read the cluster's RBAC, and a later write put an older time back in its `managedFields` | [A confidence line](#when-a-grant-last-changed) with the number of permissions it can concern. No verdict changes |
| A permission or a subject was gone and back between two reads of the collector, or a ServiceAccount is younger than the binding that names it | [A confidence line](#when-a-grant-last-changed). No verdict changes |
| RBAC read from a file | No lag check is possible. A confidence line says that a permission first used after the log's end reads `Unused` |
| A resource permission that some server checks through a SubjectAccessReview, other than the kubelet's | Not in the tables. The tables cover the kubelet's resources and all non-resource URLs |

Read the confidence lines before you act on a report. They are the part of the output that tells you how far the `Unused` verdicts can be trusted for this particular window.
