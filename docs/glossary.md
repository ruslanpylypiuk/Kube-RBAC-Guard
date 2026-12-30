# Glossary

The terms the code and the other pages use, in alphabetical order. Each entry names the Go type or function where one exists.

## Access key

One request shape of one subject: cluster, subject, verb, API group, resource, subresource, namespace, object name, and non-resource URL. Usage is counted per access key. The type is `rbac.AccessKey`.

## Audit event

One record the API server writes about one stage of one request. KubeRBACGuard reads events at Metadata level, which has no request or response body.

## Class

A kind of request whose absence the window tracks separately: `get`, `list`, or `watch`. An audit policy or a platform can leave one class out of the log while the rest arrives. See [Classes of request](internals/window.md#classes-of-request).

## Cluster identity

The UID of the ClusterRole `cluster-admin`, stored with the window so that another cluster cannot write under the same name. See [Cluster identity](internals/window.md#cluster-identity).

## Collector

The `collect` command, and the `collect.Collector` type inside it. It reads one audit source and writes counts to the store.

## Covered time

The part of the window's span that is neither an unread gap nor a quiet gap. It is the only time that counts as observed. `Window.Coverage` computes it.

## Cursor

The position a source resumes from, saved in the same transaction as the counts it covers. The type is `rbac.Cursor`. See [Audit sources and cursors](internals/sources.md#the-contract).

## Exception

A person's statement that a permission is needed although the log shows no use. It turns `Unused` into `Excepted`, optionally until a date. See [Excepted](internals/verdicts.md#excepted).

## Finding

A grant with its verdict, the verdict of each of its permissions, the reasons, and any proposed edit. The type is `rbac.Finding`.

## Flush

One write of counts, a window delta, and a cursor to the store, in one transaction. See [Flush](internals/store.md#flush).

## Gap

A stretch of time inside the window that the window cannot vouch for. There are three kinds.

- An unread gap is time for which records may exist and were not read.
- A quiet gap is time in which nothing was written, because the API server was stopped or was not logging.
- A class gap is time in which one class of request was missing while others arrived.

See [Gaps](internals/window.md#gaps).

## Grant

One rule that one binding gives one subject. A role with three rules bound to two subjects is six grants. The type is `rbac.Grant`.

## Hold

A reason to propose nothing because the inputs are too old: the audit log ends too long before RBAC was read, or RBAC could not be read recently. Under a hold, `Unused` reads `Unobservable`. See [Hold](internals/verdicts.md#hold-the-inputs-are-too-old-to-act-on).

## Idle threshold

How long a permission must go unused to read `Unused`. The web UI offers 3, 7, and 30 days. `report`, `check`, `generate`, and `mcp` take `--idle`, and use the whole stored window without it.

## Implied request

A request that was not seen and that seen requests imply, such as the `list` that a client makes before a `watch`. An implied permission reads `Unobservable` and is kept. See [Requests that seen requests imply](internals/verdicts.md#requests-that-seen-requests-imply).

## Managed role

A role or binding that Kubernetes creates and restores, marked by the label `kubernetes.io/bootstrapping=rbac-defaults` or the annotation `rbac.authorization.kubernetes.io/autoupdate=true`. The tool never proposes to change one.

## Name pattern

An `(apiGroup, resource)` pair that appears in some rule with `resourceNames`. The collector records object names only for requests that match a name pattern. See [Object names](internals/window.md#object-names).

## Observable

A permission is observable when a use of it would leave an audit record credited to the subject. A permission that is checked inside another request, or by another server, is not.

## Observation window

What the tool knows about how long and how completely it watched a cluster: start, end, counters, gaps, and name patterns. The type is `rbac.Window`. See [The observation window](internals/window.md).

## Pending

The set of requests whose first counted stage was read and whose last stage was not. It is saved in the cursor so that a request is counted once across a restart.

## Permission

One element of a rule's cross product: one verb on one resource of one API group, or one verb on one non-resource URL. Each permission gets its own verdict. The type is `rbac.Permission`.

## Plan

What `generate` produces for one identity: roles of its own, the bindings it leaves, the bindings that stay, and the steps to switch. The type is `rbac.Plan`.

## Redundant

A verdict for a grant that reads `Used` while every request it allowed was also allowed by another grant that stays. See [Redundant](internals/verdicts.md#redundant).

## Settled time

The time before which a source that reads out of order has read every record. Only the EKS source sets it.

## Snapshot

The RBAC objects of a cluster at one moment: Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings. It is read fresh for every analysis, unless `report` or `generate` runs with `--rbac stored` and reads the one that `collect --publish-snapshot` stored. The type is `rbac.Snapshot`. See [RBAC snapshots](internals/store.md#rbac-snapshots).

## Source

The part of the collector that gets audit events: the log file, the audit webhook, or the EKS log in CloudWatch Logs. See [Audit sources and cursors](internals/sources.md).

## Source ID

The name under which a source's cursor is stored, such as `file:/var/log/kubernetes/audit.log`, `webhook`, or `eks:<region>/<log group>`.

## Stage

A point in a request's life at which the API server writes an audit event: `RequestReceived`, `ResponseStarted`, `ResponseComplete`, or `Panic`. The tool counts a request at its first `ResponseStarted`, `ResponseComplete`, or `Panic` event.

## Subject

Who a binding names or who made a request: a User, a Group, or a ServiceAccount. The type is `rbac.Subject`.

## Unobservable

A verdict for a permission with no recorded use where the log could have missed a use. It always comes with a reason, and it is never proposed for removal. See [Verdicts](internals/verdicts.md).

## Usage

An access key with its count, its first and last time, and the groups the subject was seen in. One row of the `usage` table. The type is `rbac.Usage`.

## Verdict

The tool's conclusion about a permission or a grant: `Used`, `Unused`, `Unobservable`, `Excepted`, or `Redundant`. The type is `rbac.Verdict`.
