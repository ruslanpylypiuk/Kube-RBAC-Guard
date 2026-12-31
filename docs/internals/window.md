# The observation window

A count of zero means nothing without knowing how long, and how completely, the tool was watching. The observation window is that knowledge. It records when observation started and ended, which stretches inside it were not observed, and what kind of data was recorded.

Every `Unused` verdict is a claim about the window: "this permission was held for the whole window, the log covered the window, and no request used it." This page explains how the parts about the log are recorded. The first part, that the permission was held, is not in the window. It comes from the history that the collector keeps of the cluster's RBAC ([When a grant last changed](verdicts.md#when-a-grant-last-changed)). [Verdicts](verdicts.md) explains how the analysis uses all of it.

The type is `rbac.Window` in [`internal/rbac/types.go`](../../internal/rbac/types.go). The store keeps one window per cluster.

## Start and end

`Collector.emit` in [`internal/collect/collect.go`](../../internal/collect/collect.go) widens the window with every event it reads. `Start` is the earliest event time and `End` is the latest.

The time used is the event's `stageTimestamp`, the time the record was written. The request's own start time, `requestReceivedTimestamp`, is used only when the stage timestamp is missing.

The reason is the long-running request. A watch that opened an hour before audit logging was turned on is written into the log when it ends, with a request time an hour before the log began. If that request time dated the window, the window would start an hour before anything was recorded, and the tool would vouch for an hour it never saw. Usage rows keep the request time. The window keeps the time of writing.

One record far out of date must not move the start either. A machine whose clock was wrong at boot, or anyone who can post to the webhook, can produce a record dated weeks before the log began, and nothing was read of the weeks between. So the run remembers where the window opened: at the stored window's start, or at its first record when nothing is stored. A record dated more than 10 minutes before that (`maxBackdate`) adds its usage and leaves `Start`, `End` and `Seen` as they are. The collector logs the first one. The 10 minutes are for records that arrive out of order.

Two limits follow. The very first record of a new database opens the window whatever its date; in file and webhook mode the silence after it is then a [quiet gap](#how-a-quiet-gap-is-found), which does not count as covered. And a second log that reaches further back than the stored window, such as that of another API server, does not extend it: the days before were read from one server alone.

## Counters

The window counts what the collector read, and what each event turned into. `emit` maps the normalizer's outcome to a counter.

| Counter | Counts |
|---|---|
| `EventsSeen` | Every event that decoded |
| `EventsCounted` | Events that credited a request to a subject |
| `EventsDenied` | Requests the authorizer refused. A denied request uses no permission |
| `EventsDuplicate` | A later stage of a request that was already counted |
| `EventsReceived` | Events at stage `RequestReceived`. The request counts at a later stage |
| `EventsUndecided` | Events with no authorizer decision or no stage |
| `EventsUnauthenticated` | Requests that failed authentication, so no authorizer saw them |
| `EventsMalformed` | Lines or items that were not an audit event |
| `EventsTruncated` | Lines the log service cut short that were still counted |
| `WebhookBatches` | Webhook deliveries that were received, rejected, or throttled |

The counters are how the tool notices that its input is wrong. Two checks use them.

- `report.NothingCounted` in [`internal/report/report.go`](../../internal/report/report.go) returns a message when events were seen and none was counted. `report`, `check`, `generate`, and the UI then refuse to produce verdicts. Without this check, a log with the decision annotation stripped would make every permission in the cluster read `Unused`.
- `report.Uncredited` adds a warning when more than half of the requests carried no authorizer decision.

## Gaps

A gap is a stretch of event time inside the window that the window cannot vouch for. The type is `rbac.Gap`. There are three kinds.

| Kind | Fields | Meaning | Recorded by |
|---|---|---|---|
| Unread | `Class` empty, `Quiet` false | Records may have been written, and the collector did not read them | A source that lost part of the log, or the collector at the start of a webhook run |
| Quiet | `Class` empty, `Quiet` true | Nothing was written. The API server was stopped or was not logging | `Collector.recordQuiet`, in file and webhook mode |
| Class | `Class` is `verb:get`, `verb:list`, or `verb:watch` | Requests of one kind were missing while other requests arrived | The EKS source |

[Audit sources and cursors](sources.md) lists what makes each source record a gap.

### Why quiet time is its own kind

An unread gap hides requests. A quiet gap hides nothing, because no request was served. But quiet time is not observed time either. A cluster that was switched off for six days of a seven-day window was observed for one day.

So `Window.Coverage` splits the span into three parts: covered, unread, and quiet. A stretch that is both unread and quiet counts as unread, which is the more cautious reading. The analysis uses the parts separately.

- The idle threshold counts covered time only. Quiet time does not help a permission reach "unused for 7 days".
- The rule that turns everything `Unobservable` when the log went unread for too long compares unread time with the time the log should hold, which leaves quiet time out.

Both rules are in [Verdicts](verdicts.md#rules-about-the-whole-window).

### How a quiet gap is found

A running API server writes audit records every few seconds, because components renew their leases. A long silence between two records therefore means the server was not running or not logging.

`emit` compares each event's time with the last event's time. When the difference is at least `--quiet-gap` (10 minutes by default), `recordQuiet` records a quiet gap between the two.

On EKS the source looks for silences itself, because its records do not arrive in order ([EKS silences](sources.md#silences)). A whole-log silence there is recorded as an unread gap, not a quiet one. A silent CloudWatch log has three possible causes: logging was off, delivery stalled, or the records are past retention. Only the first means nothing was served, and the source cannot tell them apart.

### Gaps that only have a message

A file source that finds its log replaced knows that lines were lost and not when. It reports a gap without times, and `recordGap` dates it from the last event read to the current time. A gap whose end is unknown reaches to the window's edge when coverage is computed (`Window.stretches`).

## Classes of request

The window keeps, in `Seen`, the first and last event time of each tracked class: `get`, `list`, and `watch` requests (`rbac.ClassOf`).

An audit policy, or a managed platform, can leave a whole kind of request out of the log. If the window never saw a single `list` from anyone, then "no `list` on secrets was recorded" proves nothing about secrets. So the analysis makes every permission of an unseen class `Unobservable`, whatever the source (`silences` in [`internal/analyze/tables.go`](../../internal/analyze/tables.go)). A silence of a class inside the window is a class gap, which only the EKS source records.

## The audit policy

With `collect --audit-policy-file` the window also holds the policy, as text, with the time of the first and the last event that a collector read with it (`Window.AuditPolicies` in [`internal/rbac/types.go`](../../internal/rbac/types.go)). Every reader of the database then knows [what the log leaves out](verdicts.md#requests-the-audit-policy-leaves-out): `report`, `generate`, `check`, `mcp`, the web UI, and the central page.

- A policy with other rules is kept beside the first one. A comment or another order of keys is no other policy, because the text is written from the parsed rules.
- The analysis asks those that a collector had during the window, and always the last one, which nothing says has changed since. One that ended before the window started does not count (`PoliciesInForce`).
- A collector without the flag adds none and removes none.
- A policy given to the reader counts for the whole window, beside the stored ones.

A collector cannot see that the API server's policy changed. Give it the new file when you change the policy. [`doctor`](../guides/doctor.md) compares the end of the log with a policy.

## Settled time

`Settled` is set by a source that reads a log out of order. Every record dated before it was read. Records dated after it may still arrive late. The EKS source sets it through `Collector.Advance`. When `End` is later than `Settled`, the report adds a line saying that requests in late records may be missing.

## Object names

Most RBAC rules allow a verb on every object of a resource. A rule with `resourceNames` allows it only on named objects, such as `get` on the ConfigMap `app-config`. To judge such a rule, the tool must know the name in each request.

Recording every object name would make one usage row per pod name, and pods come and go all day. So the collector records names only where a rule needs them.

1. At start and every `--snapshot-refresh` (5 minutes by default), `Collector.refreshSnapshot` lists the cluster's roles and collects every `(apiGroup, resource)` pair that appears in a rule with `resourceNames` (`rbac.NamePatterns` in [`internal/rbac/grants.go`](../../internal/rbac/grants.go)).
2. For a request that matches one of those patterns, the access key keeps the object name (`rbac.KeepName`). For every other request the name is empty.
3. The patterns, each with the time it was first known, are stored in the window as `NamedResources`.

That time, `Since`, guards against a false `Unused`. Suppose someone adds a `resourceNames` rule for ConfigMaps on day five of a seven-day window. For the first five days, ConfigMap requests were stored without names. A named grant cannot match a row without a name, so every named ConfigMap grant would look unused for those days. `nameReason` in [`internal/analyze/analyze.go`](../../internal/analyze/analyze.go) therefore makes a `resourceNames` grant `Unobservable` unless every one of its patterns was recorded from before the window's start.

Three details keep that rule safe.

- A pattern learned after events were read gets `Since` equal to the last event's time, not the time of the refresh.
- A pattern is never dropped while collecting, even if the rule that needed it is deleted. Names already being recorded stay recorded.
- A collector that runs with `--no-snapshot` records no names, so every `resourceNames` grant reads `Unobservable`. The report says so.

A `create` request is the exception. The API server authorizes a create before it knows the object's name, so a `resourceNames` rule never allows one. `requestKey` in [`internal/audit/normalize.go`](../../internal/audit/normalize.go) leaves the name out of a create, unless it creates a subresource under a named object.

## Cluster identity

The cluster name is a flag, `--cluster`, and its default is `default`. Two clusters collected into one database under one name would merge into one window. The second cluster would inherit the first one's weeks of observation. A grant that existed for an hour in the second cluster could then read `Unused` over a window of weeks. That is a false `Unused` caused by configuration alone.

The window therefore carries the identity of the cluster that owns it, `ClusterUID`.

- The identity is the UID of the ClusterRole `cluster-admin` (`kube.Identity` in [`internal/kube/identity.go`](../../internal/kube/identity.go)). Every cluster has that role. The collector already lists ClusterRoles, so the identity costs no extra permission and no extra request. You can set it yourself with `--cluster-uid`.
- Every flush checks the identity inside its transaction (`flush` in [`internal/store/flush.go`](../../internal/store/flush.go)). A window with no identity is claimed by the first flush that carries one. A flush with the same identity passes. A flush with a different one fails for good, before any row is written, with a message that tells you to pass `--cluster` a name of its own.
- A stored [RBAC snapshot](store.md#rbac-snapshots) passes the same check, on both stores, and always needs an identity.
- Postgres refuses a flush that carries no identity at all (`pgStore.Flush`). It is the store that several clusters share, so it never accepts an anonymous writer. `collect` checks this at start: `--no-snapshot` with a `postgres://` target needs `--cluster-uid`.
- On SQLite a collector without an identity still works, and claims nothing. A single file for a single cluster is the common case, and a one-shot run with `--no-snapshot` should not need a UID.

A cluster rebuilt under its old name has a new `cluster-admin` UID. It is refused, which is correct: the old cluster's window says nothing about the new one. Give the new cluster a new name. If the cluster is the same and only the role was recreated, pass the stored UID with `--cluster-uid`.

The deployment guide has the operator's view in [One cluster per name](../deploy.md#one-cluster-per-name).

## Several writers of one cluster

With Postgres, several webhook collectors can write the same cluster's window. Each has its own memory, and three parts of the window depend on that memory. `MergeWindow` and `mergePatterns` in [`internal/store/merge.go`](../../internal/store/merge.go), and `recordQuiet` in the collector, make the result independent of which writer flushed when.

| Part of the window | Risk with two writers | Rule |
|---|---|---|
| Start, end, counters, sources, gaps, `Seen` | None. Each merge is a minimum, a maximum, a sum, or a union, so the order of flushes does not matter | A gap one writer records stands for the whole cluster. That errs toward doubt |
| `NamedResources` | Writer A learns a new `resourceNames` pattern up to one refresh before writer B. Until B learns it, B stores those requests without names. If A's `Since` stood, a named grant used only through B in that stretch would read `Unused` | A pattern's `Since` is the latest `Since` any flush reported for it, and no earlier than the `End` of any window that came without it. A pattern is never dropped |
| The quiet-gap clock | An API server keeps one connection, so one replica can receive nothing for ten minutes while the other is busy. It would record a silence that never happened | Before recording a quiet gap, `recordQuiet` reads the cluster's stored window and measures the silence from the later of its own last event and the stored `End` |

Two things are not shared and are accepted as they are. The two stages of one request can reach different replicas, and a batch can be redelivered to a replica that did not see the first delivery. Either case counts the request twice. Neither can lower a count.

## How readers narrow the window

`report`, `check`, `generate`, and `mcp` analyze the whole stored window unless you pass `--idle`.

The web UI offers idle presets of 3, 7, and 30 days, and the three commands take any length. For either, `analyze.Recent` in [`internal/analyze/analyze.go`](../../internal/analyze/analyze.go) keeps only the usage last seen in the most recent stretch of covered time of that length, and moves the window's `Start` forward to match. It uses `Window.CoveredSince`, which walks back from the end and skips over gaps, so "the last 7 days" means seven days of covered log, not seven days on the calendar. The original start is kept in `ObservedFrom`.

The start also decides which permissions are too new to judge. A permission granted 10 days ago reads `Unobservable` over a window of 30 days and is judged over the last 7 ([when a grant last changed](verdicts.md#when-a-grant-last-changed)). The dates do not depend on the start, so all the views of one read share them.

A stored window that covers less than the threshold cannot show that a permission was idle for that long. The short-window rule then turns every would-be `Unused` into `Unobservable` ([rules about the whole window](verdicts.md#rules-about-the-whole-window)).
