# Report, generated roles, and the web UI

Four commands turn stored usage into something you can act on. `report` writes findings. `generate` writes replacement roles for one identity and the steps to switch to them. `check` says what a change of the RBAC would refuse. `serve` shows the report and the roles in a browser.

All four read the same inputs and call the same analysis, so they cannot disagree about a verdict. This page explains what each adds on top. For flags and examples, read the [quick start](../getting-started.md) and the [deployment guide](../deploy.md#web-ui).

[`mcp`](../mcp.md) hands parts of the same report and plans to an AI assistant. It adds no analysis.

## Shared inputs

`report`, `check`, `generate`, and `mcp` load their inputs with `inputs.load` in [`cmd/kuberbacguard/report.go`](../../cmd/kuberbacguard/report.go). The UI does the same in `Loader.Fetch` in [`internal/ui/ui.go`](../../internal/ui/ui.go).

1. Open the store read-only and read the window. Stop if it has no events, or events and no counted request ([No report at all](verdicts.md#no-report-at-all)).
2. Read RBAC: list the four RBAC kinds from the API (`kube.LoadSnapshot`), parse them from `--snapshot-file`, or read what the collector stored (`--rbac stored`).
3. Read the usage rows and the window in one read ([Reads](store.md#reads)).
4. Read the RBAC history and add the RBAC of step 2 to it, once for all that is made from this read ([RBAC history](store.md#rbac-history)). RBAC from a file goes by the times in the file alone. Then read the [ServiceAccounts seen created](store.md#serviceaccount-creations), which date a file too.
5. Read the exceptions and drop the ones that lapsed.
6. Compare the window's end with the time RBAC was read, and set a hold when the log is too far behind ([Hold](verdicts.md#hold-the-inputs-are-too-old-to-act-on)).
7. Narrow the usage and the window to the idle threshold, if there is one ([How readers narrow the window](window.md#how-readers-narrow-the-window)). The commands take it from `--idle`. The UI does this per preset, when it derives a view.

At one threshold `report --include-system` gives the UI's view and `generate --subject` the UI's plan. `TestIdleReadsAsThePage` compares both over the page's own API.

RBAC comes before the usage. Read after it, RBAC could hold a permission that was granted, or first used, between the two reads. Its request would be missing from the usage, and it would read `Unused`. `store.UsageAfter` does steps 1 to 4 in that order for every reader: `inputs.load`, `Loader.Fetch`, and `Fleet.fetch`, which the overview's summaries also read through.

### Where RBAC comes from

A verdict is only as current as the snapshot it was computed from, and a cached snapshot is how a tool ends up proposing to remove a grant that was added yesterday. So RBAC is read fresh from the API every time, unless you ask for the stored one.

`--rbac stored` is for a machine with no route to the cluster. It reads the snapshot that `collect --publish-snapshot` keeps in the database ([RBAC snapshots](store.md#rbac-snapshots)), and `inputs.storedRBAC` checks two ages.

- **The RBAC's own age.** The database says how long ago the collector last read the API. Above `--max-rbac-age` (15 minutes by default) the command fails, names the age, and writes nothing. It also fails when no snapshot is stored, or when the age is not known because the snapshot is dated after the database's time.
- **The audit log's lag.** It is counted to the time the collector read RBAC, not to now, and [holds the report](verdicts.md#hold-the-inputs-are-too-old-to-act-on) like any other lag.

Both ages come from the database, not from the command's own clock. A report from stored RBAC is otherwise the report from the API: `hack/e2e-stored.sh` compares the two.

## Report

`runReport` calls `analyze.Analyze` and hands the result to `report.Build` in [`internal/report/report.go`](../../internal/report/report.go). `Build` computes nothing about usage. It arranges findings by subject, binding, role, and rule, and adds the text that tells you how far to trust them.

| Part of the report | Source | Purpose |
|---|---|---|
| `Warnings` | Hold reasons first, then `Uncredited`, then `unboundWarning` | Things that make the whole report doubtful. They come before any finding |
| `Confidence` | `confidence` and `DataLoss` | What the window covers and what the collector missed |
| `Dating` | `analyze.Dating` | Set while part of the window is older than the collector's reads: how many `Unused` rest on the objects' own times ([When a grant last changed](verdicts.md#when-a-grant-last-changed)) |
| `Summary` | A count per verdict | The totals |
| `Risks` | `risks` in [`internal/analyze/risks.go`](../../internal/analyze/risks.go) | Dangerous permissions, most dangerous first |
| `RemovableBindings` | `removals` | Bindings, or subjects of bindings, whose every grant is `Unused` |
| `DanglingBindings` | `rbac.DanglingBindings` | Bindings to a role that does not exist |
| `Subjects` | The findings | Every grant with its verdict, reasons, and proposed edit |

Two of the warnings are checks on the inputs and not on usage.

- `unboundWarning` fires when subjects made allowed requests and no binding in the snapshot names them or a group they were seen in. That usually means the snapshot and the audit log come from different clusters.
- `Uncredited` fires when more than half of the requests carried no authorizer decision.

### Dangerous permissions

The catalogue in [`internal/risk/catalogue.go`](../../internal/risk/catalogue.go) lists permissions that let a compromised subject become another identity, read credentials, run code, or reach the host. `risk.Reached` says which entries a permission reaches, and how severe each is for the scope of its binding.

The risk lists are computed from the verdicts and change none. They exist to order the work: an unused permission that can read every Secret matters more than an unused `get` on ConfigMaps.

| List | Holds |
|---|---|
| `Remove` | Dangerous permissions that read `Unused` |
| `Narrow` | Wildcards that reach a danger never used through them |
| `Review` | Dangers whose use the log cannot show, and every danger held by everyone, such as through `system:authenticated` |
| `Kept` | Dangerous permissions that an exception keeps |

The `Kept` list is there so that an exception never hides a dangerous permission. It stays visible, with the exception's ID.

### Formats

`--format json` writes the `Report` struct (`WriteJSON`). `--format markdown` renders the same struct for people. JSON is the stable interface for scripts.

## Generated roles

A report proposes edits to roles that exist. Those roles are often shared, and editing a shared role affects every subject bound to it. `generate` takes the other route. It gives one identity roles of its own that hold what it needs, and then takes it out of the shared bindings.

The planning is `analyze.Generate` and `pass.plan` in [`internal/analyze/generate.go`](../../internal/analyze/generate.go). It folds the same analysis pass as `Analyze`.

### What the new roles hold

`plan` builds a ClusterRole for cluster-wide needs and a Role per namespace. A request in a namespace goes in that namespace's Role, whatever bound it before, so a namespace the window did not show gets nothing. `planner.unseen` adds a note for each ClusterRoleBinding this narrows. Each role holds three kinds of rule.

| Kind | From | Code |
|---|---|---|
| Used | Each request shape the identity made that a binding it leaves allowed | `planner.used` |
| Unobservable | Every part of its grants the log cannot show, and every request its seen requests imply | `planner.blind` |
| Excepted | Every permission an exception keeps | `planner.blind` |

The new roles never hold a wildcard the identity did not need in full, and never anything it does not hold now. Unobservable parts are copied as narrowly as their reason allows: a `*` verb that is unobservable only because it includes `escalate` contributes `escalate`, not `*`.

### What stays as it is

Some bindings are not replaced. The plan lists each under `keep`, with the reason.

- A binding that reaches the identity through a group. Group membership belongs to the identity provider, not to RBAC, so the tool cannot take one member out.
- A binding that Kubernetes manages.
- A binding the window cannot vouch for, such as one created or changed inside the window. Generate again with `--idle` once the change is older than the threshold. One that [has no date](verdicts.md#when-a-grant-last-changed) needs a date first.

### When there is no plan

`plan` returns a skipped plan with a reason in these cases.

- The analysis is held.
- The subject is a Group. Only a User or a ServiceAccount makes requests of its own.
- The subject is a hidden control-plane identity.
- The log went unread for more than half of the window, or covers less than the idle threshold.
- No binding names the subject, and no request of it was recorded.
- A binding already has the plan's name and binds someone else or another role, or binds others to the plan's role (`conflict`). Applying the plan would change access for someone else.

For `--subject`, a skipped plan is an error. For `--all`, `takingAway` keeps the plans that drop or narrow something and the skipped ones that say why.

### The steps

`steps` in [`internal/report/plan.go`](../../internal/report/plan.go) orders the change so that the identity never holds less than it needs while you switch.

1. Apply the new roles and bindings. They grant nothing the identity does not already hold, so this step is safe by construction.
2. Check that the bindings exist.
3. Take the identity out of the bindings it leaves. Each command is a JSON patch that first tests the subject entry at its index, so a binding that changed since the snapshot is refused and not edited blind.
4. Check what the identity can do now with `kubectl auth can-i --list --as`.
5. If something it needs is refused, put it back. The plan carries the reverse patch for each binding.
6. Delete the bindings that now bind no one.

Every created object carries the label `kuberbacguard.io/plan=<plan name>`, so each command selects exactly the plan's objects.

`WritePlansYAML` writes the diff and the steps as comments at the head of the YAML. Names in RBAC objects are data from the cluster, so the writer double-quotes every value and escapes every control character. A name cannot end a comment line, start a new YAML document, or become a field. A command that would contain a control character is replaced by a note to do that step by hand.

## Check

`runCheck` in [`cmd/kuberbacguard/check.go`](../../cmd/kuberbacguard/check.go) answers for RBAC that is not applied yet. The [guide](../guides/ci-gate.md) says how to use it in CI.

1. `kube.ReadManifests` reads the RBAC objects under `--after` and `--deleted`. Two different objects of one name are an error, because nothing says which is applied last. So is an `--after` without any, which a failed render gives.
2. `Snapshot.With` in [`internal/rbac/change.go`](../../internal/rbac/change.go) puts them into the RBAC of the cluster. If a ClusterRole changes, the rules of the aggregated ClusterRoles are built again from their children, as the controller in the cluster would.
3. `analyze.Check` in [`internal/analyze/check.go`](../../internal/analyze/check.go) compares the two.
4. `report.BuildCheck` decides what fails, and [`internal/report/check.go`](../../internal/report/check.go) writes it as text, Markdown, or JSON.

`analyze.Check` finds three things.

| Finding | How |
|---|---|
| `Refused` | A usage row that a grant of today allows and no grant keeps after the change |
| `Grants` | A rule of the changed RBAC that reaches an entry of the [catalogue](#dangerous-permissions) which its subject does not hold today, through any grant of its own or of a built-in group |
| `Losses` | A permission taken away that reads `Unobservable` or `Excepted` by the same analysis as the report, with its reason |

### What a usage row does not tell

A row counts many requests. It keeps every group the requester was seen in, and the groups it had each time. It has the object's name only where [names were recorded](window.md#object-names). `Grant.Allows` is the matcher, as everywhere, and `replayed` asks it with the most that the row can stand for.

- `mayAllow`: today's grant may have allowed the row, with any of its groups and any name where none is known.
- `keeps`: a grant of the changed RBAC allows whatever that one did. It must match too, be bound to the same subject, to the requester itself or to a group it was always in, and ask for no name that today's rule does not list.

A row is refused when one of today's grants may have allowed it and nothing keeps that. RBAC that does not change therefore never refuses a row, however little the row tells. If a grant is left that matches some of the requests, the finding says so in `unsure`.

Rows that no grant of today allows are counted and left out, since the change takes nothing from them. So are the rows of `system:masters`, for which the API server asks no RBAC.

### When there is no answer

A gate must not pass because it saw nothing. `check` exits with 2 for every error, and for a window that cannot vouch: a [hold](verdicts.md#hold-the-inputs-are-too-old-to-act-on), the two [rules about the whole window](verdicts.md#rules-about-the-whole-window), a log in which most requests have no authorizer decision, and RBAC that allows none of the recorded requests. RBAC from a file has no time to measure the audit lag from, so `check` measures it from now. `report --fail-on` uses the same exit codes.

## Web UI

`serve` runs `ui.Server`. It is a read-only view of the same analysis, plus one kind of write: exceptions.

### One read, several views

A view is the report plus the workloads behind each ServiceAccount, for one idle preset. The map shows the workloads that have pods. One without, such as a suspended CronJob, is in the view only as [the reason](verdicts.md#workloads-that-did-not-run) it gives. `Server` reads the inputs once per `--refresh` (5 minutes by default) and derives every view from that one read.

- Views are cached as gzipped JSON, one per preset (`Server.view`).
- Generated plans are cached too, by identity, preset and a digest of the inputs (`Server.plan`). A new exception or a read that finds a change has another digest, so no plan outlives what it was made from. They take at most 8 MiB per cluster.
- Concurrent requests for the same thing share one computation (`singleflight`).
- A refresh runs in the background while the previous views are still served. Once a read has succeeded, no request waits for another.
- A read that finds nothing changed keeps the views and their entity tags, so a browser gets `304` (`sameData`). The time of the collector's last read moves with every read, and is not part of that comparison.
- An exception moves a permission from `Unused` to `Excepted` and changes no other verdict. So the analysis without exceptions (`analyze.Prepare`) is made once, and each list of exceptions is applied to it (`Prepared.With`). The server keeps the last analysis until no view has asked for it for 10 minutes (`keepFor`), so the view after a saved exception skips most of the work. `Analyze`, which `report` and `mcp` use, is the same two steps. `TestPreparedIsAnalyze` checks that no list of exceptions changes what the next one gives.
- It is large, so one is kept and not one per preset. None is kept for a held view or with `--read-only`, where nobody can save an exception.

### Stale data is held, not hidden

The UI is long-running, so its inputs can go stale in a way a one-shot `report` cannot. Two rules handle that.

- A read that fails keeps the last good inputs and retries every 10 seconds. The view carries a warning.
- Once the last good RBAC read is `--max-rbac-age` old (15 minutes by default), a request waits for a fresh read. If that read fails too, the view is held: every would-be `Unused` reads `Unobservable`, and the page proposes nothing (`Config.held`). It says "not judged while RBAC is stale", or "while the audit log lags", in place of each count, because a zero would read as "nothing is unused". The same words stand where the threshold asks for more log than there is.

The UI never shows removal candidates computed from grants it could not confirm recently. `serve` refuses to start with `--refresh` longer than `--max-rbac-age`, because every view would then be held between refreshes. With `--all-clusters` the collector's refresh sets that age, so the check does not apply.

### One cluster or every cluster

`serve` serves the cluster of `--cluster` and reads its RBAC from the API. With `--all-clusters` it runs `ui.Fleet` ([`internal/ui/clusters.go`](../../internal/ui/clusters.go)), which serves every cluster in the database and asks no Kubernetes API.

- **RBAC and workloads** are what each cluster's collector stored with `--publish-snapshot` ([Where RBAC comes from](#where-rbac-comes-from)).
- **Each cluster is a `Server` of its own,** with its own inputs, views, and exceptions. An exception written in one cluster leaves the views of every other as they were.
- **`--clusters-in-memory`** (3 by default) bounds how many keep their inputs and views. One more drops the cluster asked for least recently, and the next request for that one reads it again. A name the database does not hold never takes a place.
- **Both holds apply.** The RBAC's age is counted from the time its collector last read the API, so a collector that stopped holds its cluster's views once `--max-rbac-age` has passed. The RBAC is read again when it reaches that age, and every 10 seconds while it is past it, so a view recovers soon after the collector does.
- **A cluster with no stored RBAC has no view.** Its requests answer `503` with the reason.

`GET /api/v1/clusters` lists the clusters with the age of their RBAC and how far their log ends before it, from one query (`Reader.ClusterInfos`). `held` is set by the same rule as in the view, so the list and the view agree. `sources` names the file of a log without its path, which is of the collector's host. So do the view and the MCP tool `list_clusters` (`ui.WithoutPaths`). The error of a failed read, in a [gap](window.md#gaps), has that path too. The server and `mcp` cut it from the window they read (`ui.WindowWithoutPaths`), and so from every answer made of it. `report` keeps it.

The server marks `index.html` with `data-all-clusters`. Only then does the page load `clusters.js`, which turns the cluster's name in the header into the switcher, and `fleet.js`, the overview. The cluster shown is in the page's hash as `cluster=`. A hash that names none is the overview.

### The overview

With `--all-clusters` the page opens on one card per cluster: the clusters that need attention first, each with the share of its permissions that is unused, its removal candidates, and its dangerous grants. Those that an exception keeps are counted apart, as `excepted`. `GET /api/v1/clusters` carries the numbers as `summary` ([`internal/ui/summary.go`](../../internal/ui/summary.go)).

- **A summary counts the cluster's default view,** so a card agrees with the header of the map it opens. The server decides what that view is: `defaultIdle` in the view is the threshold it opens on, and `system` on a subject is what the page hides until asked. The page counts the lists it draws, for either position of its switch. `TestSummaryEqualsThePagesCounts` runs the page's own model on 62 views and compares.
- **A held cluster has no removal counts.** `summary.removals` is absent, and the card shows the cluster's age and why nothing is proposed. The dangerous grants are still counted. From the first list that calls a cluster held, a summary counted before that is no longer sent. Neither is one counted before the latest exception was written, or from RBAC that has passed `--max-rbac-age`.
- **Summaries are counted in the background,** one cluster at a time, when a list is asked for and one is missing or older than `--refresh`. `counting` is set until all are up to date, and the page asks again soon. No list waits for a count, and nothing is counted while no page asks.
- **A count takes no place in memory** from the clusters someone has open. A cluster with a place is counted from its default view, which is cached for the map. Any other is read for the count alone.
- **The switcher asks for the list without summaries** (`?summaries=false`), and only when it is opened. Such a list counts nothing.

A card has one of these states, in the order the cards come.

| State | When |
|---|---|
| Stopped reporting | `stoppedAt` is set. Neither the end of the audit log nor the last RBAC read is younger than `--max-rbac-age`, and neither is younger than an hour |
| Nothing proposed | `held` is set, and RBAC is stored |
| No RBAC stored | The collector runs without `--publish-snapshot` |
| No view | `noView` is set: no request was counted yet, or the stored data could not be read |
| To review | It has removal candidates or dangerous grants |
| Nothing to remove | It has neither |

`stoppedAt` is the later of the two times: the last sign of life. Its age is by the database's clock (`Config.stoppedAt`). When only one of the two stands still, half of the collector is broken, not all of it: the cluster is held, and its card says which half is old. The hour keeps a short `--max-rbac-age` from calling a restart a stopped collector. A stopped cluster is always held as well, because its RBAC is at least as old as its last sign of life.

### Idle presets

The page offers 3, 7, and 30 days. A preset narrows the window to that much covered time before its end ([How readers narrow the window](window.md#how-readers-narrow-the-window)). The list is fixed (`idleList`), so the cache holds at most one view per preset and a client cannot make the server compute views without bound.

`idle=auto` is the preset named in the view's `defaultIdle`: a week, or the whole window while the log is shorter. A page whose link names no threshold asks for that, so it needs one request however short the log is.

### What the page may not hide

A shorter picture must never read as a better one. These rules are in `groupRows` and `model.confined` ([`model.js`](../../internal/ui/web/model.js)), `chipsFor` ([`chain.js`](../../internal/ui/web/chain.js)) and `summary` ([`panel.js`](../../internal/ui/web/panel.js)).

- **Rules share a row in the chain** only if they have the same group, resource and `resourceNames`. Two rules that give one verb different verdicts stay apart, so neither verdict covers the other.
- **Where the verbs of a row do not all fit,** the used ones are folded first, and unused or dangerous ones only for want of room. "+N" has the mark of the worst that is behind it: a triangle for a dangerous verb.
- **A rule that another one makes redundant** is not counted as narrowable, because no plan edits it. It is counted apart.
- **A grant used in only some namespaces** is narrowed by the plan although nothing of it is unused. `confined` in the view names those ([`confined.go`](../../internal/analyze/confined.go)), and the panel says so. `TestConfinedGrantsAreWhatPlansNarrow` compares them with the plans.
- **What a plan takes away beyond unused permissions** is in the plan dialog, above the YAML.
- **A dangerous grant that an exception keeps** has its own mark and its own count.

### Permissions too new to judge

A permission added inside the window reads `Unobservable`, with the date in `heldSince` ([When a grant last changed](verdicts.md#when-a-grant-last-changed)). The page shows that this doubt ends, and when. All of it is made in the browser from the report in the view.

- **The word "new"** is in the chain and in the panel's grid, in the grey of every other `Unobservable` permission. It is never amber and offers no exception, because a new permission is no removal candidate.
- **The day** is in the panel, above the rules of the role, and in the tooltips: "First read 2h ago. Can be judged from 30 Dec at the earliest." It is `heldSince` plus the idle threshold, plus the time the log did not cover since (`judgedFrom` in [`model.js`](../../internal/ui/web/model.js)). `TestJudgedFromIsWhenTheWindowPasses` compares it with the server's `Window.CoveredSince` on 500 windows. A later gap in the log can still put the day off.
- **Over the whole window** no such day comes, because that window always starts where the log does. The page then names the day for the 7-day threshold.
- **A permission that the collector has not read yet** is new, but has no date, so it shows no day.
- **A permission with a second reason** is not called new, because waiting would not settle that reason (`newOf`). Neither is one that nothing dates (`by: none`).

While the report has `dating` and something reads `Unused`, a strip under the header says what the cluster's RBAC history lacks: when it starts, or when its latest gap ended. It is dismissed per cluster, in the browser's `localStorage`. A new gap shows it again.

### Routes

| Route | Does |
|---|---|
| `GET /api/v1/clusters` | The clusters served, with both ages, why one is held, and with `--all-clusters` each one's `summary`, unless `summaries=false` |
| `GET /api/v1/view?idle=` | The view for a preset, or for the default one with `auto` |
| `GET /api/v1/plan?subject=&idle=` | A generated plan as a YAML download ([`plan.go`](../../internal/ui/plan.go)). `409` when held or when nothing was counted, `422` when the plan is skipped |
| `GET /api/v1/exceptions` | Active exceptions |
| `POST /api/v1/exceptions` | Adds one exception, or a batch |
| `DELETE /api/v1/exceptions/{id}` and `DELETE /api/v1/exceptions` | Removes one, or several. `404` with the ids it did not find in `missing`, and then it removes none |
| `GET /` | The front end, embedded in the binary |

The view, plan, and exceptions routes take `?cluster=`. With `--all-clusters` it is required: `400` without it, and `404` for a cluster the database does not hold. Without `--all-clusters` it is optional, and any other cluster's name answers `404`.

A separate listener, `--health-listen`, serves `/healthz` without authentication, so a kubelet probe needs no credentials and the UI port needs no exemption.

### Writing an exception

An exception is the only thing a browser can change. `writer` in [`internal/ui/exceptions.go`](../../internal/ui/exceptions.go) guards every write with three checks, in order.

1. The server is not in `--read-only` mode. Otherwise the answer is `405`.
2. The request has a signed-in user. Otherwise `401`.
3. The `Origin` header matches the request's own host. Otherwise `403`. A browser sets `Origin` on every `POST` and `DELETE`, and a page on another site cannot set it to this one. That is the defence against cross-site request forgery.

`createException` then validates the body before it writes anything.

- The body is JSON, at most 8 KiB per exception and 500 exceptions per batch, with no unknown fields.
- The target is well formed and the reason is one line of at most 200 characters (`Target.Validate`, `ValidReason`).
- An exception for everything a subject holds must have an end date. It cannot last forever.
- Some grant in the cluster has that target now (`granted`). An exception for access nobody holds yet would silently cover it on the day someone grants it.

The author is the signed-in user's name, and each write is logged with the ID, the author, the target, and the end date. The write goes through `store.ExceptionWriter`, which cannot touch usage ([Three handles](store.md#three-handles)). A batch is one transaction: if any part of it fails, none of it is stored. Removing several is one transaction too, and an id that is not there fails it. Undo of a batch asks again without the missing ids, since an exception someone else removed is as good as undone.

### Sign-in

`serve --auth` selects one of four modes from [`internal/auth`](../../internal/auth). [Security model](security.md#web-ui) describes what each one checks, and the deployment guide has the setup for each.
