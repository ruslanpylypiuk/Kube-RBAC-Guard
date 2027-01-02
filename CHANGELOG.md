# Changelog

What changed for the people who run KubeRBACGuard, newest release first. Each release publishes a container image, a Helm chart, and a [GitHub release](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases).

## 0.6.0 (2027-01-02)

This release is about the web UI and about large clusters. No verdict and no generated role changes: `report` and `generate` write what 0.5.0 wrote for the same data.

### Upgrade notes, from 0.5.0

- **There is no new table, column, grant, chart value or flag.** `helm upgrade --reuse-values --version 0.6.0` works, and the chart renders the same objects as before. On Postgres no login needs anything first. From 0.4.0 or earlier, follow the [0.5.0 notes](#050-2026-12-31) as well.
- **On a very large cluster `serve` needs more memory.** It keeps what its last view was made from until 10 minutes after its last use, so that the page is quick after a saved exception. That is about 260 MiB with 100,000 granted permissions, where the peak of the server rose by about 300 MiB, to between 1.4 and 1.6 GiB. With 10,000 no clear change was measured. If the UI's memory limit is tight, raise `ui.resources.limits.memory` and `ui.goMemLimit`. With `ui.readOnly` nothing is kept. [UI memory](docs/deploy.md#ui-memory)
- **The web UI and `mcp` no longer say where the audit log lies on the collector's host.** `GET /api/v1/clusters`, `GET /api/v1/view` and the MCP tool `list_clusters` name the file alone, and so does the error of a rotated log that could not be read, also one that an earlier version stored. A client that took the path from `sources` gets the name. `report` still prints the path.
- **Escape no longer leaves a cluster for the overview.** It closes what is open and unpins. The "All clusters" button on the map leads back.

### Added

- `GET /api/v1/view?idle=auto` answers with the threshold that the page opens on: a week, or the whole window while the log is shorter. The page needs one request for its first view then, where it needed two.
- `GET /api/v1/clusters?summaries=false` lists the clusters without counting anything. The switcher uses it, and asks only when you open it.
- `GET /api/v1/view` has `confined`, the cluster-wide grants that a plan narrows to some namespaces. `GET /api/v1/clusters` has `summary.excepted`, the dangerous grants that an exception keeps.
- In the web UI the arrow keys move the map, an item that gets the keyboard focus slides into view, and a "More below" button shows when the map goes on under the footer.

### Changed

Large clusters take less time and memory. These numbers are of one cluster with 100,000 granted permissions, on a busy machine with 4 cores:

| | 0.5.0 | 0.6.0 |
|---|---|---|
| `report --format json`, peak memory | 2.2 GiB | 0.8 GiB |
| `report --format markdown`, processor time | 20 s | 9 s |
| `generate --all` as YAML, processor time | 224 s | 10 s |
| `generate --subject`, processor time | 5.4 s | 2 s |
| Web UI: the view after a saved exception | 14 s | 4 s |
| Web UI: how long the page freezes when the Dangerous list opens | 5.7 s | 0.1 s |
| Web UI: 7 letters typed in that list's filter, until the result | 33 s | 0.7 s |
| Web UI: memory of the page in the browser | 420 MiB | 209 MiB |

- `report`, `check`, `mcp` and the web UI gain more where thousands of bindings share one ClusterRole, or where a controller writes roles and bindings in every namespace. Two such reports took 78 s and 67 s of processor time, and now take 5 s and 9 s.
- The Dangerous list and the removal candidates show 200 rows, and a button under them shows more. Their counts and the filter cover every row, as before.
- The web UI keeps a generated plan until an exception or the cluster's data changes, and analyzes only the bindings that reach the identity.
- The view after a saved or removed exception reuses what the exception does not change, an exception is checked against the bindings of its own subject alone, and the overview counts an open cluster from the view it already has. [One read, several views](docs/internals/report-generate-ui.md#one-read-several-views)

### Fixed

The first five are places where the page showed less than there is. [What the page may not hide](docs/internals/report-generate-ui.md#what-the-page-may-not-hide)

- The page no longer shows "0 unused" for what it could not judge. When RBAC is stale, the audit log lags, or the threshold asks for more log than there is, it says "not judged" and why, and "Generate roles" is off. [Stale data is held, not hidden](docs/internals/report-generate-ui.md#stale-data-is-held-not-hidden)
- In the chain, a rule limited by `resourceNames` is no longer drawn together with one that is not, and an unused verb is no longer hidden behind a used one, or behind "+N".
- The page says when a plan narrows a cluster-wide grant to the namespaces it was used in, where it said "Nothing to trim". The plan dialog warns about it above the YAML.
- Dangerous grants that an exception keeps are marked on the map, and counted as "5 + 3 excepted" in the header and on the overview's cards.
- A namespace drawn as a bubble counts its ServiceAccounts without pods, in its dots and its text. Its ring and its danger mark already counted them.
- Redundant rules are no longer counted as rules to narrow. The panel counts them apart, and the YAML of a narrowed role names them in a comment.
- A click on a node under a hovered access chain reaches the node, and closing the panel opens no chain. In a narrow window the footer no longer covers the names of the last bubbles.
- The reasons in the Dangerous list and the panel write times and lengths as the rest of the page does, "13 days" in place of `312h57m`.
- A changed audit policy reaches the views of a running `serve` at its next read.

## 0.5.0 (2026-12-31)

### Upgrade notes, from 0.4.0

- **A report lists fewer `Unused` permissions than 0.4.0 did, and more `Unobservable` ones,** when a login may list the workloads: what a ServiceAccount did not use, and a CronJob that did not run in the window or a workload at zero replicas may need. Generated plans keep those bindings. Generate again any plan you kept from 0.4.0 and have not applied. [Workloads that did not run](docs/internals/verdicts.md#workloads-that-did-not-run)
- **New permission: `list` on `deployments`, `statefulsets`, `daemonsets` and `cronjobs`.** The chart's ClusterRole gets it at the upgrade, with any values, so that `report` in the collector's pod knows them. It still lists pods, ReplicaSets and Jobs only with `ui.enabled` or `publishSnapshot`. Nothing else in the default rendering changes. A login of your own for `report`, `generate`, `check`, `mcp` or `serve` keeps working without it, and a confidence line then says what is missing. [What it needs from your cluster](docs/how-it-works.md#what-it-needs-from-your-cluster)
- `report`, `generate`, `check` and `mcp` now also list pods, ReplicaSets and Jobs when they read the cluster, as `serve` did.
- With `--rbac stored` and on the central page, a cluster is judged by its workloads once its collector has this version. That takes no new column and no new grant.
- **Postgres with [logins of their own](docs/deploy.md#a-login-for-each-component):** start a collector of this version with the tables' owner first. It adds a column to the table `windows`. Until then a new collector with another login stops at its start with `must be owner of table windows`, and collectors of 0.4.0 go on as before. No new grant is needed, but from 0.3.0 you also need those of the [0.4.0 notes](#040-2026-12-29). On SQLite, and on Postgres with one login, there is nothing to do.
- **The audit policy counts only once you name it,** with `--audit-policy-file` or the chart's `auditPolicy.configMap`. What the policy may keep out of the log then reads `Unobservable` too. If your policy has rules with `level: None`, or omits the stage `ResponseComplete`, name it: without it such a permission can still read `Unused`. [A policy that leaves requests out](docs/deploy.md#a-policy-that-leaves-requests-out)
- `helm upgrade --reuse-values --version 0.5.0` works. The only new value is `auditPolicy.configMap`, and its `name` is empty until you set it. No value, command or flag was removed or renamed.
- `check`, `doctor` and `report --fail-on` are new, and nothing runs them for you. The exit codes of `report` without the flag are as before. After the upgrade, `doctor` in the collector's pod says whether the setup is complete. [Check a setup](docs/guides/doctor.md)

### Added

- What the ServiceAccount of a CronJob did not use reads `Unobservable`, no longer `Unused`, when the CronJob is suspended, runs less often than the window, or did not run in it. The same holds when every workload of a ServiceAccount is scaled to zero. When its pods all started before the window, `Unused` stays, with a note that calls made only at startup are not in the window. [Workloads that did not run](docs/internals/verdicts.md#workloads-that-did-not-run)
- `collect --audit-policy-file` reads the audit policy that the API server runs with, and stores it for every report. A permission whose requests the policy may keep out of the log then reads `Unobservable`, with the rule in the reason, where it read `Unused` before. `report`, `generate`, `check`, `serve` and `mcp` have the same flag, and the chart has `auditPolicy.configMap`. A file that the API server would refuse ends the command with 2. Without the flag no verdict changes. [A policy that leaves requests out](docs/deploy.md#a-policy-that-leaves-requests-out)
- `kuberbacguard check --after <manifests>` is a gate for pull requests that change RBAC. It replays the recorded requests against the RBAC the cluster would have, and exits with 1 if one would be refused. `--fail-on critical` also fails on a new dangerous permission, and `--strict` on a permission taken away of which the log cannot say that nobody needs it. If the log cannot vouch, it exits with 2. The result is text, JSON, or Markdown for a comment. [Check a pull request](docs/guides/ci-gate.md)
- `kuberbacguard doctor` checks a setup before you trust its report: that it may list the RBAC and can date it, that the audit log arrives and carries the authorizer's decisions, that the database can be used and which `GRANT` is missing. With `--audit-policy-file` it says what the API server's audit policy keeps out of the log, and whether the log was written under that policy. In the chart's pod it needs no flags. It writes nothing, and exits with 1 if a check failed. [Check a setup](docs/guides/doctor.md)
- `report --fail-on critical`, `high` or `medium` exits with 1 when "Remove first" lists a permission of that level or worse, and with 2 when the log cannot vouch. Without it the exit codes are as before. [Fail on what is granted already](docs/guides/ci-gate.md#fail-on-what-is-granted-already)
- The chart of a release is listed in its signed `checksums.txt` and has a build provenance attestation, like the binaries. [Verify the chart](docs/deploy.md#the-chart)

## 0.4.0 (2026-12-29)

### Upgrade notes, from 0.3.0

- **Postgres with [logins of their own](docs/deploy.md#a-login-for-each-component) needs new grants**, for the new tables `history` and `births`. Start a collector of this version with the tables' owner first, which creates both. Then run this as the owner, and upgrade the rest:

  ```sql
  GRANT SELECT, INSERT, UPDATE ON history, births TO krg_collector;
  GRANT SELECT ON history, births TO krg_report, krg_ui;
  ```

  Until then a collector works as before, keeps neither, and its log names the grant. `report`, `generate`, `mcp` and the web UI fail without theirs once the tables are there, and name it. [Grant the history after an upgrade](docs/deploy.md#grant-the-history-after-an-upgrade)
- On SQLite, and on Postgres with one login, there is nothing to do: the collector adds the tables when it starts, and the recorded usage stays.
- `helm upgrade --reuse-values --version 0.4.0` works, and the default values render the same objects as before. The new values are `ui.maxRBACAge`, `webhook.tls.clientCASecret.name` and `webhook.tls.clientCASecret.key`. All are off or at the old behavior until you set them. No value, command or flag was removed or renamed.
- **A report lists fewer `Unused` permissions than 0.3.0 did, and more `Unobservable` ones.** The entries under Fixed say why for each:
  - what was granted inside the window, and what a ServiceAccount created inside it holds
  - `create` for a subject that patched an object of the same resource, as every server-side apply does
  - what a subject that writes Roles or bindings holds, as it may need to hold it to grant it
  - a verb such as `list` that the log shows for nobody, which an audit policy can cause
  - `update` and `patch` on `resourceclaims/binding`, and a rule for every resource whose use can carry a check that the log never shows
- For the first days after the upgrade, a role or binding that was changed inside the window but before the new collector's first read is too new as a whole, because nothing kept its history. `--idle 168h` judges by the last 7 days alone, and so leaves out older changes.
- **Generated plans keep more.** They keep every permission named above, and a binding that lists a ServiceAccount in two spellings when only one is old enough to judge. Generate again any plan you kept from 0.3.0 and have not applied. If you applied one, read the entries under Fixed about an operator that creates Roles, a ServiceAccount bound as `kind: User`, a verb or resource with a comma in it, and a ClusterRoleBinding turned into Roles.
- `--snapshot-file` needs a file written with `kubectl get ... --show-managed-fields`. From an older file nothing reads `Unused`.
- `POST /api/v1/exceptions` answers `400` for a rule or a permission that the role does not have. 0.3.0 stored such an exception.

### Added

- A collector keeps the history of the cluster's RBAC: since when each role holds each rule, and each binding each subject. It stores them in the new table `history`, with or without `--publish-snapshot`. [RBAC history](docs/internals/store.md#rbac-history)
- A collector keeps when the audit log last showed each ServiceAccount created, in the new table `births`. It needs no new Kubernetes permission and no other audit policy. [ServiceAccount creations](docs/internals/store.md#serviceaccount-creations)
- In JSON, a permission that is too new for the window has `heldSince`, and a report has `dating` while part of its window is older than the collector's reads of the RBAC. [When a grant last changed](docs/internals/verdicts.md#when-a-grant-last-changed)
- The web UI marks a permission that is too new to judge with the word "new", and its panel says since when it is held and from which day it can be judged. While a part of the window is older than the collector's reads of the RBAC, a strip under the header says so until you dismiss it. [Permissions too new to judge](docs/internals/report-generate-ui.md#permissions-too-new-to-judge)
- `kuberbacguard copy` moves the history and the births with the cluster. Use the `copy` of the version that collects: the one in 0.3.0 leaves both behind. [From SQLite to Postgres](docs/deploy.md#from-sqlite-to-postgres)
- The webhook can refuse every caller but the API server: `--tls-client-ca-file`, or `webhook.tls.clientCASecret` in the chart, names the CA that must have signed the caller's client certificate. It is off by default, so an upgrade changes nothing. [Webhook mode](docs/deploy.md#webhook-mode)
- `kuberbacguard_rbac_reads_total` counts the collector's reads of the RBAC by what they did to the history. [Metrics](docs/deploy.md#metrics)
- Each release attaches static binaries for Linux, macOS and Windows with signed checksums and build provenance, and the manifest of a kubectl plugin, `rbac-guard`. You no longer need Go to install the tool. [Install](docs/getting-started.md#install)
- `kuberbacguard demo` prints a report on a small sample cluster built into the binary, and `demo --serve` opens it in the web UI. It needs no cluster and no audit log. [See a sample report](docs/getting-started.md#see-a-sample-report)
- `report --idle` and `generate --idle` judge a permission by the last stretch of the log alone, such as `--idle 168h` for 7 days, with the verdicts of the web UI at the same threshold. A permission granted longer ago than that is judged again. The report and the generated YAML name the threshold, and their JSON has it as `idleSeconds`. Without the flag both commands read the whole window, as before. A report then says how many permissions read `Unobservable` only because they are, or may be, new inside the window, and names the flag. A plan names it for each binding it keeps for such a change. [Judge the last days alone](docs/guides/review-a-report.md#judge-the-last-days-alone)

### Changed

- `--snapshot-file` needs a file written with `kubectl get ... --show-managed-fields`. From a file without them nothing reads `Unused`, and the report warns first and gives the command. [Run the report another way](docs/guides/review-a-report.md#run-the-report-another-way)
- Dependencies: the Kubernetes client libraries are at v0.38.0, from v0.37.4, and the AWS SDK for Go at v1.51.1, from v1.50.0.

### Fixed

- A generated plan turned a ClusterRoleBinding into Roles in the namespaces where it was used, and did not say that the identity is then refused in every other one. An operator that serves all namespaces would fail in the next one you create. The plan now has a note for each such binding, with the namespaces it saw. [Generate roles](docs/guides/generate-roles.md)
- A rule added to an existing role, or a subject added to an existing binding, while the collector ran could read `Unused`. The collector now dates each rule and subject by the read that found it, and a permission that is new inside the window reads `Unobservable` until the window starts after it, which in `report` and `generate` takes `--idle`. What the role or binding granted before is judged as usual, also after a Helm upgrade that writes a new label. Where no collector read the RBAC, before its first start or while it was stopped, a role or binding goes by the time of its last change, all of it at once. A report may therefore list fewer `Unused` permissions than 0.3.0 did. Some changes are still missed, and a confidence line in every report says which. [When a grant last changed](docs/internals/verdicts.md#when-a-grant-last-changed)
- An operator that creates Roles or RoleBindings needs every permission it grants, unless it has `escalate` or `bind`. The API server checks that inside the write and logs nothing of it, so permissions the operator held only to grant them read `Unused`, and `generate` left them out: its next write would have failed. They now read `Unobservable` once the subject wrote a role or binding in the window, and its used rules are no longer narrowed. If you applied a suggestion or a plan for such an operator, compare it with the roles the operator creates. [Granting what one holds](docs/internals/verdicts.md#granting-what-one-holds)
- An excepted permission could read `Unused` again, and its binding be proposed for removal, after another rule of its role was removed, split or moved, as the report itself advises. The exception went by the position of the rule. It now covers the permission in any rule of that role through that binding, and the text output, the web UI and the MCP server name it without a rule. Exceptions you already have work this way too. An exception for a whole rule still goes by its position. [Exceptions](docs/deploy.md#exceptions)
- `update` and `patch` on `resourceclaims/binding` read `Unused` for a scheduler or controller that allocates ResourceClaims, and `generate` left them out. Since Kubernetes 1.36 the API server checks them inside the write of the claim's status, so the log never shows them. They now read `Unobservable` once the subject wrote the status of a claim, and so does a `*` verb on `resourceclaims/driver`. [What the log never shows](docs/internals/verdicts.md#what-the-log-never-shows)
- A narrowed or generated rule could grant more than the original. RBAC takes `verbs: ["get,list"]` for one verb, which no request has, but `report`, `generate` and the web UI split it into `get` and `list`. A resource such as `pods,secrets` was split too, in a rule or in a request made through a wildcard. Such values now stay whole, and the text output quotes them. If you applied a suggested or generated rule for a role with such a value, generate it again.
- `create` read `Unused` for a subject that applies its objects, with server-side apply, `kubectl apply`, Helm or `CreateOrPatch`, when none of the objects had to be created in the window. The next apply after an object was deleted would have been refused. `create` on a resource now reads `Unobservable` once the subject patched an object of it, and a narrowed or generated rule keeps it. The recorded usage does not tell an apply from another patch, so a subject that only ever labels Pods keeps `create pods` too: remove it by hand if you know that. [Requests that seen requests imply](docs/internals/verdicts.md#requests-that-seen-requests-imply)
- A ServiceAccount that a binding names by its username, as `kind: User` with `system:serviceaccount:<namespace>:<name>`, got a wrong plan from `generate --all`, from `generate --subject` with that username, and from the web UI and `suggest_role`: one that created nothing and took it out of its bindings, whatever it used. It now gets one plan, that of the ServiceAccount, and `--all` writes no second one. A plan also took both entries out of a binding that lists the ServiceAccount in both spellings, when only one of them was old enough to judge, and deleted the binding. It now leaves such a binding as it is. Do not follow a plan for such a `User`, or for a ServiceAccount bound that way, from an older version. One from `kube-system` is hidden by default like the others there, and the web UI no longer hides the rest with the system identities.
- A rule for every resource (`*`) was narrowed to the requests that were seen, without the checks those requests can carry and the log never shows: `update` on `*/finalizers` for a subject that writes objects, `create` on `endpoints/restricted`, and the node subresources of CertificateSigningRequests. Where such a check runs, as on OpenShift, the narrowed role broke the workload. The suggestion and the plan now keep them, with the reason. A rule for every resource that was not used reads `Unobservable`, not `Unused`, once its subject wrote something the check can run in. [What the log never shows](docs/internals/verdicts.md#what-the-log-never-shows)
- The step of a generated plan that puts the identity back into its old binding failed when the identity was the only subject there: `The request is invalid`. The API server serves such a binding without `subjects`, so the patch had no list to add to. It now adds the whole list, and only while the binding has none. If you kept a plan from an older version, generate it again.
- One audit record with an old date, from a machine whose clock was wrong or from a forged webhook delivery, moved the start of the window back to that date. A log of one day could then pass for one of three weeks, and permissions read `Unused` that the log was too short to judge. A record dated more than 10 minutes before the start of the window now adds its usage only, and the collector logs the first one. A window that such a record has already moved stays as it is: when its start is earlier than the log can be, collect into a new database, or pass `--idle` with less than the time really covered. [Start and end](docs/internals/window.md#start-and-end)
- `report` proposed to delete a binding that also binds a control-plane identity it leaves out by default, such as a ServiceAccount of `kube-system`, and did not name that one. It now proposes to remove the subjects it lists and to keep the binding. `--include-system` lists them all, as before.
- The web UI and `explain_subject` showed a part of what a ServiceAccount holds when some bindings name it by its username, as `kind: User`, and did not say so. With no other binding, the panel of its workload said that nothing names it. Such bindings are still a subject of their own, with exceptions of their own. The panel and the answer now say that the other one exists and lead to it.
- `copy` took a database that still held a stored RBAC snapshot of the cluster for an empty one. It now refuses it, as the guide says. A stored snapshot or history whose bytes were damaged could be read without an error when it still decoded. Its checksum is now compared.
- In the web UI, the panel could give a `Last used` day for a rule such as `pods/*`, taken from requests to `pods` or `pods/log` that another rule allowed. RBAC knows no such pattern, so the rule allows none of them. The panel now matches requests as RBAC does.
- What a ServiceAccount holds could read `Unused` a moment after it was created, when the binding that names it was there before. It now reads `Unobservable` until the window starts after the creation, if the collector read it in the audit log. One created before you upgrade the collector is not covered. [When a grant last changed](docs/internals/verdicts.md#when-a-grant-last-changed)
- In the web UI, the `RESOURCE` header of the access chain ran into the first verb when all the resource names were short, such as `pods`.
- `POST /api/v1/exceptions` took an exception for a rule number the role does not have, or for a permission no rule of it names, such as from a page opened before the role changed. It would have kept that permission from reading `Unused` once someone granted it. The API now answers `400`, as the MCP server already did. [Exceptions](docs/deploy.md#exceptions)
- In the web UI, picking a second `Unused means` threshold while the first was still loading could end with the picker on another threshold than the one shown, when the first load failed. The page set it right only at its next refresh, up to a minute later.
- In webhook mode, a batch whose commit found the database busy was counted again when the API server sent it again, so `webhookBatches.received` in the JSON report was too high. A batch now counts once its events are stored. The usage itself was right.
- A last line that the API server left unfinished was not counted as malformed when its backup was compressed (`--audit-log-compress`), so the report did not say that an event was lost. It is now, as in a plain backup.
- With `--audit-log-compress`, a collector that reads the log files could fail to start until the API server pruned a backup: when a compressed backup was empty or cut, as after a power loss, and when a newer file had the inode of the one it was reading. It now records what it cannot read as a gap, reads the files after it, and finds the file it was reading by its first line. A backup pruned or compressed in the moment it is opened no longer stops the collector.
- A collector whose API server took the list of the RBAC and never answered it did not start to read the log, or, once it ran, stored nothing more until it stopped. It now gives up on such a read after 2 minutes, logs it and tries again at the next refresh, and goes on storing usage meanwhile.
- With `ui.refresh` above 15m in the chart the web UI does not start, and the chart had no value to change that. `ui.maxRBACAge` now sets how old the RBAC may be, also on the central page, where the collectors' `snapshotRefresh` sets its age.
- In the access chain of the web UI, a verb that two rules of a role grant, one unused and one unobservable, read as whichever came first. A permission to remove could be missing there, though the panel and the report had it. The verb now reads as unused.
- With an audit policy that logs writes alone, or leaves out one of `get`, `list` and `watch`, every unused permission for the missing verbs read `Unused`: the log had no such request from anyone. They now read `Unobservable`, as they already did on EKS, and the report warns first and names the verbs. In a short window of a quiet cluster in which nobody made a `list` request, permissions to `list` read so too. [Classes of request](docs/internals/window.md#classes-of-request)
- A generated plan could say that a recorded request `matches no grant it holds now` for an identity that runs `kubectl exec`, `attach` or `port-forward` with `get` alone, which Kubernetes allowed before 1.35. The request was the `create` that newer versions check as well, and the collector counts it with each `get`. The note also names a third cause: another authorizer, such as the cloud provider's IAM, allowed the request.
- A generated plan told you to generate again later for a binding that it keeps because a name or a rule holds a NUL or bytes that are not UTF-8. No request can match such a grant, so waiting never helped. The plan now gives the reason alone.

## 0.3.0 (2026-12-23)

### Upgrade from 0.2.0

- `helm upgrade --reuse-values --version 0.3.0` works. The default values render the same objects as before. [Upgrade the chart](docs/deploy.md#upgrade-the-chart) says what `--reuse-values` keeps.
- The collector adds the new tables and columns to an existing SQLite database when it starts. The recorded usage stays.
- A report may list fewer `Unused` permissions than 0.2.0 did. The entries under Changed and Fixed say why.

### Added

- `kuberbacguard generate` writes least-privilege roles and bindings for one identity or for all, with a diff and ordered steps to switch over. The web UI has the same as **Generate roles**. [Generate least-privilege roles](docs/guides/generate-roles.md)
- A Postgres store: `--db postgres://...`, or `database.url` in the chart. The password comes from a file or `PGPASSWORD`, and a URL that holds one is refused. A login needs `SELECT` on the table `meta`, which the guide's SQL grants, and is refused without it. [Postgres](docs/deploy.md#postgres)
- Several webhook collectors for one cluster, with `webhook.replicas` on Postgres. Webhook mode on Postgres needs Kubernetes 1.30 or later. [Webhook HA](docs/deploy.md#webhook-ha)
- `kuberbacguard copy` moves one cluster's usage, window, cursors, and exceptions between SQLite and Postgres, in either direction. [From SQLite to Postgres](docs/deploy.md#from-sqlite-to-postgres)
- `collect --publish-snapshot` (`publishSnapshot` in the chart) stores a cluster's RBAC beside its usage. `report` and `generate` read it with `--rbac stored`, with no route to the cluster's API.
- `serve --all-clusters` shows every cluster in one database. It opens on a card for each cluster, the ones that need attention first. `central.enabled=true` installs that page as a release of its own, with no collector and no ClusterRole. [Central page](docs/deploy.md#central-page)
- `kuberbacguard mcp`, an optional MCP server that answers an AI assistant's questions from the same report. It only reads, unless you pass `--allow-writes`. [Set up the MCP server](docs/mcp.md)
- `POST /api/v1/exceptions` takes a list of up to 500 exceptions and stores all of them or none.
- The image is signed with cosign and carries build provenance and an SBOM. [Verify a release](docs/deploy.md#verify-a-release)
- A documentation site: <https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/>.

### Changed

- **API change:** `DELETE /api/v1/exceptions?id=A&id=B` removes all the exceptions it names or none. If an id does not exist, it answers `404`, lists the ids it did not find in `missing`, and removes nothing. Builds of `main` before this release answered `204` and removed the ones they found. Release 0.2.0 has only `DELETE /api/v1/exceptions/{id}`, which still answers `204` or `404`.
- `report`, `generate`, and `serve` propose nothing when the audit log ends more than 15 minutes before RBAC was read. To report on an older log, raise `--max-audit-lag`.
- `serve` proposes nothing when it last read RBAC more than 15 minutes ago (`--max-rbac-age`). It refuses a longer `--refresh`, so a `ui.refresh` above 15m stops the UI from starting.
- A collector refuses to add a cluster's usage to another cluster's under the same `--cluster` name. Give each cluster a name of its own. [One cluster per name](docs/deploy.md#one-cluster-per-name)
- File and webhook mode record 10 minutes or more without an audit record as a quiet gap (`--quiet-gap`), which does not count as time the log covered.
- Nothing reads `Unused` in the web UI while the log covers less time than the idle threshold.
- Three kinds of permission now read `Unobservable` where they read `Unused`, because the audit log cannot show that they are not needed:
  - `create` for an identity that gets and updates the same object, such as a leader election lock.
  - Permissions checked inside another request, such as `update` on `*/finalizers`.
  - Grants whose subject, namespace, or rule holds bytes that are not text.

### Fixed

- `report` and the web UI could call a permission `Unused` if it was first used while they were reading. They now read RBAC before usage.
- The collector could count lines twice if the audit log was rewritten in place during a read.
- Two collectors that started together on a new SQLite file could fail with `database is locked`.
- Failed authentications no longer raise the warning that most requests credited no one. They have their own count, `unauthenticated`, in `kuberbacguard_events_total`.
- The observation window no longer starts before the first audit record when a watch was already open.
- The web UI keeps answering from its last read while the Kubernetes API is slow or down.
- `report --out` fails if the file could not be written in full.
- `serve` no longer writes a malformed htpasswd line, which can hold a password, to its log.

## 0.2.0 (2026-12-19)

The first release: `collect` in file, webhook, and EKS mode, `report`, the web UI, and the Helm chart. The [GitHub release](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases/tag/v0.2.0) lists every change.
