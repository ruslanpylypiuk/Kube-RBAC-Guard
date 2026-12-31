# The store

The store keeps seven things: usage counts, one observation window per cluster, one cursor per audit source, exceptions, one [RBAC snapshot](#rbac-snapshots) per cluster whose collector publishes it, one [RBAC history](#rbac-history) per cluster whose collector reads RBAC, and the [ServiceAccounts seen created](#serviceaccount-creations). It has two implementations, SQLite and Postgres, behind one boundary.

Three properties matter for trust, and this page explains how the code holds each one.

- Counts, the window, and the cursor are written together or not at all.
- Two writers of one cluster cannot lose each other's counts.
- Both stores merge data in exactly the same way.

The code is in [`internal/store`](../../internal/store).

## Three handles

[`store.go`](../../internal/store/store.go) defines one interface per capability.

| Handle | Opened by | Can do | Opened with |
|---|---|---|---|
| `Writer` | `collect` | `Flush`, read the window and cursors, move a cursor, `Observe` a read of the RBAC: fold it into the history and store the snapshot, `RecordBirths`: store when ServiceAccounts were created | `store.Open`, which creates the database, the schema, and any missing columns |
| `Reader` | `report`, `generate`, `serve` | Read the window alone or usage with its window, list clusters, read exceptions, read the RBAC snapshot and the RBAC history with their ages, read when ServiceAccounts were created | `store.OpenReadOnly`, which never creates or changes anything |
| `ExceptionWriter` | `serve`, when someone adds or removes an exception | `Put` and `Delete` exceptions, each call in one transaction | `store.OpenExceptionWriter`, which never creates anything |

The split exists so that the part of the tool that faces a browser cannot change evidence. The UI holds a `Reader` and an `ExceptionWriter`. Neither interface has a method that touches a count, a window, a cursor, a snapshot, a history, or a birth.

On SQLite the connection enforces the read-only handle as well: `openSQLiteReadOnly` opens the file with `mode=ro` and `query_only(1)`. On Postgres the code opens an ordinary connection for each handle, so the database role you give each command decides what that connection may do. [Security model](security.md#database-credentials) covers the roles.

## Schema

[`schema.go`](../../internal/store/schema.go) holds one schema text. SQLite takes it as written, and `postgresDDL` renders it for Postgres.

| Table | Primary key | Holds |
|---|---|---|
| `usage` | Every key column: cluster, subject kind, subject namespace, subject name, verb, API group, resource, subresource, namespace, name, and non-resource URL | `count`, `first_seen`, `last_seen`, `groups`, `common_groups` |
| `windows` | `cluster` | Start and end, event counters, sources, named resources, gaps, webhook batch counters, `seen`, `settled_at`, `cluster_uid`, `audit_policies` |
| `cursors` | `(cluster, source)` | `position` as bytes, and `pending` |
| `exceptions` | `id` | Cluster, target (subject, binding, role, scope), end time, reason, author, creation time |
| `snapshots` | `cluster` | `taken_at`, `checked_at`, `sha256` of the RBAC, `rbac` and `workloads` as gzipped JSON, `workloads_read`. The comment in the gzip header of `workloads` names the kinds that were listed |
| `history` | `cluster` | `from_at`, `unbroken_at`, `checked_at`, `gap`, `sha256` of the last read folded, `body`: the dates of every object as gzipped JSON |
| `births` | `(cluster, resource, namespace, name)` | `born_at`. `resource` is always `serviceaccounts` |

A usage row is one `rbac.Usage`: one subject, one request shape, and how often and when it was seen. There is no row per request. The table grows with the number of distinct request shapes, not with traffic.

Two columns of `usage` hold group lists.

- `groups` is every group the subject was in on any request of that key.
- `common_groups` is the groups the subject was in on every request of that key.

The second list exists for the `Redundant` verdict. A grant to a group can stand in for another grant only if the subject was in that group every single time ([Redundant](verdicts.md#redundant)).

Times are Unix nanoseconds in a `BIGINT`. Lists and maps are JSON text.

### What differs on Postgres

| Difference | Why |
|---|---|
| Every `TEXT` column is `COLLATE "C"` | Rows then sort by byte, as SQLite sorts them. Both stores return usage, clusters, cursors, and exceptions in the same order, so reports from either are identical |
| `usage` is keyed by `(cluster, key_hash)` | A usage key can be longer than a Postgres index entry allows, because a non-resource URL has no length limit. `keyHash` is the SHA-256 of the key's fields, each prefixed by its length, so two keys share a hash only when they are equal. Every key column is still stored |
| `BLOB` becomes `BYTEA` | Type names only |
| A `meta` table holds `min_version` | A future binary can raise it to fence out older binaries that could not read its data. `check` refuses a database whose `min_version` is above the binary's `storeVersion`, and one where the login has no `SELECT` on `meta`. It looks for the table with `to_regclass`, because `information_schema` leaves out a table the login has no privilege on |

### Keys are text

Postgres text cannot hold a NUL byte or bytes that are not valid UTF-8. SQLite can. A request path can contain both, because the API server percent-decodes the path before RBAC matches it, and any signed-in user may request such a path.

If the two stores held different bytes for one key, they would no longer agree. If Postgres refused the row, the flush would fail, the collector would restart, and it would read the same event again without end.

So the rule sits where keys are made, before either store sees them. `audit.Text` in [`internal/audit/normalize.go`](../../internal/audit/normalize.go) leaves valid text unchanged and replaces each NUL and each invalid byte with `%XX`. The normalizer applies it to every string of every key and to every group. No event is dropped for its bytes.

The other side of that rule is in the analysis. A grant whose own subject, namespace, or rule holds such bytes can never match an escaped key, so `textReason` makes it `Unobservable`.

## Flush

`Collector.Flush` hands the store three things: the usage deltas since the last flush, a window delta, and the cursor. `flush` in [`flush.go`](../../internal/store/flush.go) runs these steps in one transaction, the same for both stores.

1. Begin, and lock the cluster. Read its stored window.
2. Refuse the flush if the stored window belongs to another cluster ([cluster identity](window.md#cluster-identity)).
3. Read the stored rows of the delta's keys.
4. Merge each delta into its stored row with `MergeUsage`, and write the rows.
5. Merge the window delta into the stored window with `MergeWindow`, and write it.
6. Write the cursor.
7. Commit.

One transaction is what makes a restart exact. The cursor says "everything before this position is counted". If counts could commit without the cursor, a restart would count those requests twice. If the cursor could commit without the counts, the requests would be skipped and never counted. The second case is the dangerous one, and the single transaction rules out both.

A store supplies only statements, through the `statements` interface: lock and read the window, read usage rows, write usage rows, write the window, write the cursor. It merges nothing. The merge functions and the order of the steps are shared code, so the two stores cannot drift apart in what a flush means.

## Merge rules

[`merge.go`](../../internal/store/merge.go) has two pure functions.

`MergeUsage` folds a delta into the stored row of the same key.

| Field | Rule |
|---|---|
| `Count` | Sum |
| `FirstSeen` | Earliest |
| `LastSeen` | Latest |
| `Groups` | Union |
| `CommonGroups` | Intersection |

`MergeWindow` folds a window delta into the stored window.

| Field | Rule |
|---|---|
| `ClusterUID` | Kept. An empty one takes the delta's |
| `Start` | Earliest |
| `End`, `Settled` | Latest |
| Event and batch counters | Sum |
| `Sources` | Union |
| `Seen` | Per class, the earliest first and the latest last |
| `Gaps` | `joinGaps` |
| `NamedResources` | `mergePatterns` |

Every rule is a sum, a minimum, a maximum, a union, or an intersection. Those operations give the same result in any order. That is the property that lets several writers flush without coordinating: whichever flush lands first, the stored rows end up the same. `TestMergeWindowInAnyOrder` in `merge_test.go` checks it with random deltas.

Two of the rules need more than one line.

`joinGaps` drops a gap that is already stored, and joins gaps of the same kind, class, and message that overlap or touch. A source can therefore report a long silence piece by piece, or report the same piece again after a restart, and the window still holds one gap. A gap with an unknown start or end is kept as it is. The result has one order whatever order the gaps came in.

`mergePatterns` never drops an object-name pattern. A pattern's `Since` becomes the latest `Since` either side gives it, and no earlier than the `End` of a side that lacks it. A writer that lacks a pattern stored its requests without names up to its own end, so names cannot be vouched for before then. [Several writers of one cluster](window.md#several-writers-of-one-cluster) has the full reasoning.

## Concurrency

The merge rules make the order of flushes irrelevant. They do not help if two flushes read the same stored row before either writes. Both would add their delta to the old count, and the second write would erase the first. A lost count is a request that looks unused.

Each store therefore runs the flushes of one cluster one at a time.

### SQLite

`openSQLite` in [`sqlite.go`](../../internal/store/sqlite.go) opens one connection with three settings.

| Setting | Effect |
|---|---|
| `_txlock=immediate` | A transaction takes the database's write lock when it begins, before it reads. Two flushes cannot both read first |
| `busy_timeout` of 10 seconds | A flush that finds the lock taken waits up to 10 seconds for it |
| `journal_mode(WAL)` | Readers do not block the writer, and the writer does not block readers |

A flush that still finds the database locked after the timeout returns a temporary error. Creating the schema is a special case: two collectors that start on a new file at the same moment get `SQLITE_BUSY` at once, which `busy_timeout` does not cover, so `openSQLite` runs the schema step again until the timeout has passed.

A new database file gets mode `0660`, and an existing one is made group-writable. A reader that runs as another user in the file's group, such as the UI container, needs write access to the `-shm` file to take read locks.

### Postgres

`pgStore.lockWindow` in [`postgres.go`](../../internal/store/postgres.go) takes a row lock on the cluster's `windows` row with `SELECT ... FOR UPDATE`. The lock and the window read are one statement. Postgres reads a row again after waiting for its lock, so the window a flush reads is never older than the previous flush's commit.

A cluster's first flush finds no row. It inserts an empty one with `ON CONFLICT (cluster) DO NOTHING` and locks again. Two first flushes that race both end up waiting on the same row.

Flushes of one cluster therefore run one at a time, and flushes of different clusters never wait for each other.

The lock wait is bounded by `SET LOCAL lock_timeout`, set inside the transaction. It is a `SET LOCAL` and not a session setting so that it still works behind a connection pooler in transaction mode, where a session does not belong to one client.

Usage is read and written by `key_hash` in one statement each (`readUsage` with `= ANY`, `writeUsage` with `unnest` and `ON CONFLICT`), so the number of statements in a flush does not grow with the number of keys.

Creating or migrating the schema runs in one transaction under an advisory lock (`migrationLock`), because many collectors can start at once.

### Reads

`Reader.Usage` must return rows and a window that belong together. Rows from one flush with the window of the next would describe a window that vouches for requests the rows do not contain.

- SQLite reads both in one transaction.
- Postgres reads both in one `REPEATABLE READ, READ ONLY` transaction (`pgStore.Usage`).

## Errors

`Collector.Flush` in [`internal/collect/collect.go`](../../internal/collect/collect.go) treats a failed flush in one of two ways.

| Error | What the store returns | What the collector does |
|---|---|---|
| The database was locked for longer than the timeout. On Postgres also a serialization failure, a deadlock, or a lost connection | An error whose `Temporary` method returns true | Keeps the counts for the next flush. After three busy flushes in a row (`maxBusyFlushes`) it stops |
| The connection failed before `COMMIT` was sent (Postgres) | The store runs the flush once more on a new connection first | As above if the second try fails |
| `COMMIT` failed, or its answer was lost | `commitError`, never retried | Stops |
| Another cluster's identity, a value Postgres cannot store, any other error | A permanent error | Stops |

A failed commit is never retried because its outcome is unknown. The flush may have landed. Running it again could count everything twice, and the collector cannot know. So it stops. The restart reads the cursor from the store, and the cursor tells it whether the commit landed.

Stopping is the safe failure. After the first permanent error, no later flush commits (`Collector.Err`), `/healthz` fails, and the run ends. In webhook mode every unacknowledged batch gets `500` and is retried against the restarted process. In file and EKS mode the restart reads again from the stored cursor.

## RBAC snapshots

`collect --publish-snapshot` stores the cluster's RBAC at start and at every `--snapshot-refresh`, with the workloads that run in it. `report` and `generate` read it with `--rbac stored`, so they need no route to the cluster.

A stored snapshot can be out of date, and a grant it still shows can be gone, or a new one missing. So every read returns its age, and [the readers refuse one that is too old](report-generate-ui.md#where-rbac-comes-from). The rest of this section is about keeping that age honest. The code is `putSnapshot` in [`snapshots.go`](../../internal/store/snapshots.go), under the lock a flush takes.

- **One clock.** `checked_at` and the age are the database's time. With Postgres, a collector or a reader whose own clock is wrong cannot make old RBAC look new. SQLite has no other clock than that of the machine that opens the file.
- **The time of the read, not of the write.** `checked_at` is the database's time less what has passed in the collector since it began to read the API. A snapshot that waited for a lock is as old as it is.
- **The later read wins.** A snapshot read before the stored one is dropped, so a slow collector cannot put old RBAC back. One dated after the database's time, because that clock was set back, is replaced by the next one. Until then its age is negative, and readers refuse it.
- **One cluster.** A snapshot must carry the [cluster's identity](window.md#cluster-identity). It is refused where a flush of that cluster is, and it claims a window with no owner as a flush does. RBAC never stands beside another cluster's usage.

RBAC rarely changes, so `sha256` covers the RBAC only. When it matches the stored one, `checked_at` moves, `taken_at` stays, and the RBAC is not written again. The workloads change with every pod and every run of a CronJob, and are written when they do.

A reader must tell "no CronJob" from "not listed", because the second leaves [a rule](verdicts.md#workloads-that-did-not-run) out. So the comment in the gzip header of `workloads` names the kinds that the collector listed (`pack` in `snapshots.go`). Version 0.4.0 listed pods, ReplicaSets and Jobs alone and wrote no comment, and its reader skips one. `workloads_read` says whether the pods were listed, as 0.4.0 takes it. A column would take the tables' owner to add it on Postgres, and would go stale when a 0.4.0 collector writes the row after a newer one.

A snapshot is not part of a flush. If storing one fails, the collector logs it and goes on counting: the stored snapshot grows old, and its readers refuse it. `copy` leaves the snapshot behind, since no collector would keep it current in the new database until the cluster's own collector writes there and stores its own.

## RBAC history

Kubernetes does not say since when a role holds a rule, or a binding a subject. The collector finds out by reading the RBAC again and again. `rbac.Fold` in [`internal/rbac/history.go`](../../internal/rbac/history.go) takes the history and one more read, and gives the next history: what the read finds new is dated by it, and the rest keeps its dates. It is a pure function. This section is about where the history lives and how several collectors share it. The code is `observer` in [`history.go`](../../internal/store/history.go).

Every collector that reads RBAC calls `Observe` at its start and at every `--snapshot-refresh`, with or without `--publish-snapshot`. Every reader reads the history last, after the RBAC and the usage (`UsageAfter` in [`store.go`](../../internal/store/store.go)), and folds the RBAC it read into it in memory. A history newer than that RBAC can only make a date later. A fold that lands between the two reads makes none earlier. A reader never writes the history, so what only it has seen gets no time. [When a grant last changed](verdicts.md#when-a-grant-last-changed) says what a date does to a verdict.

A date that is too early makes a permission read `Unused` before anyone had the time to use it. One that is too late costs a wait. Every rule below settles a doubt by the later date.

- **The history is in the store, not in a collector.** Collectors of one cluster read the API at different moments. One that kept its own dates would write back the date of a rule that another saw removed. A collector compares each read with the store, never with its own last read.
- **Reads are folded in the order they began**, by the database's clock, as for snapshots. A read that began before the last one folded is dropped, and counts as never made.
- **The fold runs outside the lock.** With 15,400 objects it takes most of a second, and every flush of the cluster would wait. So the write is a compare and set under the lock: it lands only if `checked_at` and `sha256` are still those the fold began with. A fold that lost starts again from the new history, three times at most, and then the read is dropped.
- **An unchanged read writes no body.** A watched read whose hash equals `sha256` moves `checked_at` and `gap`. The body is read and written only when something changed, or after a stretch that nobody read. The hash covers each object's own time, so a label alone writes a body.
- **A watched read** began at most `gap` after the last one: 3.5 refreshes, and never more than an hour. A later one ends an unread stretch. It cannot know what happened meanwhile, so it dates again every object whose own time does not vouch for it.
- **The date of a read** is the later of the database's time and the end of the stored window. The log can hold requests later than a database clock that is behind the API server's.
- **A history dated after the database's time**, whose clock was set back, drops no read. The next one ends an unread stretch, and no date stays later than its own.
- **One cluster.** A read is refused where a flush of its cluster is, and claims a window with no owner.

A role is the product of its lists, so one that fits in a request can mean billions of permissions. `Fold` expands an object that changed only up to 50,000 of them (`maxAtoms`). Above that the whole object is dated by the read.

The snapshot and the history are written in one transaction, so stored RBAC is the last read the history knows. If the history cannot be read or written, the snapshot goes in a transaction of its own, and the other way round. The collector logs why the history is not kept once, counts each read in `kuberbacguard_rbac_reads_total`, and goes on.

On Postgres only the login that owns `windows` creates the table (`pgStore.migrate`). Any other collector's login could create it too, and would own it: the owner of the other tables would then be refused every read of it. `births` is created the same way. [The deployment guide](../deploy.md#grant-the-history-after-an-upgrade) has the order and the grants. A reader whose login has no `SELECT` on the table gets an error that names the grant, not "no history".

`copy` carries the row as it is, hash included, in the one transaction that reads the source and the one that writes the target. So a collector that goes on in the target compares its first read with the last one in the source. It judges by the target's clock whether the read is watched, as after any stop. A copy never drops a history in silence: it fails when the login may not read it, or when the target cannot take it. Without the history every date would fall back to the object's own time.

## ServiceAccount creations

A ServiceAccount made after a binding that names it holds the grant only from then on. The history cannot tell, since the binding did not change. The audit log can, at `Metadata` level and with no new permission. `audit.Born` in [`births.go`](../../internal/audit/births.go) decides which events count, and the table `births` holds one row for each ServiceAccount: the latest time the log showed it created. The code is in [`internal/store/births.go`](../../internal/store/births.go).

| Event | Counts |
|---|---|
| `create` with a 2xx, a 5xx or no code | Yes. After a 5xx the object may be there |
| `patch` with a 201 or no code | Yes: a server-side apply of an object that was missing |
| `create` of the subresource `token` | No. Every kubelet and controller asks for tokens under the ServiceAccount's name |
| A dry run, a 4xx, any other `patch`, an `update`, a `delete` | No |

- **Births are stored before the flush that counts their events**, in a transaction of their own. After a crash between the two the events are read again, and the same births change nothing. The other way round a restart would lose them, and what the new ServiceAccount holds would read `Unused`.
- **The latest time wins**, by the event's own `stageTimestamp`. So the order in which collectors write does not matter, and a ServiceAccount deleted and made again is dated by the last creation.
- **A database that takes no births does not stop the collector.** On Postgres that is a login without the table or [its grant](../deploy.md#grant-the-history-after-an-upgrade). The collector logs it once, keeps up to 20,000 births in memory, and tries again once a minute.
- **A reader reads the births last**, after the usage. It gets an error that names the grant when its login has none, and no births from a database without the table.

A row stays when the ServiceAccount is gone, as its usage does. `copy` carries the rows.

## Schema changes

Migrations only add tables and columns with defaults (`added` in `schema.go`), and every statement names its columns. Two things follow.

- A collector one version behind keeps working on a newer schema. A fleet can be upgraded one cluster at a time.
- `OpenReadOnly` never migrates. It reads a database written by an older collector and substitutes the default for each column the database lacks (`selectList`). You can point a new `report` at an old database without changing the file.

Only the collector creates or migrates a schema. A reader that finds no schema yet gets `ErrNoSchema`.

## Tests that hold these properties

[`internal/store/storetest`](../../internal/store/storetest) is one conformance suite that runs every behaviour test against both stores (`internal/store/suite_test.go`).

| Test | Property |
|---|---|
| `FlushIsOneTransaction` | A flush that fails stores no part of itself |
| `ConcurrentFlushesLoseNothing` | Parallel flushes of one cluster add up exactly |
| `FirstFlushesOfOneClusterRace` | Racing first flushes of a new cluster both land |
| `FlushRefusesAnotherCluster` | A flush with another cluster's identity writes nothing |
| `UsageReadsOneFlush` | A read never mixes rows and a window from different flushes |
| `UnchangedSnapshotMovesItsCheck` | A check of unchanged RBAC moves `checked_at` and writes no RBAC |
| `LaterCheckWins`, `ConcurrentSnapshotsKeepTheLatest` | Of several collectors, the one that read the API last is stored |
| `SnapshotOfAnotherClusterIsRefused` | A snapshot never stands beside another cluster's usage |
| `WritersFoldInOrder` | Two collectors that fold at once leave what their reads give in the order they began |
| `ReadEqualToTheCollectorsOwnLastIsFolded` | A collector compares a read with the store, not with its own last read |
| `HistoryOfAnotherClusterIsRefused` | A read of another cluster changes neither the history nor the snapshot |
| `MisdatedHistoryIsNotFrozen` | A database clock set back does not stop the history |
| `BirthsKeepTheLatest` | Collectors that store the births of the same ServiceAccounts at once, in any order, leave the latest of each |
| `BirthsOfAnotherClusterAreRefused` | A birth never stands beside another cluster's usage |
| `StoresAgree` | Random sequences of flushes and RBAC reads applied to both stores leave equal usage, windows, cursors, cluster lists, exceptions, and histories |

The Postgres half runs when `KRG_TEST_POSTGRES` is set. [Contributing](../contributing.md#postgres-tests) shows how.
