# Architecture

KubeRBACGuard reads the Kubernetes audit log, counts the requests each subject made, and compares those counts with the RBAC rules that allowed them. A permission with no recorded use is a candidate for removal.

The worst mistake the tool can make is a false `Unused`. It would tell you to remove a permission that something still needs. Most of the design exists to prevent that. When the tool cannot show that a permission went unused, it reports `Unobservable` and proposes nothing. [Verdicts](internals/verdicts.md) lists every rule behind that.

This page describes the parts and how they connect. The [internals pages](internals/README.md) describe each part in depth. To install and run the tool, read the [deployment guide](deploy.md). The design history and the review record are in the [design notes](plan.md).

## One binary, five jobs

`kuberbacguard` is one binary. `cmd/kuberbacguard/main.go` dispatches its commands.

| Command | Job | Store handle | What it reads from the cluster |
|---|---|---|---|
| `collect` | Reads an audit source and writes counts | `store.Writer` | Lists RBAC objects, to learn which object names to record and which cluster it is in. `--no-snapshot` turns that off. With `--publish-snapshot` it also lists [workloads](internals/verdicts.md#workloads-that-did-not-run), and stores the RBAC and the workloads |
| `report` | Writes the report as JSON or Markdown | `store.Reader` | Lists RBAC objects and workloads, or reads RBAC alone from `--snapshot-file`. With `--rbac stored` it reads nothing from the cluster, only what `collect --publish-snapshot` stored |
| `generate` | Writes least-privilege roles and the steps to switch to them | `store.Reader` | The same as `report` |
| `serve` | Serves the web UI | `store.Reader`, and `store.ExceptionWriter` when someone adds or removes an exception | Lists RBAC objects and workloads. None with `--all-clusters` |
| `mcp` | Answers an [AI assistant](mcp.md) from the report, over stdin and stdout | `store.Reader`, and `store.ExceptionWriter` for an exception with `--allow-writes` | The same as `report`. Nothing with `--all-clusters` |

Four more commands do no job of their own. `doctor` [checks a setup](guides/doctor.md) and writes nothing. `demo` collects a sample cluster built into the binary into a temporary database, runs `report` or `serve` on it, and deletes it. `copy` moves one cluster to another database. `version` prints the build version.

Of the commands above, only `collect` writes usage. The other commands open the store through handles that cannot change a count. [The store](internals/store.md#three-handles) explains the split.

The tool never writes to the cluster. Every Kubernetes call is a `list` (`internal/kube/snapshot.go`, `internal/kube/workloads.go`). Only `doctor` makes others: a `SelfSubjectReview` and a `SelfSubjectAccessReview`, which ask the API server who the caller is and what it may do, and store nothing (`internal/doctor/cluster.go`).

## Components

```mermaid
flowchart LR
  subgraph cluster["Kubernetes cluster"]
    api["kube-apiserver"]
    log[("audit log file")]
    rbacapi["RBAC objects"]
  end
  cwl[("CloudWatch Logs")]

  subgraph collectcmd["kuberbacguard collect"]
    src["internal/source<br/>File, Webhook, or Cloud"]
    col["internal/collect<br/>Collector"]
    norm["internal/audit<br/>Normalizer"]
  end

  db[("internal/store<br/>SQLite file or Postgres")]

  subgraph readcmd["kuberbacguard report, generate, serve"]
    kube["internal/kube<br/>snapshot loader"]
    an["internal/analyze<br/>Analyze, Generate"]
    rep["internal/report"]
    uisrv["internal/ui and internal/auth"]
  end

  out["JSON, Markdown, plan YAML"]
  browser["browser"]
  prom["Prometheus"]

  api -- "writes" --> log
  api -- "EKS control plane logging" --> cwl
  log -- "tail" --> src
  api -- "webhook batches" --> src
  cwl -- "FilterLogEvents" --> src
  src -- "event and cursor" --> col
  col -- "event" --> norm
  norm -- "access keys" --> col
  rbacapi -. "name patterns and cluster UID" .-> col
  col -- "Flush, one transaction" --> db
  col -- "metrics" --> prom
  db -- "usage and window" --> an
  rbacapi -- "list" --> kube
  kube -- "snapshot" --> an
  an -- "findings" --> rep
  an -- "findings" --> uisrv
  rep --> out
  uisrv -- "view" --> browser
  uisrv -- "exceptions" --> db
```

Each package has one job. The packages marked pure do no input or output, which is why they can be tested with plain values and fuzzed.

| Package | Owns | Pure |
|---|---|---|
| `internal/rbac` | Domain types (`Subject`, `AccessKey`, `Usage`, `Window`, `Gap`, `Cursor`, `Grant`, `Finding`, `Verdict`), the rule matcher vendored from the API server (`match.go`), grant expansion (`grants.go`), aggregated ClusterRole tracing (`aggregate.go`), the dates of rules and subjects (`history.go`), and the workload (`workload.go`) | yes |
| `internal/audit` | Turning one audit event into access keys: stage pairing, the allow decision, impersonation, implied checks, and text escaping (`normalize.go`). Decoding a log line that was cut short (`decode.go`) | yes |
| `internal/auditpolicy` | Reading an audit policy, deciding what it logs of a request as the API server does (`policy.go`), and what it may hide of a permission (`permission.go`) | yes, but for `ReadFile` |
| `internal/source` | Reading a log file, receiving webhook batches, or searching CloudWatch Logs, and producing `(event, cursor)` pairs | no |
| `internal/collect` | The in-memory counts between flushes, the observation window delta, the flush schedule, and the commit a webhook waits for | no |
| `internal/store` | Persisted counts, windows, cursors, exceptions, RBAC snapshots, RBAC histories, and ServiceAccount creations, in SQLite or Postgres. The merge rules (`merge.go`) are pure | no |
| `internal/kube` | Listing RBAC objects from the API or reading them from a file. Listing pods and what owns them, up to Deployments and CronJobs | no |
| `internal/analyze` | `Analyze` and `Generate`, and the tables that say what the audit log cannot show (`tables.go`) | yes |
| `internal/risk` | The catalogue of dangerous permissions | yes |
| `internal/report` | Building and rendering the report and the plan | yes |
| `internal/ui` | The `serve` command: the cached view, the exceptions API, the plan API, security headers, and the embedded front end | no |
| `internal/mcpserver` | The tools of `mcp`: which part of a report answers each question, pages, and size limits | no |
| `internal/auth` | The sign-in modes of the UI: `none`, `basic`, `oidc`, and `proxy` | no |
| `internal/doctor` | The checks of `doctor`: the RBAC, a sample of the audit log, the audit policy, the webhook, and the database | no |
| `internal/metrics` | Prometheus metrics and `/healthz` for `collect` | no |

Only `cmd/kuberbacguard` wires packages together. `analyze` depends on `rbac`, `audit` (for `audit.Text` and `audit.ImpliedChecks`), `auditpolicy`, and `risk`, and it reads no file and no network.

The analysis is pure for a reason. A verdict is a function of four values: the RBAC snapshot, the usage rows, the window, and the options. You can reproduce any verdict from a saved database and a saved snapshot, and the test suite can check the function with fixed inputs.

## From audit event to verdict

```mermaid
flowchart TB
  ev["Audit event<br/>log line, webhook item, or log record"]
  src["Source decodes it and emits the event with its cursor"]
  bad["Counted as malformed"]
  emit["Collector.emit dates the window<br/>and records a quiet gap after a long silence"]
  norm{"Normalizer: counted stage,<br/>not seen before, decision allow?"}
  skip["Window counters only:<br/>duplicate, denied, undecided, unauthenticated"]
  agg["One count per access key, in memory"]
  flush["Flush: one transaction<br/>merge usage, merge window, save cursor"]
  db[("Store")]
  read["Reader.Usage: rows and window from one point in time"]
  snap["RBAC snapshot"]
  grants["rbac.ExpandGrants: one grant per subject, binding, and rule"]
  match["RuleAllows matches each usage row to the grants that allowed it"]
  used{"Count above zero?"}
  reason{"Any reason the log<br/>could have missed a use?"}
  exc{"Covered by an exception?"}
  hold{"Is the analysis held?"}
  vUsed["Used"]
  vUnobs["Unobservable"]
  vExc["Excepted"]
  vUnused["Unused"]

  ev --> src
  src -- "does not decode" --> bad
  src --> emit
  emit --> norm
  norm -- "no" --> skip
  norm -- "yes" --> agg
  agg --> flush
  skip --> flush
  bad --> flush
  flush --> db
  db --> read
  read --> match
  snap --> grants
  grants --> match
  match --> used
  used -- "yes" --> vUsed
  used -- "no" --> reason
  reason -- "yes" --> vUnobs
  reason -- "no" --> exc
  exc -- "yes" --> vExc
  exc -- "no" --> hold
  hold -- "yes" --> vUnobs
  hold -- "no" --> vUnused
```

The diagram follows one event. These are the steps in words, with the code that does each.

1. A source reads the event and hands it to the collector with a cursor, the position just after the event (`collect.Source` in `internal/collect/collect.go`). A line that does not decode is handed over as a nil event and counted as malformed. It still moves the cursor.
2. `Collector.emit` widens the window to the time the record was written, and records a quiet gap when the log was silent for too long. [The observation window](internals/window.md) explains both.
3. `audit.Normalizer.Normalize` decides whether the event credits anyone. It pairs the stages of one request so that a request is counted once. It counts a request only when the authorizer's decision annotation says `allow`. It returns one access key per permission the request exercised.
4. The collector adds each access key to an in-memory map, one `rbac.Usage` per key.
5. Every `--flush-interval` (10 seconds by default), `Collector.Flush` writes the counts, the window delta, and the cursor in one transaction (`flush` in `internal/store/flush.go`). Either all three are stored or none is.
6. A reader calls `Reader.Usage`, which returns the usage rows and the window as one flush left them.
7. `rbac.ExpandGrants` turns the RBAC snapshot into grants. A grant is one rule that one binding gives one subject.
8. `analyze.newPass` matches every usage row of a subject against that subject's grants with `rbac.RuleAllows`, the same function the API server's RBAC authorizer uses.
9. `permissions` in `internal/analyze/analyze.go` gives each permission of each grant a verdict, in the order the diagram shows.

`Redundant` is a fifth verdict. It applies to a whole grant after step 9, and only to a grant that reads `Used`. [Verdicts](internals/verdicts.md#redundant) describes it.

## State ownership

Each piece of state has one owner. That is what makes a restart exact.

| State | Owner | Lifetime |
|---|---|---|
| Counts not yet flushed | `collect.Collector` | Until the next `Flush` |
| Stored counts, the window, cursors, and exceptions | The store | Until you delete the database |
| Since when each role holds each rule, and each binding each subject | The store. `collect` folds every read of the RBAC into it | Until the rule, the subject or the object is gone |
| The position to resume from | The store. It is written in the same transaction as the counts it covers | Until the next flush |
| Stages of requests still in flight | `audit.Normalizer`, saved in the cursor's `Pending` list at each flush | Until the request completes, or the bounded set evicts it |
| Which resources keep object names | `collect.Collector`, saved in the window's `NamedResources` | The window |
| RBAC state | The cluster. `report` and `generate` read it once per run, and `serve` reads it every `--refresh`. `serve --all-clusters` and `--rbac stored` read the copy in the store instead | Not stored, unless `collect --publish-snapshot` keeps the latest copy in the store. `report` and `generate` refuse one older than `--max-rbac-age`, and `serve` holds its view |
| Webhook batches not yet acknowledged | The API server, which retries a batch that was not answered `200` | Until acknowledged, or its retries run out |
| Recently delivered `(request, stage)` pairs | `source.Webhook`, a bounded set in memory | The process |
| The first store error | `collect.Collector`. No flush commits after it, and the run stops | The process |
| The UI's views, as gzipped JSON | `ui.Server`. A failed read keeps the last good inputs | `--refresh` |

A source never saves its own position. It reports a cursor with each event, and the collector saves the latest cursor with the counts. A crash therefore loses only what was not flushed, and the restart reads exactly that part again. [Audit sources and cursors](internals/sources.md) describes what each source puts in its cursor.

## Deployment shapes

The source and the store are independent choices, with one exception: file mode writes SQLite only.

| Audit source | `--mode` | How the collector gets events | Collectors per cluster |
|---|---|---|---|
| Log file on a control-plane node | `file` | Tails the file and follows its rotation | One. It supports one API server |
| Audit webhook | `webhook` | The API server posts batches to it over HTTPS | One with SQLite. Several with Postgres |
| EKS | `eks` | Searches the cluster's CloudWatch Logs group | One |

| Store | `--db` | Use it when |
|---|---|---|
| SQLite | A file path | One cluster, one collector. This is the default |
| Postgres | `postgres://user@host/db` | Several webhook replicas write one cluster, or collectors of several clusters share one database |

A few rules follow from the code.

- File mode refuses Postgres. `runCollect` in `cmd/kuberbacguard/collect.go` returns an error for `--mode file` with a `postgres://` target. The source ID of a log file is `file:` plus its path, so collectors on several control-plane nodes would share one cursor row. Use webhook mode for a control plane with several API servers. It receives every server's events in one place.
- Several webhook collectors can write one cluster. Every flush locks the cluster's row first, so no count is lost. [The store](internals/store.md#concurrency) describes the lock, and [the observation window](internals/window.md#several-writers-of-one-cluster) describes what the writers share.
- Several clusters can share one database. Every row carries the cluster's name, and the window carries the cluster's UID, so a flush from another cluster under the same name is refused. See [cluster identity](internals/window.md#cluster-identity).
- An EKS log has one collector. The store does not enforce that. A second collector on the same log would count every record twice. That raises counts and cannot create an `Unused`.

The Helm chart in `charts/kuberbacguard` installs three shapes.

| Values | Installs |
|---|---|
| The defaults | `collect` as a DaemonSet in file mode, or as a single-replica Deployment in webhook and EKS mode, with SQLite on a ReadWriteOnce volume. With `ui.enabled`, `serve` runs in the same pod |
| `database.url` | `collect` as a Deployment that writes Postgres, with no volume. Webhook mode can run several replicas. With `ui.enabled`, `serve` is a Deployment of its own |
| `central.enabled`, with `database.url` | `serve --all-clusters` alone, for every cluster in the database |

### Many clusters, one page

Each cluster runs its own collector, and all of them write one Postgres database. With `publishSnapshot` a collector also stores the RBAC and the workloads it lists. The central page reads all of it from the database.

```mermaid
flowchart LR
  subgraph a["cluster a"]
    ca["collect<br/>--publish-snapshot"]
  end
  subgraph b["cluster b"]
    cb["collect<br/>--publish-snapshot"]
  end
  db[("Postgres")]
  ui["serve --all-clusters"]
  browser["Browser"]
  ca -- "counts, window, RBAC" --> db
  cb -- "counts, window, RBAC" --> db
  db --> ui
  ui -- "one view per cluster" --> browser
```

- **Data only leaves a cluster.** The central page has no login to any API server and needs no route to one. The chart gives its pod no ServiceAccount token.
- **A cluster that is not current proposes nothing.** Stored RBAC can be old, so every view checks its age and how far the audit log ends before it. Past either limit, 15 minutes by default, the view is held: what would read `Unused` reads `Unobservable`. [The hold](internals/verdicts.md#hold-the-inputs-are-too-old-to-act-on) describes the rule.
- **One database is one trust domain.** Every collector's login can write every cluster's rows. [Security model](internals/security.md#trust-boundaries) says what that allows.

The [deployment guide](deploy.md) covers installation, the webhook kubeconfig, the EKS IAM policy, the web UI, and metrics.

## Extension points

A new audit source implements one interface from `internal/collect/collect.go`.

```go
type Source interface {
	// Run emits events in order. cursor is the position after ev. Resume starts after from.
	Run(ctx context.Context, from rbac.Cursor, emit func(ev *auditv1.Event, cursor rbac.Cursor) error) error
}
```

The pipeline after `emit` does not change for a new source. The cursor is opaque bytes to everything but the source that wrote it.

A new store implements the three interfaces in `internal/store/store.go`: `Writer`, `Reader`, and `ExceptionWriter`. A SQL store supplies only statements. The merge rules and the order of a flush live in shared code (`flush.go` and `merge.go`), so two stores cannot merge differently.

| To add | Change |
|---|---|
| A request the log cannot show | A row in `unobservableVerbs`, `unobservableResources`, `carriedResources`, or `platformRows` in `internal/analyze/tables.go` |
| A dangerous permission | An entry in `internal/risk/catalogue.go` |
| A control-plane identity to hide by default | A row in `exclusions` in `internal/analyze/tables.go` |

## Why one binary and not agents with a central service

Two shapes were considered.

In the first, `collect` runs next to the audit source and owns a store, and `report` runs anywhere that can read the store and the cluster's RBAC. In the second, thin agents in each cluster send counts to a central service that owns storage, analysis, and the UI.

The first shape is the one built. It has the fewest moving parts, and it does not block the second. A central service would be one more implementation of the store interfaces. The collector, the cursor, and the rule that counts and cursor commit together would stay as they are.
