# Contributing

This page shows how to build KubeRBACGuard, run its tests, and pass the checks that CI runs on a pull request. Read the [architecture overview](architecture.md) first if you do not know the code yet.

## Before you start

You need Go 1.27, the version in `go.mod`. Unit tests need nothing else.

Some checks need more tools.

| Check | Needs |
|---|---|
| `make lint`, `make chart-check` | `helm` and `shellcheck`. `chart-check` also needs `yq` |
| Postgres tests | Postgres server binaries on your `PATH`, or Docker |
| End-to-end tests on a cluster | Docker, and `kind` or `k3d` |
| `make docs` | [`uv`](https://docs.astral.sh/uv/) |

The Go linters run at pinned versions through `go run`, so you do not install them.

## Build

```bash
make build        # writes bin/kuberbacguard
make image        # builds the container image kuberbacguard:dev
```

`hack/release-binaries.sh 0.0.0 dist` builds what a release attaches: the archives for every platform, the krew manifest, the chart, and the checksums. It needs Helm. CI runs it on a pull request that changes the release workflow.

The sample cluster of `kuberbacguard demo` is in `cmd/kuberbacguard/demo`. Its audit log comes from a table in `hack/demo/audit.py`. After a change there, run `python3 hack/demo/audit.py > cmd/kuberbacguard/demo/audit.log`.

The screenshots in `docs/images` show that sample cluster. `make screenshots` takes them again after a change to the web UI, and needs Node.js 24 or later. It downloads a headless Chromium, unless `CHROME` is the path of one you have. It uses ports 19600 and 19601, and `PORT` picks another pair.

## Run the tests

```bash
make test         # go test ./...
make cover        # the same, with coverage counted across packages
make lint         # gofmt, golangci-lint, go mod tidy, shellcheck, actionlint, kubeconform
make vulncheck    # govulncheck
make chart-check  # helm lint, and assertions on the rendered chart
```

Run `make test` and `make lint` before every commit. CI runs the tests with the race detector, so run `go test -race ./...` before you open a pull request that touches concurrent code.

### Golden files

The report tests compare output with golden files in `internal/report/testdata`. When you change the report on purpose, rewrite them and review the diff.

```bash
go test ./internal/report -update
```

## Where tests live

Tests sit next to the code they cover. A few places have their own structure.

| Place | What it holds |
|---|---|
| `internal/store/storetest` | The conformance suite for stores. Each test takes a function that returns a new, empty database, so the same test runs against SQLite and Postgres |
| `internal/store/suite_test.go` | Runs every suite test against both stores |
| `internal/*/testdata/fuzz` | Inputs that once failed a fuzz target. They run as regression seeds in `go test` |
| `internal/audit/testdata/kind-events.jsonl` | Audit events captured from a kind cluster, used by tests and by the end-to-end scripts that need no cluster |
| `hack/` | End-to-end scripts, and the helpers that CI calls |

### Add a store test

A behaviour that every store must have belongs in `storetest`, not in a test of one store.

1. Write the test in `internal/store/storetest` as an exported function that takes `(t *testing.T, newDB NewDB)`.
2. Add one line to `internal/store/suite_test.go` that runs it through `each`.

The differential test `StoresAgree` covers your change as well. It applies 200 random sequences of flushes, cursor moves, exception writes, and RBAC reads to both stores and compares everything a reader can see.

## Postgres tests

Tests that need Postgres read its address from `KRG_TEST_POSTGRES`. Without the variable they skip, so `make test` passes on a machine with no Postgres.

`hack/pg.sh` starts a throwaway server, sets the variable, runs your command, and removes the server.

```bash
make test-pg                              # every package, with Postgres
hack/pg.sh go test ./internal/store/      # one package
make e2e-pg                               # two webhook collectors on one database
```

The script uses `initdb` and `pg_ctl` from `PG_BIN`, from your `PATH`, or from `/usr/lib/postgresql`. If it finds none, or if you set `PG_DOCKER=1`, it runs the pinned `postgres:18` image.

Each suite test gets a schema of its own, so the tests can run in parallel against one server (`Postgres` in `storetest/postgres.go`).

## Fuzz tests

```bash
./hack/fuzz.sh -l           # list the targets
make fuzz                   # run each target for 30 seconds
FUZZTIME=5m make fuzz       # run each for longer
./hack/fuzz.sh FuzzDecode   # run one
```

The targets cover the parts that parse untrusted input or resume from saved state: decoding a log line, normalizing an event, escaping text, flushing random events into both stores, and resuming the file and cloud sources from a cursor.

When a target fails, Go writes the failing input to `testdata/fuzz/<target>/` in that package. Commit that file with your fix. It becomes a regression test.

## End-to-end tests

The scripts in `hack/` run the real binary. Each one states what it proves in a comment at its top.

Several need no cluster. They feed the binary recorded audit events.

| Script | Checks |
|---|---|
| `hack/e2e-start.sh` | Two collectors that start together on a new SQLite file both run |
| `hack/e2e-gaps.sh` | A window lists its gaps in one order, whichever collector flushed first |
| `hack/e2e-quiet.sh` | A collector that receives nothing while another writer is busy records no quiet gap |
| `hack/e2e-identity.sh` | A collector of another cluster under the same name stops, and changes nothing |
| `hack/e2e-mcp.sh` | The official MCP inspector talks to `kuberbacguard mcp` over stdio and gets what `report` and `generate` write. Needs `jq` and `npx` |
| `hack/e2e-pg.sh` | Two webhook collectors share a Postgres database. One is killed and restarted. The password rotates. The report equals a SQLite run's. Run it under `hack/pg.sh` |

The others need a local cluster with audit logging on. The Makefile creates one.

```bash
make kind-up e2e          # kind: the collector as a host process
make k3s-up               # k3d: audit log in .k3s-audit/, and the audit webhook on 127.0.0.1:30443
make e2e-k3s              # the collector as a host process
make e2e-k3s-ui           # the same, then serve the database and compare the UI's view with the report
make e2e-k3s-incluster    # the chart, in file mode and in webhook mode
make k3s-down
```

Every cluster script runs the same scenario from `hack/lib/demo.sh`: a ServiceAccount is granted several permissions and uses some of them, and the report must say exactly which.

`make e2e-k3s-incluster` builds the image, imports it into k3d, and installs the chart once per mode. In file mode it stops the collector pod during the run and makes a watch request while no collector runs. The report must still read that watch as `Used`, which proves the restarted pod resumed from its cursor.

`hack/e2e-stored.sh` compares the report from [stored RBAC](internals/store.md#rbac-snapshots) with the live one, measures what publishing costs the collector, then stops the cluster and checks that the stored report outlives it and is refused past `--max-rbac-age`. Run it after `make build kind-up`, or with `RUNTIME=k3d` after `make k3s-up`. It needs `/usr/bin/time`.

`hack/e2e-rule-added.sh` adds a rule to a role and a subject to a binding while a collector follows the log, and checks that neither reads `Unused` while what the role and the binding granted before does. It also labels a role, stops the collector while another role changes, compares the live report with the one from stored RBAC, and checks that `--idle` judges a change that is older than its threshold. Run it after `make build`. It creates the kind cluster `krg-ruleadded` and deletes it, and takes about three minutes.

`hack/e2e-births.sh` creates ServiceAccounts after the bindings that name them, by `kubectl create`, by a server-side apply, with their namespace, and while the collector is stopped, and checks that what they hold does not read `Unused` while [their creation](internals/store.md#serviceaccount-creations) is inside the window. Tokens, labels and dry runs of other ServiceAccounts must change nothing. Run it after `make build`. It creates the kind cluster `krg-births` and deletes it, and takes about two minutes.

`hack/e2e-check.sh` runs [`check`](guides/ci-gate.md) on six changes of the RBAC of two ServiceAccounts, applies each, and asks the API server with `kubectl auth can-i` about every kind of request they made. What `check` said would be refused must be what is refused. Run it after `make build`. It creates the kind cluster `krg-check` and deletes it, and takes about two and a half minutes.

`hack/e2e-cronjob.sh` runs seven ServiceAccounts with the same Role: a monthly CronJob, a suspended one, one that runs every minute, a Deployment at zero, one that started before the window and one that started in it, and none at all. It checks which of their permissions [read `Unobservable`](internals/verdicts.md#workloads-that-did-not-run), in `report`, `generate`, `check` and from stored RBAC, what a login without `list` on the new kinds gets, and one with the chart's default ClusterRole, and that the doubt ends once the workloads ran. Run it after `make build`. It creates the kind cluster `krg-cronjob` and deletes it, and takes about five minutes.

`hack/e2e-doctor.sh` runs [`doctor`](guides/doctor.md) on a cluster whose audit policy has eight rules: on a complete setup, with another policy, as a ServiceAccount that may not list the RBAC, and with RBAC that has no `managedFields`. Every event in the log must have the level and the stage that the policy gives it. Run it after `make build`. It creates the kind cluster `krg-doctor` and deletes it, and takes about two minutes.

`hack/e2e-policy.sh` runs on a cluster whose [audit policy leaves out](internals/verdicts.md#requests-the-audit-policy-leaves-out) `get secrets` of one ServiceAccount, which reads a Secret. One stretch of the log is collected with the policy and without. Without it that permission reads `Unused`, which is false. With it, it reads `Unobservable`, and the verdict of every other permission in the cluster must be the same. Run it after `make build`. It creates the kind cluster `krg-policy` and deletes it, and takes about a minute.

`hack/e2e-history.sh` checks the [RBAC history](internals/store.md#rbac-history) on a cluster: which reads are folded and which are unchanged, a stretch nobody read, two collectors on one Postgres database, and the upgrade of a 0.3.0 release whose logins do not own the tables: what stops until the owner's login started a collector, and what the central page shows before and after the new grants. Run it as `make build && hack/pg.sh hack/e2e-history.sh`. It creates the kind cluster `krg-history` and deletes it, pulls release 0.3.0, and takes about seven minutes.

`make e2e-central` installs the chart in two clusters, one after the other, that collect into one Postgres container, and a [central page](deploy.md#central-page) in the second. The first cluster is deleted, so the page must hold it once its RBAC is 15 minutes old, while the second passes the scenario's checks. The database, the logins, and the removal of the first cluster come from the SQL in the deployment guide. It creates and deletes the clusters itself, on kind or with `RUNTIME=k3d`, and takes about 20 minutes.

`ALL_CLUSTERS=1 DB=<file> hack/e2e-ui.sh` checks `serve --all-clusters` with no cluster running. The database holds two clusters or more, each collected with `--publish-snapshot` after the shared scenario. It compares each view with `report --rbac stored` and with its summary in the overview's list, writes an exception in one cluster, and holds every view with `--max-rbac-age 1m`, which must leave no removal count in the list. Set `SYSTEM_DEPLOYMENT=coredns` for kind.

### k3s on a host

On a Linux host with plain k3s, set the same API server flags in `/etc/rancher/k3s/config.yaml`.

```yaml
kube-apiserver-arg:
  - audit-policy-file=/etc/rancher/k3s/audit-policy.yaml
  - audit-log-path=/var/log/kubernetes/audit.log
  - audit-log-maxsize=100
  - audit-log-maxbackup=3
```

k3s differs from kind in ways the tool already accounts for.

- k3s has its own control-plane users, such as `system:k3s-controller`. They are in the default exclusion table.
- k3s bundles CoreDNS, Traefik, local-path-provisioner, and metrics-server as ServiceAccounts in `kube-system`. The default exclusions hide them, and `--include-system` shows them.

## What CI checks

`.github/workflows/ci.yaml` runs these jobs on every pull request and on every push to `main`. `dependency-review` runs on pull requests only.

| Job | Runs | Fails when |
|---|---|---|
| `test` | `go test -race` over every package, with a Postgres service, and coverage counted across packages | A test fails, or total coverage is below the floor of 89.5% (`COVER_FLOOR`) |
| `lint` | `gofmt`, `golangci-lint`, `go mod tidy -diff`, `shellcheck`, `actionlint`, `kubeconform` | Any of them reports a problem |
| `cross-build` | `go build ./...` for Windows on amd64 and macOS on arm64 | The code does not compile there |
| `vulncheck` | `govulncheck` | A known vulnerability is reachable from the binary |
| `zizmor` | A security audit of the workflow files | A workflow has an unsafe pattern |
| `dependency-review` | A review of changed dependencies | A change adds a dependency with a high-severity advisory |
| `fuzz` | One job per fuzz target, 30 seconds each, with a Postgres service | A target finds a failing input |
| `chart` | `make chart-check` and `make chart-upgrade` | The chart does not lint, a rendering breaks an assertion, such as a ClusterRole that grants more than `list`, or `helm upgrade --reuse-values` from a release tag does not give a value added since its default |
| `e2e` | `make kind-up e2e` | The report for the demo scenario is wrong |

The workflow also runs once a week, so a new vulnerability or a flaky fuzz target shows up without a pull request.

`.github/workflows/docs.yml` builds the [documentation site](#documentation-site) when a pull request changes it, and publishes it from `main`.

The floor is meant to rise as coverage grows (the comment next to `COVER_FLOOR` says so). If your change lowers total coverage below it, add tests. Do not lower the floor.

A second workflow, `mutation.yaml`, runs mutation testing on `internal/analyze` and `internal/audit` once a week. It never fails a build. Read its output when you change either package: a mutant that survives is a line that no test would notice breaking.

## Change a verdict rule

Changes to the analysis carry the most risk, because a wrong rule produces a false `Unused`. Three habits help.

- Write the test first, as a case that shows the false verdict.
- If a request cannot be seen in the audit log, add a row to the right table in `internal/analyze/tables.go` with the reason in words. The reason is shown to the user.
- When in doubt between `Unused` and `Unobservable`, choose `Unobservable`. [Verdicts](internals/verdicts.md) explains why.

Update the matching page under `docs/internals/` in the same pull request. Those pages cite functions by name, so a rename needs a doc edit.

## Documentation site

The pages in `docs/` are also the site at <https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/>. `mkdocs.yml` holds its navigation. The theme and the pinned tools are in `hack/docs/`.

```bash
make docs-serve   # preview on http://127.0.0.1:8000
make docs         # build into site/, and fail on a broken link, a broken anchor, or a page missing from the navigation
make docs-cli     # rewrite the command-line reference after you change a flag
```

Write pages for GitHub's Markdown, so that they read well in the repository too. `hack/docs/hooks.py` adapts three things when it builds the site.

- **Links to code.** Use a relative path, such as `../../internal/store/flush.go`. The site links to the file on `main`, and the build fails if the file does not exist.
- **Callouts.** Use [GitHub's alerts](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax#alerts), such as `> [!WARNING]`. The site shows them as admonitions.
- **Tabs.** Put `<!-- tabs -->` and `<!-- /tabs -->` around a run of `####` sections. The site shows each section as a tab.

The home page of the site, `docs/index.md`, is the exception. It uses the Markdown of [Material for MkDocs](https://squidfunk.github.io/mkdocs-material/reference/), and `docs/README.md` is the index for readers on GitHub.

`docs/reference/helm-values.md` includes the chart's `values.yaml` when the site is built, so a comment there is documentation too.

## Commits and pull requests

Commit subjects on `main` follow `type(scope): summary`, with types such as `feat`, `fix`, `refactor`, `test`, `docs`, `ci`, and `chore`. The summary says what is true after the change, for example `fix(collect): measure a quiet gap from the cluster's window end`.

Keep a pull request to one concern. Never commit credentials, kubeconfigs, or captured audit logs from a real cluster. An audit log names your users and workloads.

To report a security problem, do not open an issue. Follow [SECURITY.md](../SECURITY.md).
