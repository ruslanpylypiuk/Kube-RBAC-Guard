# Check a pull request that changes RBAC

A pull request that narrows a role looks right until the workload is refused in production. `check` finds that out before the merge. It builds the RBAC your cluster would have with the proposed manifests, replays the requests a collector recorded against it, and exits with 1 if one of them would be refused.

> [!NOTE]
> `check` and `report --fail-on` are on the `main` branch and not in version 0.4.0. Until the next release, install with `go install github.com/ruslanpylypiuk/Kube-RBAC-Guard/cmd/kuberbacguard@main`.

You need recorded usage that covers your slowest cycle, and the RBAC manifests as they will be applied.

## Run it once by hand

With a Kustomize overlay, from a machine that reaches the cluster and the database:

```bash
kubectl kustomize deploy/prod |
  kuberbacguard check --cluster prod --db rbac.db --after -
```

`--after` takes a file, a directory, or `-` for standard input, and can be repeated. Each Role, ClusterRole, RoleBinding, and ClusterRoleBinding in it replaces the one of its name in the cluster. Everything else in the cluster stays, and other kinds are ignored. So the whole overlay works as well as the one file you changed.

`check` reads manifests and not templates. Render a Helm chart with `helm template` first.

If the change deletes objects, name them with `--deleted`: the manifests before the change. What is in both is not deleted, so the whole overlay of the base branch is right here too.

```bash
kubectl kustomize deploy/prod > after.yaml
git worktree add ../base origin/main
kubectl kustomize ../base/deploy/prod > before.yaml
kuberbacguard check --cluster prod --db rbac.db --after after.yaml --deleted before.yaml
```

## Read the result

```
RBAC check of cluster prod: FAILS
  3 recorded requests would be refused, for 2 permissions.

Replayed 48210 requests of 31 subjects, recorded from Nov 30 08:00 to Dec 30 08:00 UTC (30d).
1 object differs from the cluster's: Role demo/excess changed.

Recorded requests it would refuse

  ServiceAccount:demo/excess  list pods
    Where: demo
    Requests: 2
    Last seen: Dec 30 07:37 UTC
    Allowed today by: RoleBinding demo/excess → Role demo/excess rule 0
...
```

| Section | What it lists | Fails the check |
|---|---|---|
| Recorded requests it would refuse | Requests that today's RBAC allows and that nothing would allow after the change | Always |
| New dangerous permissions | What a subject would hold and does not hold now, if the [catalogue](../internals/report-generate-ui.md#dangerous-permissions) rates it dangerous | With `--fail-on critical`, `high`, or `medium`, from that level up |
| Taken away, and the log cannot say that nobody needs it | Permissions that read `Unobservable` today, and those an [exception](review-a-report.md#keep-a-permission-that-is-rare-but-needed) keeps | With `--strict` |
| Bindings that would not apply, or would grant nothing | A binding whose `roleRef` changes, which the API server refuses, or whose role does not exist | With `--strict` |

A request count can read "up to 40", with a reason. The log then does not tell whether each of those requests would be refused. For example, the change limits a rule to some object names, and names were not recorded for that resource. Such a row fails the check too.

| Exit code | Meaning |
|---|---|
| 0 | No recorded request would be refused, and nothing else you asked to fail on was found |
| 1 | At least one finding fails the check. The reason is also on standard error |
| 2 | No answer: a wrong flag, a manifest or a database it cannot read, or a log that cannot vouch for the change |

A log cannot vouch when it is empty, ends more than `--max-audit-lag` ago, was not read for more than half of its time, covers less than `--idle`, or has nothing that matches the cluster's RBAC. Treat 2 as a failure, as CI systems do by default.

> [!WARNING]
> Exit code 0 does not prove that the change breaks nothing. It says that no request in the recorded time would be refused. What a CronJob that did not run in that time needs is not in the log. When `check` reads the cluster, it lists what such a CronJob loses under "Taken away", and `--strict` fails on it. With `--snapshot-file` it knows no CronJob, and says so. The end of the output says from when to when requests were recorded, and which parts of that time are missing.

A database that is a day old passes almost anything. With `--idle 168h` there is no answer until the log covers 7 days. It also limits the replay to what was used in the last 7 days, so take the longest time you have.

## Run it in GitHub Actions

A hosted runner reaches neither the cluster nor the database, so give it a copy. Run this every night where both are in reach, and put the two files in a private bucket.

```bash
kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields > rbac.yaml
kuberbacguard copy --cluster prod --to usage.db \
  --from postgres://krg_report@db.example.com/kuberbacguard --from-password-file db-password
```

`--from` can also be the SQLite file of a collector. `copy` never adds to a cluster it finds in the target, so start each night without an old `usage.db`. A read-only Postgres login also needs [`SELECT` on `cursors`](../deploy.md#a-login-for-each-component).

> [!WARNING]
> The copy names your users, ServiceAccounts, namespaces, and some objects, and says what each does. Keep it in a bucket that only this workflow can read. A workflow artifact is not private enough in a public repository, and neither is the comment on the pull request.

```yaml
# .github/workflows/rbac-check.yaml
name: RBAC check
on: pull_request

permissions:
  contents: read
  id-token: write # to read the bucket
  pull-requests: write # to comment

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          path: head
          persist-credentials: false
      - uses: actions/checkout@v7
        with:
          path: base
          ref: ${{ github.event.pull_request.base.sha }}
          persist-credentials: false

      - name: Install kuberbacguard
        env:
          VERSION: 0.5.0 # the first release after 0.4.0
        run: |
          file=kuberbacguard_${VERSION}_linux_amd64.tar.gz
          url=https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases/download/v$VERSION
          curl -fsSLO "$url/$file" -O "$url/checksums.txt"
          grep " $file\$" checksums.txt | sha256sum -c
          tar -xzf "$file" kuberbacguard

      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::111122223333:role/rbac-check
          aws-region: eu-central-1
      - name: Fetch last night's copy
        run: aws s3 cp --recursive s3://example-rbac-check/prod/ export/

      - name: Check
        run: |
          kubectl kustomize base/deploy/prod > before.yaml
          kubectl kustomize head/deploy/prod > after.yaml
          ./kuberbacguard check --cluster prod \
            --db export/usage.db --snapshot-file export/rbac.yaml --max-audit-lag 26h \
            --after after.yaml --deleted before.yaml --fail-on critical \
            --format markdown --out check.md

      - name: Show the result
        if: ${{ !cancelled() && hashFiles('check.md') != '' }}
        env:
          GH_TOKEN: ${{ github.token }}
          PR: ${{ github.event.pull_request.number }}
        run: |
          cat check.md >> "$GITHUB_STEP_SUMMARY"
          gh pr comment "$PR" --repo "$GITHUB_REPOSITORY" --body-file check.md --edit-last --create-if-none
```

- `--max-audit-lag 26h` accepts a copy from last night. The default is 15 minutes. If the nightly job stops, the check stops passing a day later.
- Write the rendered manifests to files, as here. In a pipe, a failed render can go unnoticed.
- `--edit-last` rewrites the last comment of `github-actions`. If another workflow comments under that name, leave out both flags.
- To block the merge, make the job a required status check. Do not limit the workflow with `paths` then: a required check that never starts keeps a pull request waiting.
- GitHub gives a pull request from a fork no access to the bucket and no right to comment, so the job fails there. Do not switch to `pull_request_target` to get around that: it would hand both to a workflow that reads the fork's files.

### With a runner that reaches the database

A self-hosted runner needs no copy if the collector runs with `--publish-snapshot`, which stores the RBAC in the same database. The check is then one command, and the default limits on age apply.

```bash
kuberbacguard check --cluster prod --rbac stored \
  --db postgres://krg_report@db.example.com/kuberbacguard --db-password-file db-password \
  --after after.yaml --deleted before.yaml --fail-on critical
```

## Fail on what is granted already

`check` looks at what a change adds. To fail a scheduled job on dangerous permissions that are granted today and never used, use `report`:

```bash
kuberbacguard report --cluster prod --db rbac.db --fail-on critical --out report.md
```

It writes the report either way. It exits with 1 if ["Remove first"](review-a-report.md#start-with-the-dangerous-permissions) lists a permission of that level or worse, and with 2 if the log cannot vouch. Without `--fail-on` the exit code says only whether there is a report.
