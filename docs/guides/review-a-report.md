# Review a report

This guide takes you from recorded usage to a list of changes you can defend. You need a database that `collect` filled for long enough to cover your slowest cycle, and permission to `list` RBAC objects.

## Write the report

```bash
kuberbacguard report --cluster prod --db rbac.db --out report.md
```

The report is Markdown. Add `--format json` to get the same content for a script. To click through it instead, [open the web UI](../getting-started.md#open-the-web-ui).

## Read the warnings and the confidence lines

They come before any finding. A warning names a problem that puts the whole report in doubt. The confidence lines say how long usage was observed and what the collector could not read.

> [!WARNING]
> `Unused` means that no request needed the rule during the observation window. A permission used less often than that, such as by a disaster recovery runbook, reads `Unused` too. A CronJob that did not run in the window is known, and what its ServiceAccount did not use reads `Unobservable`, unless a confidence line says that CronJobs were not listed.

If the window is too short for your cluster, keep `collect` running and write the report again later.

## Start with the dangerous permissions

These let a compromised subject read credentials, run code, reach the host, or become another identity. The report sorts them by what you can do about them, most dangerous first.

| Section of the report | In JSON | Holds |
|---|---|---|
| **Remove first** | `.risks.remove` | Dangerous permissions that read `Unused`, each with the safe action |
| **Narrow first** | `.risks.narrow` | Wildcards that reach a danger nobody used through them |
| **Review by hand** | `.risks.review` | Dangers whose use the log cannot show, and those that everyone holds |

```bash
kuberbacguard report --cluster prod --db rbac.db --format json | jq '.risks.remove'
```

## Decide on each finding

The rest of the report groups the rules by subject, binding, and role.

| Verdict | What to do |
|---|---|
| `Used` | Keep it. If the report suggests a narrower rule, that rule still allows every request the log shows |
| `Unused` | Confirm with the owner that nothing rare needs it, then apply the suggestion. With no suggestion, read the note below the table |
| `Unobservable` | Keep it, unless you know from elsewhere that nothing needs it. The reason says why the log cannot tell |
| `Excepted` | Keep it. Someone recorded that it is needed |
| `Redundant` | You can remove this grant while the grant that covers it stays |

An `Unused` rule can come without a suggestion, and the note then says why. If the rule is used through another binding of the same role, take this subject out of the binding and leave the role as it is. If Kubernetes manages the role, leave it, because cluster components depend on it.

To replace everything one identity holds at once, [generate its roles](generate-roles.md) instead of editing shared ones.

## Keep a permission that is rare but needed

Record an exception, and the permission reads `Excepted` and not `Unused`, in the web UI and in `report`.

1. Open the web UI and click the workload.
2. Click the unused permission in the panel.
3. Choose how long to keep it: 1 week, 1 month, or forever. You can add a reason.

A dangerous permission stays visible after you except it. The report lists every active exception with who made it. `--ignore-exceptions` shows the verdicts as they would be without any. [Exceptions](../deploy.md#exceptions) describes the rules and the API.

## Judge the last days alone

By default `report` reads the whole stored window. `--idle` counts a permission as used only if it was used in the last stretch of the log that you name, as "Unused if idle for" does in the web UI.

```bash
kuberbacguard report --cluster prod --db rbac.db --idle 168h --out report.md
```

The flag takes hours, so 7 days is `168h`. At the same threshold the report and the web UI give the same verdicts. The report names the threshold at its top, and in JSON as `.idleSeconds`.

Use it when the window has grown long, for two reasons.

- **A new permission is judged once it is old enough.** A permission reads `Unobservable` while it, or its role or binding, is new inside the window. The start of the whole window never moves, so without `--idle` that never ends. With `--idle 168h` it ends once the permission has been held for 7 days. When this keeps a permission from `Unused`, a confidence line says how many and names the flag.
- **An old use stops counting.** A permission last used 10 days ago reads `Used` without the flag and `Unused` with `--idle 168h`. So choose a threshold longer than your slowest cycle.

Only time that the log covers counts. If the log covers less than the threshold, nothing reads `Unused`.

## Run the report another way

```bash
# From an exported copy of the RBAC objects, with no access to the cluster
kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields > rbac.yaml
kuberbacguard report --cluster prod --db rbac.db --snapshot-file rbac.yaml

# With the control-plane subjects that are hidden by default
kuberbacguard report --cluster prod --db rbac.db --include-system

# Only the totals per verdict
kuberbacguard report --cluster prod --db rbac.db --format json | jq '.summary'
```

> [!NOTE]
> An exported file does not say when it was read, so the tool cannot check that the audit log reaches that far. A permission first used after the log's end reads `Unused`. Export the file while `collect` is running.
>
> Keep `--show-managed-fields`. It writes the times that tell whether a role or a binding changed inside the window. Without them nothing reads `Unused`. The history that the collector keeps does not date the RBAC of a file, so a role that only got a new label in the window reads `Unobservable`.

## When a permission you expect is not Unused

The tool proposes nothing that its inputs cannot support. The report says which of these applies.

| Reason | What to do |
|---|---|
| The audit log ends more than `--max-audit-lag` (15 minutes) before RBAC was read | Run `collect` to catch up. In EKS mode, raise the limit along with `--settle` |
| More than half of the log went unread | Keep `collect` running until the gaps are less than half of the window |
| The permission was first read in its role, or the subject in its binding, inside the window, or the role or binding was created in it | Pass `--idle` with a time shorter than the permission has been held, such as `--idle 168h` for one granted 10 days ago. The web UI marks one that is still too new with the word "new", and the panel says from which day it can be judged. In JSON, `heldSince` says since when it is held. [Judge the last days alone](#judge-the-last-days-alone) |
| The role or the binding changed while no collector read the cluster's RBAC, or since the collector's last read | Keep `collect` running, whose next read dates the change. `--idle` judges it once that is longer ago than the threshold |
| The log covers less than the `--idle` threshold | Keep `collect` running, or pass a shorter threshold |
| The role or the binding has no `managedFields`, or no time for its rules or subjects | For a file, export it again with `--show-managed-fields`. For a live cluster, run `collect`, whose first read [dates the object](../internals/verdicts.md#when-a-grant-last-changed) |

[Verdicts](../internals/verdicts.md#rules-about-the-whole-window) explains each rule.
