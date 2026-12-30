# Internals

These pages explain how each part of KubeRBACGuard works, so that you can check its reasoning before you act on a report. Each cites the files and functions it describes. Read the [architecture](../architecture.md) first.

| Page | Covers |
|---|---|
| [Audit sources and cursors](sources.md) | The log file, webhook, and EKS sources. How each resumes after a restart, handles rotation and late records, and records what it could not read |
| [The observation window](window.md) | Start and end, gaps and quiet time, object names, cluster identity, and what several collectors of one cluster share |
| [The store](store.md) | The schema, SQLite and Postgres, the flush transaction, the merge rules, and concurrency |
| [Verdicts](verdicts.md) | The analysis, rule by rule |
| [Report, generated roles, and the web UI](report-generate-ui.md) | What `report`, `generate`, `check`, and `serve` add on top of the analysis |
| [Security model](security.md) | What the tool can read, what it stores, credentials, the web UI, and the Helm chart's RBAC and network rules |

The design history, with the options that were rejected, is in the [design notes](../plan.md).
