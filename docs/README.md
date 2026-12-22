# KubeRBACGuard documentation

KubeRBACGuard reads Kubernetes audit logs and reports which RBAC permissions each subject never used. These pages explain how it works inside, so that you can check its reasoning before you act on a report.

To install and run the tool, start with the [quick start](getting-started.md) and the [deployment guide](deploy.md).

You can read these pages in the repository or as a site with search: <https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/>.

## Start here

| Page | Read it to learn |
|---|---|
| [Quick start](getting-started.md) | How to install the tool, record usage, read the report, and open the web UI |
| [Architecture](architecture.md) | The components, how one audit event becomes a verdict, and the deployment shapes |
| [Verdicts](internals/verdicts.md) | How `Used`, `Unused`, `Unobservable`, `Excepted`, and `Redundant` are decided, and every rule that prevents a false `Unused` |
| [Glossary](glossary.md) | What window, cursor, gap, grant, and the other terms mean |

## Internals

One page per part of the tool. Each cites the files and functions it describes.

| Page | Covers |
|---|---|
| [Audit sources and cursors](internals/sources.md) | The log file, webhook, and EKS sources. How each resumes after a restart, handles rotation and late records, and records what it could not read |
| [The observation window](internals/window.md) | Start and end, gaps and quiet time, object names, cluster identity, and what several collectors of one cluster share |
| [The store](internals/store.md) | The schema, SQLite and Postgres, the flush transaction, the merge rules, and concurrency |
| [Verdicts](internals/verdicts.md) | The analysis, rule by rule |
| [Report, generated roles, and the web UI](internals/report-generate-ui.md) | What `report`, `generate`, and `serve` add on top of the analysis |
| [Security model](internals/security.md) | What the tool can read, what it stores, credentials, the web UI, and the Helm chart's RBAC and network rules |

## Operate

| Page | Covers |
|---|---|
| [Deployment guide](deploy.md) | File, webhook, and EKS mode setup, TLS, the EKS IAM policy, the web UI and its sign-in modes, metrics, and releases |
| [AI assistants (MCP)](mcp.md) | Letting Claude, Cursor, or another MCP client answer questions from the report, and what it then sees |
| [Security policy](../SECURITY.md) | How to report a vulnerability |

## Contribute

| Page | Covers |
|---|---|
| [Contributing](contributing.md) | Building, the test layout, Postgres and fuzz tests, end-to-end scripts, and what CI checks |
| [Roadmap (design notes)](plan.md) | The roadmap, the design decisions with the options that were rejected, and the findings of each design review. It is a working record, not reader documentation |
