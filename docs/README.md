# KubeRBACGuard documentation

KubeRBACGuard reads Kubernetes audit logs and reports which RBAC permissions each subject never used.

This is the index for reading the pages in the repository. The same pages are a site with search: <https://ruslanpylypiuk.github.io/Kube-RBAC-Guard/>.

## Getting started

| Page | Read it to learn |
|---|---|
| [Quick start](getting-started.md) | How to install the tool, record usage, read the report, and open the web UI |
| [How it works](how-it-works.md) | What happens between an audit log and a verdict, and why some permissions read `Unobservable` |

## Guides

| Page | Read it to |
|---|---|
| [Check a setup](guides/doctor.md) | Find out, before you trust a report, whether the audit log, the RBAC, and the database hold all it needs |
| [Review a report](guides/review-a-report.md) | Decide what to remove, dangerous permissions first |
| [Generate least-privilege roles](guides/generate-roles.md) | Move one identity to roles that hold what it used |
| [Check a pull request](guides/ci-gate.md) | Fail a change of RBAC manifests in CI that would refuse a request your cluster makes |
| [Run it in a cluster](deploy.md) | Install file, webhook, or EKS mode, TLS, Postgres, the web UI and its sign-in modes, metrics, and releases |
| [Ask an AI assistant (MCP)](mcp.md) | Let Claude, Cursor, or another MCP client answer questions from the report, and know what it then sees |

## Concepts

| Page | Read it to learn |
|---|---|
| [Architecture](architecture.md) | The components, how one audit event becomes a verdict, and the deployment shapes |
| [Verdicts](internals/verdicts.md) | How `Used`, `Unused`, `Unobservable`, `Excepted`, and `Redundant` are decided, and every rule that prevents a false `Unused` |
| [The observation window](internals/window.md) | Start and end, gaps and quiet time, object names, cluster identity, and what several collectors of one cluster share |
| [Security model](internals/security.md) | What the tool can read, what it stores, credentials, the web UI, and the Helm chart's RBAC and network rules |

## Internals

[Internals](internals/README.md) has one page per part of the tool. Each cites the files and functions it describes.

## Reference

| Page | Lists |
|---|---|
| [Command line](reference/cli.md) | Every command and flag, with defaults |
| [Helm chart values](reference/helm-values.md) | The values of the chart, with defaults |
| [Glossary](glossary.md) | What window, cursor, gap, grant, and the other terms mean |

## Contribute

| Page | Covers |
|---|---|
| [Contributing](contributing.md) | Building, the test layout, Postgres and fuzz tests, end-to-end scripts, and what CI checks |
| [Roadmap (design notes)](plan.md) | The roadmap, the design decisions with the options that were rejected, and the findings of each design review. It is a working record, not reader documentation |
| [Security policy](../SECURITY.md) | How to report a vulnerability |
