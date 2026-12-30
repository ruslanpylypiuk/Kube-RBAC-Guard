# Guides

Each guide solves one task. If you have no report yet, start with the [quick start](../getting-started.md).

<div class="grid cards" markdown>

- **[Check a setup](doctor.md)**

    Find out, before you trust a report, whether the audit log, the RBAC, and the database hold all it needs.

- **[Review a report](review-a-report.md)**

    Judge how far to trust a report, work through the dangerous permissions first, and keep the ones that are rare but needed.

- **[Generate least-privilege roles](generate-roles.md)**

    Move one identity to roles of its own that hold what it used. The new access is created before the old is taken away.

- **[Check a pull request](ci-gate.md)**

    Replay the recorded requests against changed RBAC manifests in CI, and fail the pull request that would refuse one.

- **[Run it in a cluster](../deploy.md)**

    Install the collector and the web UI with the Helm chart, next to the audit log it reads.

- **[Ask an AI assistant (MCP)](../mcp.md)**

    Let Claude, Cursor, or another MCP client answer questions from the report, and know what it then sees.

</div>

## Find a part of the deployment guide

The [deployment guide](../deploy.md) is long. These are its main parts.

| To | Read |
|---|---|
| Read the audit log file on a control-plane node | [File mode](../deploy.md#file-mode) |
| Receive the API server's audit webhook | [Webhook mode](../deploy.md#webhook-mode) |
| Read an EKS cluster's audit log | [EKS](../deploy.md#eks) |
| Keep the counts in Postgres | [Postgres](../deploy.md#postgres), and [moving there from SQLite](../deploy.md#from-sqlite-to-postgres) |
| Run several webhook collectors | [Webhook HA](../deploy.md#webhook-ha) |
| Show every cluster on one page | [Central page](../deploy.md#central-page) |
| Put sign-in in front of the web UI | [Web UI](../deploy.md#web-ui) |
| Monitor the collector | [Metrics](../deploy.md#metrics) |
| Check the signature and provenance of an image or a binary | [Verify a release](../deploy.md#verify-a-release) |
