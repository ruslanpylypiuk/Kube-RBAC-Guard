# Ask an AI assistant about your RBAC

`kuberbacguard mcp` lets an AI assistant answer questions about your findings: "what can `demo/app` do that it never does?", "why is this permission Unobservable?", "write the role it needs". It is a [Model Context Protocol](https://modelcontextprotocol.io) server for local clients such as Claude Desktop, Claude Code, and Cursor. The client starts the command and talks to it over stdin and stdout.

It is optional. Nothing changes if you never run it, and it opens no port.

## What leaves your machine

The assistant sees what the tools answer, and most assistants send that to a model provider. That includes the names of your clusters, namespaces, users, groups, ServiceAccounts, roles, and bindings, what each may do, what each did and when, and the exceptions with their authors and reasons.

> [!WARNING]
> Together these tell a reader whom to attack. Connect it only to an assistant you would give an RBAC export to.

These never reach the assistant:

- The database's password. It is read from `--db-password-file` or `PGPASSWORD`, and a `--db` URL that holds one is refused.
- The database's URL, the API server's address, and your kubeconfig's credentials. An error that names an address goes to the command's log on stderr, and the assistant is told only that the connection failed. A login that Postgres refuses is named, without its password.
- The audit events themselves. The database does not hold them.

## Set it up

> [!NOTE]
> `mcp` came after release 0.2.0. Until the next release, install `@main` ([Install](getting-started.md#install)).

The command takes the flags of `report`. Try the same flags with `report` first: if that works, so will this.

Pass an absolute path to `--db`, since a desktop client starts the command in a directory of its own.

<!-- tabs -->

#### Claude Code

```bash
claude mcp add kuberbacguard -- /usr/local/bin/kuberbacguard mcp --db /var/lib/kuberbacguard/kuberbacguard.db
```

#### Claude Desktop

Add the server to `claude_desktop_config.json` (Settings, Developer, Edit Config), then restart Claude Desktop.

```json
{
  "mcpServers": {
    "kuberbacguard": {
      "command": "/usr/local/bin/kuberbacguard",
      "args": ["mcp", "--db", "/var/lib/kuberbacguard/kuberbacguard.db"]
    }
  }
}
```

#### Cursor

Put the same `mcpServers` object in `~/.cursor/mcp.json`, or in `.cursor/mcp.json` of one project.

<!-- /tabs -->

### Every cluster of a shared database

With Postgres and `collect --publish-snapshot`, one server answers for every cluster and needs no kubeconfig.

```bash
claude mcp add kuberbacguard -- /usr/local/bin/kuberbacguard mcp --all-clusters \
  --db 'postgres://kbg_reader@db.example.com/kuberbacguard' --db-password-file /etc/kuberbacguard/password
```

Give it a login that can only `SELECT` ([A login for each component](deploy.md#a-login-for-each-component)).

## Ask

- "Which clusters do you see, and is any of them held?"
- "Summarize cluster `prod`. What would you look at first?"
- "Which ServiceAccounts can read Secrets and never did?"
- "Explain every permission of `ServiceAccount:demo/app`. Why are some Unobservable?"
- "Write the least-privilege role for `ServiceAccount:demo/app`, and tell me what it drops."
- "Which exceptions lapse this month?"

## Tools

| Tool | Answers | Same as |
|---|---|---|
| `list_clusters` | The clusters served, with their window, the age of their RBAC, and why one is held | |
| `summary` | Per cluster: grants per verdict, removal candidates, dangerous permissions by level, warnings, and how far to trust them. Without a cluster, all of them | `report` |
| `find_subject` | Subjects whose name matches, with grants and permissions per verdict | `report` |
| `explain_subject` | Every permission of one subject, with its verdict, the reason, and what was used and when | `report` |
| `dangerous` | Grants that reach a dangerous permission, most dangerous first: the lists of `report`, and those in use | `report` |
| `suggest_role` | The roles, bindings, and steps for one identity, as YAML | `generate --subject` |
| `list_exceptions` | The exceptions in force | |
| `add_exception`, `remove_exception` | Only with `--allow-writes`, see [Let it write exceptions](#let-it-write-exceptions) | |

Every tool answers with JSON and a short text summary of it.

`suggest_role` only writes text. No tool changes the cluster.

### How it stays honest

The tools run the code of `report` and `generate` and hand on the result. They have no verdict logic of their own, so they cannot disagree with the report.

- Every permission carries its own verdict and reason. `Unobservable` is never folded into "unused".
- A [held](internals/verdicts.md#hold-the-inputs-are-too-old-to-act-on) cluster says so first, in every answer, and its summary has no removal candidates at all, not even a zero.
- A cluster with no report, such as one whose stored RBAC is too old, says why instead of answering.
- A subject that is not in the report is not called harmless. The answer says how many control-plane identities are hidden, and that a group may still grant it something.
- The instructions the server gives the assistant state the rule for each verdict.

The cards of the web UI's [overview](internals/report-generate-ui.md#the-overview) count the same findings in another way, so their numbers can differ from `summary`:

- A card opens at a threshold of 7 days once the log covers a week. `mcp` and `report` read the whole window. Pass `--idle 168h` to read as the card does.
- A card counts unused permissions. `removalCandidates` counts whole grants. `find_subject` has both.
- A card leaves out every user and group whose name begins with `system:`, except for the dangerous grants that everyone holds. `mcp` hides the control-plane identities that `report` hides.

An assistant can still misread a correct answer. Before you remove a permission, check it in `report` or the web UI.

### How fresh an answer is

A tool reads the database and RBAC when it is called, with the limits of `report`: `--max-audit-lag` and `--max-rbac-age`. Calls within a minute share one read, so that the pages of one answer agree and an assistant that asks ten questions does not list your RBAC ten times. `readAt` in each answer is when that was.

### How much comes back

A list answers with a page. `limit` is 50 items unless the assistant asks for up to 200, and a page also ends at 64 KiB. `summary` reads whole clusters, so it answers for 10 at once and at most 50. `total` counts everything, and `nextOffset` is where the next page starts. `explain_subject` counts permissions, so a role with a thousand of them comes in pages too. An answer over 256 KiB, such as an enormous plan, is refused with the command that writes it to a file. It is never cut short, because half a role applied is an outage.

## Flags

`mcp` takes every input flag of `report`, checked by the same code, and these.

| Flag | Default | Does |
|---|---|---|
| `--all-clusters` | off | Serves every cluster in the database by the RBAC its collector stored. Not with `--cluster`, `--kubeconfig`, `--context`, or `--snapshot-file` |
| `--idle` | the whole window | Counts a permission as used only if it was used within this much covered time before the window's end, such as `168h`. The web UI's presets work the same way |
| `--include-system` | off | Shows the control-plane identities that `report` hides |
| `--allow-writes` | off | Adds `add_exception` and `remove_exception` |

## Let it write exceptions

An exception keeps an unused permission from being proposed for removal. With `--allow-writes` the assistant can add and remove them.

- Without the flag the two tools do not exist. The client cannot call what it is not offered.
- An exception must match a permission the report shows, so that a misspelled one cannot pass for protection.
- The rules are those of the web UI: 7 days, 30 days, or never, a reason of one line, and never "never" for everything a subject holds.
- `requestedBy` is required and stored as the author, marked `(via MCP)`. It is what the assistant says. Nothing verifies it.
- Every write is logged to stderr with the ID, the author, the target, and the end.

Removing an exception makes its permissions candidates for removal again. Keep your client's confirmation prompt on for that tool.

## Untrusted names

Names in RBAC objects, user names in the audit log, and the reasons of exceptions are text that other people chose. A name can hold a sentence meant for your assistant. The server tells the assistant to treat them as data, and without `--allow-writes` there is nothing here such a sentence could make it change. Mind what other tools the same assistant holds.
