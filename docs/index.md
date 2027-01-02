---
# The site's home page, in Material for MkDocs' own Markdown. On GitHub, start at README.md.
description: Find the Kubernetes RBAC permissions nobody uses, from what your cluster actually did.
hide:
  - navigation
  - toc
---

<div class="kbg-hero" markdown>
<div class="kbg-hero__text" markdown>

![](assets/icon.svg){ .kbg-hero__logo width="96" height="89" }

# Find the Kubernetes RBAC permissions nobody uses

KubeRBACGuard reads the API server's audit log, compares what each subject did with what it may do, and says rule by rule what can go. It never writes to your cluster.

[Get started](getting-started.md){ .md-button .md-button--primary }
[:fontawesome-brands-github: GitHub](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard){ .md-button }

</div>

[![The web UI: a map of one cluster's workloads by namespace. Each has a ring that shows its share of unused permissions, and a triangle marks dangerous access.](images/ui-map.png){ width="1440" height="900" }](images/ui-map.png){ .kbg-hero__shot title="Open the full-size screenshot" }

</div>

## Install

=== "Release binary"

    ```bash
    VERSION=0.6.0
    OS=$(uname -s | tr '[:upper:]' '[:lower:]')
    ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
    FILE=kuberbacguard_${VERSION}_${OS}_${ARCH}.tar.gz
    URL=https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/releases/download/v$VERSION
    curl -fsSLO "$URL/$FILE" -O "$URL/checksums.txt"
    grep " $FILE\$" checksums.txt | sha256sum -c # on macOS: shasum -a 256 -c
    tar -xzf "$FILE" kuberbacguard && sudo install kuberbacguard /usr/local/bin/
    ```

    [Check the signature, or install on Windows](getting-started.md#install)

=== "Go"

    ```bash
    go install github.com/ruslanpylypiuk/Kube-RBAC-Guard/cmd/kuberbacguard@latest
    ```

    You need Go 1.27.

=== "Helm"

    ```bash
    helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard \
      -n kuberbacguard --create-namespace \
      --set mode=file --set cluster=prod --set ui.enabled=true
    ```

    File mode reads `/var/log/kubernetes/audit.log` on the control-plane node. For the audit webhook, EKS, and Postgres, follow the [deployment guide](deploy.md).

=== "Local cluster"

    ```bash
    git clone https://github.com/ruslanpylypiuk/Kube-RBAC-Guard
    cd Kube-RBAC-Guard
    make kind-up    # a kind cluster with audit logging on
    make e2e        # builds the tool, grants permissions, uses some, and checks the report
    ```

    You need Go 1.27, Docker, and [kind](https://kind.sigs.k8s.io/).

See what it finds on a built-in sample cluster. This needs no cluster of your own:

```bash
kuberbacguard demo # or kuberbacguard demo --serve, for the web UI
```

Then record what your cluster does, and ask what went unused:

```bash
kuberbacguard collect --audit-log /var/log/kubernetes/audit.log --cluster prod --db rbac.db # (1)!
kuberbacguard report --cluster prod --db rbac.db # (2)!
kuberbacguard generate --cluster prod --db rbac.db \
  --subject ServiceAccount:demo/excess --out plan.yaml # (3)!
```

1.  Reads the audit log and counts what each subject did. Leave it running. If you stop it, the next run resumes where it left off.
2.  Reads the cluster's RBAC and gives every rule a verdict. For a partly used rule it suggests a narrower one that still allows everything observed.
3.  Writes the roles this ServiceAccount needs and the steps to switch to them. It applies nothing.

!!! warning "`Unused` covers only the time you recorded"

    After one week a permission that someone needs once a month reads `Unused`. Record for as long as your slowest cycle, and [read the report's confidence lines](guides/review-a-report.md#read-the-warnings-and-the-confidence-lines) before you remove anything.

## What you get

<div class="grid cards" markdown>

-   :material-text-box-search-outline:{ .lg } **Evidence from the audit log**

    ---

    Verdicts come from the requests the API server recorded, matched to your rules with the same code the API server uses.

    [How it works](how-it-works.md)

-   :material-eye-off-outline:{ .lg } **`Unobservable` is not `Unused`**

    ---

    Verbs such as `bind` and `escalate` leave no trace in the audit log. Permissions like these read `Unobservable`, with the reason, and are never proposed for removal.

    [How each verdict is decided](internals/verdicts.md)

-   :material-alert-outline:{ .lg } **Dangerous permissions first**

    ---

    Unused access that can read Secrets, run code, or become another identity leads the report, with the action for each.

    [Review a report](guides/review-a-report.md)

-   :material-content-cut:{ .lg } **Least-privilege roles**

    ---

    `generate` writes roles for one identity: what it used, plus what the log cannot rule out. The steps to switch come with them.

    [Generate roles](guides/generate-roles.md)

-   :material-lock-outline:{ .lg } **Read-only in your cluster**

    ---

    Every Kubernetes call is a `list`. The tool reads no Secrets, and it writes plans for you to apply yourself.

    [Security model](internals/security.md)

-   :material-kubernetes:{ .lg } **Runs where your audit log is**

    ---

    Tail the log file, receive the audit webhook, or read an EKS cluster's log from CloudWatch Logs. Store in SQLite or Postgres.

    [Run it in a cluster](deploy.md)

</div>

## See what one identity used

The web UI shows how a ServiceAccount gets each permission, which verbs it used and how often, and what to do about the dangerous ones.

[![A StatefulSet is selected. The map shows its ServiceAccount, the ClusterRole it is bound to, and the verbs on each resource, with unused ones in amber and excepted ones in grey. The panel lists its dangerous permissions with the action for each.](images/ui-finding.png){ width="1440" height="900" loading=lazy }](images/ui-finding.png){ title="Open the full-size screenshot" }

## Find your way

<div class="grid cards" markdown>

-   **[Getting started](getting-started.md)**

    Turn on the audit log, record usage, and read your first report.

-   **[Guides](guides/README.md)**

    Review a report, generate roles, run the collector in a cluster, or connect an AI assistant.

-   **[Concepts](architecture.md)**

    The parts, the verdicts, the observation window, and the security model.

-   **[Internals](internals/README.md)**

    How each part works, with the files and functions behind it.

-   **[Reference](reference/README.md)**

    Every command-line flag and Helm value, metrics, the HTTP API, and the glossary.

-   **[Contributing](contributing.md)**

    Build the tool, run its tests, and open a pull request.

</div>
