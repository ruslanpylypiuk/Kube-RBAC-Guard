"""Prints docs/reference/cli.md from the tool's own help. Run it with `make docs-cli` after a change to a flag."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).parents[2]
HEAD = """\
<!-- Written by `make docs-cli` from the tool's -h output. Do not edit. -->

# Command line

`kuberbacguard` is one binary with a command for each job. This page lists every flag on the `main` branch. `kuberbacguard <command> -h` prints the flags of the version you run.

```
kuberbacguard <command> [flags]
```
"""
SEE = {
    "demo": "[See a sample report](../getting-started.md#see-a-sample-report) says what to look for.",
    "doctor": "[Check a setup](../guides/doctor.md) explains each check and lists the exit codes.",
    "collect": "[Turn on the audit log](../getting-started.md#turn-on-the-audit-log) and the [deployment guide](../deploy.md) show it in use.",
    "report": "[Review a report](../guides/review-a-report.md) shows it in use.",
    "check": "[Check a pull request](../guides/ci-gate.md) shows it in use and lists the exit codes.",
    "generate": "[Generate least-privilege roles](../guides/generate-roles.md) shows it in use.",
    "serve": "[Web UI](../deploy.md#web-ui) covers sign-in, exceptions, and the [central page](../deploy.md#central-page).",
    "mcp": "[Ask an AI assistant](../mcp.md) covers the setup and what the assistant sees.",
    "copy": "[From SQLite to Postgres](../deploy.md#from-sqlite-to-postgres) shows it in use.",
}

ONLY_WITH = re.compile(r"((?:file and )?(?:file|webhook|eks) mode|oidc|proxy|basic|all-clusters): ")
DURATION_ZEROS = re.compile(r"(?<=h)0m0s$|(?<=m)0s$")
CODE = re.compile(
    r"--rbac stored|(?<![\w-])--[a-z][a-z-]*"  # flags
    r"|\w+://[^\s,)]*|/[a-z]\S*[^\s,.;:)]|\w+:<[^ ]+>"  # URLs, paths, and identities
    r"|kubectl get [^)]+|openssl [^)]+|htpasswd -B|PGPASSWORD|AWS_REGION"
)


def show_help(*args):
    # flag prints help to stderr, and exits with 0 or 2
    done = subprocess.run(["go", "run", "./cmd/kuberbacguard", *args, "-h"], cwd=ROOT, capture_output=True, text=True)
    text = done.stdout + done.stderr
    if "usage:" not in text:
        raise SystemExit(text)
    return text


def row(flag, kind, text):
    default = ""
    m = re.search(r' \(default ("[^"]*"|[\w.]+)\)$', text)
    if m and text.count("(default ") == 1:  # two defaults in one text belong to two modes
        default, text = f"`{DURATION_ZEROS.sub('', m[1].strip(chr(34)))}`", text[: m.start()]
    text = CODE.sub(r"`\g<0>`", text)
    if m := ONLY_WITH.match(text):
        text = f"**{m[1]}.** {upper(text[m.end():])}"
    return f"| `--{flag}{' ' + kind if kind else ''}` | {default} | {upper(text)} |".replace("|  |", "| |")


def upper(text):
    return text[0].upper() + text[1:]


print(HEAD, end="")
for name, summary in re.findall(r"^  (\w+) +(.+)$", show_help(), re.M):
    print(f"\n## {name}\n\n{upper(summary)}. {SEE.get(name, '')}".rstrip())
    flags = re.findall(r"^  -(\S+)(?: (.+))?\n    \t(.+)$", show_help(name), re.M) if name != "version" else []
    if flags:
        print('\n<div class="kbg-flags" markdown>\n\n| Flag | Default | Description |\n|---|---|---|')
        print("\n".join(row(*f) for f in flags), "\n\n</div>", sep="")
