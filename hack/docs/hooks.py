"""MkDocs hooks: the pages in docs/ are written for GitHub, and these make them work on the site as they are."""

import logging
import posixpath
import re
from pathlib import Path

from mkdocs.structure.files import File

ROOT = Path(__file__).parents[2]
LINK_UP = re.compile(r"\]\(((?:\.\./)+[^)#\s]+)")
ALERT = re.compile(r"> \[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$")
ADMONITION = {"IMPORTANT": "info", "CAUTION": "danger"}  # the others have the name Material gives them
log = logging.getLogger("mkdocs.hooks.docs")


def on_files(files, config):
    for asset in ("assets/icon.svg", "assets/social-preview.png"):
        files.append(File.generated(config, asset, abs_src_path=str(ROOT / asset)))
    return files


def on_page_markdown(markdown, page, config, files):
    if page.file.src_uri == "index.md":  # the site's own page, in Material's Markdown
        return markdown
    if page.file.src_uri == "plan.md":  # its working notes would crowd out the pages that explain
        page.meta["search"] = {"exclude": True}
    markdown = tabs(alerts(indent_list_content(markdown)))
    return links_to_github(markdown, page.file.src_uri, config.repo_url)


def indent_list_content(markdown):
    """Under a numbered item GitHub takes content indented by 3 spaces, Python-Markdown only by 4."""
    return "\n".join(
        " " + line if not fenced and line.startswith("   ") else line for line, fenced in with_fences(markdown)
    )


def alerts(markdown):
    """Turns a GitHub alert (> [!NOTE]) into the admonition of the same kind."""
    out, inside = [], False
    for line, fenced in with_fences(markdown):
        if not fenced and (m := ALERT.match(line)):
            inside = True
            out.append(f'!!! {ADMONITION.get(m[1], m[1].lower())} "{m[1].capitalize()}"')
        elif inside and line.startswith(">"):
            out.append("    " + line[1:].removeprefix(" "))
        else:
            inside = False
            out.append(line)
    return "\n".join(out)


def tabs(markdown):
    """Turns the #### sections between <!-- tabs --> and <!-- /tabs --> into tabs. GitHub shows them as sections."""
    out, inside = [], False
    for line, fenced in with_fences(markdown):
        if line in ("<!-- tabs -->", "<!-- /tabs -->"):
            inside = line == "<!-- tabs -->"
        elif inside and not fenced and line.startswith("#### "):
            out.append(f'=== "{line[5:]}"')
        else:
            out.append("    " + line if inside and line else line)
    return "\n".join(out)


def with_fences(markdown):
    """Yields each line, and whether it belongs to a fenced code block."""
    fenced = False
    for line in markdown.split("\n"):
        fence = line.startswith("```")
        yield line, fenced or fence
        fenced ^= fence


def links_to_github(markdown, src, repo_url):
    """Points a relative link that leaves docs/ at the file on GitHub's main branch."""

    def to_github(m):
        path = posixpath.normpath(posixpath.join("docs", posixpath.dirname(src), m[1]))
        if path.startswith("docs/"):
            return m[0]
        if not (ROOT / path).exists():
            log.warning("%s links to %s, which the repository does not hold", src, path)
        kind = "tree" if (ROOT / path).is_dir() else "blob"
        return f"]({repo_url}/{kind}/main/{path}"

    return LINK_UP.sub(to_github, markdown)
