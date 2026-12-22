"""MkDocs hooks: the pages in docs/ are written for GitHub, and these make them work on the site as they are."""

import logging
import posixpath
import re
from pathlib import Path

from mkdocs.structure.files import File

ROOT = Path(__file__).parents[2]
LINK_UP = re.compile(r"\]\(((?:\.\./)+[^)#\s]+)")
log = logging.getLogger("mkdocs.hooks.docs")


def on_files(files, config):
    files.append(File.generated(config, "assets/icon.svg", abs_src_path=str(ROOT / "assets/icon.svg")))
    return files


def on_page_markdown(markdown, page, config, files):
    if page.parent is None:  # a tab of one page has no sidebar to show
        page.meta["hide"] = ["navigation"]
    if page.file.src_uri == "plan.md":  # its working notes would crowd out the pages that explain
        page.meta["search"] = {"exclude": True}
    return links_to_github(indent_list_content(markdown), page.file.src_uri, config.repo_url)


def indent_list_content(markdown):
    """Under a numbered item GitHub takes content indented by 3 spaces, Python-Markdown only by 4."""
    lines, fenced = markdown.split("\n"), False
    for i, line in enumerate(lines):
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and line.startswith("   "):
            lines[i] = " " + line
    return "\n".join(lines)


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
