# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Page descriptions, and the files at the site root that crawlers and agents read.

A page states its own description in YAML front matter at the top of its
Markdown file::

    ---
    description: >-
      What the page lets a reader do, in a sentence or two.
    ---

MyST keeps that top-level key in the page's metadata, and this extension writes
it into the page head as ``<meta name="description">``. A page may instead use
MyST's own ``myst: html_meta: description:`` front matter, which MyST renders
itself; the page then still gets one description tag, not two. A page with
neither has no description tag.

After an ``html`` or ``dirhtml`` build the extension also writes, at the site
root:

- ``sitemap.xml``, which lists the URL of every page under ``html_baseurl``;
- ``robots.txt``, which allows every crawler and names the sitemap. Crawlers
  read it only at a host's root, so under a project-site path such as
  ``https://nvidia-omniverse.github.io/ovstorage/`` it is not read;
- ``llms.txt`` (https://llmstxt.org), rendered from ``llms.txt`` beside
  ``conf.py``. Its links are written like links in the Markdown pages beside
  it, relative to its own directory, such as ``getting-started.md`` or
  ``../ovstorage/docs/public/configuration.md``, and each link to a page
  becomes that page's URL. A link to a path that is no page is an error: it is
  left as written and the build exits non-zero.

The module imports Sphinx only inside the build callbacks, so its helpers can
be tested without Sphinx installed.
"""

from __future__ import annotations

import html
import posixpath
import re
from pathlib import Path
from typing import Callable, Iterable, Mapping
from urllib.parse import quote, unquote
from xml.sax.saxutils import escape

LLMS_TEMPLATE = "llms.txt"
SITEMAP = "sitemap.xml"

# A description tag already in the head, such as one MyST wrote from html_meta.
# Docutils writes attributes in sorted order, so `content` can precede `name`.
_DESCRIPTION_TAG = re.compile(r"""<meta\b[^>]*\bname\s*=\s*["']description["']""", re.IGNORECASE)
_LINK = re.compile(r"(\]\()([^)\s]+)(\))")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def description_tag(metadata: Mapping[str, object], metatags: str) -> str:
    """The ``<meta name="description">`` tag for a page's front-matter
    description, or "" when the page has none or its head already has one."""
    value = " ".join(str(metadata.get("description") or "").split())
    if not value or _DESCRIPTION_TAG.search(metatags):
        return ""
    return f'<meta name="description" content="{html.escape(value)}" />\n'


def page_url(base: str, target_uri: str, *, quoted: bool = True) -> str:
    """Preserve a builder's URI escapes, or quote a builder's raw target path.

    A raw path is a file path, so a ``#`` or ``%`` in it is part of the name
    and is quoted, not read as a fragment or an escape.
    """
    return base + quote(target_uri, safe="/#%" if quoted else "/")


def sitemap(urls: Iterable[str]) -> str:
    entries = "".join(f"  <url><loc>{escape(url)}</loc></url>\n" for url in urls)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"{entries}</urlset>\n")


def robots(base: str) -> str:
    return f"User-agent: *\nAllow: /\n\nSitemap: {base}{SITEMAP}\n"


def render_llms(template: str, directory: str, pages: Mapping[str, str],
                warn: Callable[[str], None]) -> str:
    """Replace each Markdown link to a page with the page's URL.

    ``pages`` maps a page's name (its source path from the source directory,
    without ``.md``) to its URL. Links are relative to ``directory``, the
    template's directory within the source directory, and percent-encoded as
    Markdown link destinations are: ``a%20b.md`` names ``a b.md``. Absolute
    URLs and fragment-only links stay as written.
    """
    def replace(match: re.Match) -> str:
        target = match[2]
        if target.startswith("#") or _SCHEME.match(target):
            return match[0]
        path, hash_sign, fragment = target.partition("#")
        path = posixpath.normpath(posixpath.join(directory, unquote(path)))
        url = pages.get(path[:-3] if path.endswith(".md") else path)
        if url is None:
            warn(target)
            return match[0]
        return f"{match[1]}{url}{hash_sign}{fragment}{match[3]}"

    return _LINK.sub(replace, template)


def _add_description(app, pagename, templatename, context, doctree) -> None:
    metatags = context.get("metatags") or ""
    tag = description_tag(app.env.metadata.get(pagename, {}), metatags)
    if tag:
        context["metatags"] = metatags + tag


def _write_site_files(app, exception) -> None:
    # Other HTML-format builders such as singlehtml and epub do not emit
    # per-page site URLs (singlehtml returns "#document-<docname>").
    if exception or app.builder.name not in ("html", "dirhtml"):
        return
    from sphinx.builders.dirhtml import DirectoryHTMLBuilder
    from sphinx.util import logging

    logger = logging.getLogger(__name__)
    if not app.config.html_baseurl:
        logger.warning("html_baseurl is not set; not writing sitemap.xml, robots.txt or llms.txt")
        return
    base = app.config.html_baseurl.rstrip("/") + "/"
    # StandaloneHTMLBuilder quotes docnames; DirectoryHTMLBuilder returns raw
    # paths, where "%" or "#" in a file name is literal and must be quoted.
    quoted = not isinstance(app.builder, DirectoryHTMLBuilder)
    pages = {name: page_url(base, app.builder.get_target_uri(name), quoted=quoted)
             for name in sorted(app.env.found_docs)}
    outdir = Path(app.outdir)
    (outdir / SITEMAP).write_text(sitemap(pages.values()), encoding="utf-8")
    (outdir / "robots.txt").write_text(robots(base), encoding="utf-8")
    template = Path(app.confdir) / LLMS_TEMPLATE
    if template.is_file():
        directory = template.parent.resolve().relative_to(Path(app.srcdir).resolve()).as_posix()
        missing: list[str] = []
        text = render_llms(template.read_text(encoding="utf-8"), directory, pages, missing.append)
        (outdir / LLMS_TEMPLATE).write_text(text, encoding="utf-8")
        for target in missing:
            logger.error(f"{LLMS_TEMPLATE} links to {target}, which is not a page")
        if missing:
            # As linkcheck does for broken links: keep the output but fail the
            # build, with or without -W, so a broken llms.txt link never ships.
            app.statuscode = 1


def setup(app):
    app.connect("html-page-context", _add_description)
    app.connect("build-finished", _write_site_files)
    return {"parallel_read_safe": True, "parallel_write_safe": True}
