# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The title and description of a documentation page, derived from its Markdown.

A page describes itself. Its description is, in order of precedence:

1. a ``description:`` key in YAML front matter at the top of the file, for a
   page whose opening prose does not summarise it; or
2. the first paragraph after the page's H1 and before its next heading,
   skipping block quotes, lists, tables, code blocks, HTML and directives,
   with inline Markdown reduced to its text and trimmed at a sentence
   boundary to at most :data:`MAX_LENGTH` characters. A closing sentence
   ending in a colon introduces what follows it and is dropped.

The documentation site uses this description for each page's
``<meta name="description">``, ``sitemap.xml`` and ``llms.txt``, and
``lint_public_page_descriptions.py`` holds every published page to the same
derivation, so a page that passes the lint has a usable description on the
site. A description is read out of context, in a search result or an agent's
prompt, so it must also stand alone: :mod:`_public_refs` lists what it may not
carry.

The module depends only on the standard library and :mod:`_public_refs`, so the
documentation build can import it from ``tools/ovtasks`` directly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from _public_refs import unresolvable_refs

# Search engines show about 155 characters of a meta description; agents read
# more. A description longer than this is trimmed at a sentence boundary.
MAX_LENGTH = 300
# Shorter than this, a description cannot say what the page lets a reader do.
MIN_LENGTH = 50

_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
# Code fences, and MyST colon fences (``:::{note}`` ... ``:::``) for directives.
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,}|:{3,})")
_HEADING = re.compile(r"^ {0,3}(#{1,6})(?:\s+|$)(.*?)(?:\s+#+\s*)?$")
# Blocks that are not a paragraph: quotes, lists, tables, images, link
# reference definitions and thematic breaks. HTML blocks are matched by the
# patterns below.
_NON_PARAGRAPH = re.compile(
    r"^ {0,3}(?:>|[-*+]\s|\d+[.)]\s|\||!\[|\[[^\]]+\]:\s|(?:[-*_]\s*){3,}$)"
)
# Blocks that end a paragraph without a blank line before them, as CommonMark
# renders it: a block quote, a bullet list, an ordered list starting at 1 and a
# thematic break. HTML blocks of types 1-6 end it too (_HTML_INTERRUPTS), and
# headings and fences are matched before either.
_INTERRUPTS_PARAGRAPH = re.compile(r"^ {0,3}(?:>|[-*+]\s|1[.)]\s|(?:[-*_]\s*){3,}$)")

# HTML block start conditions, from the CommonMark specification 0.31.2,
# section 4.6 "HTML blocks". Type 1 runs to its closing tag, blank lines
# included; types 2-5 are comments, processing instructions, declarations and
# CDATA; types 6 and 7 run to the next blank line.
_HTML_RAW_TAGS = ("pre", "script", "style", "textarea")
_HTML_BLOCK_TAGS = (
    "address", "article", "aside", "base", "basefont", "blockquote", "body",
    "caption", "center", "col", "colgroup", "dd", "details", "dialog", "dir",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "frame", "frameset", "h1", "h2", "h3", "h4", "h5", "h6", "head", "header",
    "hr", "html", "iframe", "legend", "li", "link", "main", "menu", "menuitem",
    "nav", "noframes", "ol", "optgroup", "option", "p", "param", "search",
    "section", "summary", "table", "tbody", "td", "tfoot", "th", "thead",
    "title", "tr", "track", "ul",
)
_HTML_RAW_START = re.compile(
    rf"^ {{0,3}}<(?:{'|'.join(_HTML_RAW_TAGS)})(?=[\s>]|$)", re.IGNORECASE
)
_HTML_RAW_END = re.compile(rf"</(?:{'|'.join(_HTML_RAW_TAGS)})>", re.IGNORECASE)
# Types 2-6: a block that may interrupt a paragraph.
_HTML_INTERRUPTS = re.compile(
    rf"^ {{0,3}}(?:<!--|<\?|<![A-Za-z]|<!\[CDATA\[|</?(?:{'|'.join(_HTML_BLOCK_TAGS)})(?=[\s>]|/>|$))",
    re.IGNORECASE,
)
# Type 7: a complete open or closing tag alone on its line. It starts an HTML
# block only after a blank line; an inline tag or an autolink followed by text
# starts a paragraph, and a wrapped line starting with one continues it.
_HTML_TYPE7 = re.compile(
    r"^ {0,3}(?:<[A-Za-z][A-Za-z0-9-]*"
    r"(?:\s+[A-Za-z_:][\w.:-]*(?:\s*=\s*(?:[^\s\"'=<>`]+|'[^']*'|\"[^\"]*\"))?)*"
    r"\s*/?>|</[A-Za-z][A-Za-z0-9-]*\s*>)\s*$"
)
# An indented code block starts with four spaces after a blank line.
_INDENTED_CODE = re.compile(r"^(?: {4}|\t)")

_IMAGE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_REF_LINK = re.compile(r"\[([^\]]+)\]\[[^\]]*\]")
_AUTOLINK = re.compile(r"<(https?://[^>]+)>")
_TAG = re.compile(r"</?[A-Za-z][^>]*>")
_CODE = re.compile(r"(`+)(.+?)\1")
_EMPHASIS = re.compile(r"(\*{1,3})(?=\S)(.+?)(?<=\S)\1")
# CommonMark does not open or close ``_`` emphasis inside a word, so
# ``OVSTORAGE_LOG`` and ``snake_case_name`` in prose keep their underscores.
_UNDERSCORE_EMPHASIS = re.compile(r"(?<![^\W_])(_{1,3})(?=\S)(.+?)(?<=\S)\1(?![^\W_])")
_ESCAPE = re.compile(r"\\([\\`*_{}\[\]()#+\-.!|>~])")

# Words ending in a full stop that do not end a sentence.
_ABBREVIATIONS = frozenset({"e.g.", "i.e.", "etc.", "vs.", "cf.", "approx.", "no."})


@dataclass(frozen=True)
class PageDescription:
    title: str | None
    description: str | None
    # "front matter" or "first paragraph"; None when there is no description.
    source: str | None
    problems: tuple[str, ...] = field(default=())

    @property
    def usable(self) -> bool:
        return not self.problems


def describe(text: str) -> PageDescription:
    """Derive the title and description of the Markdown page ``text``."""
    front, body = _split_front_matter(text)
    title, paragraph = _title_and_first_paragraph(_HTML_COMMENT.sub(_blank_comment, body))
    problems: list[str] = []
    if title is None:
        problems.append("the page has no H1 title")

    explicit = front.get("description")
    if explicit is not None:
        description, source = _collapse(explicit), "front matter"
        if len(description) > MAX_LENGTH:
            problems.append(
                f"the front-matter description is {len(description)} characters; "
                f"keep it to {MAX_LENGTH}"
            )
    elif paragraph is not None:
        description, source = _trim(_plain(paragraph)), "first paragraph"
        if description is None:
            problems.append(
                f"the first paragraph opens with a sentence longer than "
                f"{MAX_LENGTH} characters or one that introduces a list; add a "
                f"front-matter `description:`"
            )
    else:
        description, source = None, None
        problems.append(
            "no paragraph between the H1 and the next heading; add one, or a "
            "front-matter `description:`"
        )

    if description is not None:
        if len(description) < MIN_LENGTH:
            problems.append(
                f"the description {description!r} is {len(description)} characters; "
                f"say what the page lets a reader do in at least {MIN_LENGTH}"
            )
        for label, value, remedy in unresolvable_refs(description):
            problems.append(f"the description carries a {label} {value!r}: {remedy}")

    return PageDescription(title, description, source, tuple(problems))


def _blank_comment(match: re.Match[str]) -> str:
    return "\n" * match.group(0).count("\n")


def _split_front_matter(text: str) -> tuple[dict[str, str], str]:
    """Top-level scalar keys of a leading YAML front-matter block, and the rest.

    Only the subset a page needs is read: a plain or quoted scalar, which may
    continue on indented lines, and a folded or literal block (``key: >`` /
    ``key: |``). Either form is joined into one line.
    """
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return {}, text
    for end in range(1, len(lines)):
        if lines[end].strip() in ("---", "..."):
            break
    else:
        return {}, text

    keys: dict[str, str] = {}
    block = lines[1:end]
    index = 0
    while index < len(block):
        match = re.match(r"^([A-Za-z_][\w-]*):\s*(.*?)\s*$", block[index])
        index += 1
        if not match:
            continue
        key, value = match.groups()
        block_scalar = value in (">", ">-", "|", "|-")
        folded = [] if block_scalar else [value]
        while index < len(block) and (block[index].startswith((" ", "\t")) or not block[index].strip()):
            folded.append(block[index].strip())
            index += 1
        value = " ".join(part for part in folded if part)
        if not block_scalar and len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        keys[key] = value
    return keys, "".join(lines[end + 1 :])


def _title_and_first_paragraph(text: str) -> tuple[str | None, str | None]:
    title: str | None = None
    fence: str | None = None
    raw_html = False
    paragraph: list[str] = []
    previous_blank = True
    in_other_block = False

    for raw in text.splitlines():
        if raw_html:
            if _HTML_RAW_END.search(raw):
                raw_html, previous_blank, in_other_block = False, True, False
            continue
        opened = _FENCE.match(raw)
        if fence is not None:
            # A closing fence repeats the opening character at least as many
            # times and carries nothing after it.
            if (
                opened
                and opened.group(1)[0] == fence[0]
                and len(opened.group(1)) >= len(fence)
                and not raw.strip()[len(opened.group(1)) :]
            ):
                fence = None
            continue
        if opened:
            if paragraph:
                break
            fence = opened.group(1)
            continue

        heading = _HEADING.match(raw)
        if heading:
            if title is None and len(heading.group(1)) == 1:
                title = _plain(heading.group(2))
                previous_blank, in_other_block = True, False
                continue
            if title is not None:
                break
            continue
        if title is None:
            continue

        if _HTML_RAW_START.match(raw) and (paragraph or previous_blank):
            if paragraph:
                break
            if not _HTML_RAW_END.search(raw):
                raw_html = True
            previous_blank, in_other_block = not raw_html, False
            continue

        if not raw.strip():
            if paragraph:
                break
            previous_blank, in_other_block = True, False
            continue
        if paragraph:
            if _INTERRUPTS_PARAGRAPH.match(raw) or _HTML_INTERRUPTS.match(raw):
                break
            paragraph.append(raw)
            continue
        if previous_blank:
            in_other_block = bool(
                _NON_PARAGRAPH.match(raw)
                or _HTML_INTERRUPTS.match(raw)
                or _HTML_TYPE7.match(raw)
                or _INDENTED_CODE.match(raw)
            )
        previous_blank = False
        if not in_other_block:
            paragraph.append(raw)

    return title, (" ".join(paragraph) if paragraph else None)


def _plain(markdown: str) -> str:
    # A code span is literal: its text is set aside before the emphasis and
    # escape rules run, and put back unchanged afterwards.
    spans: list[str] = []

    def hold(match: re.Match[str]) -> str:
        spans.append(match.group(2).strip())
        return f"\0{len(spans) - 1}\0"

    text = _CODE.sub(hold, markdown)
    text = _IMAGE.sub(r"\1", text)
    text = _LINK.sub(r"\1", text)
    text = _REF_LINK.sub(r"\1", text)
    text = _AUTOLINK.sub(r"\1", text)
    text = _TAG.sub("", text)
    text = _EMPHASIS.sub(r"\2", text)
    text = _UNDERSCORE_EMPHASIS.sub(r"\2", text)
    text = _ESCAPE.sub(r"\1", text)
    text = re.sub(r"\0(\d+)\0", lambda m: spans[int(m.group(1))], text)
    return _collapse(text)


def _collapse(text: str) -> str:
    return " ".join(text.split())


def _trim(text: str) -> str | None:
    """The leading whole sentences of ``text`` that fit in :data:`MAX_LENGTH`.

    A paragraph whose last sentence ends in a colon introduces the list or code
    block after it; that sentence says nothing on its own and is dropped.
    ``None`` when no leading sentence qualifies.
    """
    sentences = list(_sentences(text))
    if sentences and sentences[-1].endswith(":"):
        sentences.pop()
    kept = ""
    for sentence in sentences:
        candidate = f"{kept} {sentence}".strip()
        if len(candidate) > MAX_LENGTH:
            break
        kept = candidate
    return kept or None


def _sentences(text: str):
    start = 0
    words = list(re.finditer(r"\S+", text))
    for index, word in enumerate(words):
        token = word.group(0)
        ends = token.endswith((".", "!", "?", ".)", ".\"")) and token.lower() not in _ABBREVIATIONS
        last = index == len(words) - 1
        if ends or last:
            yield text[start : word.end()]
            if not last:
                start = words[index + 1].start()
