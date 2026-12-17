# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the page-description derivation the docs site and its lint share."""

from pathlib import Path

import pytest

import _public_docs
from _page_description import MAX_LENGTH, describe
from _repo import TaskError

LONG_ENOUGH = "Read and write objects on S3, Azure Blob and local files through one API."


def test_first_paragraph_after_the_title():
    page = describe(f"# Title\n\n{LONG_ENOUGH}\n\n## Next\n\nLater text.\n")
    assert page.title == "Title"
    assert page.description == LONG_ENOUGH
    assert page.source == "first paragraph"
    assert page.usable


def test_front_matter_takes_precedence():
    text = (
        "---\ndescription: >-\n  Explicit summary of what this page lets a\n"
        "  reader do with the library.\n---\n\n# Title\n\n" + LONG_ENOUGH + "\n"
    )
    page = describe(text)
    assert page.source == "front matter"
    assert page.description == "Explicit summary of what this page lets a reader do with the library."


def test_quoted_single_line_front_matter():
    page = describe(f'---\ndescription: "{LONG_ENOUGH}"\n---\n# Title\n')
    assert page.description == LONG_ENOUGH


def test_skips_comments_quotes_lists_tables_and_code():
    text = (
        "<!--\nSPDX-License-Identifier: Apache-2.0\n-->\n\n# Title\n\n"
        "> A warning block quote.\n\n- a list item\n\n| a | b |\n|---|---|\n\n"
        "```sh\n# not a heading\n\nnot a paragraph\n```\n\n"
        f"{LONG_ENOUGH}\n"
    )
    assert describe(text).description == LONG_ENOUGH


def test_inline_markdown_is_reduced_to_text():
    text = "# `ovstorage` *docs*\n\nUse the [`ovstorage` wheel](x.md) to **read** objects on S3 and Azure Blob storage.\n"
    page = describe(text)
    assert page.title == "ovstorage docs"
    assert page.description == "Use the ovstorage wheel to read objects on S3 and Azure Blob storage."


def test_long_paragraph_is_trimmed_at_a_sentence_boundary():
    sentence = "This sentence describes the page in plain terms, e.g. its scope. "
    page = describe("# Title\n\n" + sentence * 10 + "\n")
    assert page.usable
    assert len(page.description) <= MAX_LENGTH
    assert page.description.endswith("its scope.")


def test_closing_lead_in_sentence_is_dropped():
    page = describe(f"# Title\n\n{LONG_ENOUGH} A Stack has three shapes:\n\n- one\n")
    assert page.description == LONG_ENOUGH


@pytest.mark.parametrize(
    "text, problem",
    [
        (f"{LONG_ENOUGH}\n", "no H1 title"),
        ("# Title\n\n## Section\n\n" + LONG_ENOUGH + "\n", "no paragraph"),
        ("# Title\n\nToo short.\n", "at least"),
        ("# Title\n\n" + "word " * 80 + "\n", "longer than"),
        (f"# Title\n\n{LONG_ENOUGH} Tracked in #844.\n", "bare issue reference"),
        (f"# Title\n\n{LONG_ENOUGH} See ABC-1234.\n", "Jira key"),
        (f"---\ndescription: {'x' * (MAX_LENGTH + 1)}\n---\n# Title\n", "front-matter description"),
    ],
)
def test_unusable_descriptions_are_reported(text, problem):
    page = describe(text)
    assert not page.usable
    assert any(problem in p for p in page.problems), page.problems


def test_lint_checks_published_pages_only(tmp_path: Path):
    (tmp_path / "persona").mkdir()
    (tmp_path / "persona" / "README.md").write_text(f"# Persona\n\n{LONG_ENOUGH}\n")
    (tmp_path / "persona" / "AGENTS.md").write_text("# Routing\n")
    (tmp_path / ".hidden").mkdir()
    (tmp_path / ".hidden" / "x.md").write_text("no title\n")
    _public_docs._validate_descriptions_at(tmp_path)

    (tmp_path / "bare.md").write_text("# Bare\n\n## Only a section\n")
    with pytest.raises(TaskError, match="bare.md"):
        _public_docs._validate_descriptions_at(tmp_path)


def test_every_shipped_public_page_has_a_usable_description():
    _public_docs.validate_descriptions()


def test_colon_fenced_directive_body_is_skipped_across_blank_lines():
    text = (
        "# Title\n\n:::{note}\n\nDirective body text that is not the summary of this page.\n\n:::\n\n"
        f"{LONG_ENOUGH}\n"
    )
    assert describe(text).description == LONG_ENOUGH


def test_fence_closes_only_on_a_bare_fence_line():
    text = f"# Title\n\n```sh\n```not-a-close\nsecret body\n```\n\n{LONG_ENOUGH}\n"
    assert describe(text).description == LONG_ENOUGH


@pytest.mark.parametrize(
    "interrupt",
    ["- a list item", "1. an ordered item", "> a quote", "<div>html</div>", "---", ":::{note}", "```sh", "## Heading"],
)
def test_a_new_block_ends_the_paragraph_without_a_blank_line(interrupt):
    page = describe(f"# Title\n\n{LONG_ENOUGH}\n{interrupt}\nmore text\n")
    assert page.description == LONG_ENOUGH


def test_a_wrapped_number_does_not_end_the_paragraph():
    page = describe("# Title\n\nRead and write objects on S3 and Azure Blob, in the\n2026 release and later.\n")
    assert page.description == "Read and write objects on S3 and Azure Blob, in the 2026 release and later."


@pytest.mark.parametrize("quote", ["", '"'])
def test_wrapped_front_matter_scalar_is_read_whole(quote):
    text = (
        f"---\ndescription: {quote}Read and write objects on S3, Azure Blob and\n"
        f"  local files through one API, from Rust or Python.{quote}\ntitle: x\n---\n# Title\n"
    )
    page = describe(text)
    assert page.description == (
        "Read and write objects on S3, Azure Blob and local files through one API, from Rust or Python."
    )
    assert page.usable


@pytest.mark.parametrize("start", ["<https://example.com>", "<code>stat</code>", "<a href='x'>link</a>"])
def test_an_inline_tag_or_autolink_continues_the_paragraph(start):
    page = describe(f"# Title\n\nRead objects from\n{start} through the same storage API used for local files.\n")
    assert page.description.startswith("Read objects from ")
    assert page.description.endswith("through the same storage API used for local files.")


@pytest.mark.parametrize("start", ["<div>block</div>", "<!-- note -->", "<TABLE>", "</p>"])
def test_a_block_level_html_line_ends_the_paragraph(start):
    page = describe(f"# Title\n\n{LONG_ENOUGH}\n{start}\nmore text\n")
    assert page.description == LONG_ENOUGH


def test_code_span_contents_are_literal():
    page = describe(
        "# Title\n\nSet `AWS_ACCESS_KEY_ID` and call `ovstorage_set_plugin_log_options` "
        "before the first read, and keep *emphasis* plain.\n"
    )
    assert page.description == (
        "Set AWS_ACCESS_KEY_ID and call ovstorage_set_plugin_log_options "
        "before the first read, and keep emphasis plain."
    )


@pytest.mark.parametrize(
    "tag",
    ["iframe", "form", "main", "center", "dd", "dt", "tr", "td", "th", "thead", "tbody", "fieldset", "dialog", "menu", "search"],
)
def test_every_commonmark_block_tag_ends_the_paragraph(tag):
    page = describe(f'# Title\n\n{LONG_ENOUGH}\n<{tag} class="x">Watch the demo.</{tag}>\nmore text\n')
    assert page.description == LONG_ENOUGH


@pytest.mark.parametrize("tag", ["pre", "script", "style", "textarea"])
def test_a_raw_html_block_is_skipped_to_its_closing_tag(tag):
    text = f"# Title\n\n<{tag}>\n\nraw text that is not the summary of the page\n\n</{tag}>\n\n{LONG_ENOUGH}\n"
    assert describe(text).description == LONG_ENOUGH
    text = f"# Title\n\n{LONG_ENOUGH}\n<{tag}>raw</{tag}>\nmore text\n"
    assert describe(text).description == LONG_ENOUGH


@pytest.mark.parametrize(
    "start, expected",
    [
        ("<https://example.com>", "https://example.com"),
        ("<code>stat</code>", "stat"),
        ("<a href='x'>The link</a>", "The link"),
    ],
)
def test_an_inline_tag_or_autolink_starts_a_paragraph(start, expected):
    page = describe(f"# Title\n\n{start} serves the same storage API used for local files.\n\nLater.\n")
    assert page.description == f"{expected} serves the same storage API used for local files."


@pytest.mark.parametrize("line", ['<span class="x">', "</span>", "<custom-element/>"])
def test_a_lone_tag_after_a_blank_line_starts_an_html_block(line):
    text = f"# Title\n\n{line}\nhtml block text\n\n{LONG_ENOUGH}\n"
    assert describe(text).description == LONG_ENOUGH


def test_intraword_underscores_are_not_emphasis():
    page = describe(
        "# Title\n\nSet OVSTORAGE_LOG or HF_TOKEN and call ovstorage_set_plugin_log_options "
        "before the first read; _this_ is emphasis.\n"
    )
    assert page.description == (
        "Set OVSTORAGE_LOG or HF_TOKEN and call ovstorage_set_plugin_log_options "
        "before the first read; this is emphasis."
    )
