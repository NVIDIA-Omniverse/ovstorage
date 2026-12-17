# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""References an outside reader cannot resolve, for text that leaves the repo.

Two kinds of public text are held to these rules: the release notes, which
become the public GitHub Release body, and the page descriptions derived from
``docs/public/`` for the documentation site's ``<meta name="description">``,
sitemap and ``llms.txt``. A description is lifted out of its page and read in a
search result or an agent's context, with no surrounding repository to resolve
a tracker reference against.

The module depends only on the standard library, so a documentation build that
imports :mod:`_page_description` needs nothing else from ``tools/ovtasks``.
Names of private hosts and repositories are not listed here: the public-source
export already refuses them anywhere in the published tree.
"""

from __future__ import annotations

import re
from typing import Iterator, Pattern

# (label, pattern, remedy)
UNRESOLVABLE_REFS: tuple[tuple[str, Pattern[str], str], ...] = (
    (
        "bare issue reference",
        re.compile(r"(?<![\w/])#\d{2,}\b"),
        "remove it — GitHub auto-links this against the publishing repository",
    ),
    (
        # Case-sensitive by design: `Apache-2.0` in a licence header is not a
        # Jira key, and matching case-insensitively makes every capitalised
        # word followed by a number a false positive.
        "Jira key",
        re.compile(r"\b[A-Z]{2,10}-\d{1,6}\b"),
        "remove it; Jira resolves for nobody outside NVIDIA",
    ),
    (
        "Jira URL",
        re.compile(r"jira\S*|/browse/[A-Z]", re.IGNORECASE),
        "remove it; Jira resolves for nobody outside NVIDIA",
    ),
)


def unresolvable_refs(text: str) -> Iterator[tuple[str, str, str]]:
    """Yield ``(label, matched text, remedy)`` for each rule ``text`` breaks."""
    for label, pattern, remedy in UNRESOLVABLE_REFS:
        match = pattern.search(text)
        if match:
            yield label, match.group(0), remedy
