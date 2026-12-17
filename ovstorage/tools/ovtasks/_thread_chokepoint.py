# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if the C runtime starts a thread outside ``ovc_thread_create``.

``ovc_thread_create`` (``ovstorage-c-source/src/plat.c``) is the one place the
C runtime starts a thread, and it counts each thread it starts until the
thread's function returns (``ovc_thread_live_count``). The watch-topology
contracts bound the runtime's threads with that count rather than with the
process's thread count, which the host, the loader and the operating system's
thread pool change at any time. The count is only a bound if nothing else in
the runtime starts a thread, so this gate checks the source: a direct thread
start (``CreateThread``, ``_beginthreadex``, ``pthread_create``,
``thrd_create``, ``std::thread``), or work handed to a system pool that runs
it on threads the pool adds (``CreateThreadpool*``, ``QueueUserWorkItem``,
``RegisterWaitForSingleObject``, ``BindIoCompletionCallback``,
``CreateTimerQueueTimer``, ``dispatch_async`` and the other libdispatch
submissions), anywhere in ``ovstorage-c-source/`` except ``plat.c``.

Scope: every tracked C-like file (``.c``, ``.h``, ``.cpp``, ``.hpp``, ``.cc``)
under ``ovstorage-c-source/``, its ``*_TEST_MAIN`` suites and examples
included. The cc-test drivers and fixtures are outside it: they are the host
the count excludes. Comments are skipped, using the comment-hygiene scanner.
I/O completion ports, overlapped I/O and APC completions run on a thread the
caller already owns, so they are not checked.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from _comment_hygiene import _c_comments
from _repo import TaskError, git_tracked_files, repo_root

# Direct thread starts, and submissions to a system pool, in their call form.
DIRECT_CALL = re.compile(
    r"\b(?P<name>CreateThread|CreateRemoteThread(?:Ex)?|_beginthread(?:ex)?|"
    r"pthread_create|thrd_create|CreateThreadpool\w*|SubmitThreadpoolWork|"
    r"TrySubmitThreadpoolCallback|QueueUserWorkItem|"
    r"RegisterWaitForSingleObject(?:Ex)?|BindIoCompletionCallback|"
    r"CreateTimerQueue(?:Timer)?|"
    r"dispatch_(?:async|after|apply|group_async)(?:_f)?)\s*\("
)

# The C++ standard library's thread starts, named rather than called.
CXX_THREAD = re.compile(r"\b(?P<name>std::(?:thread|jthread|async))\b")

# The one file allowed to start a thread: it defines ovc_thread_create.
PRIMITIVE_SOURCE = "ovstorage-c-source/src/plat.c"
SCOPE_ROOT = "ovstorage-c-source"

_C_LIKE = {".c", ".h", ".cpp", ".hpp", ".cc"}


def validate() -> None:
    root = repo_root()
    checked = 0
    errors: list[str] = []
    for rel in git_tracked_files(root):
        if not _in_scope(rel):
            continue
        path = root / rel
        if not path.exists():
            continue
        checked += 1
        for line_no, name in thread_starts(path.read_text(encoding="utf-8")):
            errors.append(
                f"{rel}:{line_no}: {name}; start the thread with "
                f"ovc_thread_create ({PRIMITIVE_SOURCE})"
            )
    if errors:
        raise TaskError(
            "the C runtime starts its threads only through ovc_thread_create, "
            "which counts them:\n" + "\n".join(errors)
        )
    print(f"validated the C runtime's thread starts in {checked} source file(s)")


def _in_scope(rel: str) -> bool:
    path = PurePosixPath(rel)
    if rel == PRIMITIVE_SOURCE or path.suffix not in _C_LIKE:
        return False
    return path.parts[0] == SCOPE_ROOT


def thread_starts(text: str) -> list[tuple[int, str]]:
    """``(line, name)`` for each thread start outside a comment."""

    code = list(text)
    for offset, comment in _c_comments(text):
        for i in range(offset, offset + len(comment)):
            if code[i] != "\n":
                code[i] = " "
    stripped = "".join(code)
    found = [
        (match.start(), match.group("name"))
        for pattern in (DIRECT_CALL, CXX_THREAD)
        for match in pattern.finditer(stripped)
    ]
    found.sort()
    return [(stripped.count("\n", 0, offset) + 1, name) for offset, name in found]
