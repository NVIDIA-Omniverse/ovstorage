# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if C or C++ source calls a Win32 by-name file mutator directly.

On Windows an antivirus scanner or the search indexer routinely holds a
freshly written file for a moment, and a delete, rename, remove-directory or
create-directory of the name then fails with ``ERROR_SHARING_VIOLATION`` or
``ERROR_ACCESS_DENIED``, or leaves the name delete-pending.
``ovstorage-c-source/src/win32_file_primitives.h`` holds the one answer to
that, as wrappers named after the Win32 calls (``ovc_win32_delete_file``,
``ovc_win32_remove_directory``, ``ovc_win32_move_file``,
``ovc_win32_create_directory``): deletes and renames with POSIX semantics
through ``SetFileInformationByHandle``, and a wait for a hold until the
caller's deadline. A direct call anywhere else makes a single classic
attempt, and the moment surfaces as a spurious ``PermissionDenied``, or as a
flaky test on a runner with real-time protection on. Nothing in a run on a
host without such a scanner tells the two apart, so this gate checks the
source instead. ``SetFileInformationByHandle`` itself is checked too: it is
how a handle is deleted or renamed.

The portable CRT spellings (``remove``, ``rename``, ``unlink``, ``rmdir``)
are not checked: the same text is a correct call in a POSIX branch, and a
textual scan cannot see which branch it is in. Code that runs on both uses
``ovc_file_unlink``, ``ovc_dir_remove`` and ``ovc_file_rename_replace``
(``internal.h``), or the cc-test helpers in ``windows_posix_compat.h``. The
underscore spellings (``_unlink``, ``_rmdir``, ``_wremove`` ...) exist only on
Windows and are checked.

Scope: every tracked C-like file (``.c``, ``.h``, ``.cpp``, ``.hpp``,
``.cc``), test code included, since a test's own cleanup meets the same hold.
The header that defines the wrappers is the one place the calls appear.
Comments are skipped, using the comment-hygiene scanner.

The Windows-only CRT opens (``fopen_s``, ``_fsopen``, ``freopen_s``,
``_sopen``, ``_sopen_s`` and their wide ``_w`` forms, and ``_wfopen``,
``_wfreopen``, ``_wopen``) are checked for inheritance: the CRT makes their
handles inheritable unless the mode argument, an ``fopen``-style string,
carries ``N``, or the flag argument of an ``open``-style call carries
``_O_NOINHERIT``. Only that argument is read, so a path literal cannot
satisfy the check. A child process that any thread starts while such a handle
is open inherits it and keeps the file open for as long as the child runs;
the CRT shares neither delete nor, for ``_s`` forms, write, so that one
handle refuses every delete or rename of the name. The C source reads files
through ``ovc_file_open_read_stream`` (``internal.h``), which opens neither
way.

``CreateFile`` is checked by its arguments rather than its name: a direct
call is reported when its access mask asks for writing (``GENERIC_WRITE``,
``GENERIC_ALL``, ``FILE_WRITE_DATA``, ``FILE_APPEND_DATA``, ``DELETE``) or its
disposition creates or truncates (``CREATE_NEW``, ``CREATE_ALWAYS``,
``OPEN_ALWAYS``, ``TRUNCATE_EXISTING``); those go through
``ovc_win32_create_file``. Opens for reading, attributes or the security
descriptor stay direct: read opens are what a test uses to hold a file the
way a scanner does, and attribute opens are not subject to sharing modes.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from _comment_hygiene import _c_comments
from _repo import TaskError, git_tracked_files, repo_root

# The Win32 calls that delete, rename or create a name, in their A, W and
# generic spellings, the handle-based call that deletes or renames, and the
# Windows-only CRT spellings that reach them.
DIRECT_CALL = re.compile(
    r"\b(?P<name>(?:(?:DeleteFile|RemoveDirectory|MoveFile|MoveFileEx|"
    r"MoveFileWithProgress|ReplaceFile|CreateDirectory|CreateDirectoryEx)"
    r"[AW]?)|SetFileInformationByHandle|_w?unlink|_w?rmdir|_w?mkdir|"
    r"_wremove|_wrename)\s*\("
)

# The one file allowed to make the calls: it wraps them.
WRAPPER_HEADER = "ovstorage-c-source/src/win32_file_primitives.h"

# The Windows-only CRT opens, whose handles are inheritable unless the mode
# says otherwise, mapped to the index of the argument that says so: an
# fopen-style mode string, which refuses inheritance with "N", or an
# open-style flag set, which refuses it with _O_NOINHERIT.
CRT_OPEN_MODE_ARGUMENT = {
    "_wfopen": 1,
    "_wfopen_s": 2,
    "_wfsopen": 1,
    "_wfreopen": 1,
    "_wfreopen_s": 2,
    "fopen_s": 2,
    "_fsopen": 1,
    "freopen_s": 2,
    "_wsopen": 1,
    "_wsopen_s": 2,
    "_sopen": 1,
    "_sopen_s": 2,
    "_wopen": 1,
}
CRT_OPEN = re.compile(
    r"\b(?P<name>"
    + "|".join(sorted(CRT_OPEN_MODE_ARGUMENT, key=len, reverse=True))
    + r")\s*\("
)
_NO_INHERIT_MODE = re.compile(r'^\s*L?"[^"]*N[^"]*"\s*$|\b_O_NOINHERIT\b')

# CreateFile, whose arguments decide whether the call is in scope.
CREATE_FILE = re.compile(r"\bCreateFile[AW]?\s*\(")
_WRITE_ACCESS = re.compile(
    r"\b(?:GENERIC_WRITE|GENERIC_ALL|FILE_WRITE_DATA|FILE_APPEND_DATA|DELETE)\b"
)
_CREATING_DISPOSITION = re.compile(
    r"\b(?:CREATE_NEW|CREATE_ALWAYS|OPEN_ALWAYS|TRUNCATE_EXISTING)\b"
)

_C_LIKE = {".c", ".h", ".cpp", ".hpp", ".cc"}
_EXCLUDED_COMPONENTS = {".git", "dist", "target", "_archive"}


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
        for line_no, name in direct_calls(path.read_text(encoding="utf-8")):
            if name.startswith("inheritable "):
                errors.append(
                    f"{rel}:{line_no}: {name}(); open with a non-inheritable "
                    f'mode ("N" or _O_NOINHERIT), or read through '
                    f"ovc_file_open_read_stream"
                )
                continue
            errors.append(
                f"{rel}:{line_no}: direct {name}(); call the wrapper "
                f"in {WRAPPER_HEADER} instead"
            )
    if errors:
        raise TaskError(
            "Win32 file mutators must go through the wrappers in "
            f"{WRAPPER_HEADER}, and Windows CRT opens must not be "
            "inheritable:\n"
            + "\n".join(errors)
        )
    print(f"validated Win32 file primitives in {checked} source file(s)")


def _in_scope(rel: str) -> bool:
    path = PurePosixPath(rel)
    if rel == WRAPPER_HEADER or path.suffix not in _C_LIKE:
        return False
    return not any(part in _EXCLUDED_COMPONENTS for part in path.parts)


def direct_calls(text: str) -> list[tuple[int, str]]:
    """``(line, name)`` for each direct call outside a comment."""

    code = list(text)
    for offset, comment in _c_comments(text):
        for i in range(offset, offset + len(comment)):
            if code[i] != "\n":
                code[i] = " "
    stripped = "".join(code)
    found = [
        (match.start(), match.group("name"))
        for match in DIRECT_CALL.finditer(stripped)
    ]
    for match in CRT_OPEN.finditer(stripped):
        name = match.group("name")
        arguments = _call_arguments(stripped, match.end())
        index = CRT_OPEN_MODE_ARGUMENT[name]
        mode = arguments[index] if index < len(arguments) else ""
        if not _NO_INHERIT_MODE.search(mode):
            found.append((match.start(), f"inheritable {name}"))
    for match in CREATE_FILE.finditer(stripped):
        arguments = _call_arguments(stripped, match.end())
        if len(arguments) < 5:
            continue
        if _WRITE_ACCESS.search(arguments[1]) or _CREATING_DISPOSITION.search(
            arguments[4]
        ):
            found.append((match.start(), "CreateFileW for writing"))
    found.sort()
    return [(stripped.count("\n", 0, offset) + 1, name) for offset, name in found]


def _call_arguments(text: str, start: int) -> list[str]:
    """The top-level, comma-separated arguments of the call whose opening
    parenthesis ends just before ``start``."""

    arguments: list[str] = []
    depth = 0
    current = start
    for index in range(start, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                arguments.append(text[current:index])
                return arguments
            depth -= 1
        elif char == "," and depth == 0:
            arguments.append(text[current:index])
            current = index + 1
    return arguments
