# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if ovstorage logs at Error anywhere not listed in ``ALLOWED``.

ovstorage is a storage layer: a failure it returns to the caller is the
caller's to report, as loudly as the caller decides. Logging that same failure
at Error takes the decision away, and a host that treats an Error log line as a
test failure (Kit does) then fails on an outcome its caller already handles. So
a returned failure logs at Warning at most, and Error is kept for faults the
caller cannot see in a result: an invariant broken where nothing is returned,
state stranded, a process-level handler missing.

Whether a site's failure is returned cannot be read from the text, so the gate
does not guess. It lists every Error-level log site in the shipped Rust crates
and the C runtime, and fails on any site not in ``ALLOWED`` (each entry names
its reason) and on any entry that no longer matches a site. A new Error site is
then a decision a reviewer sees, not an accident.

Spellings found: ``error!`` under any path (``tracing::error!``,
``log::error!``), ``event!`` / ``log!`` with ``Level::ERROR`` / ``Level::Error``
after any ``target:`` / ``parent:`` / ``name:`` arguments, ``#[instrument(err)]``
(which logs every returned ``Err`` at Error unless ``err(level = ..)`` lowers
it), a host-callback ``.log(LogLevelV1::Error, ..)``, and in the C runtime
``ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_ERROR, ..)``. Comments and string
contents are ignored, and so is test code: files under ``tests/``, ``benches/``
or ``examples/``, files named ``tests.rs`` / ``*_tests.rs`` / ``test_*.rs``,
and the construct a ``#[cfg(test)]`` or ``#[cfg(all(test, ..))]`` attribute
covers (an item, a field or a parameter; a misread construct is blanked short,
which can report a site but never hides one). ``EXCLUDED`` names the crates
outside the shipped library, with the reason for each. It reads source as text,
so a level passed through a variable is not seen.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from _abi_mint import _strip_noncode
from _comment_hygiene import _c_comments
from _repo import TaskError, git_tracked_files, repo_root

# Crates that are not part of the library at run time.
EXCLUDED: dict[str, str] = {
    "ovstorage-nucleus/nucleus-codegen/": "build-time code generator; its output is checked in",
    "ovstorage-core/ovstorage-plugin-macros/": "proc-macro crate; runs in the compiler only",
    "ovstorage-core/ovstorage-c-source-cc-test/": "C runtime test harness",
    "ovstorage-core/ovstorage-plugin-test/": "test plugin",
    "ovstorage-core/ovstorage-plugin-test-abi/": "test plugin",
    "ovstorage-core/ovstorage-plugin-test-abi-alloc/": "test plugin",
    "ovstorage-core/ovstorage-plugin-test-incompatible-abi/": "test plugin",
    "ovstorage-core/ovstorage-plugin-test-layer/": "test plugin",
    "ovstorage-core/ovstorage-test-log/": "test log capture",
    "ovstorage-core/tools/": "repository tooling",
    "ovstorage-integration-tests/": "integration test suite",
    "ovstorage-perf/": "benchmark harness",
}

# (path, a fragment of the call's text, why the caller cannot see it in a result).
ALLOWED: tuple[tuple[str, str, str], ...] = (
    (
        "ovstorage-core/ovstorage-plugin-core/src/router.rs",
        "publish the same address root",
        "two layers on one node leave one unreachable; no operation returns it",
    ),
    (
        "ovstorage-core/ovstorage-plugin/src/connection/promotion.rs",
        "promotion evidence was never installed",
        "a wiring bug; the operation succeeds and the connection stays unpromoted",
    ),
    (
        "ovstorage-core/ovstorage-plugin/src/consume_v2.rs",
        "cannot spawn a retirement thread",
        "state is stranded for the process lifetime; nothing is returned",
    ),
    (
        "ovstorage-core/ovstorage-plugin/src/ffi_runtime.rs",
        "plugin panicked in drop thunk",
        "a drop thunk cannot return an error, so the panic is swallowed",
    ),
    *(
        (
            "ovstorage-remote/ovstorage-broker/src/lifecycle.rs",
            f"failed to install {handler} handler",
            "the broker process runs on without the handler; no caller receives a result",
        )
        for handler in ("SIGHUP", "SIGTERM", "SIGINT", "ctrl-break", "ctrl-c")
    ),
)

_RUST_SITES = (
    re.compile(r"(?<!\w)error!\s*[(\[{]"),
    re.compile(r"\.log\(\s*(?:[\w:]*::)?LogLevelV1::Error\b"),
)
# `event!(..)` / `log!(..)`; the first argument after the `ident:` metadata
# arguments is the level.
_LEVELED = re.compile(r"(?<!\w)(?:event|log)!\s*\(")
_METADATA_ARG = re.compile(r"\w+\s*:(?!:)")
_ERROR_LEVEL = re.compile(r"(?:[\w:]*::)?Level::(?:ERROR|Error)")
# `#[instrument(..)]` / `#[tracing::instrument(..)]`; its arguments decide.
_INSTRUMENT = re.compile(r"#\[\s*(?:tracing::)?instrument\s*\(")
_LOWER_ERR_LEVEL = re.compile(
    r"^err\s*\(.*\blevel\s*=\s*(?:\"(?:warn|info|debug|trace)\"|[\w:]*Level::(?:WARN|INFO|DEBUG|TRACE)\b)",
    re.IGNORECASE | re.DOTALL,
)
_C_SITE = re.compile(r"\bovc_host_log_emit\s*\(\s*(?:OvStorage_PluginLogLevel_Error|OVSTORAGE_PLUGIN_LOG_LEVEL_ERROR)\b")
_C_SCOPE = "ovstorage-c-source/src/"
_C_VENDORED = "ovstorage-c-source/src/vendor/"
_C_LIKE = {".c", ".h"}

_TEST_ATTRIBUTE = re.compile(r"#\[cfg\(\s*(?:all\(\s*)?test\b")
_TEST_DIRS = {"tests", "benches", "examples"}
# An item, as opposed to a field, parameter or statement. A bare `const` or
# `static` is left out: `const N: bool` is also a generic parameter, and an
# item of either kind ends at its `;` anyway.
_ITEM_START = re.compile(
    r"(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:async|unsafe|const|default|extern(?:\s*\"[^\"]*\")?)\s+)*"
    r"(?:fn|impl|struct|enum|union|trait|mod|use|type|extern|macro_rules!)(?!\w)"
)
_CLOSERS = {"(": ")", "[": "]", "{": "}"}


def validate() -> None:
    root = repo_root()
    sites: list[tuple[str, int, str]] = []
    scanned = 0
    for rel in git_tracked_files(root):
        language = in_scope(rel)
        if language is None:
            continue
        path = root / rel
        if not path.exists():
            continue
        scanned += 1
        text = path.read_text(encoding="utf-8")
        found = rust_sites(text) if language == "rust" else c_sites(text)
        sites.extend((rel, line, call) for line, call in found)
    if not scanned:
        raise TaskError("no Rust or C sources in scope; the gate is not scanning anything")
    problems = check(sites, ALLOWED)
    if problems:
        raise TaskError(
            "Error-level log sites must be listed in tools/ovtasks/_error_log_sites.py "
            "with the reason the caller cannot see the fault in a result. A failure "
            "returned to the caller logs at Warning at most:\n  " + "\n  ".join(problems)
        )
    print(f"validated {len(sites)} Error-level log site(s) in {scanned} source file(s)")


def in_scope(rel: str) -> str | None:
    """``"rust"``, ``"c"`` or ``None`` for a repo-relative path."""

    path = PurePosixPath(rel)
    if path.suffix == ".rs":
        if any(rel.startswith(prefix) for prefix in EXCLUDED):
            return None
        if path.name == "build.rs" or _TEST_DIRS.intersection(path.parts[:-1]):
            return None
        stem = path.stem
        if stem == "tests" or stem.endswith("_tests") or stem.startswith("test_"):
            return None
        return "rust"
    if path.suffix in _C_LIKE and rel.startswith(_C_SCOPE) and not rel.startswith(_C_VENDORED):
        return "c"
    return None


def rust_sites(text: str) -> list[tuple[int, str]]:
    """``(line, call text)`` for each Error-level log site outside test code."""

    code = _blank_test_items(_strip_noncode(text))
    found = []
    for pattern in _RUST_SITES:
        for match in pattern.finditer(code):
            found.append((match.start(), _call_text(text, code, match.start())))
    for match in _LEVELED.finditer(code):
        if _leveled_at_error(code, match.end() - 1):
            found.append((match.start(), _call_text(text, code, match.start())))
    for match in _INSTRUMENT.finditer(code):
        if _instrument_logs_err_at_error(text, code, match.end() - 1):
            found.append((match.start(), _call_text(text, code, match.start())))
    found.sort()
    return [(code.count("\n", 0, offset) + 1, call) for offset, call in found]


def _leveled_at_error(code: str, opener: int) -> bool:
    """Whether the ``event!``/``log!`` call opened at ``opener`` names the Error
    level after its metadata arguments, whatever those contain."""

    close = _matching(code, opener) - 1
    for start, stop in _top_level_args(code, opener + 1, close):
        arg = code[start:stop].strip()
        if _METADATA_ARG.match(arg):
            continue
        return bool(_ERROR_LEVEL.fullmatch(arg))
    return False


def _instrument_logs_err_at_error(text: str, code: str, opener: int) -> bool:
    """Whether the ``instrument`` arguments opened at ``opener`` include an
    ``err`` that keeps the default Error level."""

    close = _matching(code, opener) - 1
    for start, stop in _top_level_args(code, opener + 1, close):
        arg = code[start:stop].strip()
        if not re.fullmatch(r"err(?:\s*\(.*\))?", arg, re.DOTALL):
            continue
        # The level is read from the original text: `code` blanks string contents.
        offset = start + len(code[start:stop]) - len(code[start:stop].lstrip())
        if not _LOWER_ERR_LEVEL.match(text[offset:stop]):
            return True
    return False


def _top_level_args(code: str, start: int, stop: int) -> list[tuple[int, int]]:
    """Offsets of the comma-separated arguments between ``start`` and ``stop``."""

    args, depth, begin = [], 0, start
    for i in range(start, stop):
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            args.append((begin, i))
            begin = i + 1
    args.append((begin, stop))
    return args


def c_sites(text: str) -> list[tuple[int, str]]:
    """``(line, call text)`` for each Error-level host log emission."""

    code = _blank_c_literals(_blank_c_comments(text))
    return [
        (code.count("\n", 0, m.start()) + 1, _call_text(text, code, m.start()))
        for m in _C_SITE.finditer(code)
    ]


def check(
    sites: list[tuple[str, int, str]], allowed: tuple[tuple[str, str, str], ...]
) -> list[str]:
    """Each site must match exactly one entry and each entry exactly one site."""

    problems: list[str] = []
    used = [0] * len(allowed)
    for rel, line, call in sites:
        matches = [
            index
            for index, (path, fragment, _why) in enumerate(allowed)
            if path == rel and fragment in call
        ]
        if not matches:
            problems.append(f"{rel}:{line}: Error-level log site is not listed")
        elif len(matches) > 1:
            problems.append(f"{rel}:{line}: matches more than one listed entry")
        else:
            used[matches[0]] += 1
    for (path, fragment, _why), count in zip(allowed, used):
        if count == 0:
            problems.append(f"{path}: listed site {fragment!r} no longer logs at Error")
        elif count > 1:
            problems.append(f"{path}: listed fragment {fragment!r} matches {count} sites")
    return problems


def _blank_c_comments(text: str) -> str:
    chars = list(text)
    for offset, comment in _c_comments(text):
        for i in range(offset, offset + len(comment)):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def _blank_c_literals(code: str) -> str:
    """``code`` (comments already blanked) with string and character literal
    contents blanked, so a quoted call is not a site and a ``)`` in a message
    does not end the call."""

    out = list(code)
    i, n = 0, len(code)
    while i < n:
        quote = code[i]
        if quote not in "\"'":
            i += 1
            continue
        j = i + 1
        while j < n and code[j] != quote and code[j] != "\n":
            j += 2 if code[j] == "\\" else 1
        for k in range(i + 1, min(j, n)):
            out[k] = " "
        i = j + 1
    return "".join(out)


def _blank_test_items(code: str) -> str:
    """``code`` with what each ``#[cfg(test)]`` attribute covers blanked.

    The covered construct starts after the attribute and any attributes that
    follow it. Whatever it is, it ends at the first ``;`` outside its own
    brackets, just before the ``}``, ``)`` or ``]`` that encloses it, or at the
    close of the first ``{`` block it opens outside its own brackets.

    An item (``fn``, ``impl``, ``struct``, ``mod``, ``use`` ..) ends only there,
    so a ``,`` or ``>`` in its signature, return type or ``where`` clause stays
    inside it. Anything else (a field, a struct-literal field, a parameter, a
    generic parameter, a statement) also ends at the first ``,`` outside its
    own brackets and angle brackets, or just before a ``>`` that closes an
    enclosing generic parameter list. A ``<`` opens an angle bracket only when
    it follows the previous token with no space, as rustfmt writes generics, so
    a comparison (``a < b``) does not; inside angle brackets any ``>`` closes
    one, since rustfmt puts the ``>`` of a long list on its own line; ``->``,
    ``=>`` and ``>=`` never do. Every rule errs short: a misread construct can
    report a site but never hides one. Line breaks are kept.
    """

    out = list(code)
    for match in _TEST_ATTRIBUTE.finditer(code):
        start = match.start()
        i = _matching(code, start + 1)
        while True:
            while i < len(code) and code[i].isspace():
                i += 1
            if not code.startswith("#[", i):
                break
            i = _matching(code, i + 1)
        item = _ITEM_START.match(code, i) is not None
        end, depth, angle = len(code), 0, 0
        while i < len(code):
            ch = code[i]
            if ch == "{" and depth == 0:
                end = _matching(code, i)
                break
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    end = i
                    break
                depth -= 1
            elif depth > 0:
                pass
            elif ch == ";":
                end = i + 1
                break
            elif item:
                pass
            elif ch == "<" and _hugs_previous_token(code, i) and code[i + 1 : i + 2] not in ("=", "<"):
                angle += 1
            elif (
                ch == ">"
                and (angle > 0 or _hugs_previous_token(code, i))
                and code[i - 1] not in "-="
                and code[i + 1 : i + 2] != "="
            ):
                if angle == 0:
                    # Closes the enclosing generic parameter list
                    # (`fn f<T, #[cfg(test)] const N: bool>`).
                    end = i
                    break
                angle -= 1
            elif ch == "," and angle == 0:
                end = i + 1
                break
            i += 1
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


def _hugs_previous_token(code: str, i: int) -> bool:
    """Whether ``code[i]`` follows a token with no space, as a generic ``<`` or
    ``>`` does under rustfmt (``Result<()>``, ``impl<T>``, ``Vec::<u8>``); a
    comparison has a space on each side."""

    return i > 0 and (code[i - 1].isalnum() or code[i - 1] in "_:)>]")


def _matching(code: str, opener: int) -> int:
    """Offset just past the delimiter that closes the one at ``opener``."""

    open_ch = code[opener]
    close_ch = _CLOSERS[open_ch]
    depth = 0
    for i in range(opener, len(code)):
        if code[i] == open_ch:
            depth += 1
        elif code[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
    return len(code)


def _call_text(text: str, code: str, start: int) -> str:
    """The original text of the call that starts at ``start``."""

    opener = min(
        (i for i in (code.find(ch, start) for ch in _CLOSERS) if i >= 0),
        default=-1,
    )
    if opener < 0:
        return text[start:]
    return text[start : _matching(code, opener)]
