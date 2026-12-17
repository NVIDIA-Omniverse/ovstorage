# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every Windows-specific test in the workspace runs in the Windows CI jobs.

A test that only means something on Windows -- one gated by `#[cfg(windows)]`,
or one whose assertions branch on `cfg!(windows)` -- is compiled on every
platform's CI but executed only where a Windows job selects it. When no job
does, the test is dead code with a green tick: nothing fails at the moment it
drops out.

The selection is derived from the tests, not kept by hand. `select` walks every
lib, bin and integration test target of every package `cargo metadata` reports,
following `mod` declarations the way rustc resolves them, and finds each
Windows-specific test. A target holding one is run either by another make
target the `c-source-windows` job already calls (`cargo test -p <package>` in
its recipe: `make test-c-source`, `make test-byte-cache-protocol`), or else by
`make test-windows-selection` (`test_windows_selection.py`), which runs the
rest in one `cargo test` invocation. The `c-source-windows` job of both
`verify.yml` and `release-candidate.yml` calls that make target. `validate`
(the lint) checks the plumbing: the make target's recipe, both jobs' call to
it, and that every Windows-specific test the scan finds sits in a target one
of the job's make targets runs. It fails closed when any piece is missing or
the scan finds nothing. A test credited to another make target is vouched for
at the level of that recipe: its package, its target filters and the target's
`required-features`. The test's own `feature` predicates are not compared with
the recipe's `--features`; only the tests `make test-windows-selection` runs
itself are matched against libtest's output. That the two jobs run the same
steps is
`_ci_job_parity`'s check, which covers every job verify.yml shares with a
release-candidate workflow.

The workflow readers below (`run_steps`, `make_targets` and their helpers) are
shared by `_ci_job_parity`, `_ci_cache_key` and `_ci_budget`.

Detection is textual and leans on rustfmt, which `make verify` enforces: an
item's closing brace sits alone on a line at the item's own indentation. That
bounds a test function's body and an inline `mod` without a Rust parser. A
test counts as Windows-specific when its attributes, its body, an enclosing
inline module's attributes, the `mod` declaration of any file module on its
path, or its file's inner `#![cfg(...)]` carry `cfg(windows)`, `cfg!(windows)`
or a `target_os = "windows"` predicate, or when its body names a `const` or
`static` of the same target whose value such a predicate decides (`const
HOST_FOLDS: bool = cfg!(windows);`). A test a macro defines counts too: an
invocation, at the start of a line, of a `macro_rules!` macro whose body holds
`#[test]` (or invokes such a macro) defines the test its input names (the
`fn` it names, else its first identifier after any attributes), and the
invocation's attributes and input decide whether it is Windows-specific.
Comments and string literals do not
count: a TOML fixture holding `[target.'cfg(windows)'.dependencies]` is text,
not a predicate.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from _repo import TaskError, capture, repo_root

WORKFLOWS = (Path(".github/workflows/verify.yml"), Path(".github/workflows/release-candidate.yml"))
JOB = "c-source-windows"
MAKEFILE = Path("Makefile")
MAKE_TARGET = "test-windows-selection"
RUNNER = "test_windows_selection.py"

# Target kinds, as the selection names them. `cargo test` runs the first three;
# OTHER (benches, examples, build scripts) it does not, so a Windows-specific
# test there is an error rather than a silent skip.
LIB = "lib"
BIN = "bin"
TEST = "test"
# In a recipe's filters: every target of a kind, as `--bins` or `--tests` asks.
# No cargo target can have this name.
ALL_OF_KIND = "*"
OTHER = "other"
_LIB_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}

# Integration targets the Windows job runs although no test in them is
# Windows-specific, as (package, target): the platform difference sits in a
# helper (the fixture's DLL name), and the test exercises the C-runtime watch
# topology across a Windows DLL boundary.
ALSO_ON_WINDOWS = (("ovstorage", "watch_topology"),)

# Portable tests the Windows selection compiles but does not run, each with
# the open issue that tracks its Windows failure, keyed by (package, target as
# `Target.short` spells it, libtest path). Running a crate's whole lib suite on
# Windows turns on portable tests that never ran there; one that fails is
# excluded here only with its issue, and the fix for that issue deletes the
# entry, which is how the fix is proven in this same job. A Windows-specific
# test is never listed: every one of them runs. The lint fails on an entry for
# a Windows-specific test, on an entry without an issue reference, on one
# whose test no longer exists in a target the selection runs, and on one whose
# path another target the selection runs also has (libtest's `--skip` applies
# to every test binary).
KNOWN_FAILING: dict[tuple[str, str, str], str] = {}
_ISSUE_REF = re.compile(r"#[1-9]\d*")

# The opening of a cfg predicate, attribute (`cfg(`) or macro (`cfg!(`) form.
_CFG_OPEN = re.compile(r"\bcfg\s*!?\s*\(")
# A `not(` group inside a predicate; its whole balanced extent is dropped.
_NOT_OPEN = re.compile(r"\bnot\s*\(")
# The Windows configuration option, bare or as `target_os = "windows"`. A
# `feature = "windows"` string is not it, hence the quote guards.
_WINDOWS_OPTION = re.compile(r'(?<![\w"])windows(?![\w"])|\btarget_os\s*=\s*"windows"')

_TEST_ATTR = re.compile(r"^\s*#\[(?:[\w:]+::)?test\b")
_FN = re.compile(r"^(?P<indent>\s*)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(?P<name>\w+)")
_MOD = re.compile(r"^(?P<indent>\s*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(?P<name>\w+)\s*\{\s*$")
_MOD_DECL = re.compile(r"^(?P<indent>\s*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(?P<name>\w+)\s*;")
_PATH_ATTR = re.compile(r'#\[\s*path\s*=\s*"(?P<path>[^"]+)"\s*\]')
_INNER_ATTR = re.compile(r"^\s*#!\[")
# A `macro_rules!` definition, and a macro invocation that opens a statement or
# item (`name! {`, `name!(`): the forms a test-defining macro takes.
_MACRO_RULES = re.compile(r"^\s*macro_rules!\s*(?P<name>\w+)")
_INVOCATION = re.compile(r"^(?P<indent>\s*)(?P<name>\w+)!\s*[({]")
_ATTRIBUTE_OPEN = re.compile(r"#!?\[")
_IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
_FN_NAME = re.compile(r"\bfn\s+(?P<name>[A-Za-z_]\w*)")
_VALUE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+(?:mut\s+)?(?P<name>[A-Z_][A-Z0-9_]*)\s*:")

# A test command written into the job instead of a make target.
_DIRECT_CARGO_TEST = re.compile(r"\bcargo\s+(?:\+\S+\s+)?(?:test|nextest)\b")


@dataclass(frozen=True)
class Target:
    """One cargo target of one workspace package."""

    package: str
    kind: str  # LIB, BIN, TEST or OTHER
    name: str  # cargo metadata's target name
    src_path: Path
    package_dir: Path
    required_features: tuple[str, ...] = ()
    # cargo metadata's `test`: false for a target `cargo test` builds and runs
    # only when a target filter names it.
    test: bool = True

    def label(self) -> str:
        return f"{self.package} {self.short()}"

    def short(self) -> str:
        """The target without its package, as `KNOWN_FAILING` keys spell it."""
        return self.kind if self.kind == LIB else f"{self.kind} {self.name}"

    def cargo_flags(self) -> list[str]:
        return ["--lib"] if self.kind == LIB else [f"--{self.kind}", self.name]

    def binary(self) -> str:
        """The test binary's stem as cargo's `Running` line spells it."""
        return self.name.replace("-", "_")

    def source(self) -> str:
        """The root source file relative to its package, as cargo's `Running` line spells it."""
        try:
            return self.src_path.relative_to(self.package_dir).as_posix()
        except ValueError:
            return self.src_path.as_posix()


@dataclass(frozen=True)
class WindowsTest:
    target: Target
    path: str  # libtest path inside that target, e.g. `file::tests::foo`
    source: str  # `relative/file.rs:line`


@dataclass
class Selection:
    tests: list[WindowsTest]  # every Windows-specific test in the workspace
    targets: list[Target]  # what `make test-windows-selection` runs, sorted
    elsewhere: dict[Target, str]  # a target another make target of the job runs -> that make target
    runs: list[Target] = field(default_factory=list)  # every target `cargo_args` makes cargo run
    # (target, libtest path) -> tracking issue: the `KNOWN_FAILING` entries, resolved
    excluded: dict[tuple[Target, str], str] = field(default_factory=dict)

    def run_here(self) -> list[WindowsTest]:
        """The Windows-specific tests `make test-windows-selection` runs."""
        chosen = set(self.targets)
        return [t for t in self.tests if t.target in chosen]

    def where(self, target: Target) -> str:
        return self.elsewhere.get(target, MAKE_TARGET)

    def cargo_args(self) -> list[str]:
        """One `cargo test` over every selected target.

        One invocation resolves features once, so each dependency is built
        once for the whole selection. cargo applies its target flags to every
        package given, so a package selected for an integration target also
        runs its lib suite when another package's lib is selected; `runs`
        lists that superset.
        """
        args = ["cargo", "test", "--no-fail-fast"]
        for package in sorted({t.package for t in self.targets}):
            args += ["-p", package]
        flags: list[str] = []
        seen: set[tuple[str, ...]] = set()
        for target in self.targets:
            flag = tuple(target.cargo_flags())
            if flag not in seen:
                seen.add(flag)
                flags += flag
        args += flags
        if self.excluded:
            # `--exact` makes each `--skip` match one whole test path; the
            # lint has checked no other target the run reaches has that path.
            args += ["--", "--exact"]
            for _, path in sorted(self.excluded, key=lambda key: (key[0].label(), key[1])):
                args += ["--skip", path]
        return args


@dataclass
class _ModDecl:
    name: str
    inline: tuple[str, ...]  # enclosing inline modules in the declaring file
    gated: bool  # its attributes, or an enclosing inline module's, are Windows-only
    path: str | None  # its `#[path = "..."]`, if any


@dataclass
class _Test:
    inline: tuple[str, ...]  # enclosing inline modules in the file
    name: str
    windows: bool  # Windows-specific by its own attributes, body or module
    line: int  # 1-based
    code: str  # the body without comments and literals

    def uses(self, values: set[str]) -> bool:
        """Whether the body names one of `values`, the platform values in scope."""
        return any(re.search(rf"\b{re.escape(v)}\b", self.code) for v in values)


@dataclass
class _Invocation:
    """A macro invocation at the start of a line, with the test it defines
    when `macro` is test-defining (see `_test_macros`)."""

    macro: str
    test: _Test


@dataclass
class _FileScan:
    inner_gated: bool = False
    tests: list[_Test] = field(default_factory=list)
    decls: list[_ModDecl] = field(default_factory=list)
    # `const`/`static` items whose value is decided by a Windows predicate, such
    # as `const HOST_FOLDS: bool = cfg!(windows);` or a `#[cfg(windows)]` /
    # `#[cfg(not(windows))]` pair. A test that branches on one is Windows-specific.
    platform_values: set[str] = field(default_factory=set)
    # `macro_rules!` definitions by name, each body without comments and
    # literals, read by `_test_macros`.
    macros: dict[str, str] = field(default_factory=dict)
    invocations: list[_Invocation] = field(default_factory=list)

    def tests_with(self, test_macros: set[str]) -> list[_Test]:
        """Its `#[test]` functions and the tests its invocations of
        `test_macros` define."""
        return [*self.tests, *(inv.test for inv in self.invocations if inv.macro in test_macros)]


def _code(line: str) -> str:
    """`line` without a trailing `//` comment; a `//` inside a string literal stays."""
    in_string = False
    i = 0
    while i < len(line):
        c = line[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif line.startswith("//", i):
            return line[:i]
        i += 1
    return line


# A raw string's opening, `r"`, `r#"`, `br##"` and so on, not inside an identifier.
_RAW_STRING = re.compile(r'(?<![\w])b?r(?P<hashes>#*)"')
# A char literal; a `'` that does not open one starts a lifetime or label.
_CHAR = re.compile(r"'(?:\\u\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{2}|\\.|[^\\'\n])'")
# A string literal kept verbatim: a cfg predicate's value is such a word.
_PREDICATE_VALUE = re.compile(r'"[\w.+-]*"')


def _without_literals(text: str, *, keep_words: bool = True) -> str:
    """`text` with comments removed and string and char literals emptied.

    A plain string whose content is one word (`"windows"`, `"a-feature"`) is
    kept, since a cfg predicate's value is one (unless `keep_words` is
    false, as for a test body searched for platform values); any other
    string, raw string or char literal becomes empty, so `cfg(windows)`
    written inside a fixture or a message is not read as a predicate.
    Newlines are kept.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append("\n" * text.count("\n", i, j))
            i = j
            continue
        raw = _RAW_STRING.match(text, i)
        if raw:
            close = '"' + raw.group("hashes")
            end = text.find(close, raw.end())
            j = n if end < 0 else end + len(close)
            out.append('""' + "\n" * text.count("\n", i, j))
            i = j
            continue
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            literal = text[i:j]
            keep = keep_words and _PREDICATE_VALUE.fullmatch(literal)
            out.append(literal if keep else '""' + "\n" * literal.count("\n"))
            i = j
            continue
        if c == "'":
            char = _CHAR.match(text, i)
            if char:
                out.append("' '")
                i = char.end()
                continue
        out.append(c)
        i += 1
    return "".join(out)


def _balanced(text: str, open_paren: int) -> int:
    """Index just past the `)` closing the `(` at `open_paren` (or the end of `text`)."""
    depth = 0
    for i in range(open_paren, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


def _without_not_groups(predicate: str) -> str:
    while match := _NOT_OPEN.search(predicate):
        predicate = predicate[: match.start()] + predicate[_balanced(predicate, match.end() - 1) :]
    return predicate


def _mentions_windows(text: str, *, gating: bool) -> bool:
    """True when `text` holds a cfg predicate that makes a test Windows-specific.

    Each `cfg(...)` / `cfg!(...)` is taken as its whole balanced argument, so
    `windows` or `target_os = "windows"` counts anywhere inside it, including
    under `all(...)` / `any(...)` and when rustfmt splits it over lines.
    Comments and string literals are removed first (`_without_literals`), so
    prose or a fixture about `cfg!(windows)` does not count.

    `gating` says whether the predicates decide if the test exists at all (its
    attributes, an enclosing module's). There a `not(...)` group selects the
    opposite platform and is removed first: `#[cfg(not(windows))]` marks a
    POSIX-only test. Inside a body every Windows predicate counts, negated or
    not, because either branch of `if cfg!(not(windows)) { return; }` or a
    `#[cfg(not(windows))]` statement leaves code that only Windows runs.
    """
    code = _without_literals(text).replace("\n", " ")
    for match in _CFG_OPEN.finditer(code):
        predicate = code[match.end() - 1 : _balanced(code, match.end() - 1)]
        if gating:
            predicate = _without_not_groups(predicate)
        if _WINDOWS_OPTION.search(predicate):
            return True
    return False


def _attributes_above(lines: list[str], index: int) -> str:
    """The attributes and comment lines directly above `lines[index]`.

    An attribute is collected whole: rustfmt splits a long one such as
    `#[cfg(all(windows, feature = "x"))]` over several lines, so from its
    closing `]` the scan walks up by bracket balance to the `#[` that opens it.
    """
    collected: list[str] = []
    i = index - 1
    while i >= 0:
        stripped = lines[i].strip()
        if stripped.startswith("//"):
            collected.insert(0, lines[i])
            i -= 1
            continue
        # An attribute may carry a trailing `// comment` after its `]`.
        if not _code(stripped).rstrip().endswith("]"):
            break
        depth = 0
        j = i
        while j >= 0:
            code = _code(lines[j])
            depth += code.count("]") - code.count("[")
            if depth <= 0 and code.strip().startswith("#["):
                break
            j -= 1
        if j < 0:
            break
        collected[:0] = lines[j : i + 1]
        i = j - 1
    return "\n".join(collected)


def _block_end(lines: list[str], start: int, indent: str) -> int:
    """Index of the rustfmt closing brace for the item opened on `lines[start]`."""
    if lines[start].rstrip().endswith("}") and "{" in lines[start]:
        return start
    for i in range(start + 1, len(lines)):
        if lines[i].rstrip() == f"{indent}}}":
            return i
    raise TaskError(f"no closing `{indent}}}` for the item at line {start + 1}; is the file rustfmt-formatted?")


def _inner_attributes(lines: list[str]) -> str:
    """The file's leading inner attributes (`#![...]`), each collected whole."""
    collected: list[str] = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("//"):
            i += 1
            continue
        if not _INNER_ATTR.match(lines[i]):
            break
        depth = 0
        j = i
        while j < len(lines):
            code = _code(lines[j])
            depth += code.count("[") - code.count("]")
            if depth <= 0:
                break
            j += 1
        collected.extend(lines[i : j + 1])
        i = j + 1
    return "\n".join(collected)


def _bracket_end(lines: list[str], start: int) -> int:
    """Index of the line that closes the first bracket opened on `lines[start]`,
    by bracket balance over the code without comments and literals."""
    window = 8
    while True:
        # Literals are read over a growing window, since one may span lines.
        code = _without_literals("\n".join(lines[start : start + window]))
        depth = 0
        opened = False
        line = start
        for c in code:
            if c == "\n":
                line += 1
            elif c in "([{":
                depth += 1
                opened = True
            elif c in ")]}":
                depth -= 1
                if opened and depth <= 0:
                    return line
        if start + window >= len(lines):
            raise TaskError(f"no closing bracket for the item at line {start + 1}")
        window *= 2


def _without_attributes(code: str) -> str:
    """`code` without its `#[...]` and `#![...]` attributes."""
    out: list[str] = []
    i = 0
    while True:
        match = _ATTRIBUTE_OPEN.search(code, i)
        if match is None:
            out.append(code[i:])
            return "".join(out)
        out.append(code[i : match.start()])
        depth, j = 0, match.end() - 1
        while j < len(code):
            depth += {"[": 1, "]": -1}.get(code[j], 0)
            j += 1
            if depth == 0:
                break
        i = j


def _split_leading_attributes(code: str, macro: str) -> tuple[str, str]:
    """An invocation of `macro` (code without comments and literals) split
    into the attributes its input opens with and the rest of its input."""
    inner = code.split(f"{macro}!", 1)[1].lstrip()[1:]
    attributes: list[str] = []
    while True:
        stripped = inner.lstrip()
        match = _ATTRIBUTE_OPEN.match(stripped)
        if match is None:
            return "\n".join(attributes), stripped
        depth, j = 0, match.end() - 1
        while j < len(stripped):
            depth += {"[": 1, "]": -1}.get(stripped[j], 0)
            j += 1
            if depth == 0:
                break
        attributes.append(stripped[:j])
        inner = stripped[j:]


def _invoked_test_name(code: str, macro: str) -> str | None:
    """The test an invocation of `macro` defines: the `fn` its input names,
    else the first identifier of its input after any attributes."""
    inner = _without_attributes(code.split(f"{macro}!", 1)[1])
    named = _FN_NAME.search(inner)
    if named:
        return named.group("name")
    first = _IDENT.search(inner)
    return first.group(0) if first else None


def _test_macros(scans: list[_FileScan]) -> set[str]:
    """The test-defining macros among `scans`' definitions: a macro whose
    body holds a `#[test]` attribute, or invokes another test-defining macro.
    The tests such a macro defines are invisible to a scan for `#[test]`
    above a `fn`, which is why its invocations are read as tests."""
    bodies: dict[str, str] = {}
    for scan in scans:
        bodies.update(scan.macros)
    found = {name for name, body in bodies.items() if any(_TEST_ATTR.match(line) for line in body.splitlines())}
    while True:
        more = {
            name
            for name, body in bodies.items()
            if name not in found and any(re.search(rf"\b{re.escape(m)}!", body) for m in found)
        }
        if not more:
            return found
        found |= more


def _scan(file: Path) -> _FileScan:
    """The test functions and file-module declarations in one source file."""
    lines = file.read_text(encoding="utf-8").splitlines()
    scan = _FileScan(inner_gated=_mentions_windows(_inner_attributes(lines), gating=True))
    # Open inline modules: (closing line index, name, whether the module is Windows-gated).
    stack: list[tuple[int, str, bool]] = []
    # The lines of a `macro_rules!` body are not items of this file.
    skip_through = -1
    for i, line in enumerate(lines):
        while stack and i > stack[-1][0]:
            stack.pop()
        if i <= skip_through:
            continue
        inline = tuple(name for _, name, _ in stack)
        in_gated_module = any(gated for _, _, gated in stack)
        mod = _MOD.match(line)
        if mod:
            end = _block_end(lines, i, mod.group("indent"))
            stack.append((end, mod.group("name"), _mentions_windows(_attributes_above(lines, i), gating=True)))
            continue
        decl = _MOD_DECL.match(line)
        if decl:
            attributes = _attributes_above(lines, i)
            path = _PATH_ATTR.search(attributes)
            scan.decls.append(
                _ModDecl(
                    decl.group("name"),
                    inline,
                    in_gated_module or _mentions_windows(attributes, gating=True),
                    path.group("path") if path else None,
                )
            )
            continue
        rules = _MACRO_RULES.match(line)
        if rules:
            skip_through = _bracket_end(lines, i)
            scan.macros[rules.group("name")] = _without_literals("\n".join(lines[i : skip_through + 1]))
            continue
        invocation = _INVOCATION.match(line)
        if invocation:
            # Recorded as a possible test, and scanned on: a `#[test]` fn
            # inside another macro's input (`proptest!`, `cfg_if!`) still
            # counts as one.
            end = _bracket_end(lines, i)
            text = "\n".join(lines[i : end + 1])
            code = _without_literals(text)
            name = _invoked_test_name(code, invocation.group("name"))
            if name is not None:
                # As for a `#[test]` fn: its attributes gate it, and its body
                # counts when it branches on the platform either way.
                leading, body = _split_leading_attributes(code, invocation.group("name"))
                windows = (
                    in_gated_module
                    or _mentions_windows(_attributes_above(lines, i), gating=True)
                    or _mentions_windows(leading, gating=True)
                    or _mentions_windows(body, gating=False)
                )
                test = _Test(inline, name, windows, i + 1, _without_literals(text, keep_words=False))
                scan.invocations.append(_Invocation(invocation.group("name"), test))
        value = _VALUE.match(line)
        if value:
            end = i
            while end < len(lines) - 1 and not _code(lines[end]).rstrip().endswith(";"):
                end += 1
            definition = _attributes_above(lines, i) + "\n" + "\n".join(lines[i : end + 1])
            # Either branch of a gated pair decides the value, so `not(...)` counts.
            if _mentions_windows(definition, gating=False):
                scan.platform_values.add(value.group("name"))
            continue
        fn = _FN.match(line)
        if not fn:
            continue
        attributes = _attributes_above(lines, i)
        if not any(_TEST_ATTR.match(a) for a in attributes.splitlines()):
            continue
        end = _block_end(lines, i, fn.group("indent"))
        body = "\n".join(lines[i : end + 1])
        windows = (
            in_gated_module
            or _mentions_windows(attributes, gating=True)
            or _mentions_windows(body, gating=False)
        )
        scan.tests.append(_Test(inline, fn.group("name"), windows, i + 1, _without_literals(body, keep_words=False)))
    return scan


def _resolve(file: Path, mod_rs: bool, decl: _ModDecl) -> Path | None:
    """The file rustc loads for `decl`, declared in `file` (None if it has none).

    A crate root, a `mod.rs` and a `#[path]` file own the directory they sit
    in; any other `name.rs` owns `name/`. Inline modules add a directory each.
    """
    owned = file.parent if mod_rs else file.parent / file.stem
    if decl.path is not None:
        base = owned.joinpath(*decl.inline) if decl.inline else file.parent
        candidate = base / decl.path
        return candidate if candidate.is_file() else None
    base = owned.joinpath(*decl.inline)
    for candidate in (base / f"{decl.name}.rs", base / decl.name / "mod.rs"):
        if candidate.is_file():
            return candidate
    return None


def _walk(target: Target, root: Path) -> tuple[list[WindowsTest], set[Path], set[str]]:
    """The Windows-specific tests compiled into `target`, every file it
    compiles, and the libtest path of every test in it.

    A test that names a platform value (`_FileScan.platform_values`) defined
    in any file of the target counts as Windows-specific too.
    """
    seen: set[Path] = set()
    # (file, module path to it, whether a declaration on the way is Windows-gated, its scan)
    scanned: list[tuple[Path, list[str], bool, _FileScan]] = []
    pending: list[tuple[Path, list[str], bool, bool]] = [(target.src_path, [], False, True)]
    while pending:
        file, prefix, gated, mod_rs = pending.pop(0)
        file = file.resolve()
        if file in seen or not file.is_file():
            continue
        seen.add(file)
        scan = _scan(file)
        gated = gated or scan.inner_gated
        scanned.append((file, prefix, gated, scan))
        for decl in scan.decls:
            child = _resolve(file, mod_rs, decl)
            if child is not None:
                child_mod_rs = decl.path is not None or child.name == "mod.rs"
                pending.append((child, [*prefix, *decl.inline, decl.name], gated or decl.gated, child_mod_rs))

    values = set().union(*(scan.platform_values for _, _, _, scan in scanned))
    test_macros = _test_macros([scan for _, _, _, scan in scanned])
    found: list[WindowsTest] = []
    paths: set[str] = set()
    for file, prefix, gated, scan in scanned:
        rel = file.relative_to(root.resolve()).as_posix()
        for test in scan.tests_with(test_macros):
            path = "::".join([*prefix, *test.inline, test.name])
            paths.add(path)
            if gated or test.windows or test.uses(values):
                found.append(WindowsTest(target, path, f"{rel}:{test.line}"))
    return found, seen, paths


def _kind(kinds: set[str]) -> str:
    if kinds & _LIB_KINDS:
        return LIB
    if "bin" in kinds:
        return BIN
    if "test" in kinds:
        return TEST
    return OTHER


def workspace_targets(root: Path) -> list[Target]:
    """Every target of every workspace package, as `cargo metadata` reports them."""
    out = capture(
        ["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1"],
        cwd=root,
        label="cargo metadata",
    )
    targets = []
    for package in json.loads(out)["packages"]:
        package_dir = Path(package["manifest_path"]).parent
        for t in package["targets"]:
            targets.append(
                Target(
                    package["name"],
                    _kind(set(t["kind"])),
                    t["name"],
                    Path(t["src_path"]),
                    package_dir,
                    tuple(t.get("required-features", ())),
                    t.get("test", True),
                )
            )
    if not targets:
        raise TaskError("cargo metadata lists no workspace target; this gate is reading the wrong tree")
    return targets


# The `cargo test` options a recipe line may carry and still run every test of
# the targets it selects. Anything else -- a positional test-name filter,
# `--no-run`, libtest arguments after `--`, `--target`, `--no-default-features`
# or an option this gate does not know -- may run fewer tests or none, so the
# line counts as running nothing.
_CARGO_VALUE_OPTIONS = {
    "-p", "--package", "--exclude", "--bin", "--test", "--example", "--bench",
    "-F", "--features", "-j", "--jobs", "--target-dir", "--color", "--message-format",
}
_CARGO_FLAGS = {
    "--no-fail-fast", "--workspace", "--all", "--all-features", "--lib", "--bins", "--tests",
    "--all-targets", "--examples", "--benches", "--doc", "--locked", "--frozen", "--offline",
    "-v", "--verbose", "-q", "--quiet",
}
# A shell operator: a line holding one runs more than one command, or hides a
# failure (`|| true`, a pipe, a background `&`).
_SHELL_OPERATOR = re.compile(r"[;&|]|\$\(|`")


@dataclass
class _CargoTest:
    """One `cargo test` invocation in a recipe, reduced to what selects targets."""

    packages: set[str] = field(default_factory=set)
    workspace: bool = False
    excluded: set[str] = field(default_factory=set)
    features: set[str] = field(default_factory=set)
    all_features: bool = False
    # (kind, name) names one target, (LIB, None) is `--lib`, and (kind, ALL_OF_KIND)
    # is a whole-kind flag (`--bins`, `--tests`, `--all-targets`); empty means
    # cargo's default
    filters: set[tuple[str, str | None]] = field(default_factory=set)

    def runs(self, target: Target) -> bool:
        if self.workspace:
            if target.package in self.excluded:
                return False
        elif target.package not in self.packages:
            return False
        if not self.all_features and not set(target.required_features) <= self.features:
            return False
        if target.kind == OTHER:
            return False
        if not self.filters:
            # cargo test's default: the lib, bins and integration tests that
            # do not set `test = false`.
            return target.test
        # A flag that names the target runs it whatever its `test` flag. A
        # whole-kind flag is credited only with the targets that do not set
        # `test = false`, which is what cargo's own selection for it never
        # exceeds.
        if (target.kind, None) in self.filters or (target.kind, target.name) in self.filters:
            return True
        return (target.kind, ALL_OF_KIND) in self.filters and target.test


def _command_words(line: str) -> list[str] | None:
    """`line` as one plain command's words, its leading `VAR=value` assignments
    dropped; None when it is not one plain command (a shell operator, a
    substitution, a make or shell variable, unbalanced quotes)."""
    if _SHELL_OPERATOR.search(line) or "$" in line:
        return None
    try:
        words = shlex.split(line)
    except ValueError:
        return None
    while words and re.fullmatch(r"\w+=\S*", words[0]):
        words.pop(0)
    return words


def _cargo_test(line: str) -> _CargoTest | None:
    """The `cargo test` invocation a recipe line runs, when the line provably
    executes every test of the targets it selects and fails make when one fails.

    Everything else counts as running nothing: a line make ignores the failure
    of (`-` prefix), a compound line, a script, and an invocation with any word
    outside `_CARGO_VALUE_OPTIONS` / `_CARGO_FLAGS`. A Windows-specific test
    that then appears unrun stays in the selection, which is the safe direction.
    """
    line = line.lstrip("@")
    if line.startswith("-"):
        return None
    words = _command_words(line)
    if not words or words[0] != "cargo":
        return None
    rest = words[1:]
    if rest and rest[0].startswith("+"):
        rest = rest[1:]
    if not rest or rest[0] != "test":
        return None
    invocation = _CargoTest()
    i = 1
    while i < len(rest):
        word = rest[i]
        option, eq, inline = word.partition("=")
        if word.startswith("-p") and len(word) > 2 and not word.startswith("--"):
            option, value = "-p", word[2:]
        elif option in _CARGO_VALUE_OPTIONS:
            if eq:
                value = inline
            elif i + 1 < len(rest):
                i += 1
                value = rest[i]
            else:
                return None
        elif word in _CARGO_FLAGS:
            value = None
        else:
            return None
        if option in ("-p", "--package"):
            invocation.packages.add(value)
        elif option == "--exclude":
            invocation.excluded.add(value)
        elif option in ("-F", "--features"):
            invocation.features |= set(filter(None, re.split(r"[,\s]+", value)))
        elif option in ("--bin", "--test"):
            invocation.filters.add((option[2:], value))
        elif option in ("--example", "--bench", "--examples", "--benches", "--doc"):
            invocation.filters.add((OTHER, value))
        elif word in ("--workspace", "--all"):
            invocation.workspace = True
        elif word == "--all-features":
            invocation.all_features = True
        elif word == "--lib":
            invocation.filters.add((LIB, None))
        elif word == "--bins":
            invocation.filters.add((BIN, ALL_OF_KIND))
        elif word == "--tests":
            invocation.filters.add((TEST, ALL_OF_KIND))
        elif word == "--all-targets":
            invocation.filters |= {(LIB, ALL_OF_KIND), (BIN, ALL_OF_KIND), (TEST, ALL_OF_KIND)}
        i += 1
    return invocation if invocation.packages or invocation.workspace else None


# Step keys that do not decide whether, or where, the step's command runs.
_NEUTRAL_STEP_KEYS = {"env", "timeout-minutes", "shell"}
# An `if:` that holds on every run, as `_ci_job_parity` accepts one.
_ALWAYS = {"always()", "${{ always() }}"}
# `make` options that change neither which Makefile is read nor whether the
# recipes run and fail the build.
_MAKE_NEUTRAL_OPTIONS = re.compile(r"-j\d*|--jobs(?:=\d+)?|-s|--silent|--quiet|--no-print-directory|\d+")


def gating_make_targets(step: RunStep) -> set[str]:
    """The make targets `step` runs such that each one's failure fails the job.

    A step credits nothing when it may not run or may not gate: an `if:` other
    than `always()`, `continue-on-error` other than `false`, a
    `working-directory` or any other key outside `_NEUTRAL_STEP_KEYS`, a script
    of more than one command (the Windows default shell, pwsh, reports only
    the last one's exit code), a compound command, or a `make` option that
    could skip or redirect the recipes (`-n`, `-k`, `-i`, `-C`, ...).
    The selection's coverage and the plumbing check both read steps through
    this predicate.
    """
    for key, value in step.settings:
        if key == "if" and value in _ALWAYS:
            continue
        if key == "continue-on-error" and value == "false":
            continue
        if key not in _NEUTRAL_STEP_KEYS:
            return set()
    if "\n" in step.run:
        return set()
    words = _command_words(step.run)
    if not words or words[0] != "make":
        return set()
    targets = set()
    for word in words[1:]:
        if word.startswith("-") or word.isdigit():
            if not _MAKE_NEUTRAL_OPTIONS.fullmatch(word):
                return set()
        elif "=" not in word:
            targets.add(word)
    return targets


def run_elsewhere(root: Path, targets: list[Target]) -> dict[Target, str]:
    """The targets another make target of every Windows job runs, each with
    the first such make target.

    Read from the job's `run:` steps through `gating_make_targets` and those
    make targets' recipes through `_cargo_test`; a recipe line either cannot
    vouch for runs nothing. A target counts only when the job of every
    workflow in `WORKFLOWS` runs it.
    """
    makefile = root / MAKEFILE
    if not makefile.is_file():
        raise TaskError(f"{MAKEFILE} is missing; this gate is looking at the wrong tree")
    makefile_text = makefile.read_text(encoding="utf-8")
    covered: dict[Target, str] | None = None
    for workflow in WORKFLOWS:
        path = root / workflow
        if not path.is_file():
            raise TaskError(f"{workflow} is missing; this gate is looking at the wrong tree")
        make = []
        for step in run_steps(path.read_text(encoding="utf-8"), workflow):
            make += sorted(gating_make_targets(step) - {MAKE_TARGET} - set(make))
        here: dict[Target, str] = {}
        for name in make:
            for line in _recipe(makefile_text, name):
                invocation = _cargo_test(line)
                if invocation is None:
                    continue
                for target in targets:
                    if invocation.runs(target):
                        here.setdefault(target, name)
        covered = here if covered is None else {t: m for t, m in covered.items() if t in here}
    return covered or {}


def select(root: Path, targets: list[Target] | None = None) -> Selection:
    """Where each Windows-specific test runs: in a target another make target
    of the Windows job runs, or in the targets `make test-windows-selection`
    runs, which are every other target with a Windows-specific test plus
    `ALSO_ON_WINDOWS`."""
    if targets is None:
        targets = workspace_targets(root)

    tests: list[WindowsTest] = []
    compiled: set[Path] = set()
    paths: dict[Target, set[str]] = {}
    for target in targets:
        found, seen, paths[target] = _walk(target, root)
        tests += found
        compiled |= seen

    unrunnable = [t for t in tests if t.target.kind == OTHER]
    if unrunnable:
        raise TaskError(
            "Windows-specific tests in targets `cargo test` does not run (a bench, an example "
            "or a build script):\n  "
            + "\n  ".join(f"{t.source}: {t.target.package} {t.target.name} {t.path}" for t in unrunnable)
            + "\nMove each into the package's lib or an integration test, so the Windows job can run it."
        )

    # A Windows test in a file no target compiles means the walk misread a
    # `mod` declaration (or the file is dead). Either way the selection
    # cannot vouch for it, so refuse rather than pass without it.
    # A file's tests may come from a test macro another file of its package
    # defines, compiled or not, so the macros are those of the whole package.
    unplaced = []
    for package_dir in sorted({t.package_dir for t in targets}):
        scans = {
            file: _scan(file)
            for directory in ("src", "tests")
            for file in sorted((package_dir / directory).rglob("*.rs"))
        }
        package_macros = _test_macros(list(scans.values()))
        for file, scan in scans.items():
            if file.resolve() in compiled:
                continue
            if any(
                scan.inner_gated or test.windows or test.uses(scan.platform_values)
                for test in scan.tests_with(package_macros)
            ):
                unplaced.append(file.resolve().relative_to(root.resolve()).as_posix())
    if unplaced:
        raise TaskError(
            "Windows-specific tests in files that no workspace target compiles, as far as this "
            "gate can follow `mod` declarations:\n  "
            + "\n  ".join(unplaced)
            + "\nDeclare the file from a target (or remove it), so the Windows job can run it."
        )

    for kind, what in ((LIB, "lib"), (TEST, "integration")):
        if not any(t.target.kind == kind for t in tests):
            raise TaskError(
                f"found no Windows-specific test in any workspace {what} target; the scan has "
                "stopped recognising them and would pass having checked nothing."
            )

    by_key = {(t.package, t.kind, t.name): t for t in targets}
    missing = [f"{p} {n}" for p, n in ALSO_ON_WINDOWS if (p, TEST, n) not in by_key]
    if missing:
        raise TaskError(
            f"ALSO_ON_WINDOWS names {', '.join(f'`{m}`' for m in missing)}, which is not a "
            "workspace integration target; update the list in "
            "tools/ovtasks/_windows_test_selection.py."
        )

    elsewhere = run_elsewhere(root, targets)
    wanted = {t.target for t in tests} | {by_key[(p, TEST, n)] for p, n in ALSO_ON_WINDOWS}
    chosen = sorted(
        (t for t in wanted if t not in elsewhere), key=lambda t: (t.package, t.kind != LIB, t.kind, t.name)
    )
    featured = [t.label() for t in chosen if t.required_features]
    if featured:
        raise TaskError(
            f"{', '.join(f'`{n}`' for n in featured)}: these targets require features "
            "(`required-features`) that the Windows selection does not enable. Run them from a "
            "make target the Windows job calls, with the features, or drop the requirement."
        )

    # What cargo runs: its target flags apply to every package given.
    packages = {t.package for t in chosen}
    flags = {(t.kind, None if t.kind == LIB else t.name) for t in chosen}
    runs = [t for t in targets if t.package in packages and (t.kind, None if t.kind == LIB else t.name) in flags]
    # The runner tells test binaries apart by their stem and root source file;
    # two that share both would make one's results count for the other.
    clashes: dict[tuple[str, str], list[Target]] = {}
    for t in runs:
        clashes.setdefault((t.binary(), t.source()), []).append(t)
    ambiguous = [group for group in clashes.values() if len(group) > 1]
    if ambiguous:
        raise TaskError(
            "the Windows selection runs test binaries it cannot tell apart in cargo's output: "
            + "; ".join(" and ".join(f"`{t.label()}`" for t in group) for group in ambiguous)
            + ". Rename one of the targets."
        )
    return Selection(tests, chosen, elsewhere, runs, _known_failing(runs, paths, tests))


def _known_failing(
    runs: list[Target], paths: dict[Target, set[str]], tests: list[WindowsTest]
) -> dict[tuple[Target, str], str]:
    """`KNOWN_FAILING` resolved against the targets the selection runs; raises
    on an entry for a Windows-specific test, an entry without an issue, a stale
    entry, or an ambiguous `--skip`."""
    by_key = {(t.package, t.short()): t for t in runs}
    windows = {(t.target, t.path) for t in tests}
    resolved: dict[tuple[Target, str], str] = {}
    problems = []
    for (package, short, path), issue in sorted(KNOWN_FAILING.items()):
        entry = f"`{package} {short} {path}`"
        if not _ISSUE_REF.fullmatch(issue or ""):
            problems.append(f"{entry} names no tracking issue (`#<number>`), got {issue!r}")
            continue
        target = by_key.get((package, short))
        if target is None or path not in paths.get(target, set()):
            problems.append(
                f"{entry} ({issue}) is stale: no target the selection runs has that test. "
                "Delete the entry (its fix lands by deleting it)."
            )
            continue
        if (target, path) in windows:
            problems.append(
                f"{entry} ({issue}) is a Windows-specific test, which must run on Windows: fix it "
                "(or the code it tests) rather than excluding it."
            )
            continue
        others = [t.label() for t in runs if t != target and path in paths.get(t, set())]
        if others:
            problems.append(
                f"{entry} ({issue}) has a path that {', '.join(f'`{o}`' for o in others)} also has; "
                "`--skip` would skip it there too."
            )
            continue
        resolved[(target, path)] = issue
    if problems:
        raise TaskError("KNOWN_FAILING in tools/ovtasks/_windows_test_selection.py:\n  " + "\n  ".join(problems))
    return resolved


def _recipe(makefile_text: str, target: str) -> list[str]:
    """The recipe lines of `target`, without their leading tab."""
    header = re.search(rf"^{re.escape(target)}[ \t]*:[^=\n]*$", makefile_text, re.MULTILINE)
    if header is None:
        return []
    recipe = []
    for line in makefile_text[header.end() :].lstrip("\n").splitlines():
        if not line.startswith("\t"):
            break
        recipe.append(line[1:].strip())
    return recipe


def _job_body(workflow_text: str, workflow: Path, job: str = JOB) -> list[str]:
    """The raw lines of `job` (the `c-source-windows` job by default), after its header."""
    header = re.search(rf"^  {re.escape(job)}:\s*$", workflow_text, re.MULTILINE)
    if header is None:
        raise TaskError(f"{workflow} has no `{job}` job; this gate is reading the wrong workflow")
    rest = workflow_text[header.end() :]
    next_job = re.search(r"^  \S", rest, re.MULTILINE)
    return (rest[: next_job.start()] if next_job else rest).splitlines()


@dataclass(frozen=True)
class RunStep:
    """One `run:` step of a job, reduced to what decides what it executes."""

    run: str  # the shell script: one command line per `\n`, whitespace collapsed
    settings: tuple[tuple[str, str], ...]  # every other key but `name`/`id`, sorted

    def describe(self) -> str:
        extra = "".join(f" [{key}: {value}]" for key, value in self.settings)
        return "`" + self.run.replace("\n", " \u23ce ") + "`" + extra


def _without_comment(text: str) -> str:
    """`text` without a YAML `#` comment; a `#` inside quotes or a word stays."""
    quote = None
    for i, c in enumerate(text):
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "#" and (i == 0 or text[i - 1].isspace()):
            return text[:i].rstrip()
    return text.rstrip()


def _unquoted(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _step_blocks(body: list[str]) -> list[list[str]]:
    """Each step of the job's `steps:` list as its own lines, comments dropped.

    The item's `-` is blanked so every key of a step sits at one indentation.
    Textual, like the rest of this gate: the workflows keep block style.
    """
    start = next((i for i, line in enumerate(body) if line.strip() == "steps:"), None)
    if start is None:
        return []
    steps_indent = _indent(body[start])
    blocks: list[list[str]] = []
    item_indent = None
    for line in body[start + 1 :]:
        if not line.strip():
            # Kept: a blank line inside a folded `run: >` block is a line break.
            if blocks:
                blocks[-1].append("")
            continue
        if line.strip().startswith("#"):
            continue
        indent = _indent(line)
        if indent <= steps_indent:
            break
        if line.lstrip().startswith("-") and item_indent in (None, indent):
            item_indent = indent
            blocks.append([])
            line = line[:indent] + " " + line[indent + 1 :]
        if blocks:
            blocks[-1].append(_without_comment(line))
    return blocks


def _keys(lines: list[str]) -> dict[str, list[str]]:
    """The mapping keys at the shallowest indentation of `lines`, each with the
    stripped lines under it (its inline value first). Blank lines stay as ""."""
    content = [line for line in lines if line.strip()]
    if not content:
        return {}
    key_indent = min(_indent(line) for line in content)
    keys: dict[str, list[str]] = {}
    current = None
    for line in lines:
        key = re.match(r"([\w-]+):(?:\s+(.*))?$", line.strip())
        if line.strip() and _indent(line) == key_indent and key:
            current = key.group(1)
            keys[current] = [key.group(2)] if key.group(2) else []
        elif current is not None:
            keys[current].append(line.strip())
    return keys


def _settings(keys: dict[str, list[str]], skip: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    """`keys` but `skip`, normalised: quotes, comments, entry order and blank
    lines do not count."""
    settings = []
    for key, value in sorted(keys.items()):
        if key in skip:
            continue
        entries = []
        for entry in filter(None, value):
            pair = re.match(r"([\w.-]+):\s*(.*)$", entry)
            entries.append(f"{pair.group(1)}={_unquoted(pair.group(2))}" if pair else _unquoted(entry))
        settings.append((key, " ".join(sorted(entries))))
    return tuple(settings)


# A block scalar header: `|` (literal) or `>` (folded), with an optional
# chomping (`+`/`-`) and indentation indicator in either order.
_BLOCK_HEADER = re.compile(r"(?P<style>[|>])(?:[+-]?\d?|\d[+-])")


# The escapes a double-quoted YAML scalar can carry in a shell command.
_DOUBLE_QUOTED_ESCAPES = {"\\": "\\", '"': '"', "/": "/", "n": "\n", "t": "\t", " ": " ", "0": "\0"}


def _quoted_scalar(text: str) -> str:
    """The value of a single- or double-quoted YAML scalar, its quotes removed
    and its escapes applied (`''` in the single-quoted form, backslash escapes
    in the double-quoted one); `text` itself when it is not quoted."""
    if len(text) < 2 or text[0] != text[-1] or text[0] not in "\"'":
        return text
    inner = text[1:-1]
    if text[0] == "'":
        return inner.replace("''", "'")
    out, i = [], 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner):
            out.append(_DOUBLE_QUOTED_ESCAPES.get(inner[i + 1], inner[i : i + 2]))
            i += 2
        else:
            out.append(inner[i])
            i += 1
    return "".join(out)


def _script(run: list[str]) -> str:
    """The shell script a `run:` value hands the shell, one command line per `\\n`.

    A literal block (`|`) keeps each line as its own command line. A folded
    block (`>`) and a plain or quoted scalar join their lines with spaces into
    one command line, breaking only at a blank line, so a `make` word on its
    own line there is an argument of the line before it, not a command. A
    quoted scalar then loses its quotes and has its escapes applied, so
    `run: "make x"` runs `make x` as Actions does. More-indented lines in a
    folded block, which YAML keeps as line breaks, are joined like the rest;
    the workflows do not use them.
    """
    header = _BLOCK_HEADER.fullmatch(run[0]) if run else None
    body = run[1:] if header else run
    if header and header.group("style") == "|":
        lines = body
    else:
        lines, current = [], []
        for line in [*body, ""]:
            if line:
                current.append(line)
            elif current:
                lines.append(" ".join(current))
                current = []
        if not header:
            lines = _quoted_scalar("\n".join(lines)).split("\n")
    return "\n".join(collapsed for line in lines if (collapsed := " ".join(line.split())))


def _run_step(block: list[str]) -> RunStep | None:
    """The block's `run:` step, or None for a `uses:` step."""
    keys = _keys(block)
    run = keys.pop("run", None)
    if run is None:
        return None
    return RunStep(_script(run), _settings(keys, ("name", "id")))


def run_steps(workflow_text: str, workflow: Path, job: str = JOB) -> list[RunStep]:
    """The `run:` steps of the workflow's `job` (the `c-source-windows` job by default)."""
    blocks = _step_blocks(_job_body(workflow_text, workflow, job))
    if not blocks:
        raise TaskError(f"{workflow}'s `{job}` job has no steps; this gate is reading the wrong workflow")
    return [step for block in blocks if (step := _run_step(block)) is not None]


# Options of `make` that take their argument as the next word.
_MAKE_ARG_OPTIONS = {"-C", "-f", "-I", "-j", "-l", "-o", "-W", "--directory", "--file", "--makefile"}


def make_targets(command: str) -> set[str]:
    """The targets every `make` invocation in a shell script names."""
    targets: set[str] = set()
    for part in re.split(r"&&|\|\||[;|\n]", command):
        words = part.split()
        while words and re.fullmatch(r"\w+=\S*", words[0]):
            words.pop(0)
        if not words or words[0] != "make":
            continue
        skip = False
        for word in words[1:]:
            if skip:
                skip = False
            elif word.startswith("-"):
                skip = word in _MAKE_ARG_OPTIONS
            elif "=" not in word:
                targets.add(word)
    return targets


def check_plumbing(root: Path) -> None:
    """The make target runs the selection, and both Windows jobs run the make target."""
    makefile = root / MAKEFILE
    if not makefile.is_file():
        raise TaskError(f"{MAKEFILE} is missing; this gate is looking at the wrong tree")
    recipe = _recipe(makefile.read_text(encoding="utf-8"), MAKE_TARGET)
    if recipe != [f"$(OV)/{RUNNER}"]:
        raise TaskError(
            f"{MAKEFILE}'s `{MAKE_TARGET}` recipe is {recipe or 'missing'}; it must be exactly "
            f"`$(OV)/{RUNNER}`, which runs the selection derived from the tests. "
            "Anything else lets the Windows jobs run a different set."
        )
    for workflow in WORKFLOWS:
        path = root / workflow
        if not path.is_file():
            raise TaskError(f"{workflow} is missing; this gate is looking at the wrong tree")
        text = path.read_text(encoding="utf-8")
        steps = run_steps(text, workflow)
        commands = [command for step in steps for command in step.run.split("\n")]
        runs = [step for step in steps if any(MAKE_TARGET in make_targets(c) for c in step.run.split("\n"))]
        if len(runs) != 1:
            raise TaskError(
                f"{workflow}'s `{JOB}` job runs `make {MAKE_TARGET}` in {len(runs)} steps; it must run "
                "it exactly once, so the job executes the Windows-specific tests."
            )
        if MAKE_TARGET not in gating_make_targets(runs[0]):
            raise TaskError(
                f"{workflow}'s `{JOB}` job runs `make {MAKE_TARGET}` in a step that may not run it or "
                f"may not fail on it ({runs[0].describe()}); it must be the step's only command, with "
                "no `if:` other than `always()`, no `continue-on-error`, and no `make` option that "
                "skips or redirects the recipe."
            )
        direct = [command for command in commands if _DIRECT_CARGO_TEST.search(command)]
        if direct:
            raise TaskError(
                f"{workflow}'s `{JOB}` job runs tests outside a make target: "
                + "; ".join(f"`{d}`" for d in direct)
                + ". Windows-specific tests are selected in tools/ovtasks/_windows_test_selection.py "
                "and run by make targets, so both workflows run the same set."
            )


def validate() -> None:
    root = repo_root()
    check_plumbing(root)
    chosen = select(root)
    print(f"{len(chosen.tests)} Windows-specific tests in the workspace, each run by the `{JOB}` jobs:")
    for t in sorted(chosen.tests, key=lambda t: (chosen.where(t.target), t.target.label(), t.path)):
        print(f"  make {chosen.where(t.target)}: {t.target.label()} {t.path}  [{t.source}]")
    credited = sorted(set(chosen.elsewhere.values()))
    if credited:
        print(
            f"Tests listed under make {', make '.join(credited)} are vouched for by that recipe "
            "(package, target filters, required-features), not matched against its test output."
        )
    print_excluded(chosen)


def print_excluded(chosen: Selection) -> None:
    """The portable tests the selection compiles but does not run, each with its issue."""
    print(f"Portable tests known to fail on Windows, compiled but not run ({len(chosen.excluded)}):")
    for (target, path), issue in sorted(chosen.excluded.items(), key=lambda item: (item[0][0].label(), item[0][1])):
        print(f"  {issue}: {target.label()} {path}")
