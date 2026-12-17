# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Compile the C sources with clang's type-mismatch errors, syntax only.

gcc cannot see one pointer-type mismatch MSVC rejects (C4133): a function
returning an enum assigned to a pointer whose function returns `uint32_t`.
gcc gives an enum without negative values the type `unsigned int`, so the two
function types are compatible there. Clang reports the case under
`-Wincompatible-function-pointer-types-strict`. This task runs clang over the
repository's C translation units with `_repo.C_TYPE_MISMATCH_ERRORS` and
`_repo.CLANG_C_TYPE_MISMATCH_ERRORS`, so such a mistake fails on Linux as it
does on Windows and macOS. Only those errors are turned on, since the point is
type parity with MSVC, not clang's whole warning set.

What is compiled is derived from the tree, not listed by hand:

- every git-tracked `.c` file except the MSVC-only ones (`_MSVC_ONLY`);
- each once as it is, and once more per `OVC_*` switch it tests (`#ifdef`,
  `#ifndef`, `defined(...)`), itself or in a repository header it includes,
  directly or through another header. A switch the file or a header it
  includes defines is not one. This reaches every test-only branch a build
  turns on (the `*_TEST_MAIN` suites, `OVC_ABI_ALLOC_FAILURE_TEST`, the
  inspect fixture, the test hooks) without a list to keep in step with the
  builds.

Branches only `_WIN32` compiles are outside it: there MSVC itself is the
compiler whose rejections this check mirrors. A switch that needs a value
takes it from `_SWITCH_VALUES`, and a file that needs a switch to compile at
all names it in `_REQUIRED_SWITCHES`.

The compiler is `$CLANG`, else `clang`, and must be clang 16 or later. A
missing or older clang is an error, never a skip: CI pins it through
`.github/actions/pinned-cxx-toolchain`, and a local run says how to install it.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from _repo import (
    CLANG_C_TYPE_MISMATCH_ERRORS,
    C_TYPE_MISMATCH_ERRORS,
    TaskError,
    capture,
    git_tracked_files,
    repo_root,
)

# The first clang with -Wincompatible-function-pointer-types-strict.
MIN_CLANG_MAJOR = 16
_INSTALL_HINT = (
    f"install clang {MIN_CLANG_MAJOR} or later (Debian/Ubuntu: "
    "`sudo apt-get install clang-18`) and set CLANG to it, e.g. CLANG=clang-18"
)

_INCLUDE_DIRS = (Path("ovstorage-c-source/include"), Path("ovstorage-c-source/src"))
_POSIX_DEFINES = (
    "-D_POSIX_C_SOURCE=200809L",
    "-D_XOPEN_SOURCE=700",
    "-D_FILE_OFFSET_BITS=64",
)
# Files only an MSVC build compiles; they `#error` anywhere else.
_MSVC_ONLY = {"crt_leak_probe.c"}
# Switches that carry a value, as the builds that set them give it.
_SWITCH_VALUES = {
    "OVC_ABI_FREE": "ovc_test_abi_free",
    "OVC_TWO_COPY_PREFIX": "ovc_parity_",
}
# Switches a file needs in every configuration, as its build always sets them.
_REQUIRED_SWITCHES = {"two_copy_shim.c": ("OVC_TWO_COPY_PREFIX",)}
# A file whose build compiles it under a later standard than C99.
_STANDARDS = {"handoff_c_driver.c": "-std=c11"}

_SWITCH_TEST = re.compile(r"(?:\bdefined\s*\(?\s*|^\s*#\s*ifn?def\s+)(OVC_[A-Z0-9_]+)", re.M)
_SWITCH_DEFINE = re.compile(r"^\s*#\s*define\s+(OVC_[A-Z0-9_]+)", re.M)
_LOCAL_INCLUDE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.M)


def clang_compiler() -> str:
    """The clang to use: `$CLANG`, else `clang`, checked to be clang
    `MIN_CLANG_MAJOR` or later."""
    compiler = os.environ.get("CLANG") or "clang"
    if shutil.which(compiler) is None:
        raise TaskError(f"`{compiler}` is not on PATH; {_INSTALL_HINT}")
    version = capture([compiler, "--version"], label=f"{compiler} --version")
    match = re.search(r"clang version (\d+)", version)
    if match is None:
        raise TaskError(f"`{compiler}` is not clang ({version.splitlines()[0]}); {_INSTALL_HINT}")
    if int(match.group(1)) < MIN_CLANG_MAJOR:
        raise TaskError(f"`{compiler}` is clang {match.group(1)}; {_INSTALL_HINT}")
    return compiler


def switches(path: Path, headers: dict[str, list[Path]]) -> set[str]:
    """The `OVC_*` switches `path` and the repository headers it includes
    (by `#include "..."`, followed through headers) test, less those any of
    them defines. `headers` maps a header's file name to the repository's
    files of that name, for an include not found next to the including file."""
    tested: set[str] = set()
    defined: set[str] = set()
    pending = [path]
    seen: set[Path] = set()
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        text = current.read_text(encoding="utf-8", errors="replace")
        tested |= set(_SWITCH_TEST.findall(text))
        defined |= set(_SWITCH_DEFINE.findall(text))
        for name in _LOCAL_INCLUDE.findall(text):
            local = (current.parent / name).resolve()
            pending.extend([local] if local.is_file() else headers.get(Path(name).name, []))
    return tested - defined


def _flag(switch: str) -> str:
    value = _SWITCH_VALUES.get(switch)
    return f"-D{switch}" if value is None else f"-D{switch}={value}"


def compilations(root: Path) -> list[list[str]]:
    """The argument lists after the compiler, one per TU and configuration."""
    tracked = git_tracked_files(root)
    units = [root / f for f in tracked if f.endswith(".c") and Path(f).name not in _MSVC_ONLY]
    if not units:
        raise TaskError("found no C translation units to check")
    headers: dict[str, list[Path]] = {}
    for f in tracked:
        if f.endswith(".h"):
            headers.setdefault(Path(f).name, []).append((root / f).resolve())
    base = [
        "-std=c99",
        "-fsyntax-only",
        *C_TYPE_MISMATCH_ERRORS,
        *CLANG_C_TYPE_MISMATCH_ERRORS,
        *_POSIX_DEFINES,
        *(f"-I{root / d}" for d in _INCLUDE_DIRS),
    ]
    result = []
    for unit in sorted(units):
        required = _REQUIRED_SWITCHES.get(unit.name, ())
        common = [
            *base,
            *((_STANDARDS[unit.name],) if unit.name in _STANDARDS else ()),
            f"-I{unit.parent}",
            *(_flag(s) for s in required),
        ]
        result.append([*common, str(unit)])
        for switch in sorted(switches(unit.resolve(), headers) - set(required)):
            result.append([*common, _flag(switch), str(unit)])
    return result


def run(root: Path | None = None) -> None:
    root = repo_root() if root is None else root
    compiler = clang_compiler()
    print(capture([compiler, "--version"]).splitlines()[0], flush=True)
    jobs = compilations(root)

    def compile_one(args: list[str]) -> tuple[list[str], subprocess.CompletedProcess]:
        return args, subprocess.run([compiler, *args], capture_output=True, text=True, check=False)

    failures: list[str] = []
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        for args, completed in pool.map(compile_one, jobs):
            if completed.returncode != 0:
                defines = " ".join(a for a in args if a.startswith("-DOVC_"))
                failures.append(f"{args[-1]} {defines}".rstrip() + "\n" + completed.stderr.strip())
    if failures:
        raise TaskError(
            f"clang rejects {len(failures)} of {len(jobs)} C compilations with the type-mismatch "
            "errors MSVC enforces:\n\n" + "\n\n".join(failures)
        )
    print(f"clang type-mismatch check: {len(jobs)} C compilations clean", flush=True)
