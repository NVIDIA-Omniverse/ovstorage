# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the clang type-mismatch check (`make c-source-clang-types`).

It must fail, never skip, without a clang that has the strict function-pointer
error, and it must cover every preprocessor configuration of the C sources the
gcc and clang builds compile.
"""

import pytest

import _c_type_parity as check
from _c_source_examples import _EMBEDDED_SUITE_MODULES
from _repo import CLANG_C_TYPE_MISMATCH_ERRORS, C_TYPE_MISMATCH_ERRORS, TaskError, repo_root


def test_a_missing_clang_fails_with_how_to_install(monkeypatch):
    monkeypatch.setenv("CLANG", "no-such-clang-anywhere")
    with pytest.raises(TaskError, match="not on PATH; install clang 16 or later"):
        check.clang_compiler()


@pytest.mark.parametrize(
    "version, message",
    [
        ("Ubuntu clang version 15.0.7\nTarget: x86_64-pc-linux-gnu\n", "is clang 15"),
        ("gcc (Ubuntu 13.3.0) 13.3.0\n", "is not clang"),
    ],
)
def test_an_older_clang_or_another_compiler_fails(monkeypatch, version, message):
    monkeypatch.setenv("CLANG", "cc")
    monkeypatch.setattr(check.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(check, "capture", lambda args, label=None: version)
    with pytest.raises(TaskError, match=message):
        check.clang_compiler()


def test_clang_16_or_later_is_used(monkeypatch):
    monkeypatch.setenv("CLANG", "clang-18")
    monkeypatch.setattr(check.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(check, "capture", lambda args, label=None: "Ubuntu clang version 18.1.3 (1ubuntu1)\n")
    assert check.clang_compiler() == "clang-18"


def _configurations(jobs):
    """(file name, the OVC_ switches set) for each compilation."""
    return {
        (args[-1].rsplit("/", 1)[-1], tuple(a for a in args if a.startswith("-DOVC_")))
        for args in jobs
    }


def test_every_tracked_tu_is_compiled_in_every_configuration_it_tests():
    jobs = check.compilations(repo_root())
    for args in jobs:
        for flag in (*C_TYPE_MISMATCH_ERRORS, *CLANG_C_TYPE_MISMATCH_ERRORS, "-fsyntax-only"):
            assert flag in args
    seen = _configurations(jobs)
    expected = {
        ("streams_c.c", ()),
        ("streams_c.c", ("-DOVC_INSPECT_FIXTURE",)),
        ("streams_c.c", ("-DOVC_ABI_ALLOC_FAILURE_TEST",)),
        ("leak_contracts_main.c", ("-DOVC_ABI_ALLOC_FAILURE_TEST",)),
        ("plat.c", ("-DOVC_ABI_ALLOC_FAILURE_TEST",)),
        ("dispatch.c", ("-DOVC_MAPPED_READ_TEST_HOOKS",)),
        ("dispatch.c", ("-DOVC_DISPATCH_TEST_PAYLOAD_BUFFERS",)),
        ("two_copy_shim.c", ("-DOVC_TWO_COPY_PREFIX=ovc_parity_",)),
        ("plugin_host.c", ()),
        ("handoff_c_driver.c", ()),
        ("handoff_c_source_producer.c", ()),
        ("watch_defaults_c.c", ()),
        *((f"{module}.c", (f"-DOVC_{module.upper()}_TEST_MAIN",)) for module in _EMBEDDED_SUITE_MODULES),
    }
    assert expected <= seen, sorted(expected - seen)
    assert not any(name == "crt_leak_probe.c" for name, _ in seen)


def test_a_switch_tested_in_an_included_header_is_a_configuration(tmp_path, monkeypatch):
    (tmp_path / "inner.h").write_text("#if defined(OVC_DEEP)\n#endif\n#define OVC_GUARD_H 1\n", encoding="utf-8")
    (tmp_path / "outer.h").write_text('#include "inner.h"\n#ifdef OVC_GUARD_H\n#endif\n', encoding="utf-8")
    (tmp_path / "unit.c").write_text(
        '#define OVC_OWN 1\n#include "outer.h"\n#if defined(OVC_OWN) || defined(OVC_LOCAL)\n#endif\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(check, "git_tracked_files", lambda root: ["unit.c", "inner.h", "outer.h"])
    assert _configurations(check.compilations(tmp_path)) == {
        ("unit.c", ()),
        ("unit.c", ("-DOVC_DEEP",)),
        ("unit.c", ("-DOVC_LOCAL",)),
    }
