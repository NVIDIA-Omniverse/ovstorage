# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the C runtime's thread-start gate.

The gate passes on the live tree, so these drive its scanner with synthetic
sources: a thread start or a system-pool submission is reported with its line,
and a mention in a comment or a call to ovc_thread_create is not.
"""

import _thread_chokepoint as tc


def test_a_direct_thread_start_is_reported_with_its_line():
    text = "int f(void)\n{\n    return pthread_create(&t, NULL, run, arg);\n}\n"
    assert tc.thread_starts(text) == [(3, "pthread_create")]


def test_every_thread_start_spelling_is_reported():
    text = (
        "CreateThread(NULL, 0, run, arg, 0, NULL); _beginthreadex(0, 0, run, a, 0, 0);\n"
        "_beginthread(run, 0, a); thrd_create(&t, run, a);\n"
        "CreateRemoteThreadEx(p, 0, 0, run, a, 0, 0, 0); std::thread worker(run);\n"
        "auto f = std::async(run);\n"
    )
    assert [name for _line, name in tc.thread_starts(text)] == [
        "CreateThread",
        "_beginthreadex",
        "_beginthread",
        "thrd_create",
        "CreateRemoteThreadEx",
        "std::thread",
        "std::async",
    ]


def test_system_pool_submissions_are_reported():
    text = (
        "CreateThreadpoolIo(h, cb, ctx, NULL); CreateThreadpoolWork(cb, ctx, NULL);\n"
        "TrySubmitThreadpoolCallback(cb, ctx, NULL); QueueUserWorkItem(cb, ctx, 0);\n"
        "RegisterWaitForSingleObject(&w, h, cb, ctx, INFINITE, 0);\n"
        "BindIoCompletionCallback(h, cb, 0); CreateTimerQueueTimer(&t, q, cb, c, 0, 0, 0);\n"
        "dispatch_async_f(queue, ctx, run);\n"
    )
    assert [name for _line, name in tc.thread_starts(text)] == [
        "CreateThreadpoolIo",
        "CreateThreadpoolWork",
        "TrySubmitThreadpoolCallback",
        "QueueUserWorkItem",
        "RegisterWaitForSingleObject",
        "BindIoCompletionCallback",
        "CreateTimerQueueTimer",
        "dispatch_async_f",
    ]


def test_the_primitive_and_completion_ports_are_not_reported():
    text = (
        "ovc_thread_create(&thread, run, arg);\n"
        "port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);\n"
        "GetQueuedCompletionStatusEx(port, entries, 8, &n, INFINITE, FALSE);\n"
    )
    assert tc.thread_starts(text) == []


def test_a_mention_in_a_comment_is_not_reported():
    text = "/* blocking signals around pthread_create(...) */\n// CreateThread(x)\n"
    assert tc.thread_starts(text) == []


def test_only_the_runtime_source_is_in_scope():
    assert tc._in_scope("ovstorage-c-source/src/file_backend.c")
    assert tc._in_scope("ovstorage-c-source/examples/c_roundtrip.c")
    assert not tc._in_scope(tc.PRIMITIVE_SOURCE)
    assert not tc._in_scope(
        "ovstorage-core/ovstorage-c-source-cc-test/tests/cc/two_copy_shim.c"
    )
    assert not tc._in_scope("ovstorage-c-source/README.md")


def test_the_live_tree_passes():
    tc.validate()
