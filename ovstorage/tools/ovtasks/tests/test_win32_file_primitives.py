# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the Win32 file-primitive gate.

The gate passes on the live tree, so these drive its scanner with synthetic
sources: a direct call is reported with its line, and a mention in a comment
or a call to a wrapper is not.
"""

import _win32_file_primitives as wfp


def test_a_direct_delete_is_reported_with_its_line():
    text = "int f(void)\n{\n    return DeleteFileW(path);\n}\n"
    assert wfp.direct_calls(text) == [(3, "DeleteFileW")]


def test_every_mutator_spelling_is_reported():
    text = (
        "RemoveDirectoryW(a); MoveFileExW(a, b, 0); MoveFileA(a, b);\n"
        "ReplaceFileW(a, b, 0, 0, 0, 0); CreateDirectoryW(a, NULL);\n"
        "CreateDirectoryExW(t, a, NULL); DeleteFile (a);\n"
        "SetFileInformationByHandle(h, FileDispositionInfoEx, &d, sizeof d);\n"
    )
    assert [name for _line, name in wfp.direct_calls(text)] == [
        "RemoveDirectoryW",
        "MoveFileExW",
        "MoveFileA",
        "ReplaceFileW",
        "CreateDirectoryW",
        "CreateDirectoryExW",
        "DeleteFile",
        "SetFileInformationByHandle",
    ]


def test_the_windows_only_crt_spellings_are_reported():
    text = "_unlink(p); _wrmdir(w); _mkdir(p); _wremove(w); _wrename(a, b);\n"
    assert [name for _line, name in wfp.direct_calls(text)] == [
        "_unlink",
        "_wrmdir",
        "_mkdir",
        "_wremove",
        "_wrename",
    ]


def test_the_portable_crt_spellings_are_not_reported():
    # They are correct in a POSIX branch, which a textual scan cannot tell
    # from a Windows one.
    assert wfp.direct_calls("unlink(p); rmdir(p); remove(p); rename(a, b);\n") == []


def test_a_call_inside_an_assert_is_reported():
    assert wfp.direct_calls("assert(RemoveDirectoryW(wide));\n") == [
        (1, "RemoveDirectoryW")
    ]


def test_the_wrappers_are_not_reported():
    text = (
        "ovc_win32_delete_file(w, d); ovc_win32_remove_directory(w, d);\n"
        "ovc_win32_move_file(a, b, f, d); ovc_win32_create_directory(w, 0, d);\n"
    )
    assert wfp.direct_calls(text) == []


def test_a_mention_in_a_comment_is_not_reported():
    text = (
        "/* MoveFileExW(MOVEFILE_WRITE_THROUGH) is the commit barrier. */\n"
        "// DeleteFileW(path) refuses a read-only file\n"
        "int x;\n"
    )
    assert wfp.direct_calls(text) == []


def test_a_line_number_after_a_block_comment_is_exact():
    text = "/* one\n * two\n */\nint f(void) { return DeleteFileW(p); }\n"
    assert wfp.direct_calls(text) == [(4, "DeleteFileW")]


def test_only_c_like_files_outside_the_wrapper_header_are_in_scope():
    assert wfp._in_scope("ovstorage-c-source/src/file_backend.c")
    assert wfp._in_scope("ovstorage-c-source/examples/cpp20_roundtrip.cpp")
    assert not wfp._in_scope(wfp.WRAPPER_HEADER)
    assert not wfp._in_scope("ovstorage-core/ovstorage/src/file/mod.rs")
    assert not wfp._in_scope("target/debug/build/x.c")


def test_a_create_file_that_writes_or_creates_is_reported():
    text = (
        "h = CreateFileW(w,\n    GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);\n"
        "h = CreateFileW(w, GENERIC_READ, 0, NULL, CREATE_NEW, 0, NULL);\n"
        "h = CreateFileW(w, (GENERIC_READ | DELETE), 0, NULL, OPEN_EXISTING, 0, NULL);\n"
    )
    assert wfp.direct_calls(text) == [
        (1, "CreateFileW for writing"),
        (3, "CreateFileW for writing"),
        (4, "CreateFileW for writing"),
    ]


def test_a_create_file_that_reads_or_holds_is_not_reported():
    text = (
        "h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL,\n"
        "                OPEN_EXISTING, f(FILE_FLAG_BACKUP_SEMANTICS, 1), NULL);\n"
        "h = CreateFileW(w, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);\n"
        "h = ovc_win32_create_file(w, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, d);\n"
    )
    assert wfp.direct_calls(text) == []


def test_an_inheritable_crt_open_is_reported():
    text = (
        '_wfopen_s(&file, wide, L"rb");\n'
        'file = _wfopen(wide, L"wb");\n'
        "fd = _wsopen_s(&fd, wide, _O_RDONLY, _SH_DENYNO, 0);\n"
        "fd = _wopen(wide, _O_RDONLY | _O_BINARY);\n"
    )
    assert wfp.direct_calls(text) == [
        (1, "inheritable _wfopen_s"),
        (2, "inheritable _wfopen"),
        (3, "inheritable _wsopen_s"),
        (4, "inheritable _wopen"),
    ]


def test_a_non_inheritable_crt_open_is_not_reported():
    text = (
        '_wfopen_s(&file, wide, L"rbN");\n'
        "fd = _wopen(wide, _O_RDONLY | _O_NOINHERIT);\n"
    )
    assert wfp.direct_calls(text) == []


def test_the_narrow_char_crt_opens_are_checked():
    text = (
        'assert(fopen_s(&object, object_path, "wb") == 0);\n'
        'f = _fsopen(p, "rb", _SH_DENYNO);\n'
        "_sopen_s(&d, p, _O_RDONLY, _SH_DENYNO, 0);\n"
        'freopen_s(&f, p, "rb", stdin);\n'
        'fopen_s(&object, object_path, "wbN");\n'
        "_sopen_s(&d, p, _O_RDONLY | _O_NOINHERIT, _SH_DENYNO, 0);\n"
    )
    assert wfp.direct_calls(text) == [
        (1, "inheritable fopen_s"),
        (2, "inheritable _fsopen"),
        (3, "inheritable _sopen_s"),
        (4, "inheritable freopen_s"),
    ]


def test_only_the_mode_argument_can_refuse_inheritance():
    text = '_wfopen_s(&f, L"C:\\\\Notes.txt", L"rb");\n'
    assert wfp.direct_calls(text) == [(1, "inheritable _wfopen_s")]
