# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Materialization through a composer-built file stack."""

from __future__ import annotations

import os
import pathlib

import pytest

import ovstorage

pytestmark = pytest.mark.asyncio


async def _build_file_stack(root: pathlib.Path) -> ovstorage.LayerBase:
    request = ovstorage.ConnectionRequest("file")
    request.add_config("root", ovstorage.ConfigValue.string(str(root)))
    return await (
        ovstorage.Stack(root="files")
        .backend(ovstorage.file.FileBackend("files"))
        .connection("files", request)
        .build()
    )


@pytest.mark.parametrize("name, content", [("a.bin", b"hello"), ("b.bin", b"world")])
async def test_materialize_returns_local_delegate(
    tmp_path: pathlib.Path, name: str, content: bytes
) -> None:
    path = tmp_path / name
    path.write_bytes(content)
    stack = await _build_file_stack(tmp_path)

    delegate = await stack.materialize(path.as_uri())
    assert os.path.exists(delegate.path)
    assert pathlib.Path(delegate).read_bytes() == content
    assert delegate.closed is False
    delegate.close()
    assert delegate.closed is True


async def test_materialize_checks_if_match(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "conditional.bin"
    path.write_bytes(b"original")
    stack = await _build_file_stack(tmp_path)
    address = path.as_uri()
    original = await stack.stat(address)
    assert original.etag is not None

    async with await stack.materialize(address, if_match=original.etag) as delegate:
        assert pathlib.Path(delegate).read_bytes() == b"original"

    # A different size changes the file validator even on coarse-mtime filesystems.
    path.write_bytes(b"changed contents")
    current = await stack.stat(address)
    assert current.etag is not None
    assert current.etag != original.etag
    with pytest.raises(ovstorage.PreconditionFailedError):
        await stack.materialize(address, if_match=original.etag)

    for if_match in (None, current.etag):
        async with await stack.materialize(address, if_match=if_match) as delegate:
            assert pathlib.Path(delegate).read_bytes() == b"changed contents"
            assert delegate.info.etag == current.etag


async def test_materialize_refuses_a_byte_range(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "ranged.bin"
    path.write_bytes(b"original")
    stack = await _build_file_stack(tmp_path)
    address = path.as_uri()

    # The delegate is the whole file, so a window is refused rather than
    # answered with every byte. The refusal precedes the stat: a missing file
    # reports the range, not NotFound.
    for target in (address, (tmp_path / "missing.bin").as_uri()):
        for range_end_inclusive in (3, None):
            with pytest.raises(ovstorage.InvalidArgumentError, match="byte range") as exc_info:
                await stack.materialize(
                    target, range_start=1, range_end_inclusive=range_end_inclusive
                )
            assert exc_info.value.code == "InvalidArgument"

    async with await stack.materialize(address) as delegate:
        assert pathlib.Path(delegate).read_bytes() == b"original"


async def test_async_context_manager_releases_on_exit(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "context.bin"
    path.write_bytes(b"world")
    stack = await _build_file_stack(tmp_path)

    async with await stack.materialize(path.as_uri()) as delegate:
        assert pathlib.Path(delegate).read_bytes() == b"world"
        assert delegate.closed is False
    assert delegate.closed is True


async def test_close_is_idempotent_and_closed_delegate_rejects_aenter(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "closed.bin"
    path.write_bytes(b"x")
    delegate = await (await _build_file_stack(tmp_path)).materialize(path.as_uri())
    delegate.close()
    delegate.close()
    assert delegate.closed is True
    with pytest.raises(ValueError, match="already closed"):
        async with delegate:
            pass


async def test_materialize_missing_raises_not_found(tmp_path: pathlib.Path) -> None:
    stack = await _build_file_stack(tmp_path)
    with pytest.raises(ovstorage.NotFoundError):
        await stack.materialize((tmp_path / "missing.bin").as_uri())


async def test_materialize_on_directory_raises_invalid_argument(tmp_path: pathlib.Path) -> None:
    stack = await _build_file_stack(tmp_path)
    directory = (tmp_path / "subdir").as_uri()
    await stack.create_directory(directory)

    # A directory has no materializable body, so the layer rejects the call up
    # front rather than handing back a delegate the caller cannot open. That
    # up-front refusal is what this pins — nothing here reaches the bridge's
    # delegate-open error mapping, because no delegate is ever produced.
    with pytest.raises(ovstorage.InvalidArgumentError) as exc_info:
        await stack.materialize(directory)
    assert exc_info.value.code == "InvalidArgument"


async def test_sync_context_manager_releases_on_exit(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "sync.bin"
    path.write_bytes(b"sync")
    delegate = await (await _build_file_stack(tmp_path)).materialize(path.as_uri())
    with delegate:
        assert pathlib.Path(delegate).read_bytes() == b"sync"
        assert delegate.closed is False
    assert delegate.closed is True
