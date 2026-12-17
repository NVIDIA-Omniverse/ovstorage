# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Streaming reads, bounded delivery, and owned handle teardown."""

from __future__ import annotations

import asyncio
import contextvars
import gc
import pathlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import pytest

import ovstorage
import ovstorage.ovstorage as _ovstorage_native
from conftest import make_test_connection_request

pytestmark = pytest.mark.asyncio

_WATCHDOG_SECONDS = 5.0
_PAYLOAD = bytes(range(256)) * 4096
_MEMORY_ADDRESS = "memory://chunks/object"


async def _build_file_stack(root: pathlib.Path) -> ovstorage.LayerBase:
    request = ovstorage.ConnectionRequest("file")
    request.add_config("root", ovstorage.ConfigValue.string(str(root)))
    return await (
        ovstorage.Stack(root="files")
        .backend(ovstorage.file.FileBackend("files"))
        .connection("files", request)
        .build()
    )


async def test_native_read_stream_chunks_and_info(tmp_path: pathlib.Path) -> None:
    """Unranged FileBackend reads return LocalDelegate, streamed by LayerExt."""
    path = tmp_path / "large.bin"
    path.write_bytes(_PAYLOAD)
    stack = await _build_file_stack(tmp_path)

    stream, info = await stack.read_stream(path.as_uri())
    try:
        assert isinstance(stream, ovstorage.AsyncReadStream)
        assert info.size == len(_PAYLOAD)
        assert info.address == path.as_uri()
        chunks = [chunk async for chunk in stream]
        assert len(chunks) > 1
        assert b"".join(chunks) == _PAYLOAD
    finally:
        await stream.aclose()


async def test_read_stream_pull_owns_temporary_handle(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "temporary.bin"
    payload = b"temporary stream handle"
    path.write_bytes(payload)
    stack = await _build_file_stack(tmp_path)

    pull = anext((await stack.read_stream(path.as_uri()))[0])
    gc.collect()
    assert await asyncio.wait_for(pull, _WATCHDOG_SECONDS) == payload


async def test_native_read_stream_range(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "range.bin"
    payload = b"0123456789"
    path.write_bytes(payload)
    stack = await _build_file_stack(tmp_path)

    stream, info = await stack.read_stream(
        path.as_uri(), range_start=2, range_end_inclusive=5
    )
    try:
        assert info.size == len(payload)
        assert info.address == path.as_uri()
        assert b"".join([chunk async for chunk in stream]) == payload[2:6]
    finally:
        await stream.aclose()


async def test_native_read_stream_missing_fails_at_call(tmp_path: pathlib.Path) -> None:
    stack = await _build_file_stack(tmp_path)
    with pytest.raises(ovstorage.NotFoundError):
        await stack.read_stream((tmp_path / "missing.bin").as_uri())


async def test_read_stream_unfollowed_redirect_fails_at_call(stack_factory) -> None:
    root = "test://py-stream-redirect/"
    stack = await stack_factory(
        request=make_test_connection_request(
            root, test_redirect_url="https://unused.invalid/"
        )
    )
    with pytest.raises(ovstorage.InternalError, match="unfollowed read redirect"):
        await asyncio.wait_for(stack.read_stream(root + "object"), _WATCHDOG_SECONDS)


async def test_native_read_stream_stale_etag_fails_at_call(
    tmp_path: pathlib.Path,
) -> None:
    path = tmp_path / "object.bin"
    path.write_bytes(b"payload")
    stack = await _build_file_stack(tmp_path)
    with pytest.raises(ovstorage.PreconditionFailedError):
        await stack.read_stream(path.as_uri(), if_match="stale")


async def test_native_read_stream_max_bytes_fails_mid_iteration(
    tmp_path: pathlib.Path,
) -> None:
    path = tmp_path / "capped.bin"
    payload = _PAYLOAD[:100_000]
    path.write_bytes(payload)
    stack = await _build_file_stack(tmp_path)

    stream, _info = await stack.read_stream(path.as_uri(), max_bytes=10_000)
    try:
        chunks = []
        with pytest.raises(ovstorage.ReadCapExceededError) as exc_info:
            async for chunk in stream:
                chunks.append(chunk)
        delivered = b"".join(chunks)
        assert 0 < len(delivered) <= 10_000
        assert delivered == payload[:len(delivered)]
        assert "max_bytes" in str(exc_info.value)
        assert exc_info.value.next_action is not None
        with pytest.raises(StopAsyncIteration):
            await anext(stream)
    finally:
        await stream.aclose()


async def test_native_read_stream_under_max_bytes(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "under-cap.bin"
    path.write_bytes(_PAYLOAD)
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri(), max_bytes=2_000_000)
    try:
        assert b"".join([chunk async for chunk in stream]) == _PAYLOAD
    finally:
        await stream.aclose()


async def test_read_stream_aclose_is_coroutine_idempotent_and_terminal(
    tmp_path: pathlib.Path,
) -> None:
    path = tmp_path / "close.bin"
    path.write_bytes(_PAYLOAD)
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri())
    try:
        assert await anext(stream)
        close = stream.aclose()
        assert asyncio.iscoroutine(close)
        await close
        await stream.aclose()
        with pytest.raises(StopAsyncIteration):
            await anext(stream)
    finally:
        await stream.aclose()


@pytest.mark.parametrize("cancel_before_start", [False, True])
async def test_read_stream_unstarted_aclose_preserves_body(
    tmp_path: pathlib.Path,
    cancel_before_start: bool,
) -> None:
    path = tmp_path / "unstarted-close.bin"
    payload = _PAYLOAD[:12_000]
    path.write_bytes(payload)
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri())
    close = None
    try:
        first = await anext(stream)
        close = stream.aclose()
        if cancel_before_start:
            task = asyncio.create_task(close)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        async def collect() -> bytes:
            return first + b"".join([chunk async for chunk in stream])

        assert await asyncio.wait_for(collect(), _WATCHDOG_SECONDS) == payload
    finally:
        if close is not None:
            close.close()
        await stream.aclose()


async def _cancel_pull_at_delivery(
    stream: ovstorage.AsyncReadStream,
    monkeypatch: pytest.MonkeyPatch,
    cancel_before_delivery: bool,
) -> None:
    """Cancel after Rust produces an item, on either side of Future.set_result."""
    loop = asyncio.get_running_loop()
    original_call_soon_threadsafe = loop.call_soon_threadsafe
    intercepted = False

    def call_soon_threadsafe(
        callback: Callable[..., object],
        *args: object,
        context: contextvars.Context | None = None,
    ) -> asyncio.Handle:
        nonlocal intercepted
        if not intercepted and type(callback).__name__ == "CheckedCompletor":
            intercepted = True

            def cancel_during_delivery() -> None:
                if cancel_before_delivery:
                    pull.cancel()
                callback(*args)
                if not cancel_before_delivery:
                    # set_result queues the task's wakeup; it has not resumed yet.
                    pull.cancel()

            return original_call_soon_threadsafe(
                cancel_during_delivery, context=context
            )
        return original_call_soon_threadsafe(callback, *args, context=context)

    with monkeypatch.context() as patch:
        patch.setattr(loop, "call_soon_threadsafe", call_soon_threadsafe)
        pull = asyncio.create_task(anext(stream))
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(pull, _WATCHDOG_SECONDS)
    assert intercepted


@pytest.mark.parametrize("cancel_before_delivery", [True, False])
async def test_read_stream_preserves_chunk_when_delivery_is_cancelled(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    cancel_before_delivery: bool,
) -> None:
    path = tmp_path / "cancelled-delivery.bin"
    payload = _PAYLOAD[:12_000]
    path.write_bytes(payload)
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri())
    try:
        await _cancel_pull_at_delivery(stream, monkeypatch, cancel_before_delivery)

        async def collect() -> bytes:
            return b"".join([chunk async for chunk in stream])

        assert await asyncio.wait_for(collect(), _WATCHDOG_SECONDS) == payload
    finally:
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


@pytest.mark.parametrize("cancel_before_delivery", [True, False])
async def test_read_stream_preserves_error_when_delivery_is_cancelled(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    cancel_before_delivery: bool,
) -> None:
    path = tmp_path / "cancelled-error.bin"
    path.write_bytes(b"over-cap")
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri(), max_bytes=1)
    try:
        await _cancel_pull_at_delivery(stream, monkeypatch, cancel_before_delivery)
        with pytest.raises(ovstorage.ReadCapExceededError):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
    finally:
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


@pytest.mark.parametrize("cancel_before_delivery", [True, False])
async def test_read_stream_closes_after_cancelled_delivery(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    cancel_before_delivery: bool,
) -> None:
    path = tmp_path / "cancelled-close.bin"
    path.write_bytes(_PAYLOAD[:12_000])
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri())
    try:
        await _cancel_pull_at_delivery(stream, monkeypatch, cancel_before_delivery)
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
    finally:
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


@contextmanager
def _hold_next_read_delivery(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[asyncio.Future[Callable[[], None]]]:
    loop = asyncio.get_running_loop()
    original_call_soon_threadsafe = loop.call_soon_threadsafe
    held: asyncio.Future[Callable[[], None]] = loop.create_future()
    intercepted = False

    def call_soon_threadsafe(
        callback: Callable[..., object],
        *args: object,
        context: contextvars.Context | None = None,
    ) -> asyncio.Handle:
        nonlocal intercepted
        if not intercepted and type(callback).__name__ == "CheckedCompletor":
            intercepted = True
            delivered = False

            def release() -> None:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    callback(*args)

            return original_call_soon_threadsafe(
                held.set_result, release, context=context
            )
        return original_call_soon_threadsafe(callback, *args, context=context)

    with monkeypatch.context() as patch:
        patch.setattr(loop, "call_soon_threadsafe", call_soon_threadsafe)
        try:
            yield held
        finally:
            if held.done() and not held.cancelled():
                held.result()()
    assert intercepted, "read delivery callback was not intercepted"


async def test_read_stream_serializes_pulls_until_delivery(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "concurrent.bin"
    payload = b"a" * 4096 + b"b" * 4096 + b"c" * 137
    path.write_bytes(payload)
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri())
    pulls: list[asyncio.Task[bytes]] = []
    try:
        with _hold_next_read_delivery(monkeypatch) as held:
            pulls.append(asyncio.create_task(anext(stream)))
            release = await asyncio.wait_for(held, _WATCHDOG_SECONDS)
            pulls.append(asyncio.create_task(anext(stream)))
            await asyncio.sleep(0)
            assert not pulls[1].done()
            release()
            chunks = await asyncio.wait_for(
                asyncio.gather(*pulls), _WATCHDOG_SECONDS
            )
        chunks.extend([chunk async for chunk in stream])
        assert b"".join(chunks) == payload
    finally:
        for pull in pulls:
            pull.cancel()
        await asyncio.gather(*pulls, return_exceptions=True)
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


async def test_read_stream_aclose_waits_for_active_pull_release(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "active-close.bin"
    path.write_bytes(_PAYLOAD[:12_000])
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri())
    pull: asyncio.Task[bytes] | None = None
    close: asyncio.Task[None] | None = None
    try:
        with _hold_next_read_delivery(monkeypatch) as held:
            pull = asyncio.create_task(anext(stream))
            release = await asyncio.wait_for(held, _WATCHDOG_SECONDS)
            close = asyncio.create_task(stream.aclose())
            await asyncio.sleep(0)
            assert not close.done()
            release()
            await asyncio.wait_for(close, _WATCHDOG_SECONDS)
            with pytest.raises(StopAsyncIteration):
                await asyncio.wait_for(pull, _WATCHDOG_SECONDS)

        descriptors = pathlib.Path("/proc/self/fd")
        if descriptors.is_dir():
            assert not any(fd.resolve() == path for fd in descriptors.iterdir())
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
    finally:
        pending = [task for task in (pull, close) if task is not None]
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


async def test_read_stream_aclose_cancels_before_cleanup_is_spawned(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "close-dispatch.bin"
    path.write_bytes(b"pending chunk")
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri())
    pull = stream.__anext__()
    loop = asyncio.get_running_loop()
    original_create_future = loop.create_future
    intercepted = False
    try:
        with _hold_next_read_delivery(monkeypatch) as held:
            pull.send(None)
            release = await asyncio.wait_for(held, _WATCHDOG_SECONDS)

            def create_future() -> asyncio.Future[object]:
                nonlocal intercepted
                if not intercepted:
                    intercepted = True
                    # Future creation precedes the Tokio spawn. Resume the ready
                    # pull here to verify close takes effect during Python dispatch.
                    release()
                    with pytest.raises(StopAsyncIteration):
                        pull.send(None)
                return original_create_future()

            with monkeypatch.context() as patch:
                patch.setattr(loop, "create_future", create_future)
                await stream.aclose()
            assert intercepted, "close dispatch was not intercepted"

        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
    finally:
        pull.close()
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


async def test_native_read_stream_gc_after_one_chunk(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "gc.bin"
    path.write_bytes(_PAYLOAD)
    stack = await _build_file_stack(tmp_path)
    stream, _info = await stack.read_stream(path.as_uri())
    assert await anext(stream)
    del stream
    gc.collect()


class _GatedChunks:
    def __init__(self) -> None:
        self.event = asyncio.Event()
        self.position = 0
        self.close_calls = 0

    def __aiter__(self) -> _GatedChunks:
        return self

    async def __anext__(self) -> bytes:
        if self.position == 0:
            self.position = 1
            return b"first"
        if self.position == 1:
            await self.event.wait()
            self.position = 2
            return b"second"
        raise StopAsyncIteration

    async def aclose(self) -> None:
        self.close_calls += 1


class _StreamingLeaf(ovstorage.LayerBase):
    async def read(self, _address: str, **_kwargs: object) -> _GatedChunks:
        return self.chunks


async def _build_streaming_leaf(chunks: _GatedChunks) -> ovstorage.LayerBase:
    leaf = _StreamingLeaf(
        name="chunks", layer_type="backend", roots=["memory://chunks/"]
    )
    leaf.chunks = chunks
    return await ovstorage.Stack(root="chunks").backend(leaf).build()


async def _assert_producer_closed_and_bridge_quiesced(chunks: _GatedChunks) -> None:
    async def wait_for_close() -> None:
        while chunks.close_calls == 0:
            await asyncio.sleep(0.01)

    await asyncio.wait_for(wait_for_close(), _WATCHDOG_SECONDS)
    assert chunks.close_calls == 1
    assert await _ovstorage_native._quiesce_bridge_tasks(_WATCHDOG_SECONDS)
    assert _ovstorage_native._bridge_task_count() == 0
    assert chunks.close_calls == 1


async def test_python_read_stream_max_bytes_preserves_terminal_error() -> None:
    chunks = _GatedChunks()
    built = await _build_streaming_leaf(chunks)
    stream, _info = await built.read_stream(_MEMORY_ADDRESS, max_bytes=4)
    try:
        delivered = []

        async def collect() -> None:
            async for chunk in stream:
                delivered.append(chunk)

        with pytest.raises(ovstorage.ReadCapExceededError):
            await asyncio.wait_for(collect(), _WATCHDOG_SECONDS)
        assert delivered == []
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
        await _assert_producer_closed_and_bridge_quiesced(chunks)
    finally:
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


@pytest.mark.parametrize("cancel_before_delivery", [True, False])
async def test_python_read_stream_preserves_overflow_when_delivery_is_cancelled(
    monkeypatch: pytest.MonkeyPatch,
    cancel_before_delivery: bool,
) -> None:
    chunks = _GatedChunks()
    built = await _build_streaming_leaf(chunks)
    stream, _info = await built.read_stream(_MEMORY_ADDRESS, max_bytes=4)
    try:
        await _cancel_pull_at_delivery(stream, monkeypatch, cancel_before_delivery)
        await _assert_producer_closed_and_bridge_quiesced(chunks)
        with pytest.raises(ovstorage.ReadCapExceededError):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
    finally:
        await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


async def test_python_read_stream_survives_pull_cancellation() -> None:
    chunks = _GatedChunks()
    built = await _build_streaming_leaf(chunks)
    stream, _info = await built.read_stream(_MEMORY_ADDRESS)
    try:
        assert await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS) == b"first"
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(anext(stream), 0.1)
        chunks.event.set()
        assert await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS) == b"second"
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)
        await _assert_producer_closed_and_bridge_quiesced(chunks)
    finally:
        await stream.aclose()


async def test_python_read_stream_temporary_handle_closes_after_pull() -> None:
    chunks = _GatedChunks()
    built = await _build_streaming_leaf(chunks)
    pull = anext((await built.read_stream(_MEMORY_ADDRESS))[0])
    gc.collect()
    assert await asyncio.wait_for(pull, _WATCHDOG_SECONDS) == b"first"
    await _assert_producer_closed_and_bridge_quiesced(chunks)


async def test_python_read_stream_gc_closes_producer() -> None:
    chunks = _GatedChunks()
    built = await _build_streaming_leaf(chunks)
    stream, _info = await built.read_stream(_MEMORY_ADDRESS)
    assert await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS) == b"first"
    del stream
    gc.collect()
    await _assert_producer_closed_and_bridge_quiesced(chunks)


class _BytesLeaf(ovstorage.LayerBase):
    async def read(self, _address: str, **_kwargs: object) -> bytes:
        return b"0123456789"


async def test_python_read_stream_bytes_over_max_bytes_fails_at_call() -> None:
    leaf = _BytesLeaf(
        name="bytes", layer_type="backend", roots=["memory://chunks/"]
    )
    built = await ovstorage.Stack(root="bytes").backend(leaf).build()
    with pytest.raises(ovstorage.ReadCapExceededError):
        await built.read_stream(_MEMORY_ADDRESS, max_bytes=4)
