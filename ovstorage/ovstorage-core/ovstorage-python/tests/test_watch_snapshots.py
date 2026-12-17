# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Full snapshot delivery and teardown for native root and connection watches."""

from __future__ import annotations

import asyncio
import gc
import os
import subprocess
import sys
import textwrap

import pytest

import ovstorage
import ovstorage.ovstorage as _ovstorage_native
from conftest import _CORE_PLUGIN, _TEST_PLUGIN, make_test_connection_request

pytestmark = pytest.mark.asyncio

_WATCHDOG_SECONDS = 5.0
# Every scripted subscription closes this long after its producer drops it,
# so each `_assert_released` requires bridge quiescence to cover the release
# rather than racing it.
_SUBSCRIPTION_RELEASE_DELAY_SECONDS = 0.05
_KEYS = {
    "roots": ["test://roots/a/", "test://roots/b/", "test://roots/c/"],
    "connections": ["a", "b", "c"],
}


def _require_probe(name: str):
    probe = getattr(_ovstorage_native, name, None)
    if probe is None:
        if os.environ.get("OVSTORAGE_REQUIRE_TEST_PLUGINS") == "1":
            raise AssertionError(
                f"OVSTORAGE_REQUIRE_TEST_PLUGINS=1 but {name} is missing; the "
                "extension was built without --features test-probes"
            )
        pytest.skip("extension built without the test-probes feature")
    return probe


async def _assert_bridge_quiesced() -> None:
    quiesced = await _ovstorage_native._quiesce_bridge_tasks(_WATCHDOG_SECONDS)
    assert quiesced, (
        f"bridge tasks did not quiesce: {_ovstorage_native._bridge_task_count()}"
    )
    assert _ovstorage_native._bridge_task_count() == 0


@pytest.fixture(autouse=True)
async def _quiesce_after_test():
    try:
        yield
    finally:
        await _assert_bridge_quiesced()


@pytest.fixture(params=["roots", "connections"])
def family(request):
    return request.param


def _scripted_layer(*, with_updates=True):
    probe = _require_probe("_probe_scripted_snapshot_layer")
    layer, driver = probe(_KEYS["roots"][:2], _KEYS["connections"][:2], with_updates)
    for family in _KEYS:
        driver.delay_subscription_release(family, _SUBSCRIPTION_RELEASE_DELAY_SECONDS)
    return layer, driver


def _watch(layer, family):
    return (
        layer.watch_address_roots()
        if family == "roots"
        else layer.watch_connections()
    )


def _push(driver, family, kind, keys, display_name=None):
    push = (
        driver.push_root_change if family == "roots" else driver.push_connection_change
    )
    push(kind, keys, display_name=display_name)


async def _next(stream):
    return await asyncio.wait_for(anext(stream), _WATCHDOG_SECONDS)


async def _close(stream):
    await asyncio.wait_for(stream.aclose(), _WATCHDOG_SECONDS)


async def _wait_until(predicate):
    async def poll():
        while not predicate():
            await asyncio.sleep(0)

    await asyncio.wait_for(poll(), _WATCHDOG_SECONDS)


def _assert_snapshot(snapshot, family, keys):
    row_type = ovstorage.AddressRoot if family == "roots" else ovstorage.Connection
    key = "address" if family == "roots" else "id"
    assert isinstance(snapshot, list)
    assert all(isinstance(row, row_type) for row in snapshot)
    assert [getattr(row, key) for row in snapshot] == keys


async def _assert_released(driver, family, *, calls=1):
    # Quiescence covers every resource a producer task owns, so the scripted
    # subscription is already closed here, however late its release runs.
    await _assert_bridge_quiesced()
    assert driver.live_subscribers(family) == 0
    assert driver.list_calls(family) == calls


async def test_counted_bridge_task_releases_owned_state_before_count():
    probe = _require_probe("_probe_counted_bridge_task_drop_order")
    await _assert_bridge_quiesced()
    results = probe()
    assert len(results) == 6
    for path, count_at_drop, count_after in results:
        assert count_at_drop == 1, f"{path}: owned state dropped at count {count_at_drop}"
        assert count_after == 0, f"{path}: count {count_after} after the task ended"


async def test_watch_initial_and_delta_frames_are_full_snapshots(family):
    layer, driver = _scripted_layer()
    coroutine = _watch(layer, family)
    assert asyncio.iscoroutine(coroutine)
    assert driver.list_calls(family) == 0
    stream = await asyncio.wait_for(asyncio.create_task(coroutine), _WATCHDOG_SECONDS)
    try:
        stream_type = (
            ovstorage.AsyncAddressRootSnapshotStream
            if family == "roots"
            else ovstorage.AsyncConnectionSnapshotStream
        )
        assert isinstance(stream, stream_type)
        assert aiter(stream) is stream
        a, b, c = _KEYS[family]
        initial = await _next(stream)
        _assert_snapshot(initial, family, [a, b])
        assert driver.live_subscribers(family) == 1

        _push(driver, family, "added", [c])
        _assert_snapshot(await _next(stream), family, [a, b, c])
        _push(driver, family, "removed", [a])
        before_update = await _next(stream)
        _assert_snapshot(before_update, family, [b, c])
        _push(driver, family, "updated", [b], display_name="Renamed")
        updated = await _next(stream)
        _assert_snapshot(updated, family, [b, c])
        assert updated[0].display_name == "Renamed"
        assert before_update[0].display_name != "Renamed"
        _assert_snapshot(initial, family, [a, b])

        _push(driver, family, "snapshot", [c, a], display_name="Replacement")
        replacement = await _next(stream)
        _assert_snapshot(replacement, family, [c, a])
        assert [row.display_name for row in replacement] == ["Replacement"] * 2
        _push(driver, family, "snapshot", [])
        _assert_snapshot(await _next(stream), family, [])
    finally:
        await _close(stream)
    with pytest.raises(StopAsyncIteration):
        await _next(stream)
    await _assert_released(driver, family)


@pytest.mark.parametrize("kind", ["added", "updated"])
async def test_watch_deltas_upsert_and_ignore_missing_removals(family, kind):
    layer, driver = _scripted_layer()
    stream = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        a, b, c = _KEYS[family]
        _assert_snapshot(await _next(stream), family, [a, b])
        _push(driver, family, kind, [a], display_name="Replacement")
        replaced = await _next(stream)
        _assert_snapshot(replaced, family, [a, b])
        assert replaced[0].display_name == "Replacement"
        _push(driver, family, kind, [c], display_name="Appended")
        appended = await _next(stream)
        _assert_snapshot(appended, family, [a, b, c])
        assert appended[-1].display_name == "Appended"
        for _ in range(2):
            _push(driver, family, "removed", [a])
            _assert_snapshot(await _next(stream), family, [b, c])
    finally:
        await _close(stream)
    await _assert_released(driver, family)


async def test_watch_cancel_before_first_step_does_not_list(family):
    layer, driver = _scripted_layer()
    task = asyncio.create_task(_watch(layer, family))
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, _WATCHDOG_SECONDS)
    await _assert_released(driver, family, calls=0)


async def test_watch_without_updates_yields_once_then_stops(family):
    layer, driver = _scripted_layer(with_updates=False)
    stream = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        _assert_snapshot(await _next(stream), family, _KEYS[family][:2])
        with pytest.raises(StopAsyncIteration):
            await _next(stream)
        await _assert_released(driver, family)
    finally:
        await _close(stream)


async def test_root_resync_replaces_snapshot_and_subscription():
    layer, driver = _scripted_layer()
    stream = await asyncio.wait_for(layer.watch_address_roots(), _WATCHDOG_SECONDS)
    try:
        _assert_snapshot(await _next(stream), "roots", _KEYS["roots"][:2])
        driver.block_lists("roots")
        driver.set_roots(_KEYS["roots"][1:])
        driver.push_root_change("updated", [])
        await _wait_until(lambda: driver.list_calls("roots") == 2)
        assert driver.live_subscribers("roots") == 1

        driver.release_lists("roots")
        _assert_snapshot(await _next(stream), "roots", _KEYS["roots"][1:])
        await _wait_until(lambda: driver.live_subscribers("roots") == 1)
        driver.push_root_change("removed", _KEYS["roots"][1:2])
        _assert_snapshot(await _next(stream), "roots", _KEYS["roots"][2:])
    finally:
        driver.release_lists("roots")
        await _close(stream)
    await _assert_released(driver, "roots", calls=2)


async def test_connection_changes_preserve_rows_with_distinct_owning_targets():
    layer, driver = _scripted_layer()
    driver.push_connection_change(
        "snapshot", ["rule"], display_name="Alias", owning_target="alias"
    )
    driver.push_connection_change(
        "added", ["rule"], display_name="Backend", owning_target="backend"
    )
    stream = await asyncio.wait_for(layer.watch_connections(), _WATCHDOG_SECONDS)

    def rows(snapshot):
        return [(row.owning_target, row.id, row.display_name) for row in snapshot]

    try:
        assert rows(await _next(stream)) == [
            ("alias", "rule", "Alias"),
            ("backend", "rule", "Backend"),
        ]
        for kind in ("added", "updated"):
            driver.push_connection_change(
                kind, ["rule"], display_name=kind, owning_target="backend"
            )
            assert rows(await _next(stream)) == [
                ("alias", "rule", "Alias"),
                ("backend", "rule", kind),
            ]
            assert driver.list_calls("connections") == 1

        driver.block_lists("connections")
        driver.push_connection_change("removed", ["rule"], owning_target="backend")
        await _wait_until(lambda: driver.list_calls("connections") == 2)
        assert driver.live_subscribers("connections") == 1
        driver.release_lists("connections")
        assert rows(await _next(stream)) == [("alias", "rule", "Alias")]
        await _wait_until(lambda: driver.live_subscribers("connections") == 1)

        driver.push_connection_change("removed", ["rule"], owning_target="alias")
        assert await _next(stream) == []
    finally:
        driver.release_lists("connections")
        await _close(stream)
    await _assert_released(driver, "connections", calls=2)


async def test_cancelling_pending_watch_cancels_native_list_token(family):
    layer, driver = _scripted_layer()
    driver.block_lists(family)
    task = asyncio.create_task(_watch(layer, family))
    try:
        await _wait_until(lambda: driver.list_calls(family) == 1)
        assert not task.done()
        assert driver.live_subscribers(family) == 0
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, _WATCHDOG_SECONDS)
        await _wait_until(lambda: driver.list_cancelled(family))
        await _assert_released(driver, family)
    finally:
        driver.release_lists(family)
        if not task.done():
            task.cancel()
        try:
            stream = await task
        except asyncio.CancelledError:
            pass
        else:
            await _close(stream)


async def test_watch_aclose_stops_full_channel_and_releases_subscription(family):
    layer, driver = _scripted_layer()
    stream = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        _assert_snapshot(await _next(stream), family, _KEYS[family][:2])
        for index in range(12):
            _push(driver, family, "updated", _KEYS[family][:1], str(index))
        await _wait_until(lambda: driver.updates_polled(family) == 9)
        assert driver.live_subscribers(family) == 1
    finally:
        await _close(stream)
    with pytest.raises(StopAsyncIteration):
        await _next(stream)
    await _assert_released(driver, family)
    assert driver.updates_polled(family) == 9


async def test_watch_transient_error_is_typed_and_terminal(family):
    layer, driver = _scripted_layer()
    stream = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        _assert_snapshot(await _next(stream), family, _KEYS[family][:2])
        driver.fail(family, "transient")
        with pytest.raises(ovstorage.TransientError):
            await _next(stream)
        with pytest.raises(StopAsyncIteration):
            await _next(stream)
        await _assert_released(driver, family)
    finally:
        await _close(stream)


async def test_watch_native_end_stops_after_initial_snapshot(family):
    layer, driver = _scripted_layer()
    stream = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        _assert_snapshot(await _next(stream), family, _KEYS[family][:2])
        driver.end(family)
        with pytest.raises(StopAsyncIteration):
            await _next(stream)
        await _assert_released(driver, family)
    finally:
        await _close(stream)


async def test_watch_aclose_is_idempotent_and_terminal(family):
    layer, driver = _scripted_layer()
    stream = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        _assert_snapshot(await _next(stream), family, _KEYS[family][:2])
    finally:
        await _close(stream)
    await _close(stream)
    with pytest.raises(StopAsyncIteration):
        await _next(stream)
    await _assert_released(driver, family)


async def test_watch_gc_releases_native_subscriber(family):
    layer, driver = _scripted_layer()
    stream = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        _assert_snapshot(await _next(stream), family, _KEYS[family][:2])
        assert driver.live_subscribers(family) == 1
    finally:
        del stream
        gc.collect()
    await _assert_released(driver, family)


async def test_watch_pull_timeout_preserves_subscription_and_later_update(family):
    layer, driver = _scripted_layer()
    stream = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        _assert_snapshot(await _next(stream), family, _KEYS[family][:2])
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(anext(stream), 0.1)
        assert driver.live_subscribers(family) == 1
        _push(driver, family, "added", _KEYS[family][2:])
        _assert_snapshot(await _next(stream), family, _KEYS[family])
    finally:
        await _close(stream)
    await _assert_released(driver, family)


async def test_watch_closing_one_subscriber_preserves_the_other(family):
    layer, driver = _scripted_layer()
    first = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
    try:
        second = await asyncio.wait_for(_watch(layer, family), _WATCHDOG_SECONDS)
        try:
            _assert_snapshot(await _next(first), family, _KEYS[family][:2])
            _assert_snapshot(await _next(second), family, _KEYS[family][:2])
            assert driver.live_subscribers(family) == 2
            await _close(first)
            with pytest.raises(StopAsyncIteration):
                await _next(first)

            async def wait_for_first_release():
                while driver.live_subscribers(family) != 1:
                    await asyncio.sleep(0)

            await asyncio.wait_for(wait_for_first_release(), _WATCHDOG_SECONDS)
            _push(driver, family, "added", _KEYS[family][2:])
            _assert_snapshot(await _next(second), family, _KEYS[family])
            assert driver.live_subscribers(family) == 1
        finally:
            await _close(second)
    finally:
        await _close(first)
    await _assert_released(driver, family, calls=2)


async def test_stack_watch_stream_types_and_one_shot_lists(stack_factory):
    stack = await asyncio.wait_for(
        stack_factory(request=make_test_connection_request("test://py-roots/")),
        _WATCHDOG_SECONDS,
    )
    roots = await asyncio.wait_for(stack.watch_address_roots(), _WATCHDOG_SECONDS)
    try:
        connections = await asyncio.wait_for(stack.watch_connections(), _WATCHDOG_SECONDS)
        try:
            assert isinstance(roots, ovstorage.AsyncAddressRootSnapshotStream)
            assert isinstance(connections, ovstorage.AsyncConnectionSnapshotStream)
            root_snapshot = await _next(roots)
            assert isinstance(root_snapshot, list)
            assert all(isinstance(root, ovstorage.AddressRoot) for root in root_snapshot)
            assert any(root.address == "test://py-roots/" for root in root_snapshot)
            connection_snapshot = await _next(connections)
            assert isinstance(connection_snapshot, list)
            assert len(connection_snapshot) == 1
            assert isinstance(connection_snapshot[0], ovstorage.Connection)
        finally:
            await _close(connections)
    finally:
        await _close(roots)

    listed_roots = await asyncio.wait_for(stack.list_address_roots(), _WATCHDOG_SECONDS)
    listed_connections = await asyncio.wait_for(stack.list_connections(), _WATCHDOG_SECONDS)
    assert isinstance(listed_roots, list)
    assert isinstance(listed_connections, list)
    assert any(root.address == "test://py-roots/" for root in listed_roots)
    assert len(listed_connections) == 1
    assert listed_connections[0].id == connection_snapshot[0].id


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux thread enumeration")
@pytest.mark.parametrize("close_mode", ["aclose", "drop"])
async def test_abi_watch_teardown_releases_update_threads(family, close_mode, tmp_path):
    if _TEST_PLUGIN is None or _CORE_PLUGIN is None:
        pytest.skip("test and core ABI plugins are required")
    # An isolated process makes the native thread count independent of other
    # tests and observes the ABI worker beyond the Python bridge task's exit.
    result = await asyncio.to_thread(
        subprocess.run,
        [
            sys.executable,
            "-c",
            textwrap.dedent(
                """
                import asyncio
                import gc
                import pathlib
                import sys

                import ovstorage

                family, close_mode, *plugins = sys.argv[1:]
                thread_name = (
                    "ovs-v2-root-update" if family == "roots" else "ovs-v2-conn-update"
                )[:15]

                def update_threads():
                    threads = set()
                    for entry in pathlib.Path("/proc/self/task").iterdir():
                        try:
                            name = (entry / "comm").read_text().strip()
                        except (FileNotFoundError, ProcessLookupError):
                            # A thread can exit before open or during read.
                            continue
                        if name == thread_name:
                            threads.add(entry.name)
                    return threads

                async def wait_until(predicate):
                    async def poll():
                        while not predicate():
                            await asyncio.sleep(0.001)
                    await asyncio.wait_for(poll(), 5)

                async def check():
                    request = ovstorage.ConnectionRequest("test")
                    request.add_config(
                        "test_root", ovstorage.ConfigValue.string("test://abi-watch/")
                    )
                    layer = await (
                        ovstorage.Stack(root="test", allow_test_plugins=True)
                        .with_registry(ovstorage.PluginRegistry(plugins))
                        .backend(ovstorage.plugin.PluginBackend("test", "test"))
                        .connection("test", request)
                        .build()
                    )
                    await wait_until(lambda: not update_threads())
                    watch = (
                        layer.watch_address_roots if family == "roots"
                        else layer.watch_connections
                    )
                    for iteration in range(32):
                        stream = await asyncio.wait_for(watch(), 5)
                        await asyncio.wait_for(anext(stream), 5)
                        await wait_until(lambda: bool(update_threads()))
                        if close_mode == "aclose":
                            await stream.aclose()
                        del stream
                        gc.collect()
                        try:
                            await wait_until(lambda: not update_threads())
                        except asyncio.TimeoutError as error:
                            raise AssertionError(
                                f"{family} {close_mode} iteration {iteration}: "
                                f"retained ABI update threads {update_threads()}"
                            ) from error

                asyncio.run(check())
                """
            ),
            family,
            close_mode,
            str(_CORE_PLUGIN),
            str(_TEST_PLUGIN),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "OVSTORAGE_AUTH_DIR": str(tmp_path / "auth")},
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux thread enumeration")
async def test_router_snapshot_listings_start_no_update_threads(tmp_path):
    # A Router's listing leaves its children's update streams unpolled, and a
    # plugin child's bridge thread starts only on its stream's first poll. So
    # listings that only read the rows start no update thread, serially or
    # concurrently, while a caller that follows the stream still gets one.
    if _TEST_PLUGIN is None or _CORE_PLUGIN is None:
        pytest.skip("test and core ABI plugins are required")
    result = await asyncio.to_thread(
        subprocess.run,
        [
            sys.executable,
            "-c",
            textwrap.dedent(
                """
                import asyncio
                import pathlib
                import sys
                import threading

                import ovstorage
                import ovstorage.router

                plugins = sys.argv[1:]
                thread_name = "ovs-v2-conn-update"[:15]

                def update_threads():
                    threads = set()
                    for entry in pathlib.Path("/proc/self/task").iterdir():
                        try:
                            name = (entry / "comm").read_text().strip()
                        except (FileNotFoundError, ProcessLookupError):
                            continue
                        if name == thread_name:
                            threads.add(entry.name)
                    return threads

                async def wait_until(predicate):
                    async def poll():
                        while not predicate():
                            await asyncio.sleep(0.001)
                    await asyncio.wait_for(poll(), 5)

                async def check():
                    request = ovstorage.ConnectionRequest("test")
                    request.add_config(
                        "test_root", ovstorage.ConfigValue.string("test://router-listings/")
                    )
                    stack = await (
                        ovstorage.Stack(root="routes", allow_test_plugins=True)
                        .with_registry(ovstorage.PluginRegistry(plugins))
                        .router(ovstorage.router.Router("routes", ["test"]))
                        .backend(ovstorage.plugin.PluginBackend("test", "test"))
                        .connection("test", request)
                        .build()
                    )
                    await wait_until(lambda: not update_threads())
                    seen = set()
                    stop = threading.Event()

                    # An OS thread samples continuously while the listings
                    # run, so a bridge thread that lives only as long as one
                    # listing is still seen.
                    def sample():
                        while not stop.is_set():
                            seen.update(update_threads())

                    sampler = threading.Thread(target=sample)
                    sampler.start()
                    try:
                        for _ in range(100):
                            assert len(await stack.list_connections()) == 1
                        listed = await asyncio.gather(
                            *(stack.list_connections() for _ in range(64))
                        )
                    finally:
                        stop.set()
                        sampler.join()
                    assert all(len(rows) == 1 for rows in listed)
                    assert not seen, f"snapshot listings started update threads {seen}"

                    # The positive control: following the stream subscribes.
                    stream = await asyncio.wait_for(stack.watch_connections(), 5)
                    await asyncio.wait_for(anext(stream), 5)
                    await wait_until(lambda: bool(update_threads()))
                    await stream.aclose()
                    # The stream stays referenced, so the release below is the
                    # explicit close's, not the drop's.
                    await wait_until(lambda: not update_threads())
                    del stream

                asyncio.run(check())
                """
            ),
            str(_CORE_PLUGIN),
            str(_TEST_PLUGIN),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "OVSTORAGE_AUTH_DIR": str(tmp_path / "auth")},
    )
    assert result.returncode == 0, result.stdout + result.stderr
