# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Runtime connection management through built and imported LayerBase handles."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable
from typing import Any

import pytest
import pytest_asyncio

import conftest
import ovstorage
from conftest import make_test_connection_request
from ovstorage.plugin import PluginBackend
from ovstorage.router import Router

pytestmark = pytest.mark.asyncio


def _root() -> str:
    return f"test://py-connection-management-{uuid.uuid4().hex}/"


def _composer(*names: str) -> ovstorage.Stack:
    composer = (
        ovstorage.Stack(root="routes", allow_test_plugins=True)
        .with_registry(conftest.standard_registry(conftest._TEST_PLUGIN))
        .router(Router("routes", list(names)))
    )
    for name in names:
        composer.backend(PluginBackend("test", name))
    return composer


async def _build(root: str, name: str = "test") -> ovstorage.LayerBase:
    return await (
        _composer(name)
        .connection(name, make_test_connection_request(root))
        .build()
    )


async def test_lifecycle_add_route_update_remove() -> None:
    root1, root2 = _root(), _root()
    stack = await _build(root1)
    [declared] = await stack.list_connections()
    await stack.write(root1 + "object", b"declared")

    conn = await stack.add_connection("test", make_test_connection_request(root2))
    assert isinstance(conn, ovstorage.Connection)
    assert conn.backend_kind == "test"
    assert conn.owning_target == "test"
    assert root2 in conn.addresses
    await stack.write(root2 + "object", b"runtime")
    assert (await stack.read_bytes(root2 + "object", max_bytes=64))[0] == b"runtime"

    updated = await stack.update_connection_attributes(
        "test", conn.id, display_name="Renamed", user_metadata={"k": "v"}
    )
    assert updated.id == conn.id
    assert updated.display_name == "Renamed"
    assert updated.user_metadata == {"k": "v"}
    listed = {row.id: row for row in await stack.list_connections()}[conn.id]
    assert listed.display_name == "Renamed"
    assert listed.user_metadata == {"k": "v"}

    # Omitted user_metadata leaves existing keys in place.
    updated = await stack.update_connection_attributes(
        "test", conn.id, display_name="Retitled"
    )
    assert updated.display_name == "Retitled"
    assert updated.user_metadata == {"k": "v"}
    listed = {row.id: row for row in await stack.list_connections()}[conn.id]
    assert listed.display_name == "Retitled"
    assert listed.user_metadata == {"k": "v"}

    updated = await stack.update_connection_attributes(
        "test", conn.id, user_metadata={"k": None}
    )
    assert updated.id == conn.id
    assert updated.display_name == "Retitled"
    assert "k" not in updated.user_metadata
    listed = {row.id: row for row in await stack.list_connections()}[conn.id]
    assert listed.display_name == "Retitled"
    assert "k" not in listed.user_metadata

    assert await stack.remove_connection("test", conn.id) is None
    remaining_ids = {row.id for row in await stack.list_connections()}
    assert conn.id not in remaining_ids
    assert remaining_ids == {declared.id}
    with pytest.raises(ovstorage.NoRouteError) as error:
        await stack.read_bytes(root2 + "object", max_bytes=64)
    assert error.value.code == "NoRoute"
    assert (await stack.read_bytes(root1 + "object", max_bytes=64))[0] == b"declared"


@pytest.mark.parametrize("imported", [False, True])
async def test_replace_connection_swaps_route_atomically(imported: bool) -> None:
    root1, root2, root3 = _root(), _root(), _root()
    stack = await _build(root1)
    manager = (
        ovstorage.LayerBase.import_handle(stack.export_handle(capsule=True))
        if imported else stack
    )
    [declared] = await stack.list_connections()
    await stack.write(root1 + "object", b"declared")
    incumbent = await manager.add_connection("test", make_test_connection_request(root2))
    await stack.write(root2 + "object", b"incumbent")

    request = make_test_connection_request(root3)
    successor = await manager.replace_connection("test", incumbent.id, request)
    assert isinstance(successor, ovstorage.Connection)
    assert successor.id not in {declared.id, incumbent.id}
    assert successor.backend_kind == "test"
    assert successor.owning_target == "test"
    assert root3 in successor.addresses
    await stack.write(root3 + "object", b"successor")
    assert (await stack.read_bytes(root3 + "object", max_bytes=64))[0] == b"successor"
    with pytest.raises(ovstorage.NoRouteError):
        await stack.read_bytes(root2 + "object", max_bytes=64)
    assert (await stack.read_bytes(root1 + "object", max_bytes=64))[0] == b"declared"
    assert {row.id for row in await stack.list_connections()} == {declared.id, successor.id}
    with pytest.raises(ovstorage.Error, match="ConnectionRequest already consumed"):
        request.set_display_name("consumed")
    with pytest.raises(ovstorage.Error, match="ConnectionRequest already consumed"):
        await manager.replace_connection("test", successor.id, request)


@pytest.mark.parametrize("undispatched", ["close", "cancel"])
async def test_replace_consumes_request_only_on_dispatch(undispatched: str) -> None:
    root = _root()
    stack = await _build(root)
    [incumbent] = await stack.list_connections()
    request = make_test_connection_request(root)
    pending = stack.replace_connection("test", incumbent.id, request)
    assert asyncio.iscoroutine(pending)
    request.set_display_name("before dispatch")
    if undispatched == "close":
        pending.close()
    else:
        task = asyncio.create_task(pending)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    request.set_display_name("still usable")
    assert {row.id for row in await stack.list_connections()} == {incumbent.id}
    successor = await stack.replace_connection("test", incumbent.id, request)
    assert successor.id != incumbent.id
    assert successor.display_name == "still usable"
    assert root in successor.addresses
    assert {row.id for row in await stack.list_connections()} == {successor.id}


async def test_failed_replace_consumes_dispatched_request() -> None:
    stack = await _build(_root())
    [incumbent] = await stack.list_connections()
    request = make_test_connection_request(_root())
    with pytest.raises(ovstorage.NotFoundError):
        await stack.replace_connection("test", "missing", request)
    with pytest.raises(ovstorage.Error, match="ConnectionRequest already consumed"):
        request.set_display_name("consumed")
    with pytest.raises(ovstorage.Error, match="ConnectionRequest already consumed"):
        await stack.replace_connection("test", incumbent.id, request)
    assert {row.id for row in await stack.list_connections()} == {incumbent.id}


async def test_imported_handle_manages_connections() -> None:
    stack = await _build(_root())
    imported = ovstorage.LayerBase.import_handle(stack.export_handle(capsule=True))
    [declared] = await stack.list_connections()

    for manager, observer in ((imported, stack), (stack, imported)):
        root = _root()
        conn = await manager.add_connection("test", make_test_connection_request(root))
        listed = {row.id: row for row in await observer.list_connections()}
        assert set(listed) == {declared.id, conn.id}
        assert listed[conn.id].owning_target == "test"
        assert root in listed[conn.id].addresses

        updated = await manager.update_connection_attributes(
            "test", conn.id, display_name="Shared", user_metadata={"handle": "shared"}
        )
        assert updated.id == conn.id
        assert (
            await manager.update_connection_credentials(
                "test", conn.id, {"token": ovstorage.SecretValue.bytes(b"rotated")}
            )
            is None
        )
        listed = {row.id: row for row in await observer.list_connections()}
        assert listed[conn.id].display_name == "Shared"
        assert listed[conn.id].user_metadata == {"handle": "shared"}

        assert await manager.remove_connection("test", conn.id) is None
        assert {row.id for row in await observer.list_connections()} == {declared.id}

    # Credential fan-out belongs to the Stack owner; an imported handle has none.
    credential = {"source_name": "portal", "fields": {"token": b"x"}}
    with pytest.raises(ovstorage.NotConfiguredError, match="not owned by a built Stack"):
        await imported.set_credential("test", "alice", credential)
    with pytest.raises(ovstorage.NotConfiguredError, match="not owned by a built Stack"):
        await imported.refresh_credentials("test")


async def test_update_attributes_round_trips_access_mode_and_visible() -> None:
    stack = await _build(_root())
    [before] = await stack.list_connections()
    assert before.access_mode is None
    assert before.visible is None

    updated = await stack.update_connection_attributes(
        "test", before.id, access_mode="read_only", visible=False
    )
    assert updated.id == before.id
    assert updated.access_mode == "read_only"
    assert updated.visible is False
    [after] = await stack.list_connections()
    assert after.id == before.id
    assert after.access_mode == "read_only"
    assert after.visible is False

    unchanged = await stack.update_connection_attributes(
        "test", before.id, display_name="Renamed", access_mode=None, visible=None
    )
    assert unchanged.display_name == "Renamed"
    assert unchanged.access_mode == "read_only"
    assert unchanged.visible is False


@pytest_asyncio.fixture
async def http_stack() -> ovstorage.LayerBase:
    path = conftest._HTTP_PLUGIN
    # Under OVSTORAGE_REQUIRE_TEST_PLUGINS=1, conftest already failed
    # collection for a missing plugin, so this skip cannot hide CI coverage.
    if path is None or not path.is_file():
        pytest.skip("libovstorage_plugin_http.so not built; run make build-test-plugins")

    request = ovstorage.ConnectionRequest("http")
    request.add_config(
        "root_url", ovstorage.ConfigValue.string("https://cdn.example.invalid/assets/")
    )
    request.set_display_name("Before")
    # Anonymous HTTP connections build without probing the remote endpoint.
    stack = await asyncio.wait_for(
        ovstorage.Stack(root="routes")
        .with_registry(conftest.standard_registry(path))
        .router(Router("routes", ["http"]))
        .backend(PluginBackend("http", "http"))
        .connection("http", request)
        .build(),
        timeout=5,
    )
    # Return the built router stack containing one anonymous HTTP connection.
    return stack


@pytest.mark.parametrize("imported", [False, True])
async def test_update_attributes_round_trips_on_http_backend(
    http_stack: ovstorage.LayerBase, imported: bool
) -> None:
    stack = http_stack
    manager = (
        ovstorage.LayerBase.import_handle(stack.export_handle(capsule=True))
        if imported else stack
    )
    [before] = await asyncio.wait_for(stack.list_connections(), timeout=5)

    updated = await asyncio.wait_for(
        manager.update_connection_attributes(
            "http", before.id,
            display_name="Accepted", user_metadata={"accepted": "value"},
        ),
        timeout=5,
    )
    assert updated.id == before.id
    assert updated.addresses == before.addresses
    assert updated.display_name == "Accepted"
    assert updated.user_metadata == {"accepted": "value"}
    [after] = await asyncio.wait_for(stack.list_connections(), timeout=5)
    assert after.id == updated.id
    assert after.display_name == updated.display_name
    assert after.user_metadata == updated.user_metadata


@pytest.mark.parametrize("imported", [False, True])
@pytest.mark.parametrize(
    "keyword,value", [("access_mode", "read_only"), ("visible", False)]
)
async def test_update_attributes_restriction_fields_fail_closed_on_http_backend(
    http_stack: ovstorage.LayerBase, imported: bool, keyword: str, value: str | bool
) -> None:
    manager = (
        ovstorage.LayerBase.import_handle(http_stack.export_handle(capsule=True))
        if imported else http_stack
    )
    [before] = await asyncio.wait_for(http_stack.list_connections(), timeout=5)
    assert before.display_name == "Before"
    assert before.access_mode is None
    assert before.visible is None

    with pytest.raises(ovstorage.UnsupportedError) as error:
        await asyncio.wait_for(
            manager.update_connection_attributes(
                "http", before.id, display_name="Rejected", **{keyword: value}
            ),
            timeout=5,
        )
    assert error.value.code == "Unsupported"
    [after] = await asyncio.wait_for(http_stack.list_connections(), timeout=5)
    assert after.id == before.id
    assert after.display_name == before.display_name
    assert after.user_metadata == before.user_metadata
    assert after.access_mode is None
    assert after.visible is None


class _PyLeaf(ovstorage.LayerBase):
    pass


class _PyWrap(ovstorage.LayerBase):
    pass


def _management_calls(
    layer: ovstorage.LayerBase, target: str, connection_id: str
) -> list[tuple[str, Callable[[], Any]]]:
    return [
        ("add", lambda: layer.add_connection(target, make_test_connection_request(_root()))),
        (
            "replace",
            lambda: layer.replace_connection(
                target, connection_id, make_test_connection_request(_root())
            ),
        ),
        ("remove", lambda: layer.remove_connection(target, connection_id)),
        (
            "update",
            lambda: layer.update_connection_attributes(
                target, connection_id, display_name="x"
            ),
        ),
    ]


@pytest.mark.parametrize("shape", ["router", "wrapper"])
async def test_python_node_is_not_a_connection_target(shape: str) -> None:
    registry = conftest.standard_registry(conftest._TEST_PLUGIN)
    if shape == "router":
        python_name = "py"
        composer = (
            ovstorage.Stack(root="routes", allow_test_plugins=True)
            .with_registry(registry)
            .router(Router("routes", ["test", python_name]))
            .backend(PluginBackend("test", "test"))
            .backend(
                _PyLeaf(
                    name=python_name,
                    layer_type="backend",
                    roots=[f"memory://py-target-{uuid.uuid4().hex}/"],
                )
            )
        )
    else:
        python_name = "pyw"
        composer = (
            ovstorage.Stack(root=python_name, allow_test_plugins=True)
            .with_registry(registry)
            .wrapper(_PyWrap(name=python_name, layer_type="wrapper", inner="test"))
            .backend(PluginBackend("test", "test"))
        )
    stack = await composer.connection("test", make_test_connection_request(_root())).build()
    [declared] = await stack.list_connections()

    for name, call in _management_calls(stack, python_name, declared.id):
        with pytest.raises(ovstorage.NotFoundError) as error:
            await asyncio.wait_for(call(), timeout=5)
        assert error.value.code == "NotFound", name
    assert [row.id for row in await stack.list_connections()] == [declared.id]


async def test_unbuilt_declaration_raises_not_configured_at_call() -> None:
    leaf = _PyLeaf(name="py", layer_type="backend", roots=["memory://py-unbuilt/"])
    for _name, call in _management_calls(leaf, "py", "missing"):
        # Raised by the call itself, before any coroutine exists to await.
        with pytest.raises(ovstorage.NotConfiguredError):
            call()


async def test_layer_without_management_raises_unsupported() -> None:
    # A Python backend as the stack root has no native layer beneath it, so
    # every management op falls to the Layer trait's leaf default.
    stack = await (
        ovstorage.Stack(root="py")
        .backend(
            _PyLeaf(
                name="py",
                layer_type="backend",
                roots=[f"memory://py-unsupported-{uuid.uuid4().hex}/"],
            )
        )
        .build()
    )
    for name, call in _management_calls(stack, "py", "missing"):
        with pytest.raises(ovstorage.UnsupportedError) as error:
            await asyncio.wait_for(call(), timeout=5)
        assert error.value.code == "Unsupported", name


async def test_target_name_differs_from_kind() -> None:
    stack = await _build(_root(), name="tenant")
    conn = await stack.add_connection("tenant", make_test_connection_request(_root()))
    assert conn.backend_kind == "test"
    assert conn.owning_target == "tenant"
    original_ids = {row.id for row in await stack.list_connections()}

    with pytest.raises(ovstorage.NotFoundError) as error:
        await stack.add_connection("test", make_test_connection_request(_root()))
    assert error.value.code == "NotFound"
    with pytest.raises(ovstorage.NotFoundError) as error:
        await stack.remove_connection("test", conn.id)
    assert error.value.code == "NotFound"
    with pytest.raises(ovstorage.NotFoundError) as error:
        await stack.update_connection_attributes("test", conn.id, display_name="x")
    assert error.value.code == "NotFound"

    unknown_id = "missing-" + uuid.uuid4().hex
    assert unknown_id not in original_ids
    with pytest.raises(ovstorage.NotFoundError) as error:
        await stack.remove_connection("tenant", unknown_id)
    assert error.value.code == "NotFound"
    with pytest.raises(ovstorage.NotFoundError) as error:
        await stack.update_connection_attributes("tenant", unknown_id, display_name="x")
    assert error.value.code == "NotFound"
    listed = {row.id: row for row in await stack.list_connections()}
    assert set(listed) == original_ids
    assert listed[conn.id].display_name == conn.display_name

    updated = await stack.update_connection_attributes("tenant", conn.id, display_name="Tenant")
    assert updated.display_name == "Tenant"
    assert updated.owning_target == "tenant"
    await stack.remove_connection("tenant", conn.id)
    assert {row.id for row in await stack.list_connections()} == original_ids - {conn.id}


async def test_duplicate_root_is_refused_natively() -> None:
    root = _root()
    stack = await (
        _composer("test", "other")
        .connection("test", make_test_connection_request(root))
        .build()
    )
    before = await stack.list_connections()
    await stack.write(root + "object", b"incumbent")

    # The router enforces root exclusivity across distinct backend children.
    with pytest.raises(ovstorage.RouteConflictError) as error:
        await stack.add_connection("other", make_test_connection_request(root))
    assert error.value.code == "RouteConflict"
    after = await stack.list_connections()
    assert [(row.owning_target, row.id, row.addresses) for row in after] == [
        (row.owning_target, row.id, row.addresses) for row in before
    ]
    assert (await stack.read_bytes(root + "object", max_bytes=64))[0] == b"incumbent"


async def test_cancel_before_first_step_leaves_request_reusable() -> None:
    stack = await _build(_root())
    before = {row.id for row in await stack.list_connections()}
    root = _root()
    request = make_test_connection_request(root)
    task = asyncio.create_task(stack.add_connection("test", request))
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    request.set_display_name("still usable")
    assert {row.id for row in await stack.list_connections()} == before
    conn = await stack.add_connection("test", request)
    assert conn.display_name == "still usable"
    assert root in conn.addresses
    assert {row.id for row in await stack.list_connections()} == before | {conn.id}


async def test_add_commit_ambiguous_is_typed_and_landed() -> None:
    declared_root, root = _root(), _root()
    stack = await asyncio.wait_for(_build(declared_root), timeout=5)
    request = make_test_connection_request(
        root, test_add_connection_error_code="CommitAmbiguous"
    )
    before = {
        (row.owning_target, row.id)
        for row in await asyncio.wait_for(stack.list_connections(), timeout=5)
    }

    with pytest.raises(ovstorage.CommitAmbiguousError) as exc:
        await asyncio.wait_for(stack.add_connection("test", request), timeout=5)
    assert exc.value.code == "CommitAmbiguous"
    assert isinstance(exc.value, ovstorage.InternalBucketError)
    assert not isinstance(exc.value, ovstorage.TransientBucketError)

    # The add landed despite the error: recover by diffing the documented
    # (owning_target, id) snapshot, not by retrying or matching roots.
    connections = await asyncio.wait_for(stack.list_connections(), timeout=5)
    [landed] = {(row.owning_target, row.id) for row in connections} - before
    assert landed[0] == "test"
    [row] = [row for row in connections if (row.owning_target, row.id) == landed]
    assert root in row.addresses


async def test_remove_commit_ambiguous_is_typed_and_gone() -> None:
    root = _root()
    stack = await asyncio.wait_for(
        _composer("test")
        .connection("test", make_test_connection_request(
            root, test_remove_connection_error_code="CommitAmbiguous"
        ))
        .build(),
        timeout=5,
    )
    [connection] = await asyncio.wait_for(stack.list_connections(), timeout=5)

    with pytest.raises(ovstorage.CommitAmbiguousError) as exc:
        await asyncio.wait_for(
            stack.remove_connection("test", connection.id), timeout=5
        )
    assert exc.value.code == "CommitAmbiguous"
    assert isinstance(exc.value, ovstorage.InternalBucketError)
    assert not isinstance(exc.value, ovstorage.TransientBucketError)

    connections = await asyncio.wait_for(stack.list_connections(), timeout=5)
    assert connection.id not in {row.id for row in connections}
    assert root not in {address for row in connections for address in row.addresses}
    with pytest.raises(ovstorage.NotFoundError) as exc:
        await asyncio.wait_for(
            stack.remove_connection("test", connection.id), timeout=5
        )
    assert exc.value.code == "NotFound"


# Long enough that an operation which never saw the cancel is still asleep
# when the test finishes; nothing below waits for it to elapse.
_NEVER_ELAPSES_MS = 60_000


async def _management_events(stack: ovstorage.LayerBase, root: str) -> list[str]:
    data, _info = await stack.read_bytes(root + "__test_meta/management_events.json")
    events: list[str] = json.loads(data)
    return events


async def _wait_for_event(stack: ovstorage.LayerBase, root: str, event: str) -> list[str]:
    # Waits on the plugin's own log rather than on elapsed time.
    for _ in range(500):
        events = await _management_events(stack, root)
        if event in events:
            return events
        await asyncio.sleep(0.01)
    raise AssertionError(f"plugin never logged {event!r}; saw {events!r}")


async def test_update_commit_ambiguous_is_typed_and_landed() -> None:
    root = _root()
    stack = await asyncio.wait_for(
        _composer("test")
        .connection("test", make_test_connection_request(
            root, test_update_connection_error_code="CommitAmbiguous"
        ))
        .build(),
        timeout=5,
    )
    [connection] = await asyncio.wait_for(stack.list_connections(), timeout=5)

    with pytest.raises(ovstorage.CommitAmbiguousError) as exc:
        await asyncio.wait_for(
            stack.update_connection_attributes(
                "test", connection.id, display_name="Ambiguous",
                user_metadata={"k": "v"},
            ),
            timeout=5,
        )
    assert exc.value.code == "CommitAmbiguous"

    # The patch landed despite the error: re-read instead of retrying.
    [after] = await asyncio.wait_for(stack.list_connections(), timeout=5)
    assert after.id == connection.id
    assert after.display_name == "Ambiguous"
    assert after.user_metadata == {"k": "v"}


async def test_in_flight_update_cancellation_never_commits() -> None:
    root = _root()
    stack = await asyncio.wait_for(
        _composer("test")
        .connection("test", make_test_connection_request(
            root,
            test_update_connection_delay_ms=_NEVER_ELAPSES_MS,
            test_management_events_root=root,
        ))
        .build(),
        timeout=5,
    )
    [connection] = await asyncio.wait_for(stack.list_connections(), timeout=5)

    pending = asyncio.ensure_future(
        stack.update_connection_attributes(
            "test", connection.id, display_name="Cancelled",
            user_metadata={"cancelled": "yes"},
        )
    )
    await _wait_for_event(stack, root, "update_connection_attributes:started")
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(pending, timeout=5)
    events = await _wait_for_event(stack, root, "update_connection_attributes:cancelled")
    assert "update_connection_attributes:committed" not in events

    [after] = await asyncio.wait_for(stack.list_connections(), timeout=5)
    assert after.display_name == connection.display_name
    assert after.user_metadata == connection.user_metadata


async def test_management_events_root_must_name_a_connected_instance() -> None:
    # A log root that no connection serves is refused rather than silently
    # logging nowhere; the connection's own root is accepted.
    stack = await asyncio.wait_for(_build(_root()), timeout=5)
    root, unconnected = _root(), _root()
    request = make_test_connection_request(root, test_management_events_root=unconnected)
    with pytest.raises(ovstorage.InvalidArgumentError, match="names no connected instance"):
        await asyncio.wait_for(stack.add_connection("test", request), timeout=5)
    assert root not in {
        address for row in await stack.list_connections() for address in row.addresses
    }

    own = make_test_connection_request(root, test_management_events_root=root)
    await asyncio.wait_for(stack.add_connection("test", own), timeout=5)
    assert await _management_events(stack, root) == [
        "add_connection:started", "add_connection:committed"
    ]


async def test_in_flight_add_cancellation_never_commits() -> None:
    declared_root, root = _root(), _root()
    stack = await asyncio.wait_for(_build(declared_root), timeout=5)
    [declared] = await asyncio.wait_for(stack.list_connections(), timeout=5)
    await asyncio.wait_for(stack.write(declared_root + "object", b"declared"), timeout=5)
    request = make_test_connection_request(
        root,
        test_add_connection_delay_ms=_NEVER_ELAPSES_MS,
        test_management_events_root=declared_root,
    )

    pending = asyncio.ensure_future(stack.add_connection("test", request))
    # Cancel only once the native add is in flight, then require the plugin
    # itself to observe the cancellation.
    await _wait_for_event(stack, declared_root, "add_connection:started")
    # The in-flight add has consumed the request: neither a mutation nor a
    # second submission may reuse it.
    with pytest.raises(ovstorage.Error, match="ConnectionRequest already consumed"):
        request.set_display_name("dispatched")
    with pytest.raises(ovstorage.Error, match="ConnectionRequest already consumed"):
        await asyncio.wait_for(stack.add_connection("test", request), timeout=5)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(pending, timeout=5)
    events = await _wait_for_event(stack, declared_root, "add_connection:cancelled")
    assert "add_connection:committed" not in events

    connections = await asyncio.wait_for(stack.list_connections(), timeout=5)
    assert root not in {address for row in connections for address in row.addresses}
    assert {row.id for row in connections} == {declared.id}
    data, _info = await asyncio.wait_for(
        stack.read_bytes(declared_root + "object", max_bytes=64), timeout=5
    )
    assert data == b"declared"


async def test_in_flight_remove_cancellation_never_commits() -> None:
    root = _root()
    stack = await asyncio.wait_for(
        _composer("test")
        .connection("test", make_test_connection_request(
            root,
            test_remove_connection_delay_ms=_NEVER_ELAPSES_MS,
            test_management_events_root=root,
        ))
        .build(),
        timeout=5,
    )
    [connection] = await asyncio.wait_for(stack.list_connections(), timeout=5)
    await asyncio.wait_for(stack.write(root + "object", b"declared"), timeout=5)

    pending = asyncio.ensure_future(stack.remove_connection("test", connection.id))
    await _wait_for_event(stack, root, "remove_connection:started")
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(pending, timeout=5)
    events = await _wait_for_event(stack, root, "remove_connection:cancelled")
    assert "remove_connection:committed" not in events

    connections = await asyncio.wait_for(stack.list_connections(), timeout=5)
    assert {row.id for row in connections} == {connection.id}
    assert root in connections[0].addresses
    data, _info = await asyncio.wait_for(
        stack.read_bytes(root + "object", max_bytes=64), timeout=5
    )
    assert data == b"declared"
