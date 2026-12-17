# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Installed-wheel adoption lifecycle; run these tests in order in one process."""

import asyncio
import ctypes
import faulthandler
import gc
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import weakref

import ovstorage
import ovstorage.ovstorage as native
import ovstorage_usd_resolver_kit_25_11 as resolver
import pytest

from ovstorage_usd_resolver_kit_25_11 import DefaultStorageScope, Storage, clear_default_storage, set_default_storage


ROOT = "http://wheel.example/"
URI = (ROOT + "root.usda").encode("utf-8")


def _assert_layer_released(ref, message, *, timeout=5.0):
    deadline = time.monotonic() + timeout
    while True:
        # Stack.build can deliver its result before its worker releases the
        # Future owning that result. PyO3 queues the worker's decref until the
        # next producer entry; gc.collect alone cannot drain that queue.
        # Any entry into the ovstorage extension drains the pool. Qualification
        # pins ovstorage 0.3.0 and its private, unconditional _live_export_count
        # probe; see docs/test-strategy.md for this external test dependency.
        native._live_export_count()
        gc.collect()
        remaining = deadline - time.monotonic()
        if ref() is None or remaining <= 0:
            break
        time.sleep(min(0.01, remaining))
    assert ref() is None, message


class _RawHandle(ctypes.Structure):
    _fields_ = [("state", ctypes.c_void_p), ("vtable", ctypes.c_void_p)]


def _copy_vtable(box):
    struct_size = ctypes.c_size_t.from_address(box.vtable).value
    abi = ctypes.c_uint32.from_address(box.vtable + ctypes.sizeof(ctypes.c_size_t)).value
    # Preserve every producer function pointer, especially the real drop slot.
    copy = ctypes.create_string_buffer(ctypes.string_at(box.vtable, struct_size), struct_size)
    return copy, struct_size, abi


class Info:
    """Duck-typed object metadata decoded by the ovstorage Python bridge."""

    def __init__(self, address, size):
        self.address = address
        self.kind = "file"
        self.size = size
        self.etag = None
        self.version = None
        self.mtime_unix_nanos = None
        self.system_metadata = {}
        self.user_metadata = {}


class ObservedLayer(ovstorage.LayerBase):
    def _seed(self):
        # LayerBase constructs through pyo3 __new__, so seed after construction.
        self.objects = {
            ROOT + "root.usda": (
                b'#usda 1.0\n(subLayers = [@child.usda@])\ndef Xform "Root" {}\n'
            ),
            ROOT + "child.usda": b'#usda 1.0\ndef Xform "Child" {}\n',
        }
        self.requests = []

    def _contents(self, address):
        # Query suffixes isolate OpenUSD's layer registry between scenarios,
        # while every spelling serves the same in-memory scene.
        try:
            return self.objects[address.partition("?")[0]]
        except KeyError:
            raise ovstorage.NotFoundError("no such object") from None

    async def stat(self, address, **kwargs):
        self.requests.append(("stat", address))
        return Info(address, len(self._contents(address)))

    async def read(self, address, **kwargs):
        self.requests.append(("read", address))
        return self._contents(address)

    async def materialize(self, address, **kwargs):
        self.requests.append(("materialize", address))
        raise ovstorage.UnsupportedError("use the bridge's byte-read fallback")


@pytest.fixture(scope="session")
def harness(probe_path, usd_sdk_root):
    owned = ovstorage.OwnedLoop()
    state = SimpleNamespace(leaf=None, stack=None, storage=None, probe=None, events=[])
    try:
        state.leaf = ObservedLayer(name="observed", layer_type="backend", roots=[ROOT])
        state.leaf._seed()
        state.stack = asyncio.run(
            ovstorage.Stack(root="observed").backend(state.leaf).build(loop=owned.loop)
        )
        state.storage = Storage.from_stack(state.stack, usd_sdk_root=usd_sdk_root, trace_sink=state.events.append)
        # Registration must precede loading the USD-only host. CDLL releases
        # the GIL so the OwnedLoop thread can service the Python layer.
        state.probe = ctypes.CDLL(str(probe_path))
        for name in ("ovs_test_open_stage", "ovs_test_open_stage_default_context"):
            function = getattr(state.probe, name)
            function.argtypes = [ctypes.c_char_p]
            function.restype = ctypes.c_int
        yield state
    finally:
        try:
            if state.storage is not None:
                clear_default_storage()
                state.storage.close()
            state.stack = None
            state.leaf = None
            gc.collect()
        finally:
            owned.close()


def test_01_adoption_routes_composition_to_python_layer(harness):
    with harness.storage.bind():
        assert harness.probe.ovs_test_open_stage(URI) == 2

    for name in ("root.usda", "child.usda"):
        for operation in ("stat", "read"):
            assert (operation, ROOT + name) in harness.leaf.requests
    assert harness.probe.ovs_test_open_stage(URI + b"?unbound") == -1


def test_01b_open_holding_the_gil_releases_it_for_the_python_layer(harness, probe_path, capfd):
    # PyDLL keeps the GIL across the call, as a pxr wrapper does around
    # resolver calls OpenUSD does not release it for. The Python layer runs on
    # the OwnedLoop thread, so the resolver must release the GIL while it
    # waits (#315). Before that release this open deadlocked; the watchdog
    # turns a regression into a failed run, with every thread's traceback on
    # the real stderr, instead of a hung one.
    held = ctypes.PyDLL(str(probe_path))
    held.ovs_test_open_stage.argtypes = [ctypes.c_char_p]
    held.ovs_test_open_stage.restype = ctypes.c_int
    negative_control = os.environ.get("OVS_TEST_GIL_NEGATIVE_CONTROL") == "1"
    start = len(harness.leaf.requests)
    with harness.storage.bind(), capfd.disabled():
        if negative_control:
            error = ctypes.create_string_buffer(1024)
            assert resolver._native().ovs_python_set_gil_release(
                None, None, None, None, error, len(error)) == 1, error.value
        faulthandler.dump_traceback_later(3 if negative_control else 60, exit=True)
        try:
            opened = held.ovs_test_open_stage(URI + b"?gil-held")
        finally:
            faulthandler.cancel_dump_traceback_later()
    assert opened == 2
    assert ("read", ROOT + "root.usda?gil-held") in harness.leaf.requests[start:]


def test_01c_open_without_the_hook_hits_the_watchdog(probe_path, usd_sdk_root):
    # Fresh process: never remove a live session harness's process-wide hook.
    # Run the identical open with the hook cleared *after* stack adoption.
    environment = dict(os.environ, OVS_TEST_GIL_NEGATIVE_CONTROL="1")
    child = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-s",
         str(Path(__file__).resolve()) + "::test_01b_open_holding_the_gil_releases_it_for_the_python_layer",
         "--probe", str(probe_path), "--usd-sdk", str(usd_sdk_root)],
        env=environment, capture_output=True, text=True, timeout=90,
    )
    assert child.returncode == 1, child.stdout + child.stderr
    assert "Timeout (0:00:03)!" in child.stderr, child.stdout + child.stderr
    assert "test_01b_open_holding_the_gil" in child.stderr


def test_02_missing_open_reports_not_found_to_trace_sink(harness):
    identifier = ROOT + "missing.usda"
    harness.events.clear()
    with harness.storage.bind():
        assert harness.probe.ovs_test_open_stage(identifier.encode("utf-8")) == -1
    assert any(event.operation == "open_asset.end" and event.code == "not_found"
               and event.identifier == identifier and event.ok is False for event in harness.events)


def test_03_process_default_scopes(harness):
    set_default_storage(harness.storage)
    try:
        assert harness.probe.ovs_test_open_stage(URI + b"?plain-default") == 2
        for scope in DefaultStorageScope:
            set_default_storage(harness.storage, scope)
            suffix = f"?legacy={int(scope)}".encode()
            assert harness.probe.ovs_test_open_stage_default_context(URI + suffix) == 2
            assert harness.probe.ovs_test_open_stage(URI + suffix + b"-plain") == 2
    finally:
        clear_default_storage()
    assert harness.probe.ovs_test_open_stage_default_context(URI + b"?cleared") == -1


def test_04_release_stack_retires_default_and_fails_closed(harness):
    set_default_storage(harness.storage)
    assert harness.probe.ovs_test_open_stage_default_context(URI + b"?before-release") == 2
    assert harness.storage.release_stack() == 0
    assert harness.probe.ovs_test_open_stage_default_context(URI + b"?released") == -1
    with harness.storage.bind():
        assert harness.probe.ovs_test_open_stage(URI + b"?released-bound") == -1
    clear_default_storage()
    info = asyncio.run(harness.stack.stat(URI.decode("utf-8")))
    assert info.size == len(harness.leaf.objects[ROOT + "root.usda"])


def test_05_close_preserves_application_stack_and_releases_export(harness):
    harness.storage.close()
    info = asyncio.run(harness.stack.stat(URI.decode("utf-8")))
    assert info.size == len(harness.leaf.objects[ROOT + "root.usda"])
    with pytest.raises(RuntimeError, match="storage is closed"):
        set_default_storage(harness.storage)

    ref = weakref.ref(harness.leaf)
    harness.leaf = None
    harness.stack = None
    _assert_layer_released(ref, "the closed resolver retained the exported Python layer")


@pytest.fixture
def fresh_stack(usd_sdk_root):
    api = resolver._native(usd_sdk_root)
    owned = ovstorage.OwnedLoop()
    state = SimpleNamespace(api=api, leaf=None, stack=None)
    try:
        state.leaf = ObservedLayer(name="observed", layer_type="backend", roots=[ROOT])
        state.leaf._seed()
        state.stack = asyncio.run(
            ovstorage.Stack(root="observed").backend(state.leaf).build(loop=owned.loop)
        )
        yield state
    finally:
        state.stack = None
        state.leaf = None
        gc.collect()
        owned.close()


def test_06_abi_mismatch_is_named_consumed_and_released(fresh_stack):
    ref = weakref.ref(fresh_stack.leaf)
    raw = fresh_stack.stack.export_handle()
    box = _RawHandle.from_address(raw)
    original_vtable = box.vtable
    handle, consumed = None, False
    try:
        copy, _, abi = _copy_vtable(box)
        ctypes.c_uint32.from_buffer(copy, ctypes.sizeof(ctypes.c_size_t)).value = abi + 1000
        box.vtable = ctypes.addressof(copy)
        # Keep copy alive until adoption has called the producer's drop slot.
        handle, consumed, msg = resolver._adopt_exported_handle(fresh_stack.api, raw, False)
        assert handle is None
        assert consumed is True
        assert f"abi_version {abi + 1000}" in msg
        assert f"OVSTORAGE_PLUGIN_ABI_VERSION {abi}:" in msg
        assert box.state is None and box.vtable is None
    finally:
        if handle is not None:
            fresh_stack.api.ovs_python_storage_destroy(handle)
        if not consumed:
            box.vtable = original_vtable
        # Only the producer-allocated box is freed, never the ctypes buffer.
        resolver._release_exported_handle(raw, consumed)

    fresh_stack.stack = None
    fresh_stack.leaf = None
    _assert_layer_released(ref, "ABI mismatch retained the exported Python layer")


def test_07_undersized_vtable_is_untouched_and_returned_to_producer(fresh_stack):
    ref = weakref.ref(fresh_stack.leaf)
    raw = fresh_stack.stack.export_handle()
    box = _RawHandle.from_address(raw)
    original_state, original_vtable = box.state, box.vtable
    handle, consumed = None, False
    try:
        copy, struct_size, abi = _copy_vtable(box)
        ctypes.c_size_t.from_buffer(copy).value = struct_size - 1
        box.vtable = ctypes.addressof(copy)
        handle, consumed, msg = resolver._adopt_exported_handle(fresh_stack.api, raw, False)
        assert handle is None
        assert consumed is False
        assert f"abi_version {abi}" in msg
        assert f"OVSTORAGE_PLUGIN_ABI_VERSION {abi}" in msg
        assert box.state == original_state
        assert box.vtable == ctypes.addressof(copy)
    finally:
        if handle is not None:
            fresh_stack.api.ovs_python_storage_destroy(handle)
        if not consumed:
            # Same-binary import requires the producer's original vtable.
            box.vtable = original_vtable
        resolver._release_exported_handle(raw, consumed)

    fresh_stack.stack = None
    fresh_stack.leaf = None
    _assert_layer_released(ref, "untouched rejection retained the exported Python layer")


def test_08_release_waits_for_build_delivery_worker():
    resume = threading.Event()
    delivery_entered = threading.Event()
    with ovstorage.OwnedLoop() as owned:
        async def build(leaf):
            # loop=owned.loop drives Python layer methods; the build awaitable
            # completes on its caller's running loop.
            loop = asyncio.get_running_loop()
            original = loop.call_soon_threadsafe

            def paused_delivery(callback, *args, **kwargs):
                result = original(callback, *args, **kwargs)
                delivery_entered.set()
                # The caller receives the stack while its producer still owns
                # the delivery Future. Bound the gate even if the test fails.
                resume.wait(5.0)
                return result

            loop.call_soon_threadsafe = paused_delivery
            try:
                return await ovstorage.Stack(root="observed").backend(leaf).build(loop=owned.loop)
            finally:
                loop.call_soon_threadsafe = original

        leaf = ObservedLayer(name="observed", layer_type="backend", roots=[ROOT])
        ref = weakref.ref(leaf)
        try:
            stack = asyncio.run(build(leaf))
            assert delivery_entered.wait(5.0), "Stack.build completion did not enter the delivery gate"
            resolver._release_exported_handle(stack.export_handle(), consumed=False)
            stack = leaf = None
            gc.collect()
            assert ref() is not None, "the gated delivery worker must still retain its result"
            resume.set()
            _assert_layer_released(ref, "completed build delivery retained the Python layer")
        finally:
            resume.set()


def test_09_release_wait_still_detects_an_owned_export(fresh_stack):
    ref = weakref.ref(fresh_stack.leaf)
    raw = fresh_stack.stack.export_handle()
    fresh_stack.stack = fresh_stack.leaf = None
    try:
        with pytest.raises(AssertionError, match="unreleased export"):
            _assert_layer_released(ref, "unreleased export", timeout=0.05)
    finally:
        resolver._release_exported_handle(raw, consumed=False)
    _assert_layer_released(ref, "returned export retained the Python layer")
