# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path
import sys

import pytest

import conftest
import ovstorage


@asynccontextmanager
async def overload_stack(
    wrapper,
    *inner_wrappers,
    expected_reads=0,
    expected_stats=None,
    redirects=False,
    transfer_fallback=False,
):
    root = Path(__file__).resolve().parents[3]
    target = root / os.environ.get("CARGO_TARGET_DIR", "target")
    name = "services_client_overload_fixture" + (".exe" if sys.platform == "win32" else "")
    fixture = target / "debug" / "examples" / name
    plugin_dir = conftest._PLUGIN_DIR
    plugin_name = conftest.shared_library_name("ovstorage_plugin_services_client")
    if not fixture.is_file() or plugin_dir is None or not (plugin_dir / plugin_name).is_file():
        if os.environ.get("OVSTORAGE_REQUIRE_TEST_PLUGINS") == "1":
            pytest.fail("missing Storage Service fixture or plugin; run make python-test-env")
        pytest.skip("Storage Service fixture or plugin not built; run make python-test-env")

    server = await asyncio.create_subprocess_exec(
        fixture, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE
    )
    try:
        endpoint, address = (await asyncio.wait_for(server.stdout.readline(), 5)).decode().split()
        kind = "omniverse-storage-service"
        request = ovstorage.ConnectionRequest(kind)
        request.add_config("address", ovstorage.ConfigValue.string(endpoint))
        request.add_credential("oauth", ovstorage.SecretValue.oauth_token(b"fixture-token", None))
        registry = conftest.standard_registry(
            plugin_dir / plugin_name, conftest._HTTP_PLUGIN if redirects else None
        )
        composer = (
            ovstorage.Stack(root="retry")
            .with_registry(registry)
            .wrapper(
                ovstorage.retry.Retry(
                    "retry",
                    "forward",
                    config={
                        "max_attempts": ovstorage.ConfigValue.int_(3),
                        "initial_delay_ms": ovstorage.ConfigValue.int_(0),
                        "max_delay_ms": ovstorage.ConfigValue.int_(0),
                    },
                )
            )
            .backend(ovstorage.plugin.PluginBackend(kind, "storage"))
            .connection("storage", request)
        )
        inner = "storage"
        if redirects:
            composer = composer.wrapper(
                ovstorage.redirect_follower.RedirectFollower("redirects", inner)
            )
            inner = "redirects"
        if transfer_fallback:
            composer = composer.wrapper(
                ovstorage.copy_rename_fallback.CopyRenameFallback("fallback", inner)
            )
            inner = "fallback"
        for index, wrapper_type in enumerate(reversed(inner_wrappers)):
            name = f"inner{index}"
            composer = composer.wrapper(wrapper_type(name=name, layer_type="wrapper", inner=inner))
            inner = name
        composer = composer.wrapper(wrapper(name="forward", layer_type="wrapper", inner=inner))
        stack = await composer.build()

        async def shed(count):
            server.stdin.write(f"{count}\n".encode())
            await server.stdin.drain()
            assert await asyncio.wait_for(server.stdout.readline(), 5) == b"ready\n"

        yield stack, address, shed
        server.stdin.close()
        counts, _ = await asyncio.wait_for(server.communicate(), 5)
        assert server.returncode == 0
        reads, stats = map(int, counts.split())
        assert reads == expected_reads
        if expected_stats is not None:
            assert stats == expected_stats
    finally:
        if server.returncode is None:
            server.kill()
            await server.wait()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["read", "materialize"])
async def test_super_forward_preserves_the_host_retry_budget(operation):
    calls = []

    class Forward(ovstorage.LayerBase):
        async def read(self, address, **kwargs):
            calls.append("read")
            assert "extensions" not in kwargs
            return await super().read(address, **kwargs)

        async def materialize(self, address, **kwargs):
            calls.append("materialize")
            assert "extensions" not in kwargs
            return await super().materialize(address, **kwargs)

    async with overload_stack(
        Forward, expected_reads=3, redirects=operation == "materialize"
    ) as (stack, address, shed):
        await shed(100)
        with pytest.raises(ovstorage.TransientError, match="reset reason: overflow"):
            await asyncio.wait_for(getattr(stack, operation)(address), 15)
        assert calls == [operation] * 3


@pytest.mark.asyncio
async def test_finishing_a_sibling_read_preserves_the_active_retry_owner():
    entered = asyncio.Event()
    release = asyncio.Event()

    class Forward(ovstorage.LayerBase):
        async def read(self, address, **kwargs):
            if address == held_address:
                entered.set()
                await release.wait()
            return await super().read(address, **kwargs)

    # The fixture starts counting after the sibling succeeds and shedding begins.
    async with overload_stack(Forward, expected_reads=3) as (stack, held_address, shed):
        sibling_address = held_address + "-sibling"
        await stack.write(sibling_address, b"sibling")
        held = asyncio.create_task(stack.read(held_address))
        try:
            await asyncio.wait_for(entered.wait(), 5)
            data, _ = await asyncio.wait_for(stack.read(sibling_address), 5)
            assert data == b"sibling"

            await shed(100)
            release.set()
            with pytest.raises(ovstorage.TransientError, match="reset reason: overflow"):
                await asyncio.wait_for(held, 15)
        finally:
            release.set()
            held.cancel()
            await asyncio.gather(held, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize(("operation", "reads", "stats"), [("copy", 3, 0), ("rename", 0, 3)])
async def test_compound_forward_preserves_the_fallback_read_budget(operation, reads, stats):
    calls = []

    class Forward(ovstorage.LayerBase):
        async def copy(self, source, destination, **kwargs):
            calls.append("copy")
            return await super().copy(source, destination, **kwargs)

        async def rename(self, source, destination, **kwargs):
            calls.append("rename")
            return await super().rename(source, destination, **kwargs)

    async with overload_stack(
        Forward, transfer_fallback=True, expected_reads=reads, expected_stats=stats
    ) as (stack, address, shed):
        await stack.write(address, b"source")
        await shed(100)
        # The service declines fail-if-exists. The fallback starts a source
        # read for copy, or a fresh stat to pin the source before renaming it.
        with pytest.raises(ovstorage.TransientError, match="reset reason: overflow"):
            await asyncio.wait_for(
                getattr(stack, operation)(address, address + "-dst", if_dest_exists="fail"), 15
            )
        assert calls == [operation] * 3


@pytest.mark.asyncio
async def test_first_body_pull_retries_a_deferred_service_read():
    calls = 0

    class LazyRead(ovstorage.LayerBase):
        async def read(self, address, **kwargs):
            nonlocal calls
            calls += 1
            read = super().read

            async def body():
                data, _ = await read(address, **kwargs)
                yield data

            return body()

    payload = b"read on first pull"
    async with overload_stack(LazyRead, expected_reads=2) as (stack, address, shed):
        await stack.write(address, payload)
        await shed(1)
        data, _ = await asyncio.wait_for(stack.read(address), 15)
        assert data == payload
        assert calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("create_read_in_override", [False, True])
async def test_read_worker_retries_after_its_override_returns(create_read_in_override):
    release = asyncio.Event()
    worker = None

    class DeferredRead(ovstorage.LayerBase):
        async def read(self, address, **kwargs):
            nonlocal worker
            read = super().read
            pending = read(address, **kwargs) if create_read_in_override else None

            async def fetch():
                await release.wait()
                return await (pending if pending is not None else read(address, **kwargs))

            worker = asyncio.create_task(fetch())
            return b"queued"

    async with overload_stack(DeferredRead, expected_reads=2) as (stack, address, shed):
        await stack.write(address, b"deferred")
        try:
            data, _ = await asyncio.wait_for(stack.read(address), 15)
            assert data == b"queued"
            await shed(1)
            release.set()
            data, _ = await asyncio.wait_for(worker, 15)
            assert data == b"deferred"
        finally:
            if worker is not None:
                worker.cancel()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["list", "list_versions"])
@pytest.mark.parametrize("stat_on_first_pull", [False, True])
@pytest.mark.parametrize("spawn_worker", [False, True])
async def test_listing_retry_ownership_ends_after_first_entry(
    operation, stat_on_first_pull, spawn_worker
):
    opens = 0

    class Listing(ovstorage.LayerBase):
        def entries(self):
            nonlocal opens
            opens += 1
            stat = super().stat

            async def rows():
                release = asyncio.Event()

                async def lookup():
                    await release.wait()
                    return await stat(address)

                # A worker always starts in the first pull's context. Releasing
                # it after the yield makes its stat serve the second entry.
                worker = asyncio.create_task(lookup()) if spawn_worker else None
                try:
                    if not stat_on_first_pull:
                        yield first_entry
                    release.set()
                    yield await (worker if worker is not None else lookup())
                finally:
                    if worker is not None:
                        worker.cancel()

            return rows()

        async def list_stream(self, prefix, **kwargs):
            return self.entries()

        async def list_versions(self, address, **kwargs):
            return self.entries()

    async with overload_stack(Listing, expected_stats=2) as (stack, address, shed):
        prefix = address.rsplit("/", 1)[0] + "/"
        first_address = prefix + "first" if operation == "list" else address
        first_entry = await stack.write(first_address, b"first")
        current = await stack.write(address, b"current")
        await shed(1)
        target = prefix if operation == "list" else address
        page = await asyncio.wait_for(getattr(stack, operation)(target), 15)
        expected = [current] if stat_on_first_pull else [first_entry, current]
        assert [(item.address, item.etag) for item in page.items] == [
            (item.address, item.etag) for item in expected
        ]
        assert opens == (2 if stat_on_first_pull else 1)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operation", "streaming_forward"),
    [("list", False), ("list_versions", False), ("list", True)],
)
async def test_collected_inner_listing_keeps_the_outer_attempt_budget(operation, streaming_forward):
    attempts = []

    class Collect(ovstorage.LayerBase):
        async def list(self, prefix, **kwargs):
            attempts.append("list")
            return await super().list(prefix, **kwargs)

        async def list_versions(self, address, **kwargs):
            attempts.append("list_versions")
            return await super().list_versions(address, **kwargs)

    class Entries(ovstorage.LayerBase):
        async def rows(self):
            yield first
            yield await super().stat(address)

        async def list_stream(self, prefix, **kwargs):
            return self.rows()

        async def list_versions(self, address, **kwargs):
            return self.rows()

    class ForwardStream(ovstorage.LayerBase):
        async def list_stream(self, prefix, **kwargs):
            return await super().list_stream(prefix, **kwargs)

    wrappers = (ForwardStream, Entries) if streaming_forward else (Entries,)
    async with overload_stack(Collect, *wrappers, expected_stats=3) as (
        stack, address, shed
    ):
        first = await stack.write(address, b"first")
        await shed(100)
        target = address.rsplit("/", 1)[0] + "/" if operation == "list" else address
        with pytest.raises(ovstorage.TransientError, match="reset reason: overflow"):
            await asyncio.wait_for(getattr(stack, operation)(target), 15)
        assert attempts == [operation] * 3
