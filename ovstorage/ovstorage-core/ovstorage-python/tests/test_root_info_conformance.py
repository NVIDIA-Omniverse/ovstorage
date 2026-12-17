# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""C, Rust and Python give one root-info answer for one stack and address.

One stack configuration and one address list go through six surfaces:

* ``rust-async`` and ``rust-sync`` — a `Stack` the Rust host builds, asked
  through its asynchronous lookup and through its in-memory one (with the
  asynchronous lookup behind it when it declines). They live in a child
  process, the staged `root_info_conformance_peer`, which also serves the
  loopback Storage Service deployment every stack connects to.
* ``c-host`` and ``c-host-no-sync-slot`` — a stack the C host builds, asked
  through `ovstorage_root_info_for` with the Layer's `root_info_for_cached` slot in
  place, and behind a vtable copy whose slot is NULL. They live in a second
  child process: a plugin library binds to the one runtime that loads it.
* ``python`` — a stack the Python binding builds, asked through
  `root_info_for`.
* ``python-to-c`` — that Python-built stack exported and imported into the C
  runtime, asked as the C host asks.

The configuration is Kit's default stack with the Storage Service connection
added: its routed backends, a `file:///` root, a scoped root holding a symlink
that leads out of it, a `confine_to_root` root holding the same symlink, an
alias, and a test backend that leaves `owning_target` out of its roots and
connections and lists every connection twice. For every address, on the first
lookup and warm, every surface must answer the same root, layer kind,
connection, owning target, `reads_in_place`, `case_insensitive`, range-read
strategy, route source, alias state, capabilities and services with their
auth fields, or the same error code. A second test asks the test backend
alone, as the whole stack, where the host itself has to name the owner.

A connection id is minted per stack instance, so two stacks never share one.
The comparison names a connection by its display name, read from the stack's
own listing; that also proves the id an answer carries is one the stack
lists.
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import subprocess
import sys
import threading
from collections.abc import Iterator

import pytest

import conftest
import ovstorage
import ovstorage.ovstorage as _ovstorage_native
from _root_info_conformance import CDriver
from ovstorage.file import FileBackend

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.skipif(
        sys.platform == "win32",
        reason="the C side of the test waits with pthreads",
    ),
]

_WATCHDOG_SECONDS = 60.0

_SERVICE_TARGET = "omniverse-storage-service"
_SERVICE_NAME = "conformance-service"
_SCOPED_NAME = "scoped"
_FOLDED_NAME = "folded"
_MINI_NAME = "mini-owned"
_MINI_PLAIN_NAME = "mini-plain"
_MINI_REALM = "discovery:https://mini.example/"
_MINI_ICON = "mini-icon-bytes"
_MINI_SERVICE = "acme.mini.v1.Mini"

# The capability fields every surface reports: every one the C header
# publishes. `ovstorage.Capabilities` names the watch kinds in one property.
_CAPABILITIES = (
    "supports_if_match_write",
    "supports_no_overwrite_write",
    "supports_native_metadata_patch",
    "supports_metadata_rewrite_emulation",
    "writes_are_atomic",
    "supports_copy",
    "supports_rename",
    "supports_server_side_copy",
    "supports_server_side_rename",
    "supports_atomic_rename",
    "has_real_directories",
    "supports_write",
    "supports_write_stream",
    "supports_write_redirect",
    "supports_delete",
    "supports_if_match_delete",
    "supports_list",
    "wants_list_backed_stat",
    "supports_recursive_list",
    "populates_subdirectory_metadata",
    "supports_create_directory",
    "supports_delete_directory",
    "supports_version_listing",
    "populates_effective_permissions_on_stat",
    "supports_access_check",
    "supports_watch_directory",
    "version_list_order",
    "watch_directory_max_lag_nanos",
    "redirect_size_threshold",
)
_WATCH_KINDS = {
    "watch_created": "Created",
    "watch_modified": "Modified",
    "watch_deleted": "Deleted",
    "watch_metadata_changed": "MetadataChanged",
}


# The Rust host (and the Python binding over it) and the C host each have
# their own `file` backend, and the two do not implement the same verbs: the C
# backend has a native change source and lists versions, the Rust backend
# streams writes and renames atomically. A `file` root therefore advertises
# these capabilities differently on the two hosts. Surfaces that share a file
# backend must agree on them; across the two hosts each side must report
# exactly what is written here for its backend.
_FILE_BACKEND_CAPABILITIES = {
    "rust": {
        "supports_atomic_rename": True,
        "supports_version_listing": False,
        "version_list_order": None,
        "supports_watch_directory": False,
        "supports_write_stream": True,
        "watch_created": False,
        "watch_deleted": False,
        "watch_modified": False,
    },
    "c": {
        "supports_atomic_rename": False,
        "supports_version_listing": True,
        "version_list_order": "Newest",
        "supports_watch_directory": True,
        "supports_write_stream": False,
        "watch_created": True,
        "watch_deleted": True,
        "watch_modified": True,
    },
}


def _require(path: pathlib.Path | None, what: str) -> pathlib.Path:
    """`path`, or a skip when it is not built and the run does not demand it."""
    if path is None or not path.is_file():
        if os.environ.get("OVSTORAGE_REQUIRE_TEST_PLUGINS") == "1":
            pytest.fail(f"{what} not built; run make build-test-plugins")
        pytest.skip(f"{what} not built; run make build-test-plugins")
    return path


# --------------------------------------------------------------------------- #
# The stack under test                                                        #
# --------------------------------------------------------------------------- #


class _Layout:
    """The directories, symlinks and addresses the configuration names."""

    def __init__(self, tmp: pathlib.Path) -> None:
        # A symlinked temporary directory would make every file address
        # resolve through a link; the test wants only the links it plants.
        self.base = tmp.resolve()
        self.scoped = self.base / "scoped"
        self.confined = self.base / "confined"
        self.outside = self.base / "outside"
        self.folded = self.base / "folded"
        for directory in (self.scoped, self.confined, self.outside, self.folded):
            directory.mkdir()
        for directory in (self.base, self.scoped, self.confined, self.outside, self.folded):
            (directory / "scene.usd").write_text("#usda 1.0\n")
        # The same link in both roots: it leads out of the root that holds it.
        os.symlink(self.outside, self.scoped / "out-link")
        os.symlink(self.outside, self.confined / "out-link")

    def url(self, path: pathlib.Path, *, directory: bool = False) -> str:
        return path.as_uri() + ("/" if directory else "")

    def toml(self, cache_root: pathlib.Path, listing_log: pathlib.Path) -> str:
        """Kit's default stack (`ovstorage/tests/support/kit-default-stack.toml`)
        with the roots, alias and test backend this test adds. The test
        backend appends a line to `listing_log` each time its connections
        are listed."""
        base = self.url(self.base, directory=True)
        return f"""
[ovstorage]
root = "alias"

[ovstorage.layers.alias]
inner = "cache"

[[ovstorage.layers.alias.aliases]]
from = "{base}alias/"
to = "{base}scoped/"

[ovstorage.layers.cache]
kind = "byte_cache"
inner = "redirects"
cache_root = "{cache_root}"
max_bytes = 10737418240
max_object_bytes = 1073741824
when_unusable = "pass_through"

[ovstorage.layers.redirects]
kind = "redirect_follower"
inner = "router"

[ovstorage.layers.router]
children = ["file", "s3-metadata", "http-metadata", "omniverse-storage-service-metadata", "nucleus", "faults"]

[ovstorage.layers.file]

[ovstorage.layers.s3-metadata]
kind = "metadata_cache"
inner = "s3"
ttl_seconds = 30
max_entries = 65536

[ovstorage.layers.s3]
anonymous_fallback = ["s3"]

[ovstorage.layers.http-metadata]
kind = "metadata_cache"
inner = "http"
ttl_seconds = 30
max_entries = 65536

[ovstorage.layers.http]
anonymous_fallback = ["http", "https"]

[ovstorage.layers.omniverse-storage-service-metadata]
kind = "metadata_cache"
inner = "omniverse-storage-service"
ttl_seconds = 30
max_entries = 65536

[ovstorage.layers.omniverse-storage-service]
kind = "omniverse-storage-service"

[ovstorage.layers.nucleus]

[ovstorage.layers.faults]
kind = "mini-v2"
root = "mini://faults/"
sync_root_info = true
omit_owning_target = true
list_connections_twice = true
root_icon = "{_MINI_ICON}"
listing_log = "{listing_log}"

[[ovstorage.connections]]
backend_kind = "s3"
display_name = "omniverse-content-production"
config = {{ bucket = "omniverse-content-production", region = "us-west-2" }}

[[ovstorage.connections]]
backend_kind = "file"
display_name = "local"
config = {{ root = "file:///" }}

[[ovstorage.connections]]
backend_kind = "file"
display_name = "{_SCOPED_NAME}"
config = {{ root = "{base}scoped/" }}

[[ovstorage.connections]]
backend_kind = "file"
display_name = "confined"
config = {{ root = "{base}confined/", confine_to_root = true }}

[[ovstorage.connections]]
backend_kind = "file"
display_name = "{_FOLDED_NAME}"
config = {{ root = "{base}folded/", case_insensitive = true }}
"""

    def addresses(self) -> list[str]:
        base = self.url(self.base, directory=True)
        return [
            # The whole filesystem, a scoped root and a confined one.
            f"{base}scene.usd",
            f"{base}scoped/scene.usd",
            f"{base}confined/scene.usd",
            # The link that leads out: followed under the scoped root,
            # refused under the confined one.
            f"{base}scoped/out-link/scene.usd",
            f"{base}confined/out-link/scene.usd",
            # Dot segments and an escaped separator, read as written: the
            # `..` removes `x`, and removes `b/c`'s last segment only.
            f"{base}scoped/x/../scene.usd",
            f"{base}scoped%2Fscene.usd",
            f"{base}confined/b%2Fc/../scene.usd",
            # Read as written, the two `..` remove `c` and `b` and the address
            # stays under the scoped root; with `b%2Fc` taken as one segment
            # they would remove `scoped` too and leave it under `file:///`.
            f"{base}scoped/b%2Fc/../../scene.usd",
            # A missing entry beside the confined root, in another case.
            f"{base}CONFINED/missing.usd",
            # A root that folds case, asked for in another case than its own.
            f"{base}FOLDED/scene.usd",
            f"{base}alias/scene.usd",
            "s3://omniverse-content-production/Assets/scene.usd",
            "s3://omniverse-content-production/a/b%2Fc/../d",
            "s3://omniverse-content-production/a%2F..%2F..%2Fx",
            "omni://conformance/data/scene.usd",
            "omni://conformance/data/a%2Fb/../scene.usd",
            "omni://conformance/elsewhere/scene.usd",
            "mini://faults/object",
            "mini://owned/object",
            "http://127.0.0.1:9/scene.usd",
            "omniverse://nowhere.invalid/scene.usd",
            "gopher://nowhere.invalid/scene.usd",
        ]

    def service_connection(self, discovery: str) -> dict[str, object]:
        return {
            "target": _SERVICE_TARGET,
            "backend_kind": "omniverse-storage-service",
            "display_name": _SERVICE_NAME,
            "config": {"address": discovery},
            "credentials": {"client_id": "conformance", "client_secret": "secret"},
        }

    @staticmethod
    def mini_connection(target: str) -> dict[str, object]:
        """A connection of the test backend `target` whose root publishes a
        service that asks for the connection's own realm."""
        return {
            "target": target,
            "backend_kind": "mini-v2",
            "display_name": _MINI_NAME,
            "config": {
                "root": "mini://owned/",
                "realm": _MINI_REALM,
                "service_kind": _MINI_SERVICE,
            },
            "credentials": {},
        }

    @staticmethod
    def plain_mini_connection(target: str) -> dict[str, object]:
        """A connection of the test backend `target` whose root publishes no
        service."""
        return {
            "target": target,
            "backend_kind": "mini-v2",
            "display_name": _MINI_PLAIN_NAME,
            "config": {"root": "mini://plain/", "realm": _MINI_REALM},
            "credentials": {},
        }


# --------------------------------------------------------------------------- #
# The three stacks                                                            #
# --------------------------------------------------------------------------- #


class _Refused(Exception):
    """A stack refused a request; `code` is the error code it named."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


class _ChildStack:
    """A stack in a child process that answers JSON lines."""

    def __init__(self, argv: list[str], variants: dict[str, str], file_backend: str) -> None:
        self.variants = variants
        self.file_backend = file_backend
        self._child = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
        )

    def read(self) -> dict[str, object]:
        assert self._child.stdout is not None
        line = self._child.stdout.readline()
        assert line, f"the child process {self._child.args} exited"
        return json.loads(line)

    def read_unasked(self) -> dict[str, object]:
        """A line the child writes without being asked, under the watchdog
        every other exchange has: a child that stalls before writing it is
        killed, which also ends the read."""
        lines: list[dict[str, object]] = []
        reader = threading.Thread(target=lambda: lines.append(self.read()), daemon=True)
        reader.start()
        reader.join(_WATCHDOG_SECONDS)
        if reader.is_alive():
            self._child.kill()
            pytest.fail(
                f"the child process {self._child.args} wrote nothing in "
                f"{_WATCHDOG_SECONDS:.0f} s"
            )
        assert lines, f"the child process {self._child.args} exited before its first line"
        return lines[0]

    def _ask(self, request: dict[str, object]) -> dict[str, object]:
        assert self._child.stdin is not None
        self._child.stdin.write(json.dumps(request) + "\n")
        self._child.stdin.flush()
        reply = self.read()
        if "failed" in reply:
            raise _Refused(str(reply["failed"]), str(reply.get("message", "")))
        return reply

    async def ask(self, **request: object) -> dict[str, object]:
        return await asyncio.wait_for(asyncio.to_thread(self._ask, request), _WATCHDOG_SECONDS)

    async def build(self, toml: str, plugins: list[str]) -> None:
        await self.ask(op="build", toml=toml, plugins=plugins)

    async def add_connection(self, connection: dict[str, object]) -> None:
        await self.ask(op="add_connection", **connection)

    async def connections(self) -> list[dict[str, object]]:
        return (await self.ask(op="connections"))["connections"]  # type: ignore[return-value]

    async def lookup(self, surface: str, addresses: list[str]) -> list[dict[str, object]]:
        reply = await self.ask(op="lookup", variant=self.variants[surface], addresses=addresses)
        return reply["answers"]  # type: ignore[return-value]

    def close(self) -> None:
        if self._child.stdin is not None:
            self._child.stdin.close()
        try:
            self._child.wait(timeout=_WATCHDOG_SECONDS)
        except subprocess.TimeoutExpired:
            self._child.kill()
            self._child.wait()


def _error_code(error: ovstorage.Error) -> str:
    """The error code a typed exception stands for: its class, less `Error`."""
    return type(error).__name__.removesuffix("Error")


def _python_answer(root: ovstorage.AddressRoot) -> dict[str, object]:
    capabilities = root.capabilities
    return {
        "root": root.address,
        "layer_kind": root.backend_kind,
        "display_name": root.display_name,
        "visible": root.visible,
        "visibility": root.visibility,
        "icon": None if root.icon is None else root.icon.hex(),
        "user_metadata": [list(item) for item in sorted(root.user_metadata.items())],
        "services_refreshed": root.services_refreshed_at_unix_nanos != 0,
        "services_refreshed_at_unix_nanos": root.services_refreshed_at_unix_nanos,
        "info_fields": {
            "list_entry": capabilities.list_entry_fields,
            "stat": capabilities.stat_fields,
        },
        "connection_id": root.connection_id,
        "owning_target": root.owning_target,
        "reads_in_place": root.reads_in_place,
        "case_insensitive": root.case_insensitive,
        "range_read_strategy": root.range_read_strategy,
        "source": {
            "kind": root.source_kind,
            "static_layer": root.source_static_layer,
            "connection_id": root.source_connection_id,
            "broker_principal": root.source_broker_principal,
            "alias_to": root.source_alias_to,
            "alias_source_kind": root.source_alias_source_kind,
            "alias_source_static_layer": root.source_alias_source_static_layer,
            "alias_source_runtime_persisted": root.source_alias_source_runtime_persisted,
            "alias_source_broker_principal": root.source_alias_source_broker_principal,
        },
        "alias_state": (
            None
            if root.alias_state_kind is None
            else {
                "kind": root.alias_state_kind,
                "chain_too_long_reason": root.alias_state_chain_too_long_reason,
            }
        ),
        "capabilities": {
            **{name: getattr(capabilities, name) for name in _CAPABILITIES},
            **{
                name: kind in capabilities.watch_directory_kinds
                for name, kind in _WATCH_KINDS.items()
            },
        },
        "services": [
            {
                "kind": entry.kind,
                "endpoint": entry.endpoint,
                "transport": entry.transport,
                "tls": entry.tls,
                "source": entry.source,
                "auth_realm": entry.auth_realm,
                "auth_owning_target": entry.auth_owning_target,
                "auth_connection_id": entry.auth_connection_id,
                "provider": entry.provider,
                "metadata": [list(item) for item in sorted(entry.metadata.items())],
            }
            for entry in root.services
        ],
    }


class _PythonStack:
    """The stack the Python binding builds, and its import into the C runtime."""

    variants = {"python": "python", "python-to-c": "python-to-c"}
    # The binding builds on the Rust host; importing the built stack into the
    # C runtime does not change which backend serves its file roots.
    file_backend = "rust"

    def __init__(self, driver: CDriver) -> None:
        self._driver = driver
        self._stack: ovstorage.LayerBase | None = None
        self._imported = 0
        self._loop: asyncio.AbstractEventLoop | None = None

    async def build(self, toml: str, plugins: list[str]) -> None:
        self._loop = asyncio.get_running_loop()
        self._stack = await (
            ovstorage.Stack.from_config(toml=toml, allow_test_plugins=True)
            .with_registry(ovstorage.PluginRegistry(plugins))
            .build()
        )
        exported = self._stack.export_handle()
        try:
            self._imported = self._driver.import_exported(exported)
        finally:
            # The import took the handle; this frees the box it travelled in.
            _ovstorage_native._free_exported_handle(exported)

    async def add_connection(self, connection: dict[str, object]) -> None:
        assert self._stack is not None
        request = ovstorage.ConnectionRequest(str(connection["backend_kind"]))
        request.set_display_name(str(connection["display_name"]))
        for key, value in connection["config"].items():  # type: ignore[attr-defined]
            request.add_config(key, ovstorage.ConfigValue.string(value))
        for key, value in connection["credentials"].items():  # type: ignore[attr-defined]
            request.add_credential(key, ovstorage.SecretValue.bytes(value.encode()))
        await self._stack.add_connection(str(connection["target"]), request)

    async def connections(self) -> list[dict[str, object]]:
        assert self._stack is not None
        try:
            listed = await self._stack.list_connections()
        except ovstorage.Error as error:
            raise _Refused(_error_code(error), str(error)) from error
        return [
            {
                "id": connection.id,
                "owning_target": connection.owning_target,
                "display_name": connection.display_name,
            }
            for connection in listed
        ]

    async def _ask(self, address: str) -> dict[str, object]:
        assert self._stack is not None
        try:
            return _python_answer(await self._stack.root_info_for(address))
        except ovstorage.Error as error:
            return {"error": _error_code(error)}

    async def lookup(self, surface: str, addresses: list[str]) -> list[dict[str, object]]:
        if surface == "python-to-c":
            return await asyncio.wait_for(
                asyncio.to_thread(self._driver.lookup_all, self._imported, False, addresses),
                _WATCHDOG_SECONDS,
            )
        return [
            await asyncio.wait_for(self._ask(address), _WATCHDOG_SECONDS) for address in addresses
        ]

    def close(self) -> None:
        if self._imported:
            self._driver.destroy(self._imported)


# --------------------------------------------------------------------------- #
# Comparing answers                                                           #
# --------------------------------------------------------------------------- #


def _named(connection_id: object, names: dict[str, str]) -> object:
    """A connection id as what it names, so two stacks' answers compare."""
    if connection_id is None:
        return None
    return names.get(str(connection_id), f"<unlisted connection {connection_id}>")


def _comparable(answer: dict[str, object], names: dict[str, str]) -> dict[str, object]:
    """`answer` without what is particular to one stack or one surface."""
    if "error" in answer:
        return {"error": answer["error"]}
    # Each stack discovers a root's services at its own moment, so stacks
    # compare whether they did; `refreshed_at` compares the moment itself
    # between the surfaces of one stack.
    comparable = {
        key: value
        for key, value in answer.items()
        if key not in ("inline", "services_refreshed_at_unix_nanos")
    }
    comparable["user_metadata"] = sorted(answer["user_metadata"])  # type: ignore[call-overload]
    comparable["connection_id"] = _named(answer["connection_id"], names)
    source = answer["source"]
    comparable["source"] = {**source, "connection_id": _named(source["connection_id"], names)}  # type: ignore[dict-item]
    comparable["services"] = [
        {**entry, "auth_connection_id": _named(entry["auth_connection_id"], names)}
        for entry in answer["services"]  # type: ignore[attr-defined]
    ]
    return comparable


def _differences(
    reference: dict[str, object],
    other: dict[str, object],
    reference_backend: str,
    other_backend: str,
) -> list[str]:
    """The fields on which two comparable answers differ.

    `reference_backend` and `other_backend` name the file backend behind each
    answer: a `file` root's answers from two different backends are held to
    `_FILE_BACKEND_CAPABILITIES` on the fields it lists, and to each other on
    every other field."""
    if "error" in reference or "error" in other:
        if reference == other:
            return []

        def brief(answer: dict[str, object]) -> str:
            return f"error {answer['error']}" if "error" in answer else f"root {answer['root']}"

        return [f"{brief(reference)} != {brief(other)}"]
    pinned: dict[str, tuple[object, object]] = {}
    if reference_backend != other_backend and reference["layer_kind"] == "file":
        pinned = {
            name: (value, _FILE_BACKEND_CAPABILITIES[other_backend][name])
            for name, value in _FILE_BACKEND_CAPABILITIES[reference_backend].items()
        }
    found = []
    for key in sorted(reference.keys() | other.keys()):
        left, right = reference.get(key), other.get(key)
        if key == "capabilities":
            # A capability one surface does not report is a difference too.
            assert set(left) == {*_CAPABILITIES, *_WATCH_KINDS}, sorted(left)  # type: ignore[call-overload]
            for name in sorted(left.keys() | right.keys()):  # type: ignore[union-attr]
                if name not in left or name not in right:  # type: ignore[operator]
                    found.append(f"capabilities.{name}: reported by one surface only")
                elif name in pinned:
                    if (left[name], right[name]) != pinned[name]:  # type: ignore[index]
                        found.append(
                            f"capabilities.{name}: {left[name]!r} and {right[name]!r}, "  # type: ignore[index]
                            f"where the two file backends report {pinned[name]!r}"
                        )
                elif left[name] != right[name]:  # type: ignore[index]
                    found.append(f"capabilities.{name}: {left[name]!r} != {right[name]!r}")  # type: ignore[index]
        elif key == "info_fields" and (left is None or right is None):
            # The C header does not publish the two field masks, so the
            # surfaces that answer through it report none to compare.
            continue
        elif left != right:
            found.append(f"{key}: {left!r} != {right!r}")
    return found


class _Conformance:
    """The six surfaces over their three stacks, and the answers so far."""

    def __init__(self, stacks: list[object], addresses: list[str]) -> None:
        self.stacks = stacks
        self.addresses = addresses
        # (stack, surface) in a fixed order; the first is the reference.
        self.surfaces = [(stack, surface) for stack in stacks for surface in stack.variants]
        self.names: dict[int, dict[str, str]] = {}
        self.failures: list[str] = []
        # phase -> surface -> one answer per address.
        self.answers: dict[str, dict[str, list[dict[str, object]]]] = {}

    async def learn_names(self) -> None:
        """Read what each stack's connection ids name from its own listing."""
        for stack in self.stacks:
            listed = await stack.connections()
            self.names[id(stack)] = {str(row["id"]): str(row["display_name"]) for row in listed}

    async def phase(self, phase: str) -> dict[str, dict[str, object]]:
        """Ask every surface every address; record where they differ.

        Returns the reference surface's comparable answers by address."""
        answers = {
            surface: await stack.lookup(surface, self.addresses)
            for stack, surface in self.surfaces
        }
        self.answers[phase] = answers

        def comparable(stack: object, surface: str) -> list[dict[str, object]]:
            return [_comparable(answer, self.names[id(stack)]) for answer in answers[surface]]

        reference_stack, reference_surface = self.surfaces[0]
        reference = comparable(reference_stack, reference_surface)
        for stack, surface in self.surfaces:
            # Every surface is held to the first one, and also to the first
            # one over its own file backend, with which it shares every field.
            peers = [(reference_stack, reference_surface, reference)]
            sibling_stack, sibling_surface = next(
                (other, name)
                for other, name in self.surfaces
                if other.file_backend == stack.file_backend
            )
            if sibling_stack.file_backend != reference_stack.file_backend:
                peers.append(
                    (sibling_stack, sibling_surface, comparable(sibling_stack, sibling_surface))
                )
            asked = comparable(stack, surface)
            assert len(asked) == len(self.addresses)
            for peer_stack, peer_surface, expectations in peers:
                for address, expected, answer in zip(self.addresses, expectations, asked):
                    for difference in _differences(
                        expected, answer, peer_stack.file_backend, stack.file_backend
                    ):
                        self.failures.append(
                            f"[{phase}] {surface} differs from {peer_surface} on "
                            f"{address}: {difference}"
                        )
        return dict(zip(self.addresses, reference))

    def check_calling_thread(self, phase: str) -> list[str]:
        """Hold the Python-built stack, imported into the C runtime, to the
        calling-thread answers of the stack the C host built: a root or an
        error the C host answers inside the call is answered there by the
        import too. Returns the addresses the C host answered that way."""
        answers = self.answers[phase]
        on_caller = []
        for address, native, python in zip(
            self.addresses, answers["c-host"], answers["python-to-c"]
        ):
            if not native["inline"]:
                continue
            on_caller.append(address)
            if not python["inline"]:
                self.failures.append(
                    f"[{phase}] the C host answers {address} on the calling thread and "
                    "the Python-built stack imported into the C runtime does not"
                )
        assert not any(answer["inline"] for answer in answers["c-host-no-sync-slot"])
        return on_caller

    def refreshed_at(self, phase: str, surface: str, address: str) -> int:
        """When `surface` says the services of `address`'s root were obtained."""
        answer = self.answers[phase][surface][self.addresses.index(address)]
        return int(answer["services_refreshed_at_unix_nanos"])  # type: ignore[call-overload]

    def answered_in_memory(self, phase: str, surface: str) -> list[str]:
        """The addresses `surface` answered without its deferred lookup."""
        return [
            address
            for address, answer in zip(self.addresses, self.answers[phase][surface])
            if answer["inline"]
        ]


def _stacks(
    layout: _Layout, driver: CDriver, library: pathlib.Path, peer: pathlib.Path
) -> tuple[_ChildStack, _ChildStack, _PythonStack]:
    rust = _ChildStack([str(peer)], {"rust-async": "async", "rust-sync": "sync"}, "rust")
    c_host = _ChildStack(
        [sys.executable, str(pathlib.Path(__file__).with_name("_root_info_conformance.py")), str(library)],
        {"c-host": "sync-slot", "c-host-no-sync-slot": "no-sync-slot"},
        "c",
    )
    return rust, c_host, _PythonStack(driver)


@pytest.fixture
def conformance_stacks(tmp_path: pathlib.Path) -> Iterator[tuple[_Layout, list[object], str]]:
    """The three stacks, not yet built, and the deployment's discovery URL."""
    library = _require(conftest._C_SOURCE_FIXTURE, "the pure-C fixture library")
    peer = _require(conftest._ROOT_INFO_PEER, "the root-info conformance peer")
    layout = _Layout(tmp_path)
    stacks = _stacks(layout, CDriver(str(library)), library, peer)
    try:
        # The peer's first line, unasked, names its loopback deployment.
        discovery = str(stacks[0].read_unasked()["discovery"])
        yield layout, list(stacks), discovery
    finally:
        for stack in stacks:
            stack.close()


_PLUGINS = (
    "ovstorage_plugin_core",
    "ovstorage_plugin_cache",
    "ovstorage_plugin_http",
    "ovstorage_plugin_s3",
    "ovstorage_plugin_services_client",
    "ovstorage_plugin_nucleus",
    "ovstorage_plugin_test_layer",
)


def _plugins() -> list[str]:
    return [
        str(_require(conftest._PLUGIN_DIR / conftest.shared_library_name(stem), stem))
        for stem in _PLUGINS
    ]


def _listings(log: pathlib.Path) -> int:
    """How often the test backend behind `log` has listed its connections."""
    return len(log.read_text().splitlines()) if log.exists() else 0


def _assert_mini_service_root(served: dict[str, object], target: str) -> None:
    """The test backend's connection root, as every host must complete it.

    The backend names no owner on the root or on its connection, so the owner
    is the host's to fill; and it lists the connection twice, the first time
    under another realm, so the realm is the last row's. A host that kept the
    first row would stamp that realm and drop the service, which asks for the
    connection's own."""
    assert served["root"] == "mini://owned/"
    assert served["connection_id"] == _MINI_NAME
    assert served["owning_target"] == target
    assert served["source"]["kind"] == "ConnectionContributed"  # type: ignore[index]
    assert served["source"]["connection_id"] == _MINI_NAME  # type: ignore[index]
    (entry,) = served["services"]  # type: ignore[misc]
    assert entry["kind"] == _MINI_SERVICE
    assert entry["auth_realm"] == _MINI_REALM
    assert entry["auth_owning_target"] == target
    assert entry["auth_connection_id"] == _MINI_NAME
    assert entry["provider"] == target


async def test_every_surface_gives_the_same_root_info(
    conformance_stacks: tuple[_Layout, list[object], str],
) -> None:
    layout, stacks, discovery = conformance_stacks
    plugins = _plugins()
    listing_logs = []
    for index, stack in enumerate(stacks):
        cache_root = layout.base / f"cache-{index}"
        cache_root.mkdir()
        listing_logs.append(layout.base / f"listings-{index}")
        await stack.build(layout.toml(cache_root, listing_logs[-1]), plugins)
        await stack.add_connection(layout.service_connection(discovery))
        await stack.add_connection(layout.mini_connection("faults"))

    run = _Conformance(stacks, layout.addresses())
    base = layout.url(layout.base, directory=True)

    # A root with services is stamped once, by the host that publishes the
    # answer. The Python-built stack has not looked this root up, so the C
    # runtime that imported it is the first to ask: one lookup, one listing.
    python_stack, python_listings = stacks[-1], listing_logs[-1]
    assert isinstance(python_stack, _PythonStack)
    listed_before = _listings(python_listings)
    (stamped,) = await python_stack.lookup("python-to-c", ["mini://owned/object"])
    assert [entry["auth_realm"] for entry in stamped["services"]] == [_MINI_REALM]  # type: ignore[union-attr]
    assert _listings(python_listings) == listed_before + 1

    await run.learn_names()
    first = await run.phase("first lookup")

    # What the reference answers, so that agreement is agreement on the right
    # thing: each kind of root in the configuration is reached.
    assert first[f"{base}scene.usd"]["root"] == "file:///"
    for address in (
        "scoped/scene.usd",
        "scoped/out-link/scene.usd",
        "scoped/x/../scene.usd",
        "scoped/b%2Fc/../../scene.usd",
    ):
        assert first[base + address]["root"] == f"{base}scoped/", address
        assert first[base + address]["connection_id"] == _SCOPED_NAME, address
        assert first[base + address]["owning_target"] == "file", address
    assert first[f"{base}scoped%2Fscene.usd"]["root"] == f"{base}scoped/"
    assert first[f"{base}confined/scene.usd"]["connection_id"] == "confined"
    assert first[f"{base}confined/b%2Fc/../scene.usd"]["root"] == f"{base}confined/"
    assert first[f"{base}confined/out-link/scene.usd"] == {"error": "PermissionDenied"}
    # Only the root that folds case takes an address spelled in another case.
    folded = first[f"{base}FOLDED/scene.usd"]
    assert folded["root"] == f"{base}folded/"
    assert folded["connection_id"] == _FOLDED_NAME
    assert folded["case_insensitive"] is True
    unfolded = first[f"{base}CONFINED/missing.usd"]
    assert unfolded["root"] == "file:///"
    assert unfolded["case_insensitive"] is False
    aliased = first[f"{base}alias/scene.usd"]
    assert aliased["root"] == f"{base}alias/"
    assert aliased["source"]["kind"] == "Alias"  # type: ignore[index]
    assert aliased["source"]["alias_to"] == f"{base}scoped/"  # type: ignore[index]
    assert aliased["source"]["alias_source_kind"] == "Static"  # type: ignore[index]
    assert aliased["alias_state"] == {"kind": "Live", "chain_too_long_reason": None}
    s3_root = first["s3://omniverse-content-production/a/b%2Fc/../d"]["root"]
    assert s3_root == "s3://omniverse-content-production/"
    assert first["s3://omniverse-content-production/a%2F..%2F..%2Fx"] == {
        "error": "InvalidArgument"
    }
    for address in ("omni://conformance/data/scene.usd", "omni://conformance/data/a%2Fb/../scene.usd"):
        served = first[address]
        assert served["root"] == "omni://conformance/data/", address
        assert served["connection_id"] == _SERVICE_NAME, address
        assert served["services_refreshed"] is True, address
        # The field masks reach Python as the Rust `Stack` reports them.
        assert served["info_fields"]["list_entry"] == (  # type: ignore[index]
            ovstorage.INFO_FIELD_SIZE | ovstorage.INFO_FIELD_MTIME | ovstorage.INFO_FIELD_ETAG
        ), address
        assert served["owning_target"] == _SERVICE_TARGET, address
        assert [entry["kind"] for entry in served["services"]] == [
            "nvidia.omniverse.live.v1alpha.LiveService",
            "thumbnail-service",
        ]
        for entry in served["services"]:
            assert entry["auth_connection_id"] == _SERVICE_NAME, entry
            assert entry["auth_realm"].startswith("discovery:http://127.0.0.1:"), entry
    assert first["mini://faults/object"]["root"] == "mini://faults/"
    assert first["mini://faults/object"]["display_name"] == "Mini v2 store"
    assert first["mini://faults/object"]["icon"] == _MINI_ICON.encode().hex()
    assert first["mini://faults/object"]["visibility"] == "Visible"
    _assert_mini_service_root(first["mini://owned/object"], "faults")
    assert first["gopher://nowhere.invalid/scene.usd"] == {"error": "NoRoute"}

    warm = await run.phase("warm")
    assert warm == first
    # The moment a root's services were obtained reaches each surface of one
    # stack as the same number, not only as "some moment".
    for pair in (("rust-async", "rust-sync"), ("c-host", "c-host-no-sync-slot"), ("python", "python-to-c")):
        moments = [
            run.refreshed_at("warm", surface, "omni://conformance/data/scene.usd")
            for surface in pair
        ]
        assert moments[0] == moments[1] != 0, pair

    # Warm, the C host answers these inside the call, and so must the
    # Python-built stack once the C runtime holds it: roots without services,
    # an address under the `confine_to_root` root where the file backends can
    # settle its canonical-path check from the kernel's cache, a root whose
    # services the C runtime stamps from the listing it has read, and an
    # address refused before any route is asked.
    # The test backend's connection root is not among them on any host: a
    # root whose owner the host has to fill is left to the deferred lookup.
    on_caller = run.check_calling_thread("warm")
    for address in (
        f"{base}scene.usd",
        "mini://faults/object",
        "omni://conformance/data/scene.usd",
        "s3://omniverse-content-production/a%2F..%2F..%2Fx",
    ):
        assert address in on_caller, address
    assert "mini://owned/object" not in on_caller
    # The Rust `Stack`'s in-memory lookup really answers what it can, and
    # does not only fall back to the deferred one: a file address no jail
    # encloses, a configured root, and an address refused before any route.
    in_memory = run.answered_in_memory("warm", "rust-sync")
    for address in (
        f"{base}scene.usd",
        f"{base}scoped/scene.usd",
        "mini://faults/object",
        "s3://omniverse-content-production/a%2F..%2F..%2Fx",
    ):
        assert address in in_memory, address
    assert not run.answered_in_memory("warm", "rust-async")

    assert not run.failures, "\n".join(run.failures)


_LEAF_TOML = """
[ovstorage]
root = "leaf"

[ovstorage.layers.leaf]
kind = "mini-v2"
root = "mini://leaf/"
sync_root_info = true
omit_owning_target = true
list_connections_twice = true
"""


async def test_every_surface_names_the_owner_a_plugin_leaves_out(
    conformance_stacks: tuple[_Layout, list[object], str],
) -> None:
    """The test backend alone is the stack, so no layer stands between it and
    the host: the host itself has to attribute the root and the connection
    rows the backend leaves without an owner, and to pick one of the two rows
    the backend lists for the connection."""
    layout, stacks, _discovery = conformance_stacks
    plugins = _plugins()
    for stack in stacks:
        await stack.build(_LEAF_TOML, plugins)
        await stack.add_connection(layout.mini_connection("leaf"))
        await stack.add_connection(layout.plain_mini_connection("leaf"))

    run = _Conformance(
        stacks,
        [
            "mini://owned/object",
            "mini://plain/object",
            "mini://leaf/object",
            "mini://elsewhere/object",
        ],
    )
    await run.learn_names()
    first = await run.phase("first lookup")
    _assert_mini_service_root(first["mini://owned/object"], "leaf")
    plain = first["mini://plain/object"]
    assert plain["root"] == "mini://plain/"
    assert plain["connection_id"] == _MINI_PLAIN_NAME
    assert plain["owning_target"] == "leaf"
    assert plain["services"] == []
    assert first["mini://leaf/object"]["root"] == "mini://leaf/"
    assert first["mini://leaf/object"]["owning_target"] is None
    assert "error" in first["mini://elsewhere/object"]

    warm = await run.phase("warm")
    assert warm == first
    # A connection root's owner is the host's to fill, which every host
    # leaves to the deferred lookup, with services on the root or without;
    # the configured root has none to fill.
    assert run.check_calling_thread("warm") == ["mini://leaf/object", "mini://elsewhere/object"]
    # The Rust `Stack`'s in-memory lookup really answers what it can.
    assert run.answered_in_memory("warm", "rust-sync") == [
        "mini://leaf/object",
        "mini://elsewhere/object",
    ]
    # So does the Python-built stack behind the C runtime, and no more than
    # that: it defers the connection roots as the C host's own stack does.
    for surface in ("python-to-c", "c-host"):
        assert run.answered_in_memory("warm", surface) == [
            "mini://leaf/object",
            "mini://elsewhere/object",
        ], surface

    assert not run.failures, "\n".join(run.failures)


class _PythonWrapper(ovstorage.LayerBase):
    """A wrapper layer implemented in Python that leaves root lookups to the
    layer it wraps."""

    async def read(self, address: str, **kwargs: object) -> object:
        return await super().read(address, **kwargs)


class _PythonLeaf(ovstorage.LayerBase):
    """A backend implemented in Python; it serves the roots it declares."""


async def test_a_layer_implemented_in_python_answers_on_the_calling_thread(
    tmp_path: pathlib.Path,
) -> None:
    """A stack exported from Python answers a root lookup inside the call
    where its layers can, also through a layer implemented in Python: a
    wrapper hands the lookup to the native layer it wraps, and a backend
    answers from the roots it declared."""
    driver = CDriver(str(_require(conftest._C_SOURCE_FIXTURE, "the pure-C fixture library")))
    root = tmp_path.resolve()
    (root / "scene.usd").write_text("#usda 1.0\n")
    request = ovstorage.ConnectionRequest("file")
    request.add_config("root", ovstorage.ConfigValue.string(str(root)))
    wrapped = await (
        ovstorage.Stack(root="python-wrapper")
        .wrapper(_PythonWrapper(name="python-wrapper", layer_type="wrapper", inner="files"))
        .backend(FileBackend("files"))
        .connection("files", request)
        .build()
    )
    leaf = await (
        ovstorage.Stack(root="python-leaf")
        .backend(_PythonLeaf(name="python-leaf", layer_type="backend", roots=["memory://declared/"]))
        .build()
    )
    for stack, address, served_by in (
        (wrapped, (root / "scene.usd").as_uri(), root.as_uri() + "/"),
        (leaf, "memory://declared/object", "memory://declared/"),
    ):
        exported = stack.export_handle()
        try:
            imported = driver.import_exported(exported)
        finally:
            _ovstorage_native._free_exported_handle(exported)
        try:
            answer = await asyncio.wait_for(
                asyncio.to_thread(driver.lookup, imported, False, address), _WATCHDOG_SECONDS
            )
        finally:
            driver.destroy(imported)
        assert answer.get("root") == served_by, answer
        assert answer["inline"], address

