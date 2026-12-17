# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Python host forwards a product identity to the backends it builds.

Both declaration paths, the ``Stack(product_name=..., product_version=...)``
constructor arguments and ``[ovstorage]`` keys read by ``from_config()``, must
reach the ``http`` plugin as the leading ``User-Agent`` product token. Driven
against a loopback listener so the captured request head is the evidence.
"""

from __future__ import annotations

import socket
import threading

import pytest

import conftest
import ovstorage

pytestmark = pytest.mark.asyncio


def _http_plugin() -> str:
    """Absolute path of the first-party HTTP backend cdylib.

    Skips when the plugin is absent unless ``OVSTORAGE_REQUIRE_TEST_PLUGINS=1``
    is set -- in which case conftest's required-plugin check already failed
    collection, so reaching here with a missing plugin is impossible and the
    feature's only Python coverage can never turn vacuously green under CI."""
    path = conftest._HTTP_PLUGIN
    if path is None or not path.is_file():
        pytest.skip(
            "libovstorage_plugin_http.so not built; run make build-test-plugins"
        )
    return str(path)


class _CapturingServer:
    """A loopback HTTP listener that records every request head it receives
    and answers each with an empty ``200``."""

    def __init__(self) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen()
        self._listener.settimeout(0.2)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._requests: list[str] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def endpoint(self) -> str:
        host, port = self._listener.getsockname()
        return f"http://{host}:{port}/assets/"

    def requests(self) -> list[str]:
        with self._lock:
            return list(self._requests)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._listener.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(2)
                head = b""
                try:
                    while b"\r\n\r\n" not in head:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        head += chunk
                except OSError:
                    pass
                with self._lock:
                    self._requests.append(head.decode("latin-1"))
                try:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Length: 0\r\n"
                        b"Accept-Ranges: bytes\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                except OSError:
                    pass


@pytest.fixture
def server():
    server = _CapturingServer()
    try:
        yield server
    finally:
        server.close()


def _assert_every_request_leads_with(requests: list[str], token: str) -> None:
    assert requests, "the stat must reach the listener"
    for request in requests:
        agents = [
            line
            for line in request.split("\r\n")
            if line.lower().startswith("user-agent:")
        ]
        assert len(agents) == 1, request
        value = agents[0].split(":", 1)[1].strip()
        assert value.startswith(token), request


def _http_connection(root_url: str) -> ovstorage.ConnectionRequest:
    request = ovstorage.ConnectionRequest("http")
    request.add_config("root_url", ovstorage.ConfigValue.string(root_url))
    return request


async def test_constructor_identity_leads_http_user_agent(server: _CapturingServer) -> None:
    registry = ovstorage.PluginRegistry([str(conftest._CORE_PLUGIN), _http_plugin()])
    stack = await (
        ovstorage.Stack(root="http", product_name="Kit", product_version="107.1")
        .with_registry(registry)
        .backend(ovstorage.plugin.PluginBackend("http", "http"))
        .connection("http", _http_connection(server.endpoint))
        .build()
    )

    await stack.stat(server.endpoint + "obj.txt")

    _assert_every_request_leads_with(server.requests(), "Kit/107.1")


async def test_from_config_identity_leads_http_user_agent(server: _CapturingServer) -> None:
    registry = ovstorage.PluginRegistry([str(conftest._CORE_PLUGIN), _http_plugin()])
    toml = f"""\
[ovstorage]
root = "http"
product_name = "Kit"
product_version = "107.1"

[ovstorage.layers.http]

[[ovstorage.connections]]
backend_kind = "http"

[ovstorage.connections.config]
root_url = "{server.endpoint}"
"""
    stack = await ovstorage.Stack.from_config(toml=toml).with_registry(registry).build()

    await stack.stat(server.endpoint + "obj.txt")

    _assert_every_request_leads_with(server.requests(), "Kit/107.1")


async def test_undeclared_identity_sends_no_product_token(server: _CapturingServer) -> None:
    registry = ovstorage.PluginRegistry([str(conftest._CORE_PLUGIN), _http_plugin()])
    stack = await (
        ovstorage.Stack(root="http")
        .with_registry(registry)
        .backend(ovstorage.plugin.PluginBackend("http", "http"))
        .connection("http", _http_connection(server.endpoint))
        .build()
    )

    await stack.stat(server.endpoint + "obj.txt")

    requests = server.requests()
    assert requests, "the stat must reach the listener"
    for request in requests:
        agents = [
            line
            for line in request.split("\r\n")
            if line.lower().startswith("user-agent:")
        ]
        # An undeclared stack installs no product token, so the http plugin's
        # client sends no User-Agent at all. Parsing the header this way fails
        # on a stray token, a version-only token, or a duplicated User-Agent --
        # not only on the literal the positive tests assert.
        assert agents == [], request
