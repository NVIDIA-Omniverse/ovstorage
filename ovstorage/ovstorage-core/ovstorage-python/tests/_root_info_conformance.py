# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The C side of the root-info conformance test, as seen from Python.

`CDriver` binds the conformance entry points of the staged pure-C fixture
library (`csrc/root_info_conformance_c.c`, compiled with the full C source
distribution). `test_root_info_conformance.py` uses it two ways:

* in the test process, to import a stack the Python binding exported into the
  C runtime;
* in a child process started from this file (`python _root_info_conformance.py
  <library>`), to build the test's configuration on the C host. A plugin
  library binds to the one runtime that loads it, so the C host cannot load
  the plugins in the process where the Python binding already has. The child
  never imports `ovstorage`; it answers JSON lines on stdin with JSON lines on
  stdout, in the shape the test's Rust peer uses.
"""

from __future__ import annotations

import ctypes
import json
import sys


class CDriverError(RuntimeError):
    """A conformance entry point reported a failure instead of a result.

    `reply` is what it reported: `failed` names the status and `message`
    carries the text."""

    def __init__(self, reply: dict[str, object]) -> None:
        super().__init__(f"{reply.get('failed')}: {reply.get('message')}")
        self.reply = reply


class CDriver:
    """`ctypes` binding of the fixture library's `ovsx_conformance_*` exports."""

    def __init__(self, library: str) -> None:
        lib = ctypes.CDLL(library, mode=ctypes.RTLD_LOCAL)
        # Every entry point returns malloc'd JSON text (or NULL), freed here.
        text = ctypes.c_void_p
        stack = ctypes.c_void_p
        strings = ctypes.POINTER(ctypes.c_char_p)
        lib.ovsx_conformance_build.argtypes = [
            ctypes.c_char_p,
            strings,
            ctypes.c_size_t,
            ctypes.POINTER(stack),
        ]
        lib.ovsx_conformance_build.restype = text
        lib.ovsx_conformance_import.argtypes = [ctypes.c_void_p, ctypes.POINTER(stack)]
        lib.ovsx_conformance_import.restype = text
        lib.ovsx_conformance_prepare_slotless.argtypes = [stack]
        lib.ovsx_conformance_prepare_slotless.restype = text
        lib.ovsx_conformance_lookup.argtypes = [stack, ctypes.c_int, ctypes.c_char_p]
        lib.ovsx_conformance_lookup.restype = text
        lib.ovsx_conformance_connections.argtypes = [stack]
        lib.ovsx_conformance_connections.restype = text
        lib.ovsx_conformance_add_connection.argtypes = [
            stack,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            strings,
            strings,
        ]
        lib.ovsx_conformance_add_connection.restype = text
        lib.ovsx_conformance_free.argtypes = [text]
        lib.ovsx_conformance_free.restype = None
        lib.ovsx_conformance_destroy.argtypes = [stack]
        lib.ovsx_conformance_destroy.restype = None
        self._lib = lib

    def _take(self, pointer: int | None) -> dict[str, object] | None:
        """Decode and free the JSON text an entry point returned."""
        if not pointer:
            return None
        try:
            reply = json.loads(ctypes.string_at(pointer).decode())
        finally:
            self._lib.ovsx_conformance_free(pointer)
        return reply

    def _result(self, pointer: int | None) -> dict[str, object]:
        reply = self._take(pointer)
        if reply is None:
            raise CDriverError({"failed": "Internal", "message": "no reply"})
        if "failed" in reply:
            raise CDriverError(reply)
        return reply

    def _refuse(self, pointer: int | None) -> None:
        failure = self._take(pointer)
        if failure is not None:
            raise CDriverError(failure)

    @staticmethod
    def _pairs(mapping: dict[str, str]) -> ctypes.Array[ctypes.c_char_p]:
        """A NULL-terminated array of alternating keys and values."""
        flat: list[bytes | None] = []
        for key, value in mapping.items():
            flat += [key.encode(), value.encode()]
        flat.append(None)
        return (ctypes.c_char_p * len(flat))(*flat)

    def build(self, toml: str, plugins: list[str]) -> int:
        """Build `toml` on the C host over `plugins`; returns the stack."""
        paths = (ctypes.c_char_p * len(plugins))(*[path.encode() for path in plugins])
        stack = ctypes.c_void_p()
        self._refuse(
            self._lib.ovsx_conformance_build(
                toml.encode(), paths, len(plugins), ctypes.byref(stack)
            )
        )
        return stack.value or 0

    def import_exported(self, exported: int) -> int:
        """Import a Layer handle another runtime exported; it is consumed."""
        stack = ctypes.c_void_p()
        self._refuse(self._lib.ovsx_conformance_import(exported, ctypes.byref(stack)))
        return stack.value or 0

    def prepare_slotless(self, stack: int) -> None:
        self._refuse(self._lib.ovsx_conformance_prepare_slotless(stack))

    def lookup(self, stack: int, without_sync_slot: bool, address: str) -> dict[str, object]:
        return self._result(
            self._lib.ovsx_conformance_lookup(stack, int(without_sync_slot), address.encode())
        )

    def connections(self, stack: int) -> dict[str, object]:
        return self._result(self._lib.ovsx_conformance_connections(stack))

    def add_connection(
        self,
        stack: int,
        target: str,
        backend_kind: str,
        display_name: str,
        config: dict[str, str],
        credentials: dict[str, str],
    ) -> dict[str, object]:
        return self._result(
            self._lib.ovsx_conformance_add_connection(
                stack,
                target.encode(),
                backend_kind.encode(),
                display_name.encode(),
                self._pairs(config),
                self._pairs(credentials),
            )
        )

    def destroy(self, stack: int) -> None:
        self._lib.ovsx_conformance_destroy(stack)

    def lookup_all(
        self, stack: int, without_sync_slot: bool, addresses: list[str]
    ) -> list[dict[str, object]]:
        return [self.lookup(stack, without_sync_slot, address) for address in addresses]


def _serve(driver: CDriver) -> None:
    """Answer the test's requests about a stack the C host builds here."""
    stack = 0
    for line in sys.stdin:
        request = json.loads(line)
        op = request["op"]
        try:
            if op == "build":
                stack = driver.build(request["toml"], request["plugins"])
                driver.prepare_slotless(stack)
                reply: dict[str, object] = {}
            elif op == "add_connection":
                reply = driver.add_connection(
                    stack,
                    request["target"],
                    request["backend_kind"],
                    request["display_name"],
                    request["config"],
                    request["credentials"],
                )
            elif op == "connections":
                reply = driver.connections(stack)
            elif op == "lookup":
                reply = {
                    "answers": driver.lookup_all(
                        stack, request["variant"] == "no-sync-slot", request["addresses"]
                    )
                }
            else:
                raise CDriverError({"failed": "InvalidArgument", "message": f"unknown op {op!r}"})
        except CDriverError as error:
            reply = error.reply
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    _serve(CDriver(sys.argv[1]))
