# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Bind the native core shipped in a selected resolver build."""
from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import sys


_OK = 0
_LEASES_LIVE = 8


def core_library_path(build: Path) -> Path:
    if sys.platform == "win32":
        name = "ovstorage_usd_resolver_core.dll"
    elif sys.platform == "darwin":
        name = "libovstorage_usd_resolver_core.dylib"
    else:
        name = "libovstorage_usd_resolver_core.so"
    return build / "lib" / name


class Core:
    def __init__(self, build):
        path = core_library_path(Path(build).resolve())
        with ExitStack() as loading:
            try:
                if sys.platform == "win32":
                    self._dll_directory = os.add_dll_directory(str(path.parent))
                    loading.callback(self._dll_directory.close)
                api = ctypes.CDLL(str(path))
                api.ovstorage_usd_resolver_api_version.argtypes = []
                api.ovstorage_usd_resolver_api_version.restype = ctypes.c_uint32
                api.ovstorage_usd_resolver_initialize.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
                api.ovstorage_usd_resolver_initialize.restype = ctypes.c_int32
                api.ovstorage_usd_resolver_last_error.argtypes = []
                api.ovstorage_usd_resolver_last_error.restype = ctypes.c_char_p
                api.ovstorage_usd_resolver_shutdown.argtypes = [ctypes.POINTER(ctypes.c_int32)]
                api.ovstorage_usd_resolver_shutdown.restype = ctypes.c_int32
            except (OSError, AttributeError) as exc:
                raise RuntimeError(f"Cannot load resolver core {path}: {exc}") from exc

            version = api.ovstorage_usd_resolver_api_version()
            if version != 1:
                raise RuntimeError(f"Resolver core {path} has API version {version}, expected 1")
            self._api = api
            loading.pop_all()

    def _error_message(self, fallback):
        message = self._api.ovstorage_usd_resolver_last_error()
        return message.decode("utf-8", errors="replace") if message else fallback

    def initialize(self, stack, openusd_library):
        import ovstorage

        path = os.fsdecode(openusd_library).encode("utf-8")
        if b"\0" in path:
            raise ValueError("OpenUSD library path contains an embedded NUL")

        taken = False
        address = stack.export_handle()
        try:
            status = self._api.ovstorage_usd_resolver_initialize(address, path)
            taken = status == _OK
            if not taken:
                message = self._error_message("Resolver core initialization failed")
        finally:
            try:
                if not taken:
                    ovstorage.LayerBase.import_handle(address)
            except ovstorage.InvalidArgumentError:
                # The core took the pair before reporting failure.
                pass
            finally:
                ovstorage.free_exported_handle(address)

        if not taken:
            raise RuntimeError(message)

    def shutdown(self) -> int:
        live_leases = ctypes.c_int32()
        status = self._api.ovstorage_usd_resolver_shutdown(ctypes.byref(live_leases))
        if status not in (_OK, _LEASES_LIVE):
            raise RuntimeError(self._error_message("Resolver core shutdown failed"))
        return live_leases.value
