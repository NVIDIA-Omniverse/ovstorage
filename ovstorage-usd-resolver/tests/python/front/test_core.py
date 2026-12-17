# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the core ABI and the lifetime of the producer's exported handle."""
import ctypes
import importlib
from pathlib import Path
import sys
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from front_support import load_front


class InvalidArgumentError(Exception):
    pass


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.module = importlib.import_module("._core", load_front().__name__)
        self.build = Path("builds") / "kit-é"
        self.openusd_library = (Path("host-é") / "openusd").resolve()
        self.address = 1234
        self.events = []
        self.status = 0
        self.message = b"core refused the exported stack"
        self.import_error = None
        self.api = Mock()
        self.api.ovstorage_usd_resolver_api_version.side_effect = lambda: 1
        self.api.ovstorage_usd_resolver_initialize.side_effect = self.initialize
        self.api.ovstorage_usd_resolver_last_error.side_effect = self.last_error
        loader = patch.object(self.module.ctypes, "CDLL", return_value=self.api)
        self.loader = loader.start()
        self.addCleanup(loader.stop)
        dll_directory = patch.object(self.module.os, "add_dll_directory", create=True)
        self.add_dll_directory = dll_directory.start()
        self.addCleanup(dll_directory.stop)

        self.stack = Mock()
        self.stack.export_handle.side_effect = self.export
        storage = ModuleType("ovstorage")
        storage.InvalidArgumentError = InvalidArgumentError
        storage.LayerBase = Mock()
        storage.LayerBase.import_handle.side_effect = self.import_handle
        storage.free_exported_handle = lambda address: self.events.append(("free", address))
        modules = patch.dict(sys.modules, {"ovstorage": storage})
        modules.start()
        self.addCleanup(modules.stop)

        self.init_event = ("initialize", self.address, str(self.openusd_library).encode("utf-8"))
        self.import_event = ("import", self.address)
        self.free_event = ("free", self.address)

    def export(self):
        self.events.append("export")
        return self.address

    def initialize(self, address, path):
        self.events.append(("initialize", address, path))
        return self.status

    def last_error(self):
        self.assertEqual(self.events, ["export", self.init_event])
        return self.message

    def import_handle(self, address):
        self.events.append(("import", address))
        if self.import_error is not None:
            raise self.import_error

    def test_signatures_are_bound_before_version_query(self):
        def check_signatures():
            for function, args, result in (
                (self.api.ovstorage_usd_resolver_api_version, [], ctypes.c_uint32),
                (self.api.ovstorage_usd_resolver_initialize, [ctypes.c_void_p, ctypes.c_char_p], ctypes.c_int32),
                (self.api.ovstorage_usd_resolver_last_error, [], ctypes.c_char_p),
                (self.api.ovstorage_usd_resolver_shutdown, [ctypes.POINTER(ctypes.c_int32)], ctypes.c_int32),
            ):
                self.assertEqual(function.argtypes, args)
                self.assertIs(function.restype, result)
            return 1

        self.api.ovstorage_usd_resolver_api_version.side_effect = check_signatures
        self.module.Core(self.build)
        self.api.ovstorage_usd_resolver_api_version.assert_called_once_with()

    def test_loads_absolute_library_for_platform(self):
        for platform, name in (("win32", "ovstorage_usd_resolver_core.dll"),
                               ("darwin", "libovstorage_usd_resolver_core.dylib"),
                               ("linux", "libovstorage_usd_resolver_core.so")):
            with self.subTest(platform=platform), patch.object(self.module.sys, "platform", platform):
                core = self.module.Core(self.build)
                directory = self.build.resolve() / "lib"
                self.loader.assert_called_once_with(str(directory / name))
                if platform == "win32":
                    self.add_dll_directory.assert_called_once_with(str(directory))
                    self.assertIs(core._dll_directory, self.add_dll_directory.return_value)
                    core._dll_directory.close.assert_not_called()
                else:
                    self.add_dll_directory.assert_not_called()
                self.loader.reset_mock()
                self.add_dll_directory.reset_mock()

    def test_version_mismatch_names_library_and_versions(self):
        self.api.ovstorage_usd_resolver_api_version.side_effect = lambda: 2
        with self.assertRaisesRegex(RuntimeError, "version 2, expected 1") as error:
            self.module.Core(self.build)
        self.assertIn(str(self.module.core_library_path(self.build.resolve())), str(error.exception))

    def test_missing_symbol_names_library(self):
        del self.api.ovstorage_usd_resolver_shutdown
        with self.assertRaisesRegex(RuntimeError, "ovstorage_usd_resolver_shutdown") as error:
            self.module.Core(self.build)
        self.assertIn(str(self.module.core_library_path(self.build.resolve())), str(error.exception))
        self.api.ovstorage_usd_resolver_api_version.assert_not_called()

    def test_load_failure_names_library_and_releases_dll_directory(self):
        self.loader.side_effect = OSError("missing dependency")
        with patch.object(self.module.sys, "platform", "win32"):
            with self.assertRaisesRegex(RuntimeError, "missing dependency") as error:
                self.module.Core(self.build)
            self.assertIn(str(self.module.core_library_path(self.build.resolve())), str(error.exception))
        self.add_dll_directory.return_value.close.assert_called_once_with()

    def test_success_frees_box(self):
        self.module.Core(self.build).initialize(self.stack, self.openusd_library)
        self.assertEqual(self.events, ["export", self.init_event, self.free_event])
        self.api.ovstorage_usd_resolver_last_error.assert_not_called()

    def test_refusal_recovers_pair_if_available_and_frees_box(self):
        core = self.module.Core(self.build)
        self.status = -1
        for taken in (False, True):
            with self.subTest(taken=taken):
                self.events.clear()
                self.import_error = InvalidArgumentError("already taken") if taken else None
                with self.assertRaisesRegex(RuntimeError, "^core refused the exported stack$"):
                    core.initialize(self.stack, self.openusd_library)
                self.assertEqual(self.events, ["export", self.init_event, self.import_event, self.free_event])

    def test_native_exception_recovers_pair_and_frees_box(self):
        failure = ValueError("call failed")
        self.api.ovstorage_usd_resolver_initialize.side_effect = failure
        with self.assertRaises(ValueError) as error:
            self.module.Core(self.build).initialize(self.stack, self.openusd_library)
        self.assertIs(error.exception, failure)
        self.assertEqual(self.events, ["export", self.import_event, self.free_event])
        self.api.ovstorage_usd_resolver_last_error.assert_not_called()

    def test_unexpected_import_failure_still_frees_box(self):
        self.status = 1
        self.import_error = ValueError("import failed")
        with self.assertRaises(ValueError) as error:
            self.module.Core(self.build).initialize(self.stack, self.openusd_library)
        self.assertIs(error.exception, self.import_error)
        self.assertEqual(self.events, ["export", self.init_event, self.import_event, self.free_event])

    def test_error_lookup_failure_still_recovers_pair_and_frees_box(self):
        self.status = 1
        self.api.ovstorage_usd_resolver_last_error.side_effect = OSError("error lookup failed")
        with self.assertRaisesRegex(OSError, "error lookup failed"):
            self.module.Core(self.build).initialize(self.stack, self.openusd_library)
        self.assertEqual(self.events, ["export", self.init_event, self.import_event, self.free_event])

    def test_invalid_or_empty_error_message(self):
        core = self.module.Core(self.build)
        self.status = 1
        for message, expected in ((b"bad \xff", "bad \ufffd"), (b"", "Resolver core initialization failed"),
                                  (None, "Resolver core initialization failed")):
            with self.subTest(message=message):
                self.events.clear()
                self.message = message
                with self.assertRaises(RuntimeError) as error:
                    core.initialize(self.stack, self.openusd_library)
                self.assertEqual(str(error.exception), expected)
                self.assertEqual(self.events, ["export", self.init_event, self.import_event, self.free_event])

    def test_embedded_nul_is_rejected_before_export(self):
        core = self.module.Core(self.build)
        with self.assertRaisesRegex(ValueError, "NUL"):
            core.initialize(self.stack, "invalid\0path")
        self.assertEqual(self.events, [])
        self.api.ovstorage_usd_resolver_initialize.assert_not_called()

    def test_shutdown_returns_live_lease_count(self):
        @ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.POINTER(ctypes.c_int32))
        def shutdown(live_leases):
            live_leases[0] = 7
            return 8  # LEASES_LIVE

        self.api.ovstorage_usd_resolver_shutdown.side_effect = shutdown
        self.assertEqual(self.module.Core(self.build).shutdown(), 7)
        self.api.ovstorage_usd_resolver_last_error.assert_not_called()

    def test_shutdown_failure_reports_core_error(self):
        self.api.ovstorage_usd_resolver_shutdown.return_value = 1
        self.api.ovstorage_usd_resolver_last_error.side_effect = None
        self.api.ovstorage_usd_resolver_last_error.return_value = b"shutdown error"
        with self.assertRaisesRegex(RuntimeError, "^shutdown error$"):
            self.module.Core(self.build).shutdown()


if __name__ == "__main__":
    unittest.main()
