# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Exercise flavour discovery and the process-wide stack lifecycle."""
from contextlib import ExitStack
import ctypes
import gc
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import weakref

from front_support import elf_image, load_front


class LayerBase:
    def __init__(self):
        self.export_handle = Mock(return_value=1234)

    @staticmethod
    def import_handle(address):
        return LayerBase()


class InitializeTests(unittest.TestCase):
    def setUp(self):
        self.front = load_front()
        self.context = ExitStack()
        self.addCleanup(self.context.close)
        self.root = Path(self.context.enter_context(TemporaryDirectory())).resolve()
        self.library = self.root / "openusd"
        self.library.write_bytes(elf_image(b"host"))
        self.build = self.make_build("host-version", "gnu-build-id:686f7374")

        storage = ModuleType("ovstorage")
        storage.LayerBase = LayerBase
        storage.InvalidArgumentError = ValueError
        storage.free_exported_handle = Mock()
        self.context.enter_context(patch.dict(sys.modules, {"ovstorage": storage}))
        self.stack = LayerBase()
        self.api = Mock()
        self.api.ovstorage_usd_resolver_api_version.return_value = 1
        self.api.ovstorage_usd_resolver_initialize.return_value = 0
        self.api.ovstorage_usd_resolver_shutdown.return_value = 0
        self.loader = self.context.enter_context(patch("ctypes.CDLL", return_value=self.api))
        self.register = self.context.enter_context(patch("atexit.register"))

    def make_build(self, version, identity):
        build = self.root / "builds" / version
        (build / "plugin").mkdir(parents=True)
        (build / "lib").mkdir()
        receipt = {"openusd": {"build_id": identity}}
        (build / "build-info.json").write_text(json.dumps(receipt), encoding="utf-8")
        return build

    def entry(self, name, library):
        flavour = SimpleNamespace(host_openusd_library=lambda: library, build_directories=lambda: [self.build])
        return SimpleNamespace(name=name, dist=SimpleNamespace(name="native-wheel"), load=Mock(return_value=flavour))

    def install_entries(self, *entries):
        return self.context.enter_context(patch.object(self.front.metadata, "entry_points", return_value=entries))

    def install_host(self):
        return self.install_entries(self.entry("host", str(self.library)))

    def test_real_entry_point_selects_matching_core_and_passes_host_library(self):
        self.make_build("earlier-version", "gnu-build-id:1234")
        dist = self.root / "test_flavour-1.0.dist-info"
        dist.mkdir()
        (dist / "METADATA").write_text("Metadata-Version: 2.1\nName: test-flavour\nVersion: 1.0\n", encoding="utf-8")
        (dist / "entry_points.txt").write_text(
            "[ovstorage_usd_resolver.flavours]\nhost = test_host_flavour:flavour\n", encoding="utf-8"
        )
        (self.root / "test_host_flavour.py").write_text(
            "from pathlib import Path\n"
            "root = Path(__file__).parent\n"
            "class HostFlavour:\n"
            "    def host_openusd_library(self):\n"
            "        return str(root / 'openusd')\n"
            "    def build_directories(self):\n"
            "        return sorted((root / 'builds').iterdir())\n"
            "flavour = HostFlavour()\n",
            encoding="utf-8",
        )
        paths = [p for p in sys.path if {"site-packages", "dist-packages"}.isdisjoint(Path(p).parts)]
        with patch.object(sys, "path", [str(self.root), *paths]):
            self.front.initialize(self.stack)
        self.loader.assert_called_once_with(str(self.front._core.core_library_path(self.build)))
        self.api.ovstorage_usd_resolver_initialize.assert_called_once_with(
            1234, str(self.library).encode("utf-8")
        )

    def check_bundled_ovstage_flavour(self, build):
        site = self.root / "site"
        dist = site / "ovstage_usd-1.0.0.dist-info"
        dist.mkdir(parents=True)
        (dist / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: ovstage-usd\nVersion: 1.0.0\n", encoding="utf-8"
        )
        (dist / "entry_points.txt").write_text(
            "[ovstorage_usd_resolver.flavours]\novstage = ovstage_usd._resolver_flavour:FLAVOUR\n",
            encoding="utf-8",
        )
        package = site / "ovstage_usd"
        package.mkdir()
        (package / "__init__.py").touch()
        (package / "_resolver_flavour.py").write_text(
            "class OvstageFlavour:\n"
            "    def host_openusd_library(self):\n"
            f"        return {str(self.library)!r}\n"
            "    def build_directories(self):\n"
            f"        return [{str(build)!r}]\n"
            "FLAVOUR = OvstageFlavour()\n",
            encoding="utf-8",
        )
        (build / "lib").mkdir(parents=True)
        (build / "build-info.json").write_text(
            json.dumps({"openusd": {"build_id": "gnu-build-id:686f7374"}}), encoding="utf-8"
        )

        paths = [p for p in sys.path if {"site-packages", "dist-packages"}.isdisjoint(Path(p).parts)]
        with patch.object(sys, "path", [str(site), *paths]):
            entries = self.front.metadata.entry_points(group=self.front.FLAVOUR_GROUP)
            self.assertEqual([(e.name, e.dist.name) for e in entries], [("ovstage", "ovstage-usd")])
            self.front.initialize(self.stack)
        self.loader.assert_called_once_with(str(self.front._core.core_library_path(build)))
        self.api.ovstorage_usd_resolver_initialize.assert_called_once_with(
            1234, str(self.library).encode("utf-8")
        )

    def test_bundled_ovstage_build_outside_package(self):
        self.check_bundled_ovstage_flavour(self.root / "vendor" / "ovstorage-usd-resolver")

    def test_bundled_ovstage_build_in_plugin_directory(self):
        self.check_bundled_ovstage_flavour(
            self.root / "site" / "ovstage_usd" / "bin" / "plugins" / "ovstorage-usd-resolver"
        )

    def test_no_flavour_or_no_importable_host(self):
        for names, expected in (([], "none"), (["zebra", "alpha"], "alpha, zebra")):
            with self.subTest(names=names):
                entries = [self.entry(name, None) for name in names]
                with patch.object(self.front.metadata, "entry_points", return_value=entries):
                    with self.assertRaises(RuntimeError) as error:
                        self.front.initialize(self.stack)
                self.assertIn(expected, str(error.exception))
                self.assertIn("pip install ovstage-usd.", str(error.exception))
                self.assertNotIn("ovstage-usd[", str(error.exception))
        self.loader.assert_not_called()
        self.stack.export_handle.assert_not_called()

    def test_ambiguous_host_names_matching_flavours(self):
        self.install_entries(self.entry("second", "usd"), self.entry("absent", None), self.entry("first", "usd"))
        with self.assertRaisesRegex(RuntimeError, "first, second") as error:
            self.front.initialize(self.stack)
        self.assertNotIn("absent", str(error.exception))
        self.loader.assert_not_called()
        self.stack.export_handle.assert_not_called()

    def test_entry_point_load_error_propagates(self):
        broken = self.entry("broken", None)
        broken.load.side_effect = ImportError("broken flavour")
        self.install_entries(broken)
        with self.assertRaisesRegex(ImportError, "broken flavour"):
            self.front.initialize(self.stack)
        self.stack.export_handle.assert_not_called()

    def test_mismatch_names_host_package_and_flavour_distribution_before_export(self):
        entry = self.entry("host", str(self.library))
        entry.load.return_value.host_openusd_package = lambda: "host-sdk 25.11"
        self.install_entries(entry)
        self.library.write_bytes(elf_image(b"other"))
        with self.assertRaisesRegex(RuntimeError, r"Upgrade native-wheel\.") as error:
            self.front.initialize(self.stack)
        self.assertIn("Host OpenUSD package: host-sdk 25.11", str(error.exception))
        self.loader.assert_not_called()
        self.stack.export_handle.assert_not_called()

    def test_version_check_precedes_export(self):
        self.install_host()
        self.api.ovstorage_usd_resolver_api_version.return_value = 2
        with self.assertRaisesRegex(RuntimeError, "API version 2"):
            self.front.initialize(self.stack)
        self.stack.export_handle.assert_not_called()
        self.register.assert_not_called()

    def test_invalid_stack_precedes_discovery(self):
        discover = self.install_host()
        with self.assertRaisesRegex(TypeError, "ovstorage.LayerBase"):
            self.front.initialize(object())
        discover.assert_not_called()

    def test_one_stack_per_process(self):
        discover = self.install_host()
        self.front.initialize(self.stack)
        self.front.initialize(self.stack)
        other = LayerBase()
        with self.assertRaisesRegex(RuntimeError, "different stack"):
            self.front.initialize(other)
        discover.assert_called_once_with(group=self.front.FLAVOUR_GROUP)
        self.stack.export_handle.assert_called_once_with()
        other.export_handle.assert_not_called()
        self.api.ovstorage_usd_resolver_initialize.assert_called_once()
        self.register.assert_called_once_with(self.front.shutdown)

    def test_failed_native_initialize_permits_fresh_attempt(self):
        self.install_host()
        self.api.ovstorage_usd_resolver_initialize.side_effect = [-1, 0]
        self.api.ovstorage_usd_resolver_last_error.return_value = b"native failure"
        with self.assertRaisesRegex(RuntimeError, "native failure"):
            self.front.initialize(self.stack)
        self.register.assert_not_called()
        self.assertEqual(self.front.shutdown(), 0)
        self.api.ovstorage_usd_resolver_shutdown.assert_not_called()

        other = LayerBase()
        self.front.initialize(other)
        other.export_handle.assert_called_once_with()
        self.assertEqual(self.loader.call_count, 2)
        self.register.assert_called_once_with(self.front.shutdown)

    def test_failed_exit_registration_releases_native_stack(self):
        self.install_host()
        self.register.side_effect = MemoryError()
        with self.assertRaises(MemoryError):
            self.front.initialize(self.stack)
        self.api.ovstorage_usd_resolver_shutdown.assert_called_once()
        self.register.side_effect = None
        self.front.initialize(LayerBase())
        self.assertEqual(self.api.ovstorage_usd_resolver_initialize.call_count, 2)

    def test_shutdown_reports_current_leases_and_keeps_stack_alive(self):
        discover = self.install_host()
        self.assertEqual(self.front.shutdown(), 0)
        self.loader.assert_not_called()
        discover.assert_not_called()
        self.register.assert_not_called()

        self.front.initialize(self.stack)
        ref = weakref.ref(self.stack)
        del self.stack
        gc.collect()
        self.assertIsNotNone(ref())

        self.register.assert_called_once_with(self.front.shutdown)
        counts = iter((3, 1, 0))

        def shutdown(live_leases):
            count = next(counts)
            ctypes.cast(live_leases, ctypes.POINTER(ctypes.c_int32))[0] = count
            return 8 if count else 0

        self.api.ovstorage_usd_resolver_shutdown.side_effect = shutdown
        (at_exit,) = self.register.call_args.args
        self.assertEqual(at_exit(), 3)
        with self.assertRaisesRegex(RuntimeError, "shut down"):
            self.front.initialize(ref())
        self.assertEqual(self.front.shutdown(), 1)
        self.assertEqual(self.front.shutdown(), 0)
        self.assertEqual(self.api.ovstorage_usd_resolver_shutdown.call_count, 3)
        gc.collect()
        self.assertIsNotNone(ref())


if __name__ == "__main__":
    unittest.main()
