# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""The ovstage flavour module answers the front package's flavour protocol."""
import builtins
import ctypes
import importlib.util
from importlib import metadata
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[3]
PACKAGE = REPO / "python" / "ovstorage-usd-resolver-ovstage" / "ovstorage_usd_resolver_ovstage"
FRONT = REPO / "python" / "ovstorage-usd-resolver" / "ovstorage_usd_resolver" / "__init__.py"


def load_flavour():
    name = "_ovstorage_usd_resolver_ovstage_test"
    sys.modules.pop(name, None)
    spec = importlib.util.spec_from_file_location(name, PACKAGE / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class FlavourTests(unittest.TestCase):
    def setUp(self):
        self.module = load_flavour()
        self.flavour = self.module.FLAVOUR

    def test_import_is_inert(self):
        original_import = builtins.__import__

        def guarded_import(name, *args, **kwargs):
            if name.split(".")[0] in ("ovstage_usd", "ovstage", "ovstorage", "ovstorage_usd_resolver"):
                self.fail(f"the flavour module imported {name}")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", guarded_import), patch.object(ctypes, "CDLL") as loader:
            load_flavour()
        loader.assert_not_called()

    def test_without_ovstage_usd_the_flavour_finds_no_host(self):
        missing = ModuleNotFoundError("No module named 'ovstage_usd'", name="ovstage_usd")
        with patch.object(self.module, "import_module", side_effect=missing):
            self.assertIsNone(self.flavour.host_openusd_library())

    def test_a_broken_ovstage_usd_install_is_reported_not_hidden(self):
        # ovstage-usd is installed but one of its own imports fails.
        broken = ModuleNotFoundError("No module named 'ovstage'", name="ovstage")
        with patch.object(self.module, "import_module", side_effect=broken):
            with self.assertRaises(ModuleNotFoundError):
                self.flavour.host_openusd_library()

    def test_the_host_reports_its_bound_library(self):
        host = types.SimpleNamespace(openusd_library_path=lambda: "/site/ovstage/bin/plugins/libov_25.11usd_ms.so")
        with patch.object(self.module, "import_module", return_value=host) as imported:
            self.assertEqual(self.flavour.host_openusd_library(), "/site/ovstage/bin/plugins/libov_25.11usd_ms.so")
        imported.assert_called_once_with("ovstage_usd")

    def test_an_ovstage_usd_without_the_query_names_the_upgrade(self):
        with patch.object(self.module, "import_module", return_value=types.SimpleNamespace()), \
                patch.object(self.module.metadata, "version", return_value="0.9.0"):
            with self.assertRaisesRegex(RuntimeError, r"ovstage-usd 0\.9\.0 .*install ovstage-usd>=1\.0"):
                self.flavour.host_openusd_library()

    def test_host_package_names_the_installed_distribution(self):
        with patch.object(self.module.metadata, "version", return_value="1.0.3"):
            self.assertEqual(self.flavour.host_openusd_package(), "ovstage-usd 1.0.3")
        with patch.object(self.module.metadata, "version", side_effect=metadata.PackageNotFoundError):
            self.assertIsNone(self.flavour.host_openusd_package())

    def test_build_directories_lists_each_build_with_a_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            builds = Path(temporary) / "builds"
            for name in ("0.25.11-ov-21", "0.25.11-ov-20", "partial"):
                (builds / name).mkdir(parents=True)
            for name in ("0.25.11-ov-21", "0.25.11-ov-20"):
                (builds / name / "build-info.json").write_text("{}", encoding="utf-8")
            (builds / "stray.json").write_text("{}", encoding="utf-8")
            with patch.object(self.module, "BUILDS", builds):
                self.assertEqual(self.flavour.build_directories(),
                                 [builds / "0.25.11-ov-20", builds / "0.25.11-ov-21"])
            with patch.object(self.module, "BUILDS", Path(temporary) / "absent"):
                self.assertEqual(self.flavour.build_directories(), [])

    def test_the_flavour_follows_the_front_protocol(self):
        text = FRONT.read_text(encoding="utf-8")
        self.assertIn('FLAVOUR_GROUP = "ovstorage_usd_resolver.flavours"', text)
        for method in ("host_openusd_library", "build_directories"):
            self.assertIn(f"def {method}(self)", text)
        # The front calls this optional method when a flavour has it.
        self.assertIn('getattr(flavour, "host_openusd_package", None)', text)
        for method in ("host_openusd_library", "build_directories", "host_openusd_package"):
            self.assertTrue(callable(getattr(self.flavour, method)))


if __name__ == "__main__":
    unittest.main()
