# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Check front package metadata and import behavior."""
import builtins
import ctypes
import re
import unittest
from unittest.mock import patch

from front_support import PROJECT, REPO, load_front


class FrontProjectTests(unittest.TestCase):
    def test_project_files_match_repository(self):
        for name in ("VERSION", "LICENSE", "NOTICE"):
            with self.subTest(name=name):
                self.assertEqual((PROJECT / name).read_bytes(), (REPO / name).read_bytes())

    def test_project_metadata(self):
        source = (PROJECT / "pyproject.toml").read_text(encoding="utf-8")
        project = re.search(r"(?ms)^\[project\]\s*\n(.*?)(?=^\[|\Z)", source)
        self.assertIsNotNone(project)
        self.assertRegex(project[1], r'(?m)^name\s*=\s*"ovstorage-usd-resolver"\s*$')
        self.assertRegex(project[1], r'(?m)^dependencies\s*=\s*\[\s*"ovstorage>=0\.5,<0\.6"\s*\]\s*$')
        self.assertNotIn("optional-dependencies", source)
        self.assertNotIn("ovstorage-usd-resolver-ovstage", source)

    def test_package_import_is_inert(self):
        original_import = builtins.__import__

        def guarded_import(name, *args, **kwargs):
            if name == "ovstorage" or name.startswith("ovstorage."):
                self.fail(f"front package imported {name}")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", guarded_import), patch.object(ctypes, "CDLL") as loader:
            load_front()
        loader.assert_not_called()


if __name__ == "__main__":
    unittest.main()
