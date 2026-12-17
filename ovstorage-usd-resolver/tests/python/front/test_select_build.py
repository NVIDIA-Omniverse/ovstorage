# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Select native resolver builds using their OpenUSD receipts."""
import json
from pathlib import Path
import tempfile
import unittest

from front_support import elf_image, load_front, pe_image


class SelectBuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.library = self.root / "loaded OpenUSD"
        self.front = load_front()

    def build(self, name, **openusd):
        directory = self.root / name
        directory.mkdir()
        (directory / "build-info.json").write_text(json.dumps({"openusd": openusd}), encoding="utf-8")
        return directory

    def test_stripped_elf_selects_first_matching_build(self):
        self.assertIn("select_build", self.front.__all__)
        original = self.root / "unstripped.so"
        original.write_bytes(elf_image(b"sample"))
        identity = self.front.build_identity(original)
        self.library.write_bytes(elf_image(b"sample", stripped=True))
        other = self.build("other", build_id="gnu-build-id:1234")
        first = self.build("z-match", build_id=identity)
        duplicate = self.build("a-match", build_id=identity)
        selected = self.front.select_build((str(path) for path in (other, first, duplicate)), self.library)
        self.assertIsInstance(selected, Path)
        self.assertEqual(selected, first)

    def test_signed_pe_selects_unsigned_build(self):
        guid = bytes(range(16))
        original = self.root / "unsigned.dll"
        original.write_bytes(pe_image(guid, 7))
        build = self.build("windows", build_id=self.front.build_identity(original))
        self.library.write_bytes(pe_image(guid, 7, signed=True))
        self.assertEqual(self.front.select_build([build], str(self.library)), build)

    def test_mismatch_names_loaded_library_installed_builds_and_upgrade(self):
        self.library.write_bytes(elf_image(b"loaded"))
        identity = self.front.build_identity(self.library)
        receipts = [
            ("first-dir", "sdk-alpha", "25.11", "gnu-build-id:1111"),
            ("second-dir", "sdk-beta", "26.05", "gnu-build-id:2222"),
        ]
        builds = [self.build(name, package=pkg, version=version, build_id=build_id)
                  for name, pkg, version, build_id in receipts]
        with self.assertRaises(RuntimeError) as error:
            self.front.select_build(builds, self.library, package="example-resolver-flavour",
                                    openusd_package="sdk-host 26.08")
        message = str(error.exception)
        self.assertIn(str(self.library), message)
        self.assertIn(identity, message)
        self.assertIn("Host OpenUSD package: sdk-host 26.08", message)
        for name, pkg, version, build_id in receipts:
            row = next(line for line in message.splitlines() if name in line)
            for field in (pkg, version, build_id):
                self.assertIn(field, row)
        self.assertIn("Upgrade example-resolver-flavour", message)

    def test_empty_inventory(self):
        self.library.write_bytes(elf_image(b"loaded"))
        with self.assertRaises(RuntimeError) as error:
            self.front.select_build([], self.library)
        message = str(error.exception)
        self.assertIn(str(self.library), message)
        self.assertIn(self.front.build_identity(self.library), message)
        self.assertIn("Host OpenUSD package: unknown", message)
        self.assertIn("Installed builds: none", message)
        self.assertIn("Upgrade the flavour package", message)

    def test_invalid_receipts_are_diagnosed_and_search_continues(self):
        self.library.write_bytes(elf_image(b"loaded"))
        missing = self.root / "missing-receipt"
        missing.mkdir()
        damaged = self.build("invalid-utf8")
        (damaged / "build-info.json").write_bytes(b"\xff")
        malformed = self.build("invalid-json")
        (malformed / "build-info.json").write_bytes(b"{")
        wrong_shape = self.build("wrong-shape")
        (wrong_shape / "build-info.json").write_bytes(b'{"openusd": []}')
        legacy = self.build("legacy-receipt", package="old-sdk", version="24.11")
        numeric = self.build("numeric-id", build_id=123)
        cases = [
            (missing, ("cannot read build-info.json",)),
            (damaged, ("utf-8",)),
            (malformed, ("cannot read build-info.json",)),
            (wrong_shape, ("openusd object",)),
            (legacy, ("old-sdk", "24.11", "missing or non-string openusd.build_id")),
            (numeric, ("missing or non-string openusd.build_id",)),
        ]
        builds = [directory for directory, _ in cases]
        with self.assertRaises(RuntimeError) as error:
            self.front.select_build(builds, self.library)
        for directory, details in cases:
            row = next(line for line in str(error.exception).splitlines() if directory.name in line)
            for detail in details:
                self.assertIn(detail, row)
        valid = self.build("valid", build_id=self.front.build_identity(self.library))
        self.assertEqual(self.front.select_build([*builds, valid], self.library), valid)


if __name__ == "__main__":
    unittest.main()
