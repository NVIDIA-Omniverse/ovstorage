# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import packman_archive  # noqa: E402
from archive_fixtures import reparse_record, write_tar  # noqa: E402


_FILES = {
    "include/example.h": b"header",
    "lib/libexample.so.1": b"library",
    "lib/libexample.so": reparse_record("libexample.so.1"),
}


def _identity(archive: Path) -> packman_archive.ArchiveIdentity:
    return packman_archive.ArchiveIdentity(
        "example.package", "1.2.3", hashlib.sha256(archive.read_bytes()).hexdigest(),
        "https://packages.example.invalid/root/",
    )


class ReparseSymlinkTests(unittest.TestCase):
    def test_reads_relative_target(self) -> None:
        self.assertEqual(
            packman_archive.reparse_symlink_target(reparse_record("libtbb.so.12")),
            "libtbb.so.12",
        )

    def test_backslash_target_is_a_single_component(self) -> None:
        with self.assertRaisesRegex(packman_archive.ArchiveError, "unsupported"):
            packman_archive.reparse_symlink_target(reparse_record("sub\\libtbb.so.12"))

    def test_ignores_normal_small_file_and_other_tags(self) -> None:
        self.assertIsNone(packman_archive.reparse_symlink_target(b"normal"))
        mount_point = reparse_record("target", tag=0xA0000003)
        self.assertIsNone(packman_archive.reparse_symlink_target(mount_point))

    def test_rejects_unsafe_targets(self) -> None:
        for target in ("../outside.so", "/abs/lib.so", "C:/abs/lib.so"):
            with self.subTest(target=target), \
                 self.assertRaises(packman_archive.ArchiveError):
                packman_archive.reparse_symlink_target(reparse_record(target))

    def test_rejects_truncated_record(self) -> None:
        with self.assertRaisesRegex(packman_archive.ArchiveError, "truncated"):
            packman_archive.reparse_symlink_target(reparse_record("libtbb.so.12")[:-2])

    def test_restores_links_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            nested = root / "lib"
            nested.mkdir()
            (nested / "libexample.so.1").write_bytes(b"library")
            link = nested / "libexample.so"
            link.write_bytes(reparse_record("libexample.so.1"))

            self.assertEqual(packman_archive.restore_reparse_symlinks(root), 1)
            self.assertTrue(link.is_symlink())
            self.assertEqual(link.readlink(), Path("libexample.so.1"))
            self.assertEqual(link.read_bytes(), b"library")
            self.assertEqual(packman_archive.restore_reparse_symlinks(root), 0)

    def test_missing_sibling_target_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            link = root / "libexample.so"
            link.write_bytes(reparse_record("libexample.so.1"))
            with self.assertRaisesRegex(packman_archive.ArchiveError, "does not exist"):
                packman_archive.restore_reparse_symlinks(root)
            self.assertFalse(link.is_symlink())


class InstallTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.archive = self.root / "cache" / "example.7z"
        self.archive.parent.mkdir()
        write_tar(self.archive, _FILES)
        self.identity = _identity(self.archive)

    def test_identity_coordinates(self) -> None:
        self.assertEqual(self.identity.archive_name, "example.package@1.2.3.7z")
        self.assertEqual(self.identity.provenance, {
            "package": "example.package", "version": "1.2.3",
            "url": "https://packages.example.invalid/root/example.package@1.2.3.7z",
            "sha256": self.identity.sha256,
        })

    def test_installs_restores_links_and_writes_marker(self) -> None:
        marker = packman_archive.Marker(".example.json", {"b": 2, "a": "one"})
        output = self.root / "out" / "example"
        with patch.object(packman_archive, "download", side_effect=AssertionError):
            result = packman_archive.install(
                output, self.identity, archive_cache=self.archive, marker=marker,
                validate=lambda root: packman_archive.require_files(
                    root, ["include/example.h", "lib/libexample.so"]),
            )
        self.assertEqual(result, packman_archive.InstallResult(output.resolve(), 1, False))
        self.assertTrue((output / "lib/libexample.so").is_symlink())
        # Text-mode writes use the host newline, as the pinned receipts always have.
        self.assertEqual((output / ".example.json").read_bytes(),
                         b'{\n  "a": "one",\n  "b": 2\n}\n'.replace(b"\n", os.linesep.encode()))
        self.assertEqual(sorted(p.name for p in output.parent.iterdir()), ["example"])

        reused = packman_archive.install(output, self.identity, marker=marker)
        self.assertEqual(reused, packman_archive.InstallResult(output.resolve(), 0, True))
        other = packman_archive.Marker(".example.json", {"a": "two"})
        with self.assertRaisesRegex(packman_archive.ArchiveError, "provenance does not match"):
            packman_archive.install(output, self.identity, marker=other)
        missing = packman_archive.Marker(".absent.json", {})
        with self.assertRaisesRegex(packman_archive.ArchiveError, "missing or invalid"):
            packman_archive.install(output, self.identity, marker=missing)

    def test_no_marker_is_written_when_none_is_requested(self) -> None:
        output = self.root / "plain"
        packman_archive.install(output, self.identity, archive_cache=self.archive)
        self.assertEqual(sorted(p.name for p in output.iterdir()), ["include", "lib"])

    def test_hash_mismatch_is_refused_before_extraction(self) -> None:
        wrong = packman_archive.ArchiveIdentity(
            self.identity.name, self.identity.version, "0" * 64, self.identity.base_url)
        output = self.root / "refused"
        with patch.object(packman_archive, "download") as download, \
             patch.object(packman_archive, "extract") as extract:
            with self.assertRaisesRegex(packman_archive.ArchiveError, "cached archive SHA-256"):
                packman_archive.install(output, wrong, archive_cache=self.archive)
            download.assert_not_called()
            extract.assert_not_called()
        self.assertFalse(output.exists())
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["cache"])

    def test_downloaded_hash_mismatch_is_not_published(self) -> None:
        target = self.root / "fresh" / "example.7z"
        wrong = packman_archive.ArchiveIdentity(
            self.identity.name, self.identity.version, "0" * 64, self.identity.base_url)
        with patch.object(packman_archive.urllib.request, "urlopen",
                          return_value=io.BytesIO(self.archive.read_bytes())) as request:
            with self.assertRaisesRegex(packman_archive.ArchiveError,
                                        "downloaded archive SHA-256"):
                packman_archive.fetch(target, wrong)
            self.assertEqual(request.call_args.args[0].full_url, wrong.url)
        self.assertEqual(list(target.parent.iterdir()), [])

    def test_download_publishes_matching_bytes(self) -> None:
        target = self.root / "fresh" / "example.7z"
        with patch.object(packman_archive.urllib.request, "urlopen",
                          return_value=io.BytesIO(self.archive.read_bytes())):
            packman_archive.fetch(target, self.identity)
        self.assertEqual(target.read_bytes(), self.archive.read_bytes())

    def test_existing_regular_file_is_not_an_install(self) -> None:
        output = self.root / "not-a-directory"
        output.write_bytes(b"not an SDK directory")
        with self.assertRaisesRegex(packman_archive.ArchiveError, "not a directory"):
            packman_archive.install(output, self.identity, archive_cache=self.archive)
        self.assertEqual(output.read_bytes(), b"not an SDK directory")

    def test_failed_validation_leaves_no_output(self) -> None:
        output = self.root / "invalid"
        with self.assertRaisesRegex(packman_archive.ArchiveError,
                                    re.escape(str(Path("lib/absent.so")))):
            packman_archive.install(
                output, self.identity, archive_cache=self.archive,
                validate=lambda root: packman_archive.require_files(root, ["lib/absent.so"]),
            )
        self.assertFalse(output.exists())
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["cache"])


class CommandLineTests(unittest.TestCase):
    def test_installs_with_caller_named_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "example.7z"
            write_tar(archive, _FILES)
            identity = _identity(archive)
            output = root / "sdk"
            args = ["--name", identity.name, "--version", identity.version,
                    "--sha256", identity.sha256, "--base-url", identity.base_url,
                    "--output", str(output), "--archive-cache", str(archive),
                    "--marker", ".example.json", "--require", "lib/libexample.so"]
            with redirect_stdout(io.StringIO()) as log:
                self.assertEqual(packman_archive.main(args), 0)
                self.assertEqual(packman_archive.main(args), 0)
            self.assertIn("Links fixed: 1", log.getvalue())
            self.assertIn("already present", log.getvalue())
            self.assertEqual(json.loads((output / ".example.json").read_text()),
                             identity.provenance)

            shutil.rmtree(output)
            with redirect_stderr(io.StringIO()) as error:
                self.assertEqual(packman_archive.main(
                    args[:-2] + ["--require", "lib/absent.so"]), 1)
            self.assertIn("missing required files", error.getvalue())
            self.assertFalse(output.exists())

    def test_rejects_malformed_arguments(self) -> None:
        base = ["--name", "n", "--version", "v", "--base-url", "https://x.invalid",
                "--output", "out"]
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            packman_archive.main(base + ["--sha256", "ABC"])
        for marker in ("../escape.json", "..", ".", "", "sub/marker.json", "sub\\marker.json",
                       ".ovs-openusd-sdk.json", ".ovs-future.json", ".OVS-openusd-sdk.json",
                       ".Ovs-future.json", "marker.json.", "marker.json ",
                       "marker.json:stream", "-marker.json"):
            with self.subTest(marker=marker), redirect_stderr(io.StringIO()) as error, \
                 patch.object(packman_archive, "install") as install:
                self.assertEqual(packman_archive.main(
                    base + ["--sha256", "0" * 64, f"--marker={marker}"]), 2)
                install.assert_not_called()
            if marker.casefold().startswith(".ovs-"):
                self.assertIn("reserved", error.getvalue())


if __name__ == "__main__":
    unittest.main()
