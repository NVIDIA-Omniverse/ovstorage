# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import os
from dataclasses import replace
import hashlib
import io
import re
from contextlib import redirect_stdout
import tarfile
from unittest.mock import patch
import sys
import tempfile
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

sys.path.insert(0, str(Path(__file__).resolve().parent))

import acquire_openusd_sdk  # noqa: E402
import packman_archive  # noqa: E402
from archive_fixtures import reparse_record, write_tar  # noqa: E402


# The pinned 0.1 receipts, byte for byte. CMake, release evidence and
# downstream checks compare against these exact files.
_PINNED_RECEIPTS = {
    "linux-x86_64": ("manylinux_2_35_x86_64",
                     "e89a24d8c7f9c315115204c40dbe0925e9689c8e3f330df12d44a05f6ee7745d"),
    "linux-aarch64": ("manylinux_2_35_aarch64",
                      "b808bca4f7202dd0dc38ead625c170d8da4ed3f0addb3f65f84c1e9ce0d36f58"),
    "windows-x86_64": ("windows-x86_64",
                       "4413994b5324eb3f830f8735a909aac2441ac1c4f8f84d87d5fb8f5e010d3bdb"),
}
_RECEIPT_TEMPLATE = (
    '{{\n'
    '  "package": "usd.nopy.{abi}.ov-full-monolithic.release",\n'
    '  "sha256": "{sha256}",\n'
    '  "url": "https://d4i3qtqj3r0z5.cloudfront.net/'
    'usd.nopy.{abi}.ov-full-monolithic.release@0.25.11.kit.4-gl.21081.7z",\n'
    '  "version": "0.25.11.kit.4-gl.21081"\n'
    '}}\n'
)


def _pinned_fixture(target: str) -> dict[str, bytes]:
    files = {"pxrConfig.cmake": b"x", "cmake/pxrTargets.cmake": b"x",
             "include/pxr/usd/ar/resolver.h": b"x"}
    if target.startswith("windows-"):
        files.update({"lib/ov_25.11usd_ms.dll": b"x", "lib/ov_25.11usd_ms.lib": b"x",
                      "lib/tbb.lib": b"x", "bin/tbb12.dll": b"x"})
    else:
        files.update({"lib/libov_25.11usd_ms.so": b"x", "lib/libtbb.so.12": b"x",
                      "lib/libtbb.so": reparse_record("libtbb.so.12")})
    return files


class PinnedToolOutputTests(unittest.TestCase):
    def test_cli_writes_pinned_receipt_bytes(self) -> None:
        self.assertEqual(set(_PINNED_RECEIPTS), set(acquire_openusd_sdk.PACKAGES))
        for target, (abi, sha256) in _PINNED_RECEIPTS.items():
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                fixture = root / "fixture.7z"
                write_tar(fixture, _pinned_fixture(target))
                fetched = []

                def fake_fetch(archive, identity, **_kwargs):
                    fetched.append(identity)
                    archive.write_bytes(fixture.read_bytes())

                output = root / "sdk"
                args = ["--output", str(output), "--target", target]
                with patch.object(packman_archive, "fetch", side_effect=fake_fetch), \
                     redirect_stdout(io.StringIO()) as log:
                    self.assertEqual(acquire_openusd_sdk.main(args), 0)
                    self.assertEqual(acquire_openusd_sdk.main(args), 0)

                self.assertEqual(fetched, [acquire_openusd_sdk.PACKAGES[target].identity])
                self.assertEqual(fetched[0].sha256, sha256)
                # The receipt is written in text mode, so Windows has CRLF lines.
                expected = _RECEIPT_TEMPLATE.format(abi=abi, sha256=sha256)
                self.assertEqual(
                    (output / ".ovs-openusd-sdk.json").read_bytes(),
                    expected.replace("\n", os.linesep).encode("utf-8"),
                )
                links = 0 if target.startswith("windows-") else 1
                resolved = output.resolve()
                self.assertEqual(log.getvalue(), (
                    f"OpenUSD SDK: {resolved}\n"
                    f"Package:     usd.nopy.{abi}.ov-full-monolithic.release"
                    "@0.25.11.kit.4-gl.21081\n"
                    f"Links fixed: {links}\n"
                    f"OpenUSD SDK already present: {resolved}\n"
                ))


class PackageTests(unittest.TestCase):
    def test_nopy_coordinates_and_receipts_stay_compatible(self):
        for package in acquire_openusd_sdk.PACKAGES.values():
            name = f"usd.nopy.{package.platform}.ov-full-monolithic.release"
            url = f"https://d4i3qtqj3r0z5.cloudfront.net/{name}@0.25.11.kit.4-gl.21081.7z"
            self.assertEqual(package.provenance, {
                "package": name, "version": "0.25.11.kit.4-gl.21081",
                "url": url, "sha256": package.sha256,
            })
            self.assertEqual(package.abi, package.platform)
            self.assertEqual(package.monolithic, "ov_25.11usd_ms")

    def test_explicit_package_coordinates(self):
        package = acquire_openusd_sdk.Package(
            "windows-x86_64", "a" * 64, name="test-stock", version="test-version",
            base_url="https://example.com/packages/", flavor="kit-stock",
            config="debug", abi="test-abi", monolithic="test_usd",
            extra_required=("lib/test_tbb.lib", "bin/test_tbb.dll"),
        )
        self.assertEqual(package.archive_name, "test-stock@test-version.7z")
        self.assertEqual(package.provenance, {
            "package": "test-stock", "version": "test-version",
            "url": "https://example.com/packages/test-stock@test-version.7z",
            "sha256": "a" * 64, "flavor": "kit-stock", "config": "debug",
            "abi": "test-abi",
        })

    def test_acquire_explicit_package_validates_and_reuses_receipt(self):
        # CMake detects archive format from bytes. A tiny tar exercises the real
        # extraction/validation/receipt path without downloading a large SDK.
        package = acquire_openusd_sdk.Package(
            "windows-x86_64", "", name="test-sdk", version="test-version",
            flavor="test", config="debug", monolithic="test_usd",
            extra_required=("bin/test_tbb.dll",),
        )
        files = ("pxrConfig.cmake", "cmake/pxrTargets.cmake",
                 "include/pxr/usd/ar/resolver.h", "lib/test_usd.dll",
                 "lib/test_usd.lib", "bin/test_tbb.dll")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "sdk.7z"
            with tarfile.open(archive, "w") as stream:
                for name in files:
                    member = tarfile.TarInfo(name)
                    member.size = 7
                    stream.addfile(member, io.BytesIO(b"fixture"))
            package = replace(package, sha256=hashlib.sha256(archive.read_bytes()).hexdigest())
            output = root / "sdk"
            with patch.object(acquire_openusd_sdk, "host_target", side_effect=AssertionError), \
                 patch.object(packman_archive, "download", side_effect=AssertionError), \
                 redirect_stdout(io.StringIO()) as log:
                acquire_openusd_sdk.acquire(output, archive, package=package)
                receipt = json.loads((output / acquire_openusd_sdk.PROVENANCE_FILE).read_text())
                self.assertEqual(receipt, package.provenance)
                acquire_openusd_sdk.acquire(output, package=package)
                self.assertIn("test-sdk@test-version", log.getvalue())
                self.assertIn("already present", log.getvalue())
                with self.assertRaisesRegex(acquire_openusd_sdk.AcquisitionError,
                                            "provenance does not match"):
                    acquire_openusd_sdk.acquire(output, package=replace(package, config="release"))
            for name in ("lib/test_usd.lib", "bin/test_tbb.dll"):
                path = output / name
                path.unlink()
                with self.assertRaisesRegex(acquire_openusd_sdk.AcquisitionError,
                                            re.escape(str(Path(name)))):
                    acquire_openusd_sdk._validate_sdk(output, package, require_provenance=True)
                path.write_bytes(b"fixture")

    def test_host_aliases(self):
        for system, machine, expected in [
            ("Linux", "x86_64", "linux-x86_64"),
            ("Linux", "aarch64", "linux-aarch64"),
            ("Windows", "AMD64", "windows-x86_64"),
        ]:
            with self.subTest(system=system, machine=machine), \
                 patch.object(acquire_openusd_sdk.platform, "system", return_value=system), \
                 patch.object(acquire_openusd_sdk.platform, "machine", return_value=machine):
                self.assertEqual(acquire_openusd_sdk.host_target(), expected)

    def test_unsupported_native_targets_fail(self):
        for system, machine in [("Darwin", "arm64"), ("Windows", "ARM64"),
                                ("Linux", "riscv64")]:
            with self.subTest(system=system, machine=machine), \
                 patch.object(acquire_openusd_sdk.platform, "system", return_value=system), \
                 patch.object(acquire_openusd_sdk.platform, "machine", return_value=machine):
                with self.assertRaisesRegex(acquire_openusd_sdk.AcquisitionError,
                                            "no qualified Kit OpenUSD package"):
                    acquire_openusd_sdk.host_target()

    def test_wrong_archive_fails_without_download(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "cached.7z"
            archive.write_bytes(b"wrong platform or corrupted archive")
            with patch.object(packman_archive, "download") as download:
                for package in acquire_openusd_sdk.PACKAGES.values():
                    with self.assertRaisesRegex(acquire_openusd_sdk.AcquisitionError,
                                                "cached archive SHA-256"):
                        packman_archive.fetch(archive, package.identity)
                download.assert_not_called()
            self.assertEqual(archive.read_bytes(), b"wrong platform or corrupted archive")

    def test_windows_layout_requires_import_library_and_runtime(self):
        package = acquire_openusd_sdk.PACKAGES["windows-x86_64"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ["pxrConfig.cmake", "cmake/pxrTargets.cmake",
                         "include/pxr/usd/ar/resolver.h", "lib/ov_25.11usd_ms.dll",
                         "lib/ov_25.11usd_ms.lib", "lib/tbb.lib", "bin/tbb12.dll"]:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
            marker = root / acquire_openusd_sdk.PROVENANCE_FILE
            marker.write_text(json.dumps(package.provenance))
            acquire_openusd_sdk._validate_sdk(root, package, require_provenance=True)
            for name in ["lib/ov_25.11usd_ms.lib", "bin/tbb12.dll"]:
                path = root / name
                path.unlink()
                with self.assertRaisesRegex(acquire_openusd_sdk.AcquisitionError,
                                            "missing required files"):
                    acquire_openusd_sdk._validate_sdk(root, package, require_provenance=True)
                path.write_bytes(b"fixture")
            marker.write_text(json.dumps(acquire_openusd_sdk.PACKAGES["linux-x86_64"].provenance))
            with self.assertRaisesRegex(acquire_openusd_sdk.AcquisitionError,
                                        "provenance does not match"):
                acquire_openusd_sdk._validate_sdk(root, package, require_provenance=True)


if __name__ == "__main__":
    unittest.main()
