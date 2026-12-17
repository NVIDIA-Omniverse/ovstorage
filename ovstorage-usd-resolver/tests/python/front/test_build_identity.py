# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Check linker identities across binary formats and packaging operations."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

from front_support import REPO, elf_image, load_front, pe_image

sys.path.insert(0, str(REPO / "tests" / "support"))
import binary_identity_fixtures as fixtures


BUILD_ID = bytes.fromhex("00112233445566778899aabbccddeeff00112233")
GUID = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")


def replace_field(image, offset, fmt, value):
    result = bytearray(image)
    struct.pack_into(fmt, result, offset, value)
    return result


class BuildIdentityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "host library"
        self.front = load_front()

    def identity(self, image):
        self.path.write_bytes(image)
        return self.front.build_identity(self.path)

    def test_public_export_and_path_arguments(self):
        self.assertIn("build_identity", self.front.__all__)
        self.path.write_bytes(elf_image(BUILD_ID))
        for path in (self.path, str(self.path)):
            with self.subTest(path=path):
                self.assertEqual(self.front.build_identity(path), "gnu-build-id:" + BUILD_ID.hex())

    def test_elf_identity_survives_stripping(self):
        expected = "gnu-build-id:" + BUILD_ID.hex()
        for bits in (32, 64):
            for big_endian in (True, False):
                with self.subTest(bits=bits, big_endian=big_endian):
                    # A 2-byte name and a 5-byte descriptor exercise both alignment gaps.
                    options = dict(bits=bits, big_endian=big_endian,
                                   extra_notes=[(b"X\0", 3, b"other"), (b"GNU\0", 1, b"abi")])
                    self.assertEqual(self.identity(elf_image(BUILD_ID, **options)), expected)
                    stripped = elf_image(BUILD_ID, stripped=True, **options)
                    self.assertEqual(self.identity(stripped), expected)
        self.assertNotEqual(self.identity(elf_image(b"another link")), expected)

    def test_pe_identity_survives_signing(self):
        expected = "pe-pdb:00112233445566778899aabbccddeeff2a"
        for bits in (32, 64):
            for signed in (True, False):
                with self.subTest(bits=bits, signed=signed):
                    self.assertEqual(self.identity(pe_image(GUID, 42, bits=bits, signed=signed)), expected)
        self.assertNotEqual(self.identity(pe_image(uuid.UUID(int=1), 42)), expected)
        self.assertNotEqual(self.identity(pe_image(GUID, 43)), expected)

    def test_prerequisite_elf_fixtures(self):
        expected = "gnu-build-id:" + BUILD_ID.hex()
        for wide in (True, False):
            for little in (True, False):
                for align in (4, 8):
                    with self.subTest(wide=wide, little=little, align=align):
                        image = fixtures.elf(BUILD_ID, wide=wide, little=little, build_id_align=align)
                        self.assertEqual(self.identity(image), expected)

    def test_prerequisite_pe_fixtures(self):
        guid = bytes(range(16))
        for wide in (True, False):
            for certificate in (b"", b"signed fixture"):
                with self.subTest(wide=wide, signed=bool(certificate)):
                    image = fixtures.pe(guid, age=42, wide=wide, certificate=certificate)
                    self.assertEqual(self.identity(image), "pe-pdb:030201000504070608090a0b0c0d0e0f2a")

    def test_prerequisite_pe_authenticode_fixtures(self):
        for wide in (True, False):
            for debug in (True, False):
                options = dict(wide=wide, debug_directory=debug, overlay=b"!")
                unsigned = fixtures.pe(None, **options)
                checksum, security = fixtures.pe_header_fields(wide)
                covered = (unsigned[:checksum] + unsigned[checksum + 4:security] + unsigned[security + 8:]
                           + bytes(-len(unsigned) % 8))
                expected = "pe-authenticode-sha256:" + hashlib.sha256(covered).hexdigest()
                with self.subTest(wide=wide, debug=debug):
                    self.assertEqual(self.identity(unsigned), expected)
                    signed = fixtures.pe(None, checksum=7, certificate=b"signed fixture", **options)
                    self.assertEqual(self.identity(signed), expected)

    def test_prerequisite_macho_fixtures(self):
        first, second = bytes(range(16)), bytes(range(16, 32))
        for wide in (True, False):
            for little in (True, False):
                with self.subTest(wide=wide, little=little):
                    self.assertEqual(self.identity(fixtures.macho([first], wide=wide, little=little)),
                                     "macho-uuid:" + first.hex())
        for fat64 in (False, True):
            with self.subTest(fat64=fat64):
                self.assertEqual(self.identity(fixtures.macho([first, second], fat64=fat64)),
                                 "macho-uuid:" + first.hex() + second.hex())

    def test_images_without_a_recorded_identity_use_file_sha256(self):
        elf = elf_image(BUILD_ID, stripped=True)
        pe = pe_image(GUID, 1)
        cases = {
            "non-binary": b"not a library",
            "empty": b"",
            "short Mach-O header": b"\xcf\xfa\xed\xfe",
            "Mach-O without UUID": fixtures.macho([None]),
            "universal Mach-O without all UUIDs": fixtures.macho([bytes(16), None]),
            "ELF without build ID": elf_image(None, extra_notes=[(b"GNU\0", 1, b"abi")]),
            "empty build ID": elf_image(b""),
            "ELF encoding": replace_field(elf, 5, "B", 0),
            "short ELF header": elf[:17],
            "short ELF program header": elf[:80],
            "short ELF segment": elf[:-1],
            "oversize ELF segment": replace_field(elf, 64 + 32, "<Q", 1 << 30),
            "ELF descriptor outside segment": replace_field(elf, 64 + 56 + 4, "<I", 200),
            "PE signature": pe.replace(b"PE\0\0", b"PX\0\0", 1),
            "short DOS header": pe[:60],
            "short COFF header": pe[:0x90],
            "short optional header": pe[:0xa0],
            "optional header magic": replace_field(pe, 0x80 + 24, "<H", 0),
        }
        for label, image in cases.items():
            with self.subTest(label=label):
                self.assertEqual(self.identity(image), "sha256:" + hashlib.sha256(image).hexdigest())

    def test_pe_without_a_readable_codeview_uses_authenticode(self):
        pe = pe_image(GUID, 1)
        directory = 0x80 + 24 + 112 + 6 * 8
        codeview = 0x200 + 0x10 + 28
        no_codeview = replace_field(pe, codeview + 12, "<I", 1)
        cases = {
            "PE without debug directory": replace_field(pe, directory, "<I", 0),
            "partial debug entry": replace_field(pe, directory + 4, "<I", 27),
            "oversize debug directory": replace_field(no_codeview, directory + 4, "<I", 28 << 20),
            "unmapped directory": replace_field(pe, directory, "<I", 0xf000),
            "directory crosses section end": replace_field(pe, directory, "<I", 0x11ff),
            "CodeView pointer outside image": replace_field(pe, codeview + 24, "<I", len(pe)),
            "no CodeView": no_codeview,
            "old CodeView": pe.replace(b"RSDS", b"NB10"),
            "short RSDS": replace_field(pe, codeview + 16, "<I", 23),
        }
        for label, image in cases.items():
            with self.subTest(label=label):
                checksum, security = fixtures.pe_header_fields()
                covered = image[:checksum] + image[checksum + 4:security] + image[security + 8:]
                self.assertEqual(self.identity(image), "pe-authenticode-sha256:" + hashlib.sha256(covered).hexdigest())

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            self.front.build_identity(self.path)

    def test_real_linux_executable_survives_strip(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("requires a Linux executable")
        strip = shutil.which("strip")
        readelf = shutil.which("readelf")
        if strip is None or readelf is None:
            self.skipTest("requires strip and readelf")
        shutil.copyfile(Path(sys.executable).resolve(), self.path)
        notes = subprocess.check_output([readelf, "-n", self.path], env={**os.environ, "LC_ALL": "C"})
        match = re.search(rb"Build ID: ([0-9a-fA-F]+)", notes)
        if match is None:
            self.skipTest("readelf found no GNU build ID in the Python executable")
        expected = "gnu-build-id:" + match[1].decode("ascii").lower()
        self.assertEqual(self.front.build_identity(self.path), expected)
        stripped = self.path.with_suffix(".stripped")
        subprocess.run([strip, "-o", stripped, self.path], check=True)
        self.assertEqual(self.front.build_identity(stripped), expected)

    def test_real_windows_executable_has_pe_identity(self):
        if sys.platform != "win32":
            self.skipTest("requires a Windows executable")
        self.assertRegex(self.front.build_identity(sys.executable), r"^(?:pe-pdb:[0-9a-f]{33,40}|pe-authenticode-sha256:[0-9a-f]{64})\Z")


if __name__ == "__main__":
    unittest.main()
