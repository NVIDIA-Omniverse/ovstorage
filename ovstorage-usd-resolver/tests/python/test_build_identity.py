# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Compare the Python, CMake and core C++ USD build-identity readers.

A signed or stripped copy changes a library's bytes and keeps its identity; a
different build has a different identity; a library without one falls back to
its file SHA-256 in Python and CMake. The C++ probe prints none in that case.
Set OVS_TEST_IDENTITY_READER to the C++ probe executable (CTest does).
Set OVS_TEST_CMAKE to the CMake under test (CTest does); otherwise PATH's cmake
is used when present. OVS_TEST_COMPILER (a GCC or Clang driver) enables the real-toolchain ELF case.
OVS_TEST_SIGNED_PE (os.pathsep-separated paths to Authenticode-signed PE files)
checks the Authenticode image hash against real signatures on any host; on
Windows the interpreter and system binaries are checked as well.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "support"))
import binary_identity_fixtures as fixtures  # noqa: E402


def _load():
    source = ROOT / "python" / "ovstorage_usd_resolver_kit_25_11" / "_build_identity.py"
    spec = importlib.util.spec_from_file_location("build_identity_test", source)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


identity = _load()
CMAKE = os.environ.get("OVS_TEST_CMAKE") or shutil.which("cmake")
IDENTITY_READER = os.environ.get("OVS_TEST_IDENTITY_READER")


def _cmake_version():
    if not CMAKE:
        return None
    output = subprocess.run([CMAKE, "--version"], capture_output=True, text=True, check=True).stdout
    return tuple(int(part) for part in output.split()[2].split("-")[0].split(".")[:2])


# The CMake reader computes the Authenticode hash with file(DOWNLOAD ... RANGE_START), CMake 3.24+.
CMAKE_AUTHENTICODE = _cmake_version() is not None and _cmake_version() >= (3, 24)
GUID = bytes(range(16))
OTHER_GUID = bytes(range(16, 32))


def _cut_last_program_header():
    """An ELF64 whose only program header, a PT_NOTE pointing at an intact
    build-id note, is the end of the file and is cut 4 bytes into p_align."""
    import struct
    build_id = b"\x0c" * 20
    notes = struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id
    phoff = 64 + len(notes)
    header = (b"\x7fELF" + bytes([2, 1, 1]) + b"\0" * 9
              + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, phoff, 0, 0, 64, 56, 1, 64, 0, 0))
    entry = struct.pack("<IIQQQQQQ", 4, 4, 64, 64, 64, len(notes), len(notes), 4)
    return header + notes + entry[:-4]


def _signed_sha256_digest(path):
    """The SHA-256 image digest an embedded Authenticode signature signs, or None."""
    data = Path(path).read_bytes()
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    lfanew = int.from_bytes(data[0x3C:0x40], "little")
    optional = lfanew + 24
    if data[lfanew:lfanew + 4] != b"PE\0\0" or len(data) < optional + 2:
        return None
    directories = optional + (112 if data[optional:optional + 2] == b"\x0b\x02" else 96)
    offset = int.from_bytes(data[directories + 32:directories + 36], "little")
    size = int.from_bytes(data[directories + 36:directories + 40], "little")
    certificate = data[offset:offset + size] if size else b""
    return _spc_sha256_digest(certificate)


def _der(data, at):
    """The tag of the DER element at ``at`` and its content's start and end."""
    tag, length, at = data[at], data[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7F
        length, at = int.from_bytes(data[at:at + count], "big"), at + count
    if at + length > len(data):
        raise IndexError("DER element runs past its container")
    return tag, at, at + length


def _spc_sha256_digest(certificate):
    """The digest in the signed content's DigestInfo when its algorithm is SHA-256, or None.

    The signed content is SpcIndirectDataContent (1.3.6.1.4.1.311.2.1.4):
    [0] { SEQUENCE { SpcAttributeTypeAndOptionalValue, DigestInfo } }, where
    DigestInfo is SEQUENCE { AlgorithmIdentifier, OCTET STRING }.
    """
    spc = bytes.fromhex("060a2b060104018237020104")
    found = certificate.find(spc)
    if found < 0:
        return None
    try:
        tag, start, _ = _der(certificate, found + len(spc))
        if tag != 0xA0:
            return None
        tag, start, _ = _der(certificate, start)
        if tag != 0x30:
            return None
        _, _, data_end = _der(certificate, start)
        tag, start, _ = _der(certificate, data_end)
        if tag != 0x30:
            return None
        tag, algorithm, algorithm_end = _der(certificate, start)
        if tag != 0x30:
            return None
        tag, oid, oid_end = _der(certificate, algorithm)
        if tag != 0x06 or certificate[oid:oid_end] != bytes.fromhex("608648016503040201"):
            return None
        tag, digest, digest_end = _der(certificate, algorithm_end)
    except IndexError:
        return None
    return certificate[digest:digest_end].hex() if tag == 0x04 and digest_end - digest == 32 else None


class BuildIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def cmake_identity(self, path):
        script = self.root / "identity.cmake"
        script.write_text('include("${OVS_MODULE}")\novs_build_identity("${OVS_FILE}" id)\n'
                          'message(NOTICE "OVS-ID=${id}")\n')
        result = subprocess.run([CMAKE, f"-DOVS_MODULE={ROOT / 'cmake' / 'BuildIdentity.cmake'}",
                                 f"-DOVS_FILE={path}", "-P", str(script)],
                                capture_output=True, text=True, check=True)
        lines = [line for line in result.stderr.splitlines() if line.startswith("OVS-ID=")]
        self.assertEqual(len(lines), 1, result.stderr)
        return lines[0][len("OVS-ID="):], result.stdout

    def cmake_authenticode(self, path):
        script = self.root / "authenticode.cmake"
        script.write_text('include("${OVS_MODULE}")\novs_authenticode_sha256("${OVS_FILE}" id)\n'
                          'message(NOTICE "OVS-ID=${id}")\n')
        result = subprocess.run([CMAKE, f"-DOVS_MODULE={ROOT / 'cmake' / 'BuildIdentity.cmake'}",
                                 f"-DOVS_FILE={path}", "-P", str(script)],
                                capture_output=True, text=True, check=True, cwd=self.root)
        lines = [line for line in result.stderr.splitlines() if line.startswith("OVS-ID=")]
        self.assertEqual(len(lines), 1, result.stderr)
        return lines[0][len("OVS-ID="):]

    def check(self, path, expected):
        """Check each reader's recorded identity or fallback result."""
        found = identity.identify(path)
        self.assertEqual(found.identity, expected)
        self.assertTrue(identity.is_identity(found.identity), found.identity)
        if IDENTITY_READER:
            result = subprocess.run([IDENTITY_READER, path], capture_output=True, text=True, check=True)
            probe_expected = "none" if expected.startswith("sha256:") else expected
            self.assertEqual(result.stdout, probe_expected + "\n", str(path))
        if CMAKE and expected.startswith("pe-authenticode-sha256:") and not CMAKE_AUTHENTICODE:
            # Older CMake cannot read the Authenticode hash and falls back, saying why.
            cmake, output = self.cmake_identity(path)
            self.assertEqual(cmake, "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest())
            self.assertIn("needs CMake 3.24 or newer", output)
            self.assertIn("records no build identity", output)
        elif CMAKE:
            cmake, output = self.cmake_identity(path)
            self.assertEqual(cmake, expected)
            self.assertEqual("records no build identity" in output, found.fallback)

    def test_elf_build_id_survives_payload_changes(self):
        build_id = bytes.fromhex("b76b2b8b18ca28aa0e81df898ef7209f3d4bbdb2")
        for wide in (True, False):
            for little in (True, False):
                with self.subTest(wide=wide, little=little):
                    original = self.write("a.so", fixtures.elf(build_id, b"debug sections", wide=wide, little=little))
                    stripped = self.write("b.so", fixtures.elf(build_id, b"", wide=wide, little=little))
                    other = self.write("c.so", fixtures.elf(b"\x01" * 20, b"debug sections",
                                                            wide=wide, little=little))
                    self.assertNotEqual(original.read_bytes(), stripped.read_bytes())
                    self.check(original, "gnu-build-id:" + build_id.hex())
                    self.check(stripped, "gnu-build-id:" + build_id.hex())
                    self.check(other, "gnu-build-id:" + "01" * 20)

    def test_elf_build_id_in_eight_aligned_segment(self):
        for wide in (True, False):
            with self.subTest(wide=wide):
                path = self.write("p.so", fixtures.elf(b"\x04" * 20, wide=wide, build_id_align=8))
                self.check(path, "gnu-build-id:" + "04" * 20)

    def test_pe_codeview_survives_signing(self):
        expected = "pe-pdb:03020100050407060809" + "0a0b0c0d0e0f" + "2a"
        for wide in (True, False):
            with self.subTest(wide=wide):
                unsigned = self.write("a.dll", fixtures.pe(GUID, 42, b"code", wide=wide))
                signed = self.write("b.dll", fixtures.pe(GUID, 42, b"code", wide=wide,
                                                         certificate=b"PKCS#7 signature" * 8))
                rebuilt = self.write("c.dll", fixtures.pe(OTHER_GUID, 42, b"code", wide=wide))
                older = self.write("d.dll", fixtures.pe(GUID, 41, b"code", wide=wide))
                self.assertNotEqual(unsigned.read_bytes(), signed.read_bytes())
                self.check(unsigned, expected)
                self.check(signed, expected)
                self.check(older, expected[:-2] + "29")
                self.check(rebuilt, "pe-pdb:131211101514171618191a1b1c1d1e1f2a")

    def test_pe_without_codeview_is_identified_by_authenticode_hash(self):
        # Kit's Windows release DLLs carry no CodeView record; signing one
        # rewrites the CheckSum, points the Certificate Table entry at an
        # appended certificate, and changes nothing else.
        for wide in (True, False):
            with self.subTest(wide=wide):
                data = fixtures.pe(None, payload=b"code", wide=wide)
                checksum, security = fixtures.pe_header_fields(wide)
                covered = data[:checksum] + data[checksum + 4:security] + data[security + 8:]
                expected = "pe-authenticode-sha256:" + hashlib.sha256(covered).hexdigest()
                unsigned = self.write("a.dll", data)
                signed = self.write("b.dll", fixtures.pe(None, payload=b"code", wide=wide, checksum=0x5A17,
                                                         certificate=b"PKCS#7 signature" * 8))
                rebuilt = self.write("c.dll", fixtures.pe(None, payload=b"cod3", wide=wide))
                self.assertNotEqual(unsigned.read_bytes(), signed.read_bytes())
                self.check(unsigned, expected)
                self.check(signed, expected)
                self.assertEqual(identity.authenticode_sha256(signed), expected.split(":", 1)[1])
                rebuilt_found = identity.identify(rebuilt).identity
                self.assertTrue(rebuilt_found.startswith("pe-authenticode-sha256:"), rebuilt_found)
                self.assertNotEqual(rebuilt_found, expected)
                self.check(rebuilt, rebuilt_found)
        # An image whose length is not a multiple of 8 (an overlay after the
        # last section) is hashed with the zero padding signing inserts before
        # the certificate, so its signed copy keeps its identity.
        for overlay in (b"!", b"seven b"):
            with self.subTest(overlay=overlay):
                data = fixtures.pe(None, payload=b"code", overlay=overlay)
                self.assertNotEqual(len(data) % 8, 0)
                checksum, security = fixtures.pe_header_fields()
                covered = (data[:checksum] + data[checksum + 4:security] + data[security + 8:]
                           + bytes(-len(data) % 8))
                expected = "pe-authenticode-sha256:" + hashlib.sha256(covered).hexdigest()
                self.check(self.write("o.dll", data), expected)
                self.check(self.write("os.dll", fixtures.pe(None, payload=b"code", overlay=overlay, checksum=7,
                                                            certificate=b"PKCS#7 signature")), expected)
        # A DLL linked without a debug directory at all is identified the same way.
        data = fixtures.pe(None, payload=b"code", debug_directory=False)
        checksum, security = fixtures.pe_header_fields()
        expected = "pe-authenticode-sha256:" + hashlib.sha256(
            data[:checksum] + data[checksum + 4:security] + data[security + 8:]).hexdigest()
        with self.subTest(debug_directory=False):
            self.check(self.write("n.dll", data), expected)
            self.check(self.write("ns.dll", fixtures.pe(None, payload=b"code", debug_directory=False, checksum=9,
                                                        certificate=b"PKCS#7 signature")), expected)
        # Both readers read a symbolic link's target; on Windows file(SIZE)
        # alone reports the link's own size.
        target = self.write("target.dll", fixtures.pe(None, payload=b"code"))
        self.check(target, identity.identify(target).identity)
        link = self.root / "link.dll"
        try:
            link.symlink_to(target)
        except OSError:
            link = None  # Windows without the symlink privilege
        if link is not None:
            with self.subTest(link=True):
                self.check(link, identity.identify(target).identity)
        # The CMake reader copies the covered ranges out through a file:// URL.
        for name in ("dir with space", "pct%41 hash#", "caf\u00e9"):
            with self.subTest(directory=name):
                directory = self.root / name
                directory.mkdir()
                path = directory / "d.dll"
                path.write_bytes(fixtures.pe(None, payload=b"code"))
                self.check(path, identity.identify(path).identity)

    def test_signed_pe_matches_the_digest_its_signature_signs(self):
        # The Authenticode hash is the standard one: it equals the SHA-256
        # digest in a real signature's SpcIndirectDataContent.
        candidates = [Path(item) for item in os.environ.get("OVS_TEST_SIGNED_PE", "").split(os.pathsep) if item]
        if os.name == "nt":
            system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
            candidates += [Path(sys.executable), system / "explorer.exe", system / "System32" / "notepad.exe"]
        if not candidates:
            self.skipTest("needs Windows or OVS_TEST_SIGNED_PE naming an Authenticode-signed PE")
        checked = 0
        for path in candidates:
            signed = _signed_sha256_digest(path) if path.is_file() else None
            if signed is None:
                continue
            with self.subTest(path=str(path)):
                self.assertEqual(identity.authenticode_sha256(path), signed)
                self.check(path, identity.identify(path).identity)
                if CMAKE_AUTHENTICODE:
                    self.assertEqual(self.cmake_authenticode(path), signed)
                checked += 1
        self.assertGreater(checked, 0, f"no SHA-256 Authenticode signature found in {candidates}")

    def test_signed_digest_is_read_only_from_the_signed_digest_info(self):
        def der(tag, content):
            length = len(content)
            encoded = bytes([length]) if length < 0x80 else bytes([0x81, length])
            return bytes([tag]) + encoded + content

        def signature(algorithm, digest):
            sha256 = der(0x06, bytes.fromhex("608648016503040201"))
            info = der(0x30, der(0x30, der(0x06, algorithm) + der(0x05, b"")) + der(0x04, digest))
            content = der(0x30, der(0x30, der(0x06, bytes.fromhex("2b06010401823702010f"))) + info)
            signed = der(0x30, der(0x06, bytes.fromhex("2b060104018237020104")) + der(0xA0, content))
            # A later SHA-256 digest elsewhere in the signature, as a timestamp carries.
            return signed + der(0x30, der(0x30, sha256) + der(0x04, b"\x99" * 32))

        sha256, sha1 = bytes.fromhex("608648016503040201"), bytes.fromhex("2b0e03021a")
        self.assertEqual(_spc_sha256_digest(signature(sha256, b"\x11" * 32)), "11" * 32)
        self.assertIsNone(_spc_sha256_digest(signature(sha1, b"\x11" * 20)))
        self.assertIsNone(_spc_sha256_digest(signature(sha256, b"\x11" * 32)[:-60]))
        path = self.write("signed.dll", fixtures.pe(GUID, 1, b"code", certificate=signature(sha1, b"\x11" * 20)))
        self.assertIsNone(_signed_sha256_digest(path))
        self.check(path, "pe-pdb:030201000504070608090a0b0c0d0e0f1")

    def test_elf_note_with_a_huge_alignment_is_still_read(self):
        # p_align only matters when it is 8; 2^63 + 4 is a valid u64 that
        # CMake's signed math() cannot hold, and both readers treat it as not 8.
        for align in (1 << 63 | 4, (1 << 64) - 1):
            with self.subTest(align=hex(align)):
                path = self.write("a.so", fixtures.elf(b"\x07" * 20, property_note=False, align_field=align))
                self.check(path, "gnu-build-id:" + "07" * 20)

    def test_macho_uuid_thin_and_universal(self):
        for wide in (True, False):
            for little in (True, False):
                with self.subTest(wide=wide, little=little):
                    path = self.write("a.dylib", fixtures.macho([GUID], b"x", wide=wide, little=little))
                    self.check(path, "macho-uuid:" + GUID.hex())
        for fat64 in (False, True):
            with self.subTest(fat64=fat64):
                path = self.write("fat.dylib", fixtures.macho([GUID, OTHER_GUID], fat64=fat64))
                self.check(path, "macho-uuid:" + GUID.hex() + OTHER_GUID.hex())

    def test_libraries_without_identity_fall_back_to_sha256(self):
        cases = {
            "elf.so": fixtures.elf(None, property_note=False),
            "mz.dll": b"MZ" + b"\0" * 58 + b"\x40\0\0\0" + b"NOT A PE IMAGE",
            "truncated.dll": fixtures.pe(None)[:fixtures.PE_OFFSET + 30],
            # Cut inside the optional header, after NumberOfRvaAndSizes and
            # before the Certificate Table entry: its directories are not there.
            "cut-optional.dll": fixtures.pe(None)[:fixtures.pe_header_fields()[1] - 8],
            # The last program header (a PT_NOTE whose notes are intact) is cut
            # inside p_align: neither reader trusts a partial header.
            "cut-phdr.so": _cut_last_program_header(),
            "macho.dylib": fixtures.macho([None]),
            "fat.dylib": fixtures.macho([GUID, None]),
            "text.so": b"fixture library",
            "empty.so": b"",
            "truncated.so": fixtures.elf(b"\x02" * 20)[:70],
            "java.class": b"\xca\xfe\xba\xbe\0\0\0\x41" + b"\0" * 64,
        }
        for name, data in cases.items():
            with self.subTest(name=name):
                path = self.write(name, data)
                found = identity.identify(path)
                self.assertTrue(found.fallback)
                self.assertEqual(found.sha256, hashlib.sha256(data).hexdigest())
                self.check(path, "sha256:" + found.sha256)
        self.assertIn("identifying it by file SHA-256", identity.fallback_message("lib.so"))

    @unittest.skipUnless(CMAKE, "CMake is required")
    def test_mismatch_message_names_both_builds_and_an_old_cmake(self):
        script = self.root / "mismatch.cmake"
        script.write_text('include("${OVS_MODULE}")\n'
                          'ovs_build_mismatch("sha256:${H}" "pe-authenticode-sha256:${H}" why)\n'
                          'message(NOTICE "WHY=${why}")\n'
                          'ovs_build_mismatch("gnu-build-id:aa" "gnu-build-id:bb" why)\n'
                          'message(NOTICE "WHY=${why}")\n')
        result = subprocess.run([CMAKE, f"-DOVS_MODULE={ROOT / 'cmake' / 'BuildIdentity.cmake'}", "-DH=" + "0" * 64,
                                 "-P", str(script)], capture_output=True, text=True, check=True)
        authenticode, elf = [line[4:] for line in result.stderr.splitlines() if line.startswith("WHY=")]
        self.assertTrue(authenticode.startswith("sha256:" + "0" * 64 + ", not the recorded build "
                                                "pe-authenticode-sha256:" + "0" * 64), authenticode)
        # The hint names the cause exactly when this CMake cannot read the recorded identity.
        self.assertEqual("use CMake 3.24 or newer" in authenticode, not CMAKE_AUTHENTICODE)
        self.assertEqual(elf, "gnu-build-id:aa, not the recorded build gnu-build-id:bb")

    def test_identity_records_hash_only_when_asked(self):
        path = self.write("a.so", fixtures.elf(b"\x03" * 20, b"payload"))
        self.assertIsNone(identity.identify(path).sha256)
        self.check(path, "gnu-build-id:" + "03" * 20)
        self.assertEqual(identity.identify(path, with_sha256=True).sha256,
                         hashlib.sha256(path.read_bytes()).hexdigest())

    def test_identity_format(self):
        for value in ("gnu-build-id:" + "ab" * 20, "pe-pdb:" + "0" * 32 + "1", "macho-uuid:" + "0" * 64,
                      "pe-authenticode-sha256:" + "0" * 64, "sha256:" + "f" * 64):
            self.assertTrue(identity.is_identity(value), value)
        for value in (None, "", "gnu-build-id:", "gnu-build-id:abc", "pe-pdb:" + "0" * 32,
                      "macho-uuid:" + "0" * 31, "sha256:" + "F" * 64, "elf:" + "0" * 40,
                      "pe-authenticode-sha256:" + "0" * 63):
            self.assertFalse(identity.is_identity(value), value)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.environ.get("OVS_TEST_COMPILER")
                         and shutil.which("objcopy"), "needs a Linux GCC or Clang and objcopy")
    def test_real_toolchain_strip_keeps_build_id(self):
        compiler = os.environ["OVS_TEST_COMPILER"]
        source = self.write("lib.c", b"int ovs_answer(void) { return 42; }\n")
        built = {}
        for name, flag in (("one", "-Wl,--build-id=sha1"), ("two", "-Wl,--build-id=0x0123456789abcdef")):
            library = self.root / f"lib{name}.so"
            subprocess.run([compiler, "-shared", "-fPIC", "-g", flag, str(source), "-o", str(library)], check=True)
            built[name] = library
        stripped = self.root / "libone-stripped.so"
        subprocess.run(["objcopy", "--strip-debug", str(built["one"]), str(stripped)], check=True)
        self.assertNotEqual(built["one"].read_bytes(), stripped.read_bytes())
        readelf = shutil.which("readelf")
        original = identity.identify(built["one"]).identity
        self.assertTrue(original.startswith("gnu-build-id:"), original)
        if readelf:
            notes = subprocess.run([readelf, "-n", str(built["one"])], check=True,
                                   capture_output=True, text=True).stdout
            self.assertIn("Build ID: " + original.split(":", 1)[1], notes)
        self.check(stripped, original)
        self.check(built["one"], original)
        self.check(built["two"], "gnu-build-id:0123456789abcdef")

    @unittest.skipUnless(shutil.which("readelf") and shutil.which("objdump"), "needs binutils")
    def test_binutils_read_the_same_identities_from_the_fixtures(self):
        build_id = bytes.fromhex("6b" * 20)
        for wide in (True, False):
            with self.subTest(wide=wide):
                path = self.write("b.so", fixtures.elf(build_id, b"payload", wide=wide))
                notes = subprocess.run(["readelf", "-n", str(path)], capture_output=True, text=True, check=True).stdout
                self.assertIn("Build ID: " + build_id.hex(), notes)
                self.assertEqual(identity.identify(path).identity, "gnu-build-id:" + build_id.hex())
                self.check(path, "gnu-build-id:" + build_id.hex())
        # A native objdump reads PE images only when built with that target (not on aarch64 hosts).
        targets = subprocess.run(["objdump", "-i"], capture_output=True, text=True).stdout
        if "pei-x86-64" not in targets:
            return
        path = self.write("b.dll", fixtures.pe(GUID, 42, b"code"))
        dump = subprocess.run(["objdump", "-p", str(path)], capture_output=True, text=True, check=True).stdout
        found = identity.identify(path).identity
        self.check(path, found)
        self.assertIn(f"(format RSDS signature {found[len('pe-pdb:'):len('pe-pdb:') + 32]} age {int(found[39:], 16)}",
                      dump)

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_real_windows_image_and_its_signed_copy(self):
        # CPython's Windows release builds link with /DEBUG, so the interpreter
        # usually carries a CodeView record; one built without it has the
        # Authenticode identity, which the signed-PE oracle above covers.
        image = Path(sys.executable)
        original = identity.identify(image).identity
        self.assertTrue(original.startswith(("pe-pdb:", "pe-authenticode-sha256:")), original)
        self.check(image, original)
        if original.startswith("pe-pdb:"):
            # Bytes appended past the image stand in for a signature; they change
            # the Authenticode hash unless the Certificate Table names them.
            signed = self.write("signed.exe", image.read_bytes() + b"\0" * 8 + b"certificate")
            self.check(signed, original)


if __name__ == "__main__":
    unittest.main()
