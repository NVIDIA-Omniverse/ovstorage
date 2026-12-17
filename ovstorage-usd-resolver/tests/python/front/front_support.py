# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Load the front package from source and construct binary fixtures."""
import importlib.util
from pathlib import Path
import struct
import sys
import uuid

REPO = Path(__file__).resolve().parents[3]
PROJECT = REPO / "python" / "ovstorage-usd-resolver"


def load_front():
    name = "_ovstorage_usd_resolver_front_test"
    for cached in list(sys.modules):
        if cached == name or cached.startswith(name + "."):
            del sys.modules[cached]

    package = PROJECT / "ovstorage_usd_resolver"
    spec = importlib.util.spec_from_file_location(
        name, package / "__init__.py", submodule_search_locations=[str(package)]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def elf_image(build_id, *, bits=64, big_endian=False, stripped=False, extra_notes=()):
    """Build a PT_NOTE segment. Extra (name, type, descriptor) notes come first."""
    endian = ">" if big_endian else "<"
    is_64 = bits == 64
    alignment = 8 if is_64 else 4
    header_size, ph_size, sh_size = (64, 56, 64) if is_64 else (52, 32, 40)
    note_offset = header_size + ph_size
    notes = bytearray()
    records = list(extra_notes)
    if build_id is not None:
        records.append((b"GNU\0", 3, build_id))
    for name, kind, desc in records:
        notes.extend(struct.pack(endian + "III", len(name), len(desc), kind))
        notes.extend(name)
        notes.extend(bytes(-len(notes) % alignment))
        notes.extend(desc)
        notes.extend(bytes(-len(notes) % alignment))

    ident = b"\x7fELF" + bytes((2 if is_64 else 1, 2 if big_endian else 1, 1)) + bytes(9)
    sh_offset = 0 if stripped else note_offset + len(notes)
    header = struct.pack(
        endian + ("HHIQQQIHHHHHH" if is_64 else "HHIIIIIHHHHHH"),
        3, 62 if is_64 else 3, 1, 0, header_size, sh_offset, 0, header_size,
        ph_size, 1, 0 if stripped else sh_size, 0 if stripped else 2, 0,
    )
    if is_64:
        ph = struct.pack(endian + "IIQQQQQQ", 4, 4, note_offset, 0, 0, len(notes), len(notes), 8)
    else:
        ph = struct.pack(endian + "IIIIIIII", 4, note_offset, 0, 0, len(notes), len(notes), 4, 4)
    image = ident + header + ph + notes
    if stripped:
        return image
    note_section = struct.pack(
        endian + ("IIQQQQIIQQ" if is_64 else "10I"),
        0, 7, 0, 0, note_offset, len(notes), 0, 0, alignment, 0,
    )
    return image + bytes(sh_size) + note_section


def pe_image(guid, age, *, signed=False, bits=64):
    """Build a PE image containing an RSDS record and an optional certificate table."""
    guid_bytes = guid.bytes_le if isinstance(guid, uuid.UUID) else guid
    record = b"RSDS" + guid_bytes + struct.pack("<I", age) + b"usd.pdb\0"
    pe = 0x80
    optional = pe + 24
    directories = 112 if bits == 64 else 96
    opt_size = directories + 16 * 8
    section = optional + opt_size
    raw, rva = 0x200, 0x1000
    image = bytearray(raw + 0x200)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3c, pe)
    image[pe:pe + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, pe + 4, 0x8664 if bits == 64 else 0x14c,
                     1, 0, 0, 0, opt_size, 0x2002)
    struct.pack_into("<H", image, optional, 0x20b if bits == 64 else 0x10b)
    struct.pack_into("<II", image, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", image, optional + 56, 0x2000, raw)
    struct.pack_into("<I", image, optional + directories - 4, 16)
    # Two directory entries at an RVA within .rdata. Only the second is CodeView.
    struct.pack_into("<II", image, optional + directories + 6 * 8, rva + 0x10, 56)
    struct.pack_into("<8sIIII", image, section, b".rdata", 0x100, rva, 0x200, raw)
    struct.pack_into("<I", image, section + 36, 0x40000040)
    struct.pack_into("<I", image, raw + 0x10 + 12, 16)
    struct.pack_into("<IIII", image, raw + 0x10 + 28 + 12, 2, len(record), rva + 0x60, raw + 0x60)
    image[raw + 0x60:raw + 0x60 + len(record)] = record
    if signed:
        cert = struct.pack("<IHH8s", 16, 0x200, 2, b"testcert")
        struct.pack_into("<II", image, optional + directories + 4 * 8, len(image), len(cert))
        image.extend(cert)
        struct.pack_into("<I", image, optional + 64, 0x1234abcd)
    return bytes(image)
