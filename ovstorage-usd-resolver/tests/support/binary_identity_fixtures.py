# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Minimal ELF, PE and Mach-O images carrying a build identity, for tests.

Each builder lays out only the structures a build-identity reader walks, plus
a payload, so a test can change a file's bytes (as signing or stripping does)
while keeping its identity, on any host and without a cross toolchain.
"""
from __future__ import annotations

import struct


def _pad(data: bytes, alignment: int) -> bytes:
    return data + b"\0" * (-len(data) % alignment)


def elf(build_id: bytes | None, payload: bytes = b"", *, wide: bool = True, little: bool = True,
        property_note: bool = True, build_id_align: int = 4, align_field: int | None = None) -> bytes:
    """A shared object whose PT_NOTE segments hold a GNU property note
    (8-aligned, as GCC emits it) and then the NT_GNU_BUILD_ID note, in its own
    4-aligned segment or, with build_id_align=8, after the property note.
    align_field, when given, is written as that 4-aligned segment's p_align."""
    order = "<" if little else ">"
    header_size, entry_size = (64, 56) if wide else (52, 32)
    segments = []
    if property_note or build_id_align == 8:
        desc = struct.pack(order + "III", 0xC0000002, 4, 3) + b"\0" * 4
        aligned = _pad(struct.pack(order + "III", 4, len(desc), 5) + b"GNU\0" + desc, 8)
        if build_id is not None and build_id_align == 8:
            # A 5-byte name pads the descriptor to offset 24, not 12 + align_up(5, 8) = 20.
            aligned += _pad(struct.pack(order + "III", 5, 4, 1) + b"Odd\0\0", 8) + _pad(b"wxyz", 8)
            aligned += _pad(struct.pack(order + "III", 4, len(build_id), 3) + b"GNU\0" + build_id, 8)
        segments.append((aligned, 8))
    # A foreign note precedes the build-id so the reader must walk past it.
    other = struct.pack(order + "III", 6, 4, 1) + _pad(b"Other\0", 4) + b"abcd"
    notes = other
    if build_id is not None and build_id_align == 4:
        notes += struct.pack(order + "III", 4, len(build_id), 3) + b"GNU\0" + _pad(build_id, 4)
    segments.append((notes, 4 if align_field is None else align_field))
    phoff = header_size
    data_at = phoff + entry_size * (len(segments) + 1)
    headers = b""
    blobs = b""
    for blob, align in segments:
        blobs = _pad(blobs, 8)
        offset = data_at + len(blobs)
        if wide:
            headers += struct.pack(order + "IIQQQQQQ", 4, 4, offset, offset, offset, len(blob), len(blob), align)
        else:
            headers += struct.pack(order + "IIIIIIII", 4, offset, offset, offset, len(blob), len(blob), 4, align)
        blobs += blob
    # A PT_LOAD entry the reader must skip.
    if wide:
        headers += struct.pack(order + "IIQQQQQQ", 1, 5, 0, 0, 0, 0, 0, 0x1000)
    else:
        headers += struct.pack(order + "IIIIIIII", 1, 0, 0, 0, 0, 0, 5, 0x1000)
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if little else 2, 1]) + b"\0" * 9
    count = len(segments) + 1
    if wide:
        header = ident + struct.pack(order + "HHIQQQIHHHHHH", 3, 62, 1, 0, phoff, 0, 0,
                                     header_size, entry_size, count, 64, 0, 0)
    else:
        header = ident + struct.pack(order + "HHIIIIIHHHHHH", 3, 3, 1, 0, phoff, 0, 0,
                                     header_size, entry_size, count, 40, 0, 0)
    assert len(header) == header_size
    return header + headers + blobs + payload


PE_OFFSET = 0x80  # e_lfanew of every pe() image


def pe_header_fields(wide: bool = True) -> tuple[int, int]:
    """File offsets of a pe() image's OptionalHeader CheckSum and Certificate Table entry."""
    optional = PE_OFFSET + 4 + 20
    return optional + 64, optional + (112 if wide else 96) + 4 * 8


def pe(guid: bytes | None, age: int = 1, payload: bytes = b"", *, wide: bool = True,
       certificate: bytes = b"", checksum: int = 0, overlay: bytes = b"", debug_directory: bool = True) -> bytes:
    """A DLL whose debug directory holds a POGO entry and then, with a guid, a
    CodeView RSDS record. A certificate is applied as Authenticode signing does:
    the image is padded to 8 bytes, the certificate appended and the Certificate
    Table entry pointed at it; signing tools also rewrite the CheckSum. An
    overlay is appended after the last section, before any certificate.
    debug_directory=False leaves the Debug data directory entry empty."""
    optional_size = 240 if wide else 224
    lfanew = PE_OFFSET
    table = lfanew + 4 + 20 + optional_size
    raw = 0x200
    rva = 0x1000
    debug_entries = 2
    record_at = raw + debug_entries * 28
    record = b"" if guid is None else b"RSDS" + guid + struct.pack("<I", age) + b"lib.pdb\0"
    entries = struct.pack("<IIHHIIII", 0, 0, 0, 0, 13, 4, 0, record_at + len(record))
    if guid is not None:
        entries += struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, len(record), rva + debug_entries * 28, record_at)
    section_data = _pad(entries + record + b"POGO" + payload, 0x200)
    image = bytearray(b"MZ" + b"\0" * (lfanew - 2))
    struct.pack_into("<I", image, 0x3C, lfanew)
    image += b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664 if wide else 0x14C, 1, 0, 0, 0, optional_size, 0x2022)
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x20B if wide else 0x10B)
    directories = 112 if wide else 96
    struct.pack_into("<I", optional, directories - 4, 16)
    if debug_directory:
        struct.pack_into("<II", optional, directories + 6 * 8, rva, len(entries))
    struct.pack_into("<I", optional, 64, checksum)
    image += optional
    assert len(image) == table
    image += _pad(b".rdata", 8) + struct.pack("<IIIIIIHHI", len(section_data), rva, len(section_data), raw,
                                             0, 0, 0, 0, 0x40000040)
    image = _pad(bytes(image), raw) + section_data + overlay
    if certificate:
        image = bytearray(_pad(image, 8))
        struct.pack_into("<II", image, lfanew + 24 + directories + 4 * 8, len(image), 8 + len(certificate))
        image = bytes(image) + struct.pack("<IHH", 8 + len(certificate), 0x200, 2) + certificate
    return bytes(image)


def macho(uuids: list[bytes | None], payload: bytes = b"", *, wide: bool = True, little: bool = True,
          fat64: bool = False) -> bytes:
    """A Mach-O dylib (one UUID) or a universal binary (several slices); fat64
    uses the 64-bit fat header (FAT_MAGIC_64, 64-bit slice offsets)."""

    def thin(uuid):
        order = "<" if little else ">"
        commands = struct.pack(order + "II", 0x2, 24) + b"\0" * 16  # LC_SYMTAB, ignored
        count = 1
        if uuid is not None:
            commands += struct.pack(order + "II", 0x1B, 24) + uuid
            count += 1
        magic = 0xFEEDFACF if wide else 0xFEEDFACE
        header = struct.pack(order + "IiiIIII", magic, 0x01000007, 3, 6, count, len(commands), 0)
        if wide:
            header += b"\0" * 4
        return header + commands + payload

    if len(uuids) == 1:
        return thin(uuids[0])
    slices = [_pad(thin(uuid), 0x1000) for uuid in uuids]
    offset = 0x1000
    header = struct.pack(">II", 0xCAFEBABF if fat64 else 0xCAFEBABE, len(slices))
    body = b""
    for item in slices:
        if fat64:
            header += struct.pack(">IIQQII", 0x01000007, 3, offset + len(body), len(item), 12, 0)
        else:
            header += struct.pack(">IIIII", 0x01000007, 3, offset + len(body), len(item), 12)
        body += item
    return _pad(header, 0x1000) + body
