# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Identify a shared library's build by the identity its linker recorded.

Packaging steps that keep a build (signing a Windows DLL, stripping debug
sections, re-compressing an archive) change a library's bytes but not the
identity the linker wrote into it:

- ``gnu-build-id:<hex>``: the ELF ``NT_GNU_BUILD_ID`` note, as ``readelf -n`` prints it;
- ``pe-pdb:<guid><age>``: the PE CodeView ``RSDS`` record, as the symbol-server
  key (GUID in canonical order, then the age in hex, lowercase);
- ``pe-authenticode-sha256:<hex>``: for a PE without a CodeView record, the
  Authenticode PE image hash (Microsoft's "Windows Authenticode Portable
  Executable Signature Format"), the digest a signature signs. It leaves out
  exactly what signing writes (the CheckSum, the Certificate Table directory
  entry and the attribute certificate table), so signing cannot change it;
- ``macho-uuid:<hex>``: the Mach-O ``LC_UUID``; a universal binary joins its
  slices' UUIDs in slice order.

A library with none of these (not an ELF, PE or Mach-O image, or an ELF or
Mach-O image without the note or load command) is identified as
``sha256:<hex>`` of its bytes,
and :attr:`BuildIdentity.fallback` says so. ``cmake/BuildIdentity.cmake``
implements the same rules for CMake; the release-tool tests check that both
give the same answer for the same file.

This module uses only the standard library, so the release tools can load it
by path without importing the resolver package.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import re
import struct

__all__ = ["BuildIdentity", "identify", "read_build_identity", "authenticode_sha256", "fallback_message",
           "is_identity"]

KINDS = ("gnu-build-id", "pe-pdb", "pe-authenticode-sha256", "macho-uuid")
_NT_GNU_BUILD_ID = 3
_PT_NOTE = 4
_LC_UUID = 0x1B
_IMAGE_DEBUG_TYPE_CODEVIEW = 2
_MAX_LOAD_COMMANDS = 4096
_MAX_PROGRAM_HEADERS = 4096
_MAX_NOTE_SEGMENT = 1 << 20
_MAX_SECTIONS = 96  # The PE/COFF limit.
_IDENTITY = re.compile(r"gnu-build-id:(?:[0-9a-f]{2})+|pe-pdb:[0-9a-f]{33,40}|pe-authenticode-sha256:[0-9a-f]{64}"
                       r"|macho-uuid:(?:[0-9a-f]{32})+|sha256:[0-9a-f]{64}")


def is_identity(value) -> bool:
    """Whether value is a well-formed recorded identity (including the sha256: fallback)."""
    return isinstance(value, str) and _IDENTITY.fullmatch(value) is not None


@dataclass(frozen=True)
class BuildIdentity:
    """A library's build identity, or its file hash when it records none."""

    identity: str
    sha256: str | None = None

    @property
    def fallback(self) -> bool:
        return self.identity.startswith("sha256:")


def fallback_message(path) -> str:
    return (f"{path} records no build identity (ELF GNU build-id, PE image or "
            "Mach-O LC_UUID); identifying it by file SHA-256 instead")


def _sha256(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class _Reader:
    def __init__(self, stream):
        self._stream = stream
        stream.seek(0, os.SEEK_END)
        self.size = stream.tell()

    def read(self, offset: int, size: int) -> bytes | None:
        if offset < 0 or size < 0 or offset + size > self.size:
            return None
        self._stream.seek(offset)
        data = self._stream.read(size)
        return data if len(data) == size else None

    def unpack(self, fmt: str, offset: int):
        data = self.read(offset, struct.calcsize(fmt))
        return None if data is None else struct.unpack(fmt, data)


def _elf(reader: _Reader) -> str | None:
    ident = reader.read(0, 16)
    if ident is None or ident[4] not in (1, 2) or ident[5] not in (1, 2):
        return None
    wide = ident[4] == 2
    order = "<" if ident[5] == 1 else ">"
    # e_phoff, then e_phentsize and e_phnum.
    phoff = reader.unpack(order + ("Q" if wide else "I"), 0x20 if wide else 0x1C)
    sizes = reader.unpack(order + "HH", 0x36 if wide else 0x2A)
    header = None if phoff is None or sizes is None else (phoff[0], *sizes)
    if header is None:
        return None
    phoff, phentsize, phnum = header
    if phnum > _MAX_PROGRAM_HEADERS or phentsize < (56 if wide else 32):
        return None
    for index in range(phnum):
        base = phoff + index * phentsize
        if wide:
            entry = reader.unpack(order + "IIQQQQQQ", base)
            if entry is None:
                return None
            p_type, offset, size, align = entry[0], entry[2], entry[5], entry[7]
        else:
            entry = reader.unpack(order + "IIIIIIII", base)
            if entry is None:
                return None
            p_type, offset, size, align = entry[0], entry[1], entry[4], entry[7]
        if p_type != _PT_NOTE or size > _MAX_NOTE_SEGMENT:
            continue
        notes = reader.read(offset, size)
        if notes is None:
            continue
        pad = 8 if align == 8 else 4
        cursor = 0
        while cursor + 12 <= len(notes):
            namesz, descsz, note_type = struct.unpack_from(order + "III", notes, cursor)
            # As binutils lays notes out: the descriptor and the next note start
            # at the segment's alignment, counted from this note's start.
            name_at = cursor + 12
            desc_at = cursor + (12 + namesz + pad - 1) // pad * pad
            end = desc_at + (descsz + pad - 1) // pad * pad
            if desc_at + descsz > len(notes):
                break
            if (note_type == _NT_GNU_BUILD_ID and notes[name_at:name_at + namesz] == b"GNU\0"
                    and descsz > 0):
                return "gnu-build-id:" + notes[desc_at:desc_at + descsz].hex()
            cursor = end
    return None


def _pe_headers(reader: _Reader):
    """(sections, optional, optional_size, directories, directory_count), or None."""
    lfanew = reader.unpack("<I", 0x3C)
    if lfanew is None or reader.read(lfanew[0], 4) != b"PE\0\0":
        return None
    coff = lfanew[0] + 4
    header = reader.unpack("<HHIIIHH", coff)
    if header is None:
        return None
    sections, optional_size = header[1], header[5]
    optional = coff + 20
    magic = reader.unpack("<H", optional)
    if magic is None or magic[0] not in (0x10B, 0x20B):
        return None
    directories = optional + (112 if magic[0] == 0x20B else 96)
    count = reader.unpack("<I", directories - 4)
    room = optional_size - (directories - optional)
    # The declared optional header must lie inside the file, or its directory
    # entries (and the Authenticode ranges they bound) are not there to read.
    if count is None or room < 0 or optional + optional_size > reader.size:
        return None
    return sections, optional, optional_size, directories, min(count[0], room // 8)


def _pe_codeview(reader: _Reader, sections, optional, optional_size, directories, count) -> str | None:
    if count <= 6 or sections > _MAX_SECTIONS:
        return None
    debug = reader.unpack("<II", directories + 6 * 8)
    if debug is None or debug[0] == 0:
        return None
    rva, size = debug
    table = optional + optional_size
    position = None
    for index in range(sections):
        section = reader.unpack("<IIII", table + index * 40 + 8)
        if section is None:
            return None
        virtual_size, virtual_address, raw_size, raw_pointer = section
        extent = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + extent:
            position = raw_pointer + rva - virtual_address
            break
    if position is None:
        return None
    for index in range(min(size // 28, 64)):
        entry = reader.unpack("<IIHHIIII", position + index * 28)
        if entry is None:
            return None
        if entry[4] != _IMAGE_DEBUG_TYPE_CODEVIEW or entry[5] < 24:
            continue
        record = reader.read(entry[7], 24)
        if record is None or record[:4] != b"RSDS":
            continue
        data1, data2, data3 = struct.unpack_from("<IHH", record, 4)
        age = struct.unpack_from("<I", record, 20)[0]
        return f"pe-pdb:{data1:08x}{data2:04x}{data3:04x}{record[12:20].hex()}{age:x}"
    return None


def _pe_authenticode_ranges(reader: _Reader, optional, directories, count) -> list[tuple[int, int]]:
    """The [start, end) file ranges the Authenticode PE image hash covers.

    Authenticode signing writes the OptionalHeader CheckSum, the Certificate
    Table data directory entry and the attribute certificate table, and
    nothing else, so the hash leaves exactly those out. The remaining bytes
    are hashed in file order, as osslsigncode does.

    Signing pads the image to 8 bytes before appending the certificate table,
    so an unsigned image whose length is not a multiple of 8 is hashed with
    that zero padding, as osslsigncode does; (None, n) is n zero bytes.
    """
    excluded = [(optional + 64, 4)]
    signed = False
    if count > 4:
        security = directories + 4 * 8
        excluded.append((security, 8))
        certificates = reader.unpack("<II", security)
        if certificates is not None:
            offset, size = certificates
            if size > 0 and offset >= security + 8 and offset + size <= reader.size:
                excluded.append((offset, size))
                signed = True
    ranges = []
    cursor = 0
    for start, size in excluded:
        if start > cursor:
            ranges.append((cursor, start))
        cursor = start + size
    if cursor < reader.size:
        ranges.append((cursor, reader.size))
    if not signed and reader.size % 8:
        ranges.append((None, 8 - reader.size % 8))
    return ranges


def _pe_authenticode(reader: _Reader, optional, directories, count) -> str:
    digest = hashlib.sha256()
    for start, end in _pe_authenticode_ranges(reader, optional, directories, count):
        if start is None:
            digest.update(bytes(end))
            continue
        reader._stream.seek(start)
        remaining = end - start
        while remaining:
            chunk = reader._stream.read(min(remaining, 1 << 20))
            if not chunk:
                raise OSError("file shrank while it was hashed")
            digest.update(chunk)
            remaining -= len(chunk)
    return "pe-authenticode-sha256:" + digest.hexdigest()


def authenticode_sha256(path) -> str | None:
    """The Authenticode PE image hash (SHA-256, hex) of the PE at path, or None if it is not a PE."""
    with open(path, "rb") as stream:
        reader = _Reader(stream)
        headers = _pe_headers(reader) if reader.read(0, 2) == b"MZ" else None
        if headers is None:
            return None
        _, optional, _, directories, count = headers
        return _pe_authenticode(reader, optional, directories, count)[len("pe-authenticode-sha256:"):]


def _pe(reader: _Reader) -> str | None:
    headers = _pe_headers(reader)
    if headers is None:
        return None
    _, optional, _, directories, count = headers
    return _pe_codeview(reader, *headers) or _pe_authenticode(reader, optional, directories, count)


def _macho_slice(reader: _Reader, base: int) -> str | None:
    magic = reader.read(base, 4)
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        order = "<"
    elif magic in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        order = ">"
    else:
        return None
    wide = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    header = reader.unpack(order + "II", base + 16)
    if header is None or header[0] > _MAX_LOAD_COMMANDS:
        return None
    cursor = base + (32 if wide else 28)
    for _ in range(header[0]):
        command = reader.unpack(order + "II", cursor)
        if command is None or command[1] < 8:
            return None
        if command[0] == _LC_UUID and command[1] >= 24:
            uuid = reader.read(cursor + 8, 16)
            return None if uuid is None else uuid.hex()
        cursor += command[1]
    return None


def _macho(reader: _Reader) -> str | None:
    magic = reader.read(0, 4)
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        wide = magic[3] == 0xBF
        count = reader.unpack(">I", 4)
        # A Java class file shares the 32-bit fat magic; its "count" is a version >= 45.
        if count is None or not 0 < count[0] < 45:
            return None
        uuids = []
        for index in range(count[0]):
            if wide:
                entry = reader.unpack(">IIQ", 8 + index * 32)
            else:
                entry = reader.unpack(">III", 8 + index * 20)
            uuid = None if entry is None else _macho_slice(reader, entry[2])
            if uuid is None:
                return None
            uuids.append(uuid)
        return "macho-uuid:" + "".join(uuids)
    uuid = _macho_slice(reader, 0)
    return None if uuid is None else "macho-uuid:" + uuid


def read_build_identity(path) -> str | None:
    """The linker-recorded identity of the library at path, or None if it records none."""
    with open(path, "rb") as stream:
        reader = _Reader(stream)
        head = reader.read(0, 4)
        if head == b"\x7fELF":
            return _elf(reader)
        if head is not None and head[:2] == b"MZ":
            return _pe(reader)
        return _macho(reader) if head is not None else None


def identify(path, *, with_sha256: bool = False) -> BuildIdentity:
    """The build identity of path, falling back to its file SHA-256.

    with_sha256 also records the file hash for provenance when an identity exists.
    """
    identity = read_build_identity(path)
    if identity is None:
        digest = _sha256(path)
        return BuildIdentity("sha256:" + digest, digest)
    return BuildIdentity(identity, _sha256(path) if with_sha256 else None)
