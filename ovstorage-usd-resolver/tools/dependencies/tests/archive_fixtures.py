# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Small archive fixtures for the dependency-acquisition tests."""

from __future__ import annotations

import io
import struct
import tarfile
from pathlib import Path


def reparse_record(target: str, *, tag: int = 0xA000000C) -> bytes:
    """Return a Windows symlink reparse record naming ``target``."""
    encoded = target.encode("utf-16-le")
    path_buffer = encoded + encoded
    data_length = 12 + len(path_buffer)
    return struct.pack(
        "<IHHHHHHI",
        tag,
        data_length,
        0,
        len(encoded),
        len(encoded),
        0,
        len(encoded),
        1,
    ) + path_buffer


def write_tar(path: Path, files: dict[str, bytes]) -> None:
    """Write a tar archive; CMake detects the format from bytes, not the suffix."""
    with tarfile.open(path, "w") as stream:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            stream.addfile(member, io.BytesIO(data))
