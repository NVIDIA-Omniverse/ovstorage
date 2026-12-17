# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Rebuild the content of the project's public Hugging Face read fixtures.

The integration suite reads a public dataset and a public Storage Bucket,
both named ``nvidia/ovstorage-cicd-public``, anonymously. This module is the
record of what they hold: one table of every file of each, with its key, its
size and the rule its bytes follow, and the two generators the rules name.
From it either fixture can be rebuilt byte for byte.

It builds content and nothing else. It makes no request and holds no upload
path: putting the files on the Hub is a manual step a maintainer takes with
their own credential, passing each key as the string this table holds. The
one file of the dataset that is not here is ``.gitattributes``, which the Hub
writes.

Every file is synthetic. A text file is one line, naming its label, repeated
and cut at the size; a binary file is the SHA-256 digests of its label and a
counter, joined and cut at the size; the two descriptions are literal. The
labels differ between the dataset and the bucket, so a key the two share
holds different bytes on each.

This file is ASCII: every key with a non-ASCII character is written with
escapes, so no editor can change its Unicode normalization form. One key is
in NFD, a base letter followed by a combining mark; its NFC spelling is a
different key and is in neither fixture.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from _repo import TaskError

RESOURCES = ("dataset", "bucket")

ENCODED_KEY = "encoded/a b+(1) %literal.txt"
FRENCH_KEY = "fran\u00e7ais/\u00e9l\u00e8ve \u00e0 l'\u00e9cole/c\u0153ur.txt"
SPANISH_KEY = "espa\u00f1ol/a\u00f1o nuevo/\u00bfqu\u00e9 tal?.txt"
RUSSIAN_KEY = (
    "\u0440\u0443\u0441\u0441\u043a\u0438\u0439/\u043f\u0430\u043f\u043a\u0430/"
    "\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440.txt"
)
#: Decomposed: ``e`` + U+0301 and ``n`` + U+0303.
NFD_KEY = "nfd/cafe\u0301/man\u0303ana.txt"
RUSSIAN_BINARY_KEY = (
    "\u0440\u0443\u0441\u0441\u043a\u0438\u0439/"
    "\u0434\u0430\u043d\u043d\u044b\u0435/"
    "\u0431\u043e\u043b\u044c\u0448\u043e\u0439 \u0444\u0430\u0439\u043b.bin"
)

DATASET_README = b"""---
license: apache-2.0
---

# ovstorage public test fixture

This dataset is a fixed public test fixture of the ovstorage project.
Its files are synthetic: repeated text lines and pseudo-random bytes
generated from a fixed label. It holds no real data and is not meant
for training, evaluation or any other use.

The integration tests of ovstorage read it anonymously and pin one
commit. Please do not change it: any commit breaks that pin.
"""
BUCKET_README = b"""ovstorage public test fixture

This bucket is a fixed public test fixture of the ovstorage project.
Its objects are synthetic: repeated text lines and pseudo-random bytes
generated from a fixed label. It holds no real data.

The integration tests of ovstorage read it anonymously.
Please do not add, change or delete objects.
"""


def text(label: str, size: int) -> bytes:
    line = f"ovstorage public test fixture - {label} - synthetic text, not data\n".encode()
    return (line * (size // len(line) + 1))[:size]


def noise(label: str, size: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"ovstorage-public-fixture:{label}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


@dataclass(frozen=True)
class FixtureFile:
    """One file of a fixture: ``source`` is the label of a ``text`` or
    ``noise`` file and the bytes of a ``literal`` one."""

    key: str
    size: int
    rule: str
    source: str | bytes

    def content(self) -> bytes:
        if self.rule == "text":
            data = text(self.source, self.size)
        elif self.rule == "noise":
            data = noise(self.source, self.size)
        else:
            data = self.source
        if len(data) != self.size:
            raise TaskError(f"{escaped(self.key)} is {len(data)} bytes, not {self.size}")
        return data


#: Every file of each fixture, in the order the seeding built it.
FILES: dict[str, tuple[FixtureFile, ...]] = {
    "dataset": (
        FixtureFile("README.md", 442, "literal", DATASET_README),
        FixtureFile("plain.txt", 300, "text", "dataset plain.txt"),
        FixtureFile("lfs/blob.bin", 524_288, "noise", "dataset lfs/blob.bin"),
        FixtureFile("nested/dir/inner.txt", 200, "text", "dataset nested/dir/inner.txt"),
        FixtureFile(ENCODED_KEY, 200, "text", "dataset encoded key"),
        FixtureFile(FRENCH_KEY, 210, "text", "dataset unicode french"),
        FixtureFile(SPANISH_KEY, 220, "text", "dataset unicode spanish"),
        FixtureFile(RUSSIAN_KEY, 230, "text", "dataset unicode russian"),
        FixtureFile(NFD_KEY, 240, "text", "dataset unicode nfd"),
        FixtureFile(RUSSIAN_BINARY_KEY, 262_144, "noise", "dataset non-ASCII lfs file"),
    ),
    "bucket": (
        FixtureFile("README.txt", 326, "literal", BUCKET_README),
        FixtureFile("small-a.txt", 200, "text", "bucket small-a.txt"),
        FixtureFile("small-b.bin", 1_024, "noise", "bucket small-b.bin"),
        FixtureFile("nested/deeper/small-c.txt", 300, "text", "bucket nested/deeper/small-c.txt"),
        FixtureFile(ENCODED_KEY, 200, "text", "bucket encoded key"),
        FixtureFile("big/3MiB.bin", 3_145_728, "noise", "bucket big/3MiB.bin"),
        FixtureFile(FRENCH_KEY, 210, "text", "bucket unicode french"),
        FixtureFile(SPANISH_KEY, 220, "text", "bucket unicode spanish"),
        FixtureFile(RUSSIAN_KEY, 230, "text", "bucket unicode russian"),
        FixtureFile(NFD_KEY, 240, "text", "bucket unicode nfd"),
        FixtureFile(RUSSIAN_BINARY_KEY, 262_144, "noise", "bucket non-ASCII binary object"),
    ),
}


def escaped(key: str) -> str:
    """``key`` in ASCII, each non-ASCII character as an escape."""
    return key.encode("unicode_escape").decode("ascii")


def table() -> list[tuple[str, str, int, str]]:
    """``(resource, key, size, sha256)`` of every file of both fixtures."""
    return [
        (resource, file.key, file.size, hashlib.sha256(file.content()).hexdigest())
        for resource in RESOURCES
        for file in FILES[resource]
    ]


def write(directory: Path) -> list[tuple[str, str, int, str]]:
    """Write every file below ``directory``, which is empty or absent, as
    ``<resource>/<key>``, and return :func:`table`.

    A file system may refuse a name or store it in another normalization
    form, so the names are read back and a difference is an error: a tree
    whose names are not the keys must not be uploaded by walking it."""
    if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
        raise TaskError(f"{directory} is not an empty directory")
    for resource in RESOURCES:
        for file in FILES[resource]:
            target = directory / resource / file.key
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(file.content())
            except OSError as error:
                raise TaskError(
                    f"this file system cannot hold {resource}/{escaped(file.key)}: {error}"
                ) from error
        root = directory / resource
        stored = sorted(
            os.path.relpath(os.path.join(parent, name), root).replace(os.sep, "/")
            for parent, _, names in os.walk(root)
            for name in names
        )
        if stored != sorted(file.key for file in FILES[resource]):
            raise TaskError(
                f"this file system changed a name below {root}; pass each key to the Hub as "
                "the string the table holds, not as the name read from this directory"
            )
    return table()


def print_table(rows: list[tuple[str, str, int, str]]) -> None:
    for resource, key, size, digest in rows:
        print(f"{resource:7} {size:7} {digest} {escaped(key)}")


def table_command() -> None:
    print_table(table())


def write_command(directory: str) -> None:
    print_table(write(Path(directory)))
