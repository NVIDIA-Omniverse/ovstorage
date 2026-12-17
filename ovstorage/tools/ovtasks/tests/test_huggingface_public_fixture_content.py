# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the offline generator of the public Hugging Face fixture content.

The digests below are the ones the Hub served for each file, read anonymously
at the dataset commit ``cloud-live`` pins and on the bucket, in November 2026.
A change to a generator, a label or a description that moves one of them
means the generator no longer rebuilds the fixtures. Nothing here makes a
request.
"""

from __future__ import annotations

import ast
import hashlib
import os
import subprocess
import sys
import unicodedata
from pathlib import Path

import _huggingface_public_fixture_content as content
import pytest
from _repo import TaskError

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools/ovtasks/huggingface_public_fixture_content.py"
MODULE = ROOT / "tools/ovtasks/_huggingface_public_fixture_content.py"

FRENCH = "fran\u00e7ais/\u00e9l\u00e8ve \u00e0 l'\u00e9cole/c\u0153ur.txt"
SPANISH = "espa\u00f1ol/a\u00f1o nuevo/\u00bfqu\u00e9 tal?.txt"
RUSSIAN = (
    "\u0440\u0443\u0441\u0441\u043a\u0438\u0439/\u043f\u0430\u043f\u043a\u0430/"
    "\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440.txt"
)
NFD = "nfd/cafe\u0301/man\u0303ana.txt"
RUSSIAN_BINARY = (
    "\u0440\u0443\u0441\u0441\u043a\u0438\u0439/\u0434\u0430\u043d\u043d\u044b\u0435/"
    "\u0431\u043e\u043b\u044c\u0448\u043e\u0439 \u0444\u0430\u0439\u043b.bin"
)

#: ``(key, size, sha256)`` of every file, per resource.
EXPECTED = {
    "dataset": (
        ("README.md", 442, "ee85552bb5c10d41899caf619399c2ca75bc5a46d136cfaef3442c236b77c3fd"),
        ("plain.txt", 300, "f8497da8d5031f101948075a8e437d7bc500645f71dc7b9110aa68da220520c6"),
        (
            "lfs/blob.bin",
            524_288,
            "1b9d0eb27fa211b45a26e735cb121be8d23cde795467678e415a972dffcbac72",
        ),
        (
            "nested/dir/inner.txt",
            200,
            "0265b3591688335160504640c3a858093a9dfb6313fb62a385569374d73b485e",
        ),
        (
            "encoded/a b+(1) %literal.txt",
            200,
            "4fa28893ede371267d1127fd418c84016c3e98e5bc358c1227833778f39825d4",
        ),
        (FRENCH, 210, "0fc3ab98eac3714e5bef9865eeaa198d709b5e539a86ea6b5f3a2f87b784cb1c"),
        (SPANISH, 220, "f9a52b5387b11d34da8067c856aa25f839b8fd42384e2f3239909ffe7deaf4bd"),
        (RUSSIAN, 230, "e5c36cb38d05c1015dd9909686fb389b011614cf34c7da5f030f716de5b619d8"),
        (NFD, 240, "bfe1b76614584e651cf7f146db76d6ebbd502e6bb236e6732dae055312ba0370"),
        (
            RUSSIAN_BINARY,
            262_144,
            "e7f3dc9f4f29a3404b10e0e78a92a56139b09ca0144131475159eeb6419cb3ba",
        ),
    ),
    "bucket": (
        ("README.txt", 326, "abad7c4cf66cff526d7b8752a45c926c5bd025987725acd1a2339d8c16fcd2a1"),
        ("small-a.txt", 200, "ad226605b2edd0bab2cd6bd154a85115e5a6fe3816df78b5d79b865c5418e0f1"),
        (
            "small-b.bin",
            1_024,
            "19b99acc18f5523d2ac39d3d4953afc9dbd5451b506731d5c9a60a21f6914c1a",
        ),
        (
            "nested/deeper/small-c.txt",
            300,
            "99f8fc1e4acd9ea926027c7f5e469d5d014d7834fb18bf4b7cd0753de7f3bd04",
        ),
        (
            "encoded/a b+(1) %literal.txt",
            200,
            "21f0e71412a9a59936c5d9432129c8ebf498a0d68cf36f0615750f4790baad1b",
        ),
        (
            "big/3MiB.bin",
            3_145_728,
            "814f73e7e86b9f8df65105982d2bc5ba9954b5334df9ce703ae2c9284b118c17",
        ),
        (FRENCH, 210, "84679e5be5bf29948aaa8d563b0b7eea828b192fbd6eda4398ebbe6399174cf8"),
        (SPANISH, 220, "8eb9c4f6ac5ee27e2e7efc9b6cabb532d60aca948d2de53e18e6e454b4498bc3"),
        (RUSSIAN, 230, "d793104391c6877a1da0e42948470b1bfa8fcc188bb09b377b1a2f510cec9f03"),
        (NFD, 240, "b7466a95d2d668b32511b49e545973fd22c9260b89c89cb2f6628f40f7482eef"),
        (
            RUSSIAN_BINARY,
            262_144,
            "90dd68bf510eb1cc8d60444d057f2389237841163d58448ff7999d1401923b35",
        ),
    ),
}
EXPECTED_ROWS = [
    (resource, key, size, digest)
    for resource in ("dataset", "bucket")
    for key, size, digest in EXPECTED[resource]
]


def test_every_file_of_both_fixtures_has_its_key_size_and_digest() -> None:
    assert content.table() == EXPECTED_ROWS


def test_the_decomposed_key_is_decomposed_and_the_others_are_composed() -> None:
    for resource in content.RESOURCES:
        keys = [file.key for file in content.FILES[resource]]
        assert NFD in keys
        assert unicodedata.normalize("NFC", NFD) not in keys
        for key in keys:
            form = "NFD" if key == NFD else "NFC"
            assert unicodedata.normalize(form, key) == key, content.escaped(key)


def test_the_sources_are_ascii() -> None:
    for source in (MODULE, SCRIPT, Path(__file__)):
        assert source.read_bytes().isascii(), source.name


def test_the_generator_imports_nothing_that_could_reach_the_hub() -> None:
    imported = set()
    for source in (MODULE, SCRIPT):
        for node in ast.walk(ast.parse(source.read_text())):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
    assert imported == {
        "__future__",
        "_huggingface_public_fixture_content",
        "_repo",
        "argparse",
        "dataclasses",
        "hashlib",
        "os",
        "pathlib",
    }


def test_write_stores_each_file_under_its_key(tmp_path: Path) -> None:
    target = tmp_path / "fixtures"
    if os.name == "nt":
        # One key holds `?`, which a Windows file name cannot; the bytes are
        # still checked in memory by the table test.
        with pytest.raises(TaskError, match="this file system cannot hold"):
            content.write(target)
        return
    assert content.write(target) == EXPECTED_ROWS
    for resource, key, size, digest in EXPECTED_ROWS:
        data = (target / resource / key).read_bytes()
        assert (len(data), hashlib.sha256(data).hexdigest()) == (size, digest), key
    stored = sorted(
        path.relative_to(target).as_posix() for path in target.rglob("*") if path.is_file()
    )
    assert stored == sorted(f"{resource}/{key}" for resource, key, _, _ in EXPECTED_ROWS)


def test_write_refuses_a_directory_that_is_not_empty(tmp_path: Path) -> None:
    (tmp_path / "kept.txt").write_text("kept")
    with pytest.raises(TaskError, match="is not an empty directory"):
        content.write(tmp_path)
    assert [path.name for path in tmp_path.iterdir()] == ["kept.txt"]


def test_the_script_prints_the_table_in_ascii() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "table"], capture_output=True, check=True
    )
    assert result.stdout.isascii()
    lines = result.stdout.decode().splitlines()
    assert lines == [
        f"{resource:7} {size:7} {digest} {content.escaped(key)}"
        for resource, key, size, digest in EXPECTED_ROWS
    ]
