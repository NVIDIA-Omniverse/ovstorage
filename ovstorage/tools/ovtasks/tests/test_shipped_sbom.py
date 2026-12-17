# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the rule that recognises an SBOM in a shipped artifact."""

import zipfile
from pathlib import Path

import pytest

import _shipped_sbom as sbom
from _repo import TaskError


@pytest.mark.parametrize(
    ("path", "head"),
    [
        # PEP 770: anything under a dist-info `sboms/` directory.
        ("ovstorage-0.5.0.dist-info/sboms/ovstorage-python.cyclonedx.json", b""),
        ("ovstorage-0.5.0.dist-info/sboms/auditwheel.cdx.json", b""),
        ("ovstorage-0.5.0.dist-info/sboms/notes.txt", b""),
        ("root/ovstorage-0.5.0.dist-info/sboms/x", b""),
        # CycloneDX and SPDX file-name conventions, in any directory and case.
        ("bom.json", b""),
        ("docs/BOM.XML", b""),
        ("plugins/ovstorage.cdx.json", b""),
        ("plugins/ovstorage.cdx.xml", b""),
        ("ovstorage.spdx", b""),
        ("ovstorage.spdx.json", b""),
        ("ovstorage.spdx.yaml", b""),
        ("ovstorage.spdx.rdf.xml", b""),
        # A data file named for an SBOM, CycloneDX or SPDX.
        ("sbom.json", b""),
        ("licenses/ovstorage-cyclonedx.xml", b""),
        ("third-party-spdx.yml", b""),
        # A data file declaring an SBOM, whatever it is called.
        ("data.json", b'{"bomFormat": "CycloneDX", "specVersion": "1.6"}'),
        ("data.xml", b'<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5"/>'),
        ("data.json", b'{\n  "spdxVersion": "SPDX-2.3",\n  "name": "x"\n}'),
        ("data.yaml", b"---\nspdxVersion: SPDX-2.3\n"),
        ("data.jsonld", b'{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}'),
        ("data.rdf", b'<rdf:RDF xmlns:spdx="http://spdx.org/rdf/terms#"/>'),
    ],
)
def test_recognises_an_sbom(path: str, head: bytes) -> None:
    assert sbom.is_sbom(path, head)


@pytest.mark.parametrize(
    ("path", "head"),
    [
        ("ovstorage-0.5.0.dist-info/METADATA", b""),
        ("ovstorage-0.5.0.dist-info/licenses/LICENSE", b""),
        ("ovstorage/plugins/inventory.json", b'{"schema_version": 1, "plugins": []}'),
        ("release-manifest.json", b'{"scope": "platform-archive", "files": []}'),
        ("test-vectors/addresses.json", b'{"cases": []}'),
        # Prose about SBOMs is not an SBOM.
        ("docs/what-an-sbom-is.md", b""),
        ("THIRD_PARTY_NOTICES.md", b""),
        # Content markers count only in data files.
        ("plugins/libovstorage_plugin_s3.so", b'"bomFormat": "CycloneDX"'),
    ],
)
def test_ignores_other_files(path: str, head: bytes) -> None:
    assert not sbom.is_sbom(path, head)


def test_reads_only_the_head_of_a_data_file(tmp_path: Path) -> None:
    wheel = tmp_path / "x.whl"
    with zipfile.ZipFile(wheel, "w") as bundle:
        # A marker past the sniffed head is not read.
        bundle.writestr("late.json", b" " * sbom.SNIFF_BYTES + b'"spdxVersion": "SPDX-2.3"')
        bundle.writestr("early.json", b'"spdxVersion": "SPDX-2.3"')
    with zipfile.ZipFile(wheel) as bundle:
        assert sbom.wheel_sboms(bundle) == ["early.json"]


def test_refuse_names_every_sbom() -> None:
    with pytest.raises(TaskError, match=r"x\.whl carries SBOM files, .*: a\.cdx\.json, b\.spdx\.json\."):
        sbom.refuse("x.whl", ["b.spdx.json", "a.cdx.json"])
    sbom.refuse("x.whl", [])
