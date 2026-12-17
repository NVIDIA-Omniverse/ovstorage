# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Refuse an SBOM file in anything ovstorage ships.

Release compliance reads no SBOM out of the shipped artifacts: the release
adjudication workflow generates a source SBOM with cdxgen, and the security scan
of the shipped binaries decides which third-party packages need open-source
review. An SBOM in a wheel or archive is a file nobody needs, and the one a
build tool writes for us is incomplete: maturin's covers the extension crate,
not the crates inside the plugin libraries the wheel bundles. So ovstorage ships
none.

maturin writes one by default unless ``[tool.maturin.sbom]`` in
``ovstorage-core/ovstorage-python/pyproject.toml`` turns it off, and other build
tools can start writing their own, so this check recognises an SBOM by what it
is, not by the names today's tools give it. A file is an SBOM when

- it sits under a PEP 770 directory, ``<name>.dist-info/sboms/``;
- its name follows the CycloneDX or SPDX conventions (``bom.json``,
  ``*.cdx.json``, ``*.spdx``, ``*.spdx.json``, ...), or names an SBOM,
  CycloneDX or SPDX in a data file (``*sbom*.json``, ``*cyclonedx*.xml``, ...);
- or it is a data file whose content declares a CycloneDX or SPDX document,
  whatever it is called.

``_release_platforms.verify_wheel`` and ``verify_archive`` call it when a release
archive is built, and ``_release_files.check_contents`` again on the exact files
a release publishes.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Iterable
from pathlib import PurePosixPath

from _repo import TaskError

# PEP 770: a wheel's SBOMs live under `<name>.dist-info/sboms/`.
_PEP770_DIR = re.compile(r"(?:^|/)[^/]+\.dist-info/sboms/", re.IGNORECASE)

# Suffixes the CycloneDX and SPDX specifications recommend for their documents.
_SBOM_SUFFIXES = (
    ".cdx.json",
    ".cdx.xml",
    ".spdx",
    ".spdx.json",
    ".spdx.jsonld",
    ".spdx.xml",
    ".spdx.yaml",
    ".spdx.yml",
    ".spdx.rdf",
    ".spdx.rdf.xml",
)
_SBOM_NAMES = ("bom.json", "bom.xml")
_SBOM_WORDS = ("sbom", "cyclonedx", "spdx")

# Data files: the formats an SBOM is serialised in. Only these are read for
# content, and only `SNIFF_BYTES` of each, since every format declares itself
# at the top of the document.
_DATA_SUFFIXES = (".json", ".jsonld", ".xml", ".yaml", ".yml", ".rdf", ".spdx")
SNIFF_BYTES = 64 * 1024

# Markers a CycloneDX or SPDX document carries in each of its serialisations.
_CONTENT_MARKERS = re.compile(
    rb'"bomFormat"\s*:\s*"CycloneDX"'  # CycloneDX JSON
    rb"|cyclonedx\.org/schema/bom"  # CycloneDX XML namespace
    rb'|"spdxVersion"\s*:'  # SPDX 2 JSON
    rb"|^\s*spdxVersion\s*:"  # SPDX 2 YAML
    rb"|^SPDXVersion\s*:"  # SPDX 2 tag-value
    rb"|spdx\.org/rdf/",  # SPDX RDF namespaces and the SPDX 3 JSON-LD context
    re.MULTILINE,
)


def is_data_file(path: str) -> bool:
    """Whether `is_sbom` needs the start of this file's content to decide."""
    return path.lower().endswith(_DATA_SUFFIXES)


def is_sbom(path: str, head: bytes = b"") -> bool:
    """Whether the file at ``path`` (``/``-separated) is an SBOM.

    ``head`` is the first `SNIFF_BYTES` of the file when `is_data_file` says
    its content counts; the name alone decides otherwise.
    """
    if _PEP770_DIR.search(path):
        return True
    name = PurePosixPath(path).name.lower()
    if name in _SBOM_NAMES or name.endswith(_SBOM_SUFFIXES):
        return True
    if not is_data_file(name):
        return False
    if any(word in name for word in _SBOM_WORDS):
        return True
    return _CONTENT_MARKERS.search(head[:SNIFF_BYTES]) is not None


def refuse(artifact: str, sboms: Iterable[str]) -> None:
    """Fail when ``artifact`` carries any of ``sboms``."""
    found = sorted(sboms)
    if found:
        raise TaskError(
            f"{artifact} carries SBOM files, which ovstorage does not ship: {', '.join(found)}. "
            "Release compliance generates its SBOMs separately; turn off whatever wrote these "
            "(for maturin, [tool.maturin.sbom] in ovstorage-core/ovstorage-python/pyproject.toml)"
        )


def wheel_sboms(wheel: zipfile.ZipFile) -> list[str]:
    """The members of an open wheel (or any zip) that are SBOMs."""
    found = []
    for info in wheel.infolist():
        if info.is_dir():
            continue
        head = b""
        if is_data_file(info.filename):
            with wheel.open(info) as stream:
                head = stream.read(SNIFF_BYTES)
        if is_sbom(info.filename, head):
            found.append(info.filename)
    return found


def check_wheel(wheel: zipfile.ZipFile, label: str) -> None:
    """Fail when the open wheel carries an SBOM; ``label`` names it in the error."""
    refuse(label, wheel_sboms(wheel))
