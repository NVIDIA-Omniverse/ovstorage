# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the vendored Storage Service contract mode of the source-header gate."""

from pathlib import Path

import pytest

import _source_headers as sh
from _repo import TaskError

VENDORED_DIR = "ovstorage-services-client/ovstorage-services-protos/proto/"
VENDORED_PROTO = VENDORED_DIR + "storage-api/nvidia/omniverse/storage/x/v1alpha/x.proto"
REAL_PROTO = (
    Path(__file__).parents[3]
    / VENDORED_DIR
    / "storage-api/nvidia/omniverse/storage/fileobject/v1alpha/fileobject.proto"
)
APACHE_HEADER = f"// {sh.NVIDIA_COPYRIGHT}\n// {sh.APACHE_LICENSE}\n\nsyntax = \"proto3\";\n"


@pytest.mark.parametrize("spacing", ["// ", "//"])
def test_vendored_contract_keeps_its_proprietary_notice(spacing: str) -> None:
    text = (
        f"{spacing}SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. "
        "All rights reserved.\n"
        f"{spacing}SPDX-License-Identifier: LicenseRef-NvidiaProprietary\n"
    )
    assert sh._validate_file(VENDORED_PROTO, text) is None


def test_real_vendored_contract_passes() -> None:
    assert sh._validate_file(VENDORED_PROTO, REAL_PROTO.read_text(encoding="utf-8")) is None


def test_real_vendored_contract_without_its_copyright_line_fails() -> None:
    lines = REAL_PROTO.read_text(encoding="utf-8").splitlines(keepends=True)
    assert lines[0].startswith("// SPDX-FileCopyrightText:")
    error = sh._validate_file(VENDORED_PROTO, "".join(lines[1:]))
    assert error is not None and "SPDX-FileCopyrightText" in error


def test_suffixed_proprietary_license_id_fails() -> None:
    text = REAL_PROTO.read_text(encoding="utf-8").replace(
        "LicenseRef-NvidiaProprietary", "LicenseRef-NvidiaProprietary-Modified", 1
    )
    error = sh._validate_file(VENDORED_PROTO, text)
    assert error is not None and "LicenseRef-NvidiaProprietary" in error


def test_vendored_contract_relicensed_as_apache_fails() -> None:
    error = sh._validate_file(VENDORED_PROTO, APACHE_HEADER)
    assert error is not None and "LicenseRef-NvidiaProprietary" in error


def test_proprietary_notice_outside_the_vendored_directory_fails() -> None:
    header = f"// {sh.NVIDIA_COPYRIGHT}\n// SPDX-License-Identifier: LicenseRef-NvidiaProprietary\n"
    error = sh._validate_file("ovstorage-remote/proto/x.proto", header)
    assert error is not None and sh.APACHE_LICENSE in error


def test_validate_scans_the_vendored_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proto = tmp_path / VENDORED_PROTO
    proto.parent.mkdir(parents=True)
    proto.write_text(APACHE_HEADER, encoding="utf-8")
    monkeypatch.setattr(sh, "repo_root", lambda: tmp_path)
    monkeypatch.setattr(sh, "git_tracked_files", lambda root: [VENDORED_PROTO])

    with pytest.raises(TaskError, match=rf"{VENDORED_PROTO}: missing a `SPDX-License-Identifier"):
        sh.validate()

    proto.write_text(REAL_PROTO.read_text(encoding="utf-8"), encoding="utf-8")
    sh.validate()
