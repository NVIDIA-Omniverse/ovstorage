# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Source-file notice gate for files that can carry comments. The approval
board requires NVIDIA-authored source files to carry a copyright notice and
SPDX short-form license identifier before distribution.

Validation modes:

- **NVIDIA-authored (default).** The SPDX two-line header
  (``SPDX-FileCopyrightText`` + ``SPDX-License-Identifier: Apache-2.0``) must
  appear within the first ``NVIDIA_HEADER_WINDOW_LINES`` lines. The window is
  intentionally small: the header must sit at the top of the file.
- **Vendored Apache third-party** (the gRPC ``health.proto``). OSRB does not allow
  the SPDX shortcut for non-NVIDIA-authored code -- the full upstream Apache
  2.0 boilerplate must be preserved verbatim within the first
  ``VENDORED_HEADER_WINDOW_LINES`` lines.
- **Vendored MIT third-party** (tomlc17). Its upstream copyright and license
  pointer must remain in each source header; the complete MIT text is preserved
  in the adjacent ``LICENSE`` file and the component is recorded in
  ``THIRD_PARTY_NOTICES.md``.
- **Vendored NVIDIA code carrying the full-form notice** (the packman
  bootstrap under ``.github/packman/``). NVIDIA-authored, so the SPDX shortcut
  would be permitted, but the files are copied verbatim from their upstream
  repository and keep its full Apache 2.0 boilerplate instead; the gate
  requires that notice, with its NVIDIA copyright line, within the vendored
  window.
- **Vendored NVIDIA code carrying the SPDX MIT notice** (the ``repoman`` bootstrap
  under ``.github/repo-conan/tools/repoman/``, copied from kit-app-template). It
  keeps its upstream NVIDIA copyright line and ``SPDX-License-Identifier: MIT``.
- **Vendored NVIDIA proprietary contracts** (the Storage Service ``.proto``
  files the services-client protos crate compiles). They are copied unmodified
  from their upstream API release bundles, so each keeps its NVIDIA copyright
  line and ``SPDX-License-Identifier: LicenseRef-NvidiaProprietary``; the
  README beside them names the upstream and version."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from _repo import TaskError, git_tracked_files, repo_root

NVIDIA_COPYRIGHT = (
    "SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. "
    "All rights reserved."
)
APACHE_LICENSE = "SPDX-License-Identifier: Apache-2.0"

# Five lines is tight enough that the header must sit at the very top but
# loose enough to permit a block-comment opener plus a blank separator.
NVIDIA_HEADER_WINDOW_LINES = 5
# The canonical upstream Apache 2.0 boilerplate is ~13 lines; 20 leaves room
# for a brief vendoring annotation below the original notice.
VENDORED_HEADER_WINDOW_LINES = 20

GRPC_HEALTH_PROTO = (
    "ovstorage-remote/ovstorage-broker-protocol/proto/grpc/health/v1/health.proto"
)
GRPC_HEALTH_COPYRIGHT = "Copyright 2015 The gRPC Authors"
APACHE_LICENSE_FULL_PHRASE = "Licensed under the Apache License, Version 2.0"
TOMLC17_SOURCES = {
    "ovstorage-c-source/src/vendor/tomlc17/tomlc17.c",
    "ovstorage-c-source/src/vendor/tomlc17/tomlc17.h",
}
TOMLC17_COPYRIGHT = "Copyright (c) 2024-2026, CK Tan"
TOMLC17_LICENSE_POINTER = "github.com/cktan/tomlc17/blob/main/LICENSE"
# The vendored packman bootstrap; see .github/packman/README.md for its origin.
PACKMAN_PREFIX = ".github/packman/"
PACKMAN_COPYRIGHT = "NVIDIA CORPORATION"
# The vendored repoman bootstrap; see .github/repo-conan/README.md for its origin.
REPOMAN_PREFIX = ".github/repo-conan/tools/repoman/"
REPOMAN_LICENSE = "SPDX-License-Identifier: MIT"
# The vendored Storage Service contracts; see that directory's README.md.
SERVICE_PROTOS_PREFIX = "ovstorage-services-client/ovstorage-services-protos/proto/"
NVIDIA_PROPRIETARY_LICENSE = "SPDX-License-Identifier: LicenseRef-NvidiaProprietary"
# Whole lines, so neither the NVIDIA name in the notice text below them nor a
# suffixed identifier such as `LicenseRef-NvidiaProprietary-X` stands in.
_PROPRIETARY_COPYRIGHT_LINE = re.compile(
    r"//\s?SPDX-FileCopyrightText: Copyright \(c\) \d{4} "
    r"NVIDIA CORPORATION & AFFILIATES\. All rights reserved\."
)
_PROPRIETARY_LICENSE_LINE = re.compile(r"//\s?" + re.escape(NVIDIA_PROPRIETARY_LICENSE))

GENERATED_WITH_EXTERNAL_DRIFT_CHECKS = (
    "ovstorage-remote/ovstorage-rest/spec/openapi.yaml",
)

_LINTED_EXTENSIONS = {
    "c",
    "cpp",
    "h",
    "hpp",
    "html",
    "ini",
    "proto",
    "py",
    "pyi",
    "rs",
    "toml",
    "ts",
    "yaml",
    "yml",
}
_LINTED_FILENAMES = {"Makefile", "CMakeLists.txt"}
_EXCLUDED_COMPONENTS = {".git", "dist", "target", "_archive"}


def validate() -> None:
    root = repo_root()
    checked = 0
    errors: list[str] = []
    for rel in git_tracked_files(root):
        if not _is_linted_source(rel):
            continue
        if not (root / rel).exists():
            continue
        checked += 1
        err = _validate_file(rel, (root / rel).read_text(encoding="utf-8"))
        if err is not None:
            errors.append(f"{rel}: {err}")

    if errors:
        raise TaskError("source-header validation failed:\n" + "\n".join(errors))
    print(f"validated {checked} source header(s)")


def _validate_file(rel: str, text: str) -> str | None:
    if rel == GRPC_HEALTH_PROTO:
        head = _leading_lines(text, VENDORED_HEADER_WINDOW_LINES)
        return _require(head, GRPC_HEALTH_COPYRIGHT, VENDORED_HEADER_WINDOW_LINES) or _require(
            head, APACHE_LICENSE_FULL_PHRASE, VENDORED_HEADER_WINDOW_LINES
        )
    if rel in TOMLC17_SOURCES:
        head = _leading_lines(text, VENDORED_HEADER_WINDOW_LINES)
        return _require(head, TOMLC17_COPYRIGHT, VENDORED_HEADER_WINDOW_LINES) or _require(
            head, TOMLC17_LICENSE_POINTER, VENDORED_HEADER_WINDOW_LINES
        )
    if rel.startswith(PACKMAN_PREFIX):
        head = _leading_lines(text, VENDORED_HEADER_WINDOW_LINES)
        return _require(head, PACKMAN_COPYRIGHT, VENDORED_HEADER_WINDOW_LINES) or _require(
            head, APACHE_LICENSE_FULL_PHRASE, VENDORED_HEADER_WINDOW_LINES
        )
    if rel.startswith(REPOMAN_PREFIX):
        head = _leading_lines(text, NVIDIA_HEADER_WINDOW_LINES)
        return _require(head, PACKMAN_COPYRIGHT, NVIDIA_HEADER_WINDOW_LINES) or _require(
            head, REPOMAN_LICENSE, NVIDIA_HEADER_WINDOW_LINES
        )
    if rel.startswith(SERVICE_PROTOS_PREFIX):
        head = text.splitlines()[:NVIDIA_HEADER_WINDOW_LINES]
        for pattern, what in (
            (_PROPRIETARY_COPYRIGHT_LINE, "an NVIDIA SPDX-FileCopyrightText line"),
            (_PROPRIETARY_LICENSE_LINE, f"a `{NVIDIA_PROPRIETARY_LICENSE}` line"),
        ):
            if not any(pattern.fullmatch(line.rstrip()) for line in head):
                return f"missing {what} in the first {NVIDIA_HEADER_WINDOW_LINES} lines"
        return None
    head = _leading_lines(text, NVIDIA_HEADER_WINDOW_LINES)
    return _require(head, NVIDIA_COPYRIGHT, NVIDIA_HEADER_WINDOW_LINES) or _require(
        head, APACHE_LICENSE, NVIDIA_HEADER_WINDOW_LINES
    )


def _leading_lines(text: str, n: int) -> str:
    return "\n".join(text.splitlines()[:n])


def _require(head: str, needle: str, window: int) -> str | None:
    if needle in head:
        return None
    return f"missing `{needle}` in the first {window} lines"


def _is_linted_source(rel: str) -> bool:
    path = PurePosixPath(rel)
    if any(part in _EXCLUDED_COMPONENTS for part in path.parts):
        return False
    if rel in GENERATED_WITH_EXTERNAL_DRIFT_CHECKS:
        return False
    ext = path.suffix[1:] if path.suffix else ""
    return ext in _LINTED_EXTENSIONS or path.name in _LINTED_FILENAMES
