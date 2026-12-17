# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Resolver builds for the OpenUSD library that ovstage-usd binds.

Import is inert: it loads no native library and imports no other package.
``ovstorage_usd_resolver.initialize(stack)`` finds this module through the
``ovstorage_usd_resolver.flavours`` entry point, asks it for the OpenUSD
library ovstage-usd is bound to, and selects the build under ``builds/``
whose ``build-info.json`` records that library's build identity.
"""
from __future__ import annotations

from importlib import import_module, metadata
from pathlib import Path

__all__ = ["FLAVOUR", "Flavour"]

HOST_DISTRIBUTION = "ovstage-usd"
HOST_MODULE = "ovstage_usd"
BUILDS = Path(__file__).resolve().parent / "builds"


class Flavour:
    """The flavour protocol of ``ovstorage_usd_resolver``, for ovstage-usd hosts."""

    def host_openusd_library(self) -> str | None:
        """The OpenUSD library ovstage-usd is bound to, or None when ovstage-usd is not installed.

        An installed ovstage-usd that fails to import, or that cannot report
        its library, raises: the host is present, so a silent None would
        hide why no build can be selected.
        """
        try:
            host = import_module(HOST_MODULE)
        except ModuleNotFoundError as error:
            if error.name == HOST_MODULE:
                return None
            raise
        query = getattr(host, "openusd_library_path", None)
        if query is None:
            raise RuntimeError(
                f"{self.host_openusd_package() or HOST_DISTRIBUTION} does not report the OpenUSD library it is "
                f"bound to (ovstage_usd.openusd_library_path()); install {HOST_DISTRIBUTION}>=1.0")
        return query()

    def host_openusd_package(self) -> str | None:
        """The installed ovstage-usd distribution and version, for diagnostics."""
        try:
            return f"{HOST_DISTRIBUTION} {metadata.version(HOST_DISTRIBUTION)}"
        except metadata.PackageNotFoundError:
            return None

    def build_directories(self) -> list[Path]:
        """Every installed ``builds/<OpenUSD package version>/`` that holds a build-info.json."""
        if not BUILDS.is_dir():
            return []
        return sorted(build for build in BUILDS.iterdir() if (build / "build-info.json").is_file())


FLAVOUR = Flavour()
