# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Import is inert. Call initialize(stack) before creating the first renderer or stage."""

import atexit
from collections.abc import Iterable
from importlib import metadata
import json
import os
from pathlib import Path
import threading
from typing import Protocol

from . import _core
from ._build_identity import identify as _identify

__all__ = ["FLAVOUR_GROUP", "Flavour", "build_identity", "initialize", "select_build", "shutdown"]

FLAVOUR_GROUP = "ovstorage_usd_resolver.flavours"


class Flavour(Protocol):
    """A native flavour may also supply host_openusd_package() for diagnostics."""

    def host_openusd_library(self) -> str | None:
        """Return the host's bound OpenUSD library path, or None if the host cannot be imported."""
        ...

    def build_directories(self) -> Iterable[str | os.PathLike]:
        """Return the installed resolver build directories in selection order.

        They may lie outside the flavour's own package.
        """
        ...


_lock = threading.Lock()
_stack = None
_active_core: _core.Core | None = None
_shut_down = False


def build_identity(path: str | os.PathLike) -> str:
    """Return the OpenUSD binary identity used in resolver build receipts."""
    return _identify(path).identity


def select_build(
    builds: Iterable[str | os.PathLike],
    openusd_library: str | os.PathLike,
    *,
    package: str | None = None,
    openusd_package: str | None = None,
) -> Path:
    """Return the first installed build matching the loaded OpenUSD library's identity."""
    identity = build_identity(openusd_library)
    installed = []
    for directory in builds:
        build = Path(directory)
        try:
            info = json.loads((build / "build-info.json").read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as error:
            installed.append(f"{build}: cannot read build-info.json ({error})")
            continue

        openusd = info.get("openusd") if isinstance(info, dict) else None
        if not isinstance(openusd, dict):
            installed.append(f"{build}: build-info.json has no openusd object with a build_id")
            continue
        build_id = openusd.get("build_id")
        if build_id == identity:
            return build

        details = [f"{key}={openusd[key]}" for key in ("package", "version") if key in openusd]
        if isinstance(build_id, str):
            details.append(f"build_id={build_id}")
        else:
            details.append("missing or non-string openusd.build_id")
        installed.append(f"{build}: {', '.join(details)}")

    inventory = "\n  ".join(installed) if installed else "none"
    upgrade = package if package is not None else "the flavour package that installed these builds"
    raise RuntimeError(
        f"No resolver build matches the loaded OpenUSD library {openusd_library} ({identity}).\n"
        f"Host OpenUSD package: {openusd_package or 'unknown'}.\n"
        f"Installed builds: {inventory}\nUpgrade {upgrade}."
    )


def _discover_flavour() -> tuple[metadata.EntryPoint, Flavour, str]:
    entries = sorted(metadata.entry_points(group=FLAVOUR_GROUP), key=lambda entry: entry.name)
    matches = []
    for entry in entries:
        flavour = entry.load()
        library = flavour.host_openusd_library()
        if library is not None:
            matches.append((entry, flavour, library))

    if not matches:
        installed = ", ".join(entry.name for entry in entries) or "none"
        raise RuntimeError(
            f"No flavour found a host OpenUSD library. Installed flavours: {installed}. "
            "To install ovstage with its bundled resolver, run pip install ovstage-usd."
        )
    if len(matches) > 1:
        names = ", ".join(entry.name for entry, _, _ in matches)
        raise RuntimeError(f"Multiple flavours found a host OpenUSD library: {names}.")
    return matches[0]


def initialize(stack) -> None:
    """Bind the process resolver to this ovstorage stack before opening a stage."""
    import ovstorage

    global _stack, _active_core
    if not isinstance(stack, ovstorage.LayerBase):
        raise TypeError("stack must be an ovstorage.LayerBase")

    with _lock:
        if _shut_down:
            raise RuntimeError("The resolver has already shut down")
        if _stack is stack:
            return
        if _stack is not None:
            raise RuntimeError("The resolver is already initialized with a different stack")

        entry, flavour, library = _discover_flavour()
        package = getattr(getattr(entry, "dist", None), "name", None)
        host_package = getattr(flavour, "host_openusd_package", None)
        build = select_build(
            flavour.build_directories(), library, package=package,
            openusd_package=host_package() if host_package is not None else None,
        )
        core = _core.Core(build)
        core.initialize(stack, library)
        try:
            atexit.register(shutdown)
        except BaseException:
            core.shutdown()
            raise
        _stack = stack
        _active_core = core


def shutdown() -> int:
    """Shut down the initialized resolver and return its current number of live leases."""
    global _shut_down
    with _lock:
        if _active_core is None:
            return 0
        _shut_down = True
        return _active_core.shutdown()
