# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Test stand-in for ovstage-usd 1.0's ``openusd_library_path()``; never published.

ovstage wheels built before the ovstage-usd split ship the OpenUSD library
and serve population themselves, and have no query for the library. This
module answers it the way ovstage-usd 1.0 does: it returns the path of the
OpenUSD library ovstage loads, after loading it, so the resolver's core
finds that library in the process. It provides nothing else; population
comes from ``ovstage.population``.
"""
import ctypes
import os
from pathlib import Path
import sys

_LIBRARY = "ov_25.11usd_ms.dll" if sys.platform == "win32" else "libov_25.11usd_ms.so"
_loaded = []


def openusd_library_path() -> str:
    import ovstage

    directory = Path(ovstage.__file__).resolve().parent / "bin" / "plugins"
    path = directory / _LIBRARY
    if not _loaded:
        if sys.platform == "win32":
            _loaded.append(os.add_dll_directory(str(directory)))
        _loaded.append(ctypes.CDLL(str(path), mode=getattr(ctypes, "RTLD_GLOBAL", 0)))
    return str(path)
