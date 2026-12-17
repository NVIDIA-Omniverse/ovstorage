# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The host facts `host_report.py` prints, one `key: value` line each.

Every probe is best-effort: a fact that cannot be read is printed as
`unavailable (<reason>)` and never fails the run, since the report exists to
explain a test result, not to gate one.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
import tempfile
from typing import Callable

# FILE_SUPPORTS_POSIX_UNLINK_RENAME, the volume flag that says
# FileDispositionInfoEx and FileRenameInfoEx with POSIX semantics are
# implemented (winnt.h).
FILE_SUPPORTS_POSIX_UNLINK_RENAME = 0x00000400

# How long the Defender query may take before it is reported unavailable.
DEFENDER_QUERY_TIMEOUT_S = 30


def _best_effort(probe: Callable[[], str]) -> str:
    try:
        return probe()
    except Exception as err:  # noqa: BLE001 - every failure is reported, not raised
        return f"unavailable ({type(err).__name__}: {err})"


def _windows_build() -> str:
    import winreg

    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    ) as key:

        def value(name: str) -> str:
            try:
                return str(winreg.QueryValueEx(key, name)[0])
            except OSError:
                return "?"

        return (
            f"{value('ProductName')} {value('DisplayVersion')} "
            f"build {value('CurrentBuild')}.{value('UBR')}"
        )


def _windows_volume(path: str) -> str:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    root = ctypes.create_unicode_buffer(512)
    if not kernel32.GetVolumePathNameW(path, root, len(root)):
        raise OSError(ctypes.get_last_error(), "GetVolumePathNameW failed")
    file_system = ctypes.create_unicode_buffer(64)
    flags = wintypes.DWORD()
    if not kernel32.GetVolumeInformationW(
        root.value,
        None,
        0,
        None,
        None,
        ctypes.byref(flags),
        file_system,
        len(file_system),
    ):
        raise OSError(ctypes.get_last_error(), "GetVolumeInformationW failed")
    posix = flags.value & FILE_SUPPORTS_POSIX_UNLINK_RENAME != 0
    return (
        f"{root.value} {file_system.value}, flags 0x{flags.value:08x}, "
        f"POSIX unlink/rename {'supported' if posix else 'not supported'}"
    )


def _windows_defender() -> str:
    command = (
        "$s = Get-MpComputerStatus -ErrorAction Stop; "
        "\"real-time protection $($s.RealTimeProtectionEnabled), "
        "on-access $($s.OnAccessProtectionEnabled), "
        "running mode $($s.AMRunningMode), "
        "engine $($s.AMEngineVersion), "
        "signatures $($s.AntivirusSignatureVersion)\""
    )
    completed = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=DEFENDER_QUERY_TIMEOUT_S,
        check=False,
    )
    output = (completed.stdout.strip() or completed.stderr.strip()).splitlines()
    if completed.returncode != 0 or not output:
        raise RuntimeError(output[0] if output else f"exit {completed.returncode}")
    return output[0]


def _posix_volume(path: str) -> str:
    real = os.path.realpath(path)
    best = ("", "?", "?")
    with open("/proc/mounts", encoding="utf-8") as mounts:
        for line in mounts:
            fields = line.split()
            if len(fields) < 3:
                continue
            mount_point = fields[1]
            prefix = mount_point.rstrip("/") + "/"
            if (real == mount_point or real.startswith(prefix)) and len(
                mount_point
            ) >= len(best[0]):
                best = (mount_point, fields[2], fields[0])
    return f"{best[0]} {best[1]} ({best[2]})"


def facts() -> list[tuple[str, str]]:
    """The report's lines, in order."""
    temp = tempfile.gettempdir()
    rows = [
        ("runner", os.environ.get("RUNNER_NAME") or "not a CI runner"),
        ("machine", platform.node() or "?"),
        ("os", _best_effort(_windows_build) if sys.platform == "win32" else platform.platform()),
        ("temp directory", temp),
    ]
    if sys.platform == "win32":
        rows.append(("temp volume", _best_effort(lambda: _windows_volume(temp))))
        rows.append(("defender", _best_effort(_windows_defender)))
    elif sys.platform.startswith("linux"):
        rows.append(("temp volume", _best_effort(lambda: _posix_volume(temp))))
    return rows


def report() -> None:
    for key, value in facts():
        print(f"host report: {key}: {value}", flush=True)
