#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Install the pinned nightly, build, or test the ThreadSanitizer plugins."""

from __future__ import annotations

import argparse

import _tsan_plugins
from _repo import run_task

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("toolchain", "build", "test"))
    args = parser.parse_args()
    run_task(
        {
            "toolchain": _tsan_plugins.install_toolchain,
            "build": _tsan_plugins.build,
            "test": _tsan_plugins.test,
        }[args.command]
    )
