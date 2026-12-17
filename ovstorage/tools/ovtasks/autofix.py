# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Apply the mechanical fixes for `make verify` in place and report what is left."""

from __future__ import annotations

import argparse
from pathlib import Path

import _autofix
from _repo import run_task

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report", type=Path, help="also write the Markdown report to this file"
    )
    parser.add_argument(
        "--title", type=Path, help="write a one-line commit and PR title to this file"
    )
    parser.add_argument(
        "--mechanical-targets",
        action="store_true",
        help="print the verify make targets this task can repair, one per line, and exit",
    )
    args = parser.parse_args()
    if args.mechanical_targets:
        print("\n".join(_autofix.MECHANICAL_TARGETS))
    else:
        run_task(lambda: _autofix.run(args.report, args.title))
