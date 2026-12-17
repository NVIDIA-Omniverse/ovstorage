#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Mint, delete or sweep the run prefixes of the live Hugging Face bucket target."""

from __future__ import annotations

import argparse

from _huggingface_live_bucket import (
    RECORD_VAR,
    RUN_NAMESPACE,
    delete_command,
    delete_recorded_command,
    new_command,
    sweep_command,
)
from _repo import run_task

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "new",
        help="print a new run prefix; nothing is created in the bucket, stale prefixes "
        "are swept on the way, and a host clock more than five minutes from the Hub's is "
        "refused",
    )
    delete = commands.add_parser(
        "delete",
        help="delete every object under one run prefix; an empty prefix is a success",
    )
    delete.add_argument(
        "--suite-status",
        type=int,
        default=None,
        help="the exit status of the suite that ran under the prefix; with 0, objects "
        "found under it are reported as a warning, since a passing suite deletes what "
        "it wrote",
    )
    delete.add_argument("prefix", help=f"{RUN_NAMESPACE}<run name>/")
    commands.add_parser(
        "delete-recorded",
        help=f"delete what is under every run prefix named in the file {RECORD_VAR} points "
        "at; new appends to that file when the variable is set",
    )
    sweep = commands.add_parser(
        "sweep",
        help="delete what is under the run prefixes the filters select; with both filters, "
        "a prefix must match both",
    )
    sweep.add_argument("--label", default=None, help="only prefixes minted under this label")
    sweep.add_argument(
        "--older-than",
        default=None,
        help="only prefixes minted longer ago than this (6h, 45m); "
        "at least 45m unless --label is given, and without --label "
        "a prefix whose label starts with keep. is left alone",
    )
    args = parser.parse_args()
    if args.command == "new":
        run_task(new_command)
    elif args.command == "delete":
        run_task(lambda: delete_command(args.prefix, args.suite_status))
    elif args.command == "delete-recorded":
        run_task(delete_recorded_command)
    else:
        run_task(lambda: sweep_command(args.label, args.older_than))
