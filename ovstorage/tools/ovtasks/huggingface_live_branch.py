#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Create, delete or sweep the run branches of the live Hugging Face write target."""

from __future__ import annotations

import argparse

from _huggingface_live_branch import (
    BRANCH_PREFIX,
    RECORD_VAR,
    create_command,
    delete_command,
    delete_recorded_command,
    sweep_command,
)
from _repo import run_task

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "create",
        help="create a branch from main and print its name; stale branches are swept first",
    )
    delete = commands.add_parser(
        "delete",
        help="delete one branch; a missing branch of a repository the token can see is a success",
    )
    delete.add_argument("name", help=f"a branch under {BRANCH_PREFIX}")
    commands.add_parser(
        "delete-recorded",
        help=f"delete every branch named in the file {RECORD_VAR} points at; "
        "create appends to that file when the variable is set",
    )
    sweep = commands.add_parser(
        "sweep",
        help="delete the branches the filters select; with both filters, a branch must match both",
    )
    sweep.add_argument("--label", default=None, help="only branches created under this label")
    sweep.add_argument(
        "--older-than",
        default=None,
        help="only branches created longer ago than this (6h, 45m); "
        "at least 45m unless --label is given, and without --label "
        "a branch whose label starts with keep. is left alone",
    )
    args = parser.parse_args()
    if args.command == "create":
        run_task(create_command)
    elif args.command == "delete":
        run_task(lambda: delete_command(args.name))
    elif args.command == "delete-recorded":
        run_task(delete_recorded_command)
    else:
        run_task(lambda: sweep_command(args.label, args.older_than))
