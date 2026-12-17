#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Print or rebuild, offline, the content of the public Hugging Face read fixtures."""

from __future__ import annotations

import argparse

from _huggingface_public_fixture_content import table_command, write_command
from _repo import run_task

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "table",
        help="print the resource, size, SHA-256 and key of every file of both fixtures",
    )
    write = commands.add_parser(
        "write",
        help="write every file as <directory>/dataset/<key> and <directory>/bucket/<key>, "
        "then print the table; nothing is sent anywhere",
    )
    write.add_argument("directory", help="an empty or absent directory")
    args = parser.parse_args()
    if args.command == "table":
        run_task(table_command)
    else:
        run_task(lambda: write_command(args.directory))
