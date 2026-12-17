#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Build, run, probe, or audit the local usd-content-cache stand-in, or lint its wiring."""

from __future__ import annotations

import argparse
import os

from _content_cache_proxy import (
    HEADER_AUTHORIZED_BACKENDS_VAR,
    REQUIRE_LIVE_BACKENDS_VAR,
    UNCACHED_PAYLOAD_BACKENDS_VAR,
    check_container_logs,
    probe_command,
    start,
    stop,
    verify_repository,
)
from _repo import run_task

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("start", "stop", "probe", "check-logs", "verify"))
    parser.add_argument(
        "--url",
        default=None,
        help="proxy endpoint for `probe` (default: the TLS listener)",
    )
    parser.add_argument(
        "--require",
        default=None,
        help=f"live backend selectors for `check-logs` (default: ${REQUIRE_LIVE_BACKENDS_VAR})",
    )
    parser.add_argument(
        "--header-authorized",
        default=None,
        help=(
            "backends whose payload reads are header-authorized and go direct, so no "
            "payload GET of theirs may reach the proxy "
            f"in `check-logs` (default: ${HEADER_AUTHORIZED_BACKENDS_VAR})"
        ),
    )
    parser.add_argument(
        "--uncached-payload",
        default=None,
        help=(
            "backends whose payload reads carry no If-Match even when pinned, so every "
            "payload GET of theirs must BYPASS the cache in `check-logs` "
            f"(default: ${UNCACHED_PAYLOAD_BACKENDS_VAR})"
        ),
    )
    args = parser.parse_args()
    if args.command == "start":
        action = start
    elif args.command == "stop":
        action = stop
    elif args.command == "probe":
        action = lambda: probe_command(args.url)  # noqa: E731
    elif args.command == "check-logs":
        selectors = (
            args.require if args.require is not None else os.environ.get(REQUIRE_LIVE_BACKENDS_VAR)
        )
        header_authorized = (
            args.header_authorized
            if args.header_authorized is not None
            else os.environ.get(HEADER_AUTHORIZED_BACKENDS_VAR)
        )
        uncached_payload = (
            args.uncached_payload
            if args.uncached_payload is not None
            else os.environ.get(UNCACHED_PAYLOAD_BACKENDS_VAR)
        )
        action = lambda: check_container_logs(  # noqa: E731
            selectors, header_authorized, uncached_payload
        )
    else:
        action = verify_repository
    run_task(action)
