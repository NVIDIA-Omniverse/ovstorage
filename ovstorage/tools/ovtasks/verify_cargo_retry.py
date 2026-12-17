# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if the pinned cargo does not retry a failed registry request, which
would leave CI's CARGO_NET_RETRY without effect."""

import _ci_cargo_network
from _repo import repo_root, run_task


def main() -> None:
    version = _ci_cargo_network.probe(repo_root())
    print(f"{version} retries a refused registry connection")


if __name__ == "__main__":
    run_task(main)
