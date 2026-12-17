# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if a workflow with a job that runs cargo does not set cargo's network
policy (retries, HTTP/1.1) in its top-level `env:`, or if a workflow job, step
or local action sets it anywhere else."""

import _ci_cargo_network
from _repo import repo_root, run_task

if __name__ == "__main__":
    run_task(lambda: _ci_cargo_network.validate(repo_root()))
