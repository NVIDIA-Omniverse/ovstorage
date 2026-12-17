# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if a workflow job sets no `timeout-minutes`, if verify.yml has no
`ci-budget` job, if a workflow's `ci-budget` job does not wait for every
other job, or if a workflow sets `cancel-in-progress` to anything but
`false`."""

import _ci_budget
from _repo import repo_root, run_task

if __name__ == "__main__":
    run_task(lambda: _ci_budget.validate(repo_root()))
