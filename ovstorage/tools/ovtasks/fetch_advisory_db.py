# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fetch the RustSec advisory database and the locked crates for `cargo deny`, retrying."""

import _advisory_db
from _repo import run_task

if __name__ == "__main__":
    run_task(_advisory_db.fetch)
