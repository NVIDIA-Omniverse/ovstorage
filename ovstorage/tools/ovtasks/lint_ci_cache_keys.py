# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if a CI cargo cache step bypasses `.github/actions/cargo-cache`, names a
build definition no job saves, or runs before `ensure-rustup` has removed the
runner image's own toolchains."""

import _ci_cache_key
from _repo import repo_root, run_task

if __name__ == "__main__":
    run_task(lambda: _ci_cache_key.validate(repo_root()))
