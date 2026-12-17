# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Print the digest of one CI job's build definition (`verify.yml#integration`).

`.github/actions/cargo-cache` runs this and puts the digest in the cargo cache
key, so a change to what the job builds is a new key. Under GitHub Actions it
also writes `digest=<hex>` to `$GITHUB_OUTPUT`. See `_ci_cache_key`.
"""

import os
import sys

import _ci_cache_key
from _repo import TaskError, repo_root, run_task


def main() -> None:
    if len(sys.argv) != 2:
        raise TaskError("usage: ci_cache_key.py <workflow file>#<job id>")
    definition = _ci_cache_key.build_definition(repo_root(), sys.argv[1])
    digest = definition.digest()
    print(definition.describe())
    print(f"digest: {digest}")
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as f:
            f.write(f"digest={digest}\n")


if __name__ == "__main__":
    run_task(main)
