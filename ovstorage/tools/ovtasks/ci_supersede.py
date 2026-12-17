# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Cancel this branch's unfinished runs of this workflow that test an older
commit than the branch tip (see `_ci_supersede`).

Reads GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_API_URL and GITHUB_TOKEN (or
GH_TOKEN); the token needs `actions: write`. Always exits 0 once it has a
token: an API failure is a warning annotation, because a run that cannot
cancel an older one has still tested its own commit.
"""

import os
import urllib.error

import _ci_budget
import _ci_supersede
from _repo import TaskError, run_task


def main() -> None:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    if not token or not repo:
        raise TaskError("GITHUB_TOKEN (or GH_TOKEN) and GITHUB_REPOSITORY must be set")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    try:
        outcome = _ci_supersede.supersede(
            _ci_budget.github_fetch(api, token), _ci_supersede.github_cancel(api, token, repo), repo, int(os.environ["GITHUB_RUN_ID"])
        )
    except (urllib.error.URLError, OSError, KeyError, TypeError, ValueError) as error:
        print(f"::warning title=Supersede older runs::could not cancel this branch's superseded runs: {error!r}")
        return
    print(outcome.note)


if __name__ == "__main__":
    run_task(main)
