# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Report CI job durations against the time budget (see `_ci_budget`).

    ci_budget.py run                          this run vs its workflow's main medians
    ci_budget.py report --days 7 <wf.yml>...  each workflow's jobs over the period

Reads GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_API_URL and GITHUB_TOKEN (or
GH_TOKEN). Always exits 0 once it has a token: an API failure is a warning
annotation, because the report must never fail the workflow it reports on.
"""

import argparse
import os
import urllib.error

import _ci_budget
from _repo import TaskError, run_task


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("run")
    period = sub.add_parser("report")
    period.add_argument("--days", type=int, default=7)
    period.add_argument("workflows", nargs="+")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    if not token or not repo:
        raise TaskError("GITHUB_TOKEN (or GH_TOKEN) and GITHUB_REPOSITORY must be set")
    fetch = _ci_budget.github_fetch(os.environ.get("GITHUB_API_URL", "https://api.github.com"), token)
    try:
        if args.mode == "run":
            report = _ci_budget.run_report(fetch, repo, int(os.environ["GITHUB_RUN_ID"]))
        else:
            report = _ci_budget.period_report(fetch, repo, args.workflows, args.days)
    except (urllib.error.URLError, OSError, KeyError, ValueError) as error:
        print(f"::warning title=CI time budget::could not read job durations from the Actions API: {error!r}")
        return
    _ci_budget.emit(report)


if __name__ == "__main__":
    run_task(main)
