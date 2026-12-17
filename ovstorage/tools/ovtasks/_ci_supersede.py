# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Cancel a branch's workflow runs that a newer commit has superseded.

One head of one branch is the unit a pull-request run proves. When a newer
commit lands on the branch, an unfinished run of an older commit proves
nothing anyone is waiting for, so the run for the new head cancels it. A
second run of the same head (a second trigger, a re-run of failed jobs, a
dispatched run next to the `pull_request` one) is never cancelled: it may be
the only run that finishes.

GitHub's `concurrency` cannot express that rule. `cancel-in-progress` cancels
every other run in the group, and a group is one string: keyed by ref, a
re-run of a head cancels the other run of that same head; keyed
by head commit, a newer commit lands in a different group and cancels nothing.
So no workflow sets `cancel-in-progress` (`make lint-ci-budget` fails on one),
and a workflow that wants superseding runs `ci_supersede.py`, which reads the
state from the Actions API:

- the run's own event, branch, head repository and head commit (the API's
  `head_sha` is the pull request's head commit for a `pull_request` run, not
  the merge commit `github.sha` names, and the branch tip for a `push` or
  `workflow_dispatch` run);
- the branch's current tip. A run whose head is no longer the tip supersedes
  nothing, so a deliberate re-run of an older commit cancels nothing;
- the workflow's unfinished runs on that branch and head repository. Every one
  of them from a `pull_request` or `workflow_dispatch` event whose head is not
  the tip is cancelled. A `push` run is never cancelled, so every `main`
  commit keeps its own run.
"""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable

from _ci_budget import Fetch, _paged

# The events whose runs prove a branch head and may be superseded by a newer
# one. A `push` run proves a commit of a long-lived branch and is never
# cancelled.
SUPERSEDABLE_EVENTS = frozenset({"pull_request", "workflow_dispatch"})

# Every status the Actions API gives a run that has not finished.
UNFINISHED_STATUSES = ("requested", "queued", "pending", "waiting", "in_progress")

# `cancel(run_id)` asks the Actions API to cancel that run.
Cancel = Callable[[int], None]


def github_cancel(api_url: str, token: str, repo: str) -> Cancel:
    def cancel(run_id: int) -> None:
        request = urllib.request.Request(
            f"{api_url.rstrip('/')}/repos/{repo}/actions/runs/{run_id}/cancel",
            method="POST",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=60):
                pass
        except urllib.error.HTTPError as error:
            # 409: the run finished between the listing and the cancel.
            if error.code != 409:
                raise

    return cancel


@dataclass(frozen=True)
class Outcome:
    tip: str | None  # the branch's current head commit, None when not read
    cancelled: tuple[int, ...]
    note: str


def superseded(run: dict, tip: str, unfinished: list[dict]) -> list[dict]:
    """The runs among `unfinished` that `run`, a run of the branch tip `tip`,
    supersedes: the same branch and head repository, a supersedable event, and
    a head other than `tip`. Empty when `run` itself is not at `tip` or is not
    from a supersedable event."""
    if run.get("event") not in SUPERSEDABLE_EVENTS or run.get("head_sha") != tip:
        return []
    repository = (run.get("head_repository") or {}).get("full_name")
    return [
        other
        for other in unfinished
        if other["id"] != run["id"]
        and other.get("status") != "completed"
        and other.get("event") in SUPERSEDABLE_EVENTS
        and other.get("head_branch") == run.get("head_branch")
        and (other.get("head_repository") or {}).get("full_name") == repository
        and other.get("head_sha") != tip
    ]


def supersede(fetch: Fetch, cancel: Cancel, repo: str, run_id: int) -> Outcome:
    """Cancel the unfinished runs of `run_id`'s workflow and branch that test a
    commit other than the branch tip, when `run_id` tests the tip.

    The tip is read after the run listings. A run in the listings was created
    by a push that precedes the tip read, so a commit newer than this run's
    head is either the tip, and this run supersedes nothing, or absent from the
    listings; this run never cancels a run of a newer commit."""
    run = fetch(f"repos/{repo}/actions/runs/{run_id}")
    if run.get("event") not in SUPERSEDABLE_EVENTS:
        return Outcome(None, (), f"a `{run.get('event')}` run supersedes nothing")
    branch = run["head_branch"]
    # The API gives a run whose head repository is gone (a deleted fork) a
    # null `head_repository`; there is no branch tip to compare with.
    head_repo = (run.get("head_repository") or {}).get("full_name")
    if not head_repo:
        return Outcome(None, (), "this run has no head repository; it supersedes nothing")
    query = urllib.parse.quote(branch, safe="")
    unfinished: dict[int, dict] = {}
    for status in UNFINISHED_STATUSES:
        for other in _paged(fetch, f"repos/{repo}/actions/workflows/{run['workflow_id']}/runs?branch={query}&status={status}", "workflow_runs"):
            unfinished[other["id"]] = other
    tip = fetch(f"repos/{head_repo}/branches/{query}")["commit"]["sha"]
    if run["head_sha"] != tip:
        return Outcome(tip, (), f"this run tests {run['head_sha'][:12]}, not the tip {tip[:12]} of {branch}; it supersedes nothing")
    targets = superseded(run, tip, sorted(unfinished.values(), key=lambda r: r["id"]))
    for other in targets:
        cancel(other["id"])
    note = ", ".join(f"{o['id']} ({o['event']}, {o['head_sha'][:12]})" for o in targets) or "none"
    return Outcome(tip, tuple(o["id"] for o in targets), f"tip of {branch} is {tip[:12]}; cancelled superseded runs: {note}")
