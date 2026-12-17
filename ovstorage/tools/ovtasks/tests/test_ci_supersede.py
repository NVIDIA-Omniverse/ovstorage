# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for superseding a branch's runs of older commits (`_ci_supersede`).

The runs are shaped like PR #1060's two `verify` runs of head 13576c3, which
cancelled each other under a ref-keyed concurrency group, trimmed to the fields the module reads."""

from __future__ import annotations

import pytest

import _ci_supersede as supersede

REPO = "example/ovstorage"
BRANCH = "firm/issue-843"
TIP = "13576c3311dc8522f0b720957af1b3cda0ffad99"
OLDER = "0ld0000000000000000000000000000000000000"


def _run(run_id: int, head: str = TIP, event: str = "pull_request", status: str = "in_progress", branch: str = BRANCH, repo: str = REPO) -> dict:
    return {
        "id": run_id,
        "event": event,
        "status": status,
        "head_sha": head,
        "head_branch": branch,
        "head_repository": {"full_name": repo},
        "workflow_id": 7,
    }


def _api(current: dict, others: list[dict], tip: str = TIP):
    """A fetch over a branch whose tip is `tip` and whose workflow lists
    `others` (each under its own status), and a cancel that records."""
    cancelled: list[int] = []
    runs = [current, *others]

    def fetch(path: str) -> dict:
        if path == f"repos/{REPO}/actions/runs/{current['id']}":
            return current
        if path == f"repos/{REPO}/branches/{BRANCH.replace('/', '%2F')}":
            return {"commit": {"sha": tip}}
        prefix = f"repos/{REPO}/actions/workflows/7/runs?branch={BRANCH.replace('/', '%2F')}&status="
        if path.startswith(prefix):
            status = path[len(prefix) :].split("&")[0]
            listed = [r for r in runs if r["status"] == status]
            return {"total_count": len(listed), "workflow_runs": listed if path.endswith("page=1") else []}
        raise AssertionError(f"unexpected request {path}")

    return fetch, cancelled.append, cancelled


def test_two_runs_of_one_head_never_cancel_each_other() -> None:
    # Run 42422001972 started 2 s after 42422000291 for the same head; under
    # a ref-keyed group, a re-run of either cancelled the other.
    first, second = _run(42422000291), _run(42422001972)
    for current, other in ((second, first), (first, second)):
        fetch, cancel, cancelled = _api(current, [other])
        outcome = supersede.supersede(fetch, cancel, REPO, current["id"])
        assert cancelled == [] and outcome.cancelled == ()


def test_a_run_of_the_tip_cancels_runs_of_older_commits() -> None:
    current = _run(3)
    others = [_run(1, OLDER), _run(2, OLDER, event="workflow_dispatch", status="queued")]
    fetch, cancel, cancelled = _api(current, others)
    assert supersede.supersede(fetch, cancel, REPO, 3).cancelled == (1, 2)
    assert cancelled == [1, 2]


def test_a_rerun_of_an_older_commit_cancels_nothing() -> None:
    # The run tests OLDER while the branch has moved on to TIP: a deliberate
    # re-run of an older commit, which must not cancel the tip's run.
    current = _run(1, OLDER)
    fetch, cancel, cancelled = _api(current, [_run(2)])
    outcome = supersede.supersede(fetch, cancel, REPO, 1)
    assert cancelled == [] and "supersedes nothing" in outcome.note


def test_push_runs_are_never_cancelled_and_never_cancel() -> None:
    current = _run(3)
    fetch, cancel, cancelled = _api(current, [_run(1, OLDER, event="push")])
    supersede.supersede(fetch, cancel, REPO, 3)
    assert cancelled == []
    pushed = _run(4, event="push")
    fetch, cancel, cancelled = _api(pushed, [_run(1, OLDER)])
    assert supersede.supersede(fetch, cancel, REPO, 4).note == "a `push` run supersedes nothing"
    assert cancelled == []


@pytest.mark.parametrize("other", [_run(1, OLDER, branch="someone/else"), _run(1, OLDER, repo="fork/ovstorage"), _run(1, OLDER, status="completed")])
def test_only_unfinished_runs_of_the_same_branch_and_repository_are_superseded(other: dict) -> None:
    assert supersede.superseded(_run(3), TIP, [other]) == []


def test_a_push_between_the_listing_and_the_tip_read_cancels_nothing() -> None:
    # Run 2 tests TIP. While it lists runs, NEWER is pushed and its run 3
    # appears in the listing; the tip it reads afterwards is NEWER, so run 2
    # is no longer the tip's run and must not cancel run 3.
    newer = "4e40000000000000000000000000000000000000"
    current = _run(2)
    fetch, cancel, cancelled = _api(current, [_run(3, newer, status="queued")], tip=newer)
    outcome = supersede.supersede(fetch, cancel, REPO, 2)
    assert cancelled == [] and "supersedes nothing" in outcome.note


def test_the_tip_is_read_after_the_listings() -> None:
    current = _run(2)
    fetch, cancel, _ = _api(current, [])
    order: list[str] = []

    def recording(path: str) -> dict:
        order.append("tip" if "/branches/" in path else "list" if "/runs?" in path else "run")
        return fetch(path)

    supersede.supersede(recording, cancel, REPO, 2)
    assert order[-1] == "tip" and "list" in order


def test_a_run_without_a_head_repository_supersedes_nothing() -> None:
    current = {**_run(2), "head_repository": None}
    fetch, cancel, cancelled = _api(current, [_run(1, OLDER)])
    outcome = supersede.supersede(fetch, cancel, REPO, 2)
    assert cancelled == [] and outcome.note == "this run has no head repository; it supersedes nothing"
