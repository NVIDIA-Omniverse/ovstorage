# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The CI time budget: every job finishes in BUDGET_MINUTES, and a slowdown is seen
in the run that introduces it.

Two reports read job durations from the Actions API (`completed_at -
started_at`, so queueing does not count):

- `run_report`, the `ci-budget` job at the end of `verify.yml` and of
  `perf.yml`, compares each job of the current run attempt with that job's
  median over the last BASELINE_RUNS completed `main` push runs of the same
  workflow, and warns for any job over the budget or more than
  REGRESSION_RATIO times its median.
- `period_report`, the weekly `ci-budget-weekly.yml`, summarises the jobs of
  workflows that do not run on every pull request (`cloud-live`, `perf`, the
  release candidates) over the last few days, and warns for any job whose
  slowest run was over the budget or whose latest run was more than
  REGRESSION_RATIO times its median.

Both write a Markdown table to the step summary and `::warning` annotations,
and neither fails: the budget is reported while the jobs still finish, so their
results are not lost. `timeout-minutes` is the separate backstop for a hang;
`validate` (`make lint-ci-budget`) requires it on every job, requires
`verify.yml` to have a `ci-budget` job, requires every `ci-budget` job to
wait for every other job of its workflow, and rejects `cancel-in-progress`
anywhere but `false`, which cancels runs of the same head commit and loses
their results (`cancel_in_progress_problems`).

The job list comes from the API, never from a list kept here.
"""

from __future__ import annotations

import base64
import json
import os
import re
import statistics
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterable

from _ci_cache_key import job_bodies
from _repo import TaskError, repo_root
from _windows_test_selection import _keys, _unquoted, _without_comment

BUDGET_MINUTES = 30.0
REGRESSION_RATIO = 1.25
BASELINE_RUNS = 10
# A median of fewer runs than this is too noisy to call a job slower.
MIN_BASELINE_SAMPLES = 3

BUDGET_JOB = "ci-budget"
BUDGET_WORKFLOW = Path(".github/workflows/verify.yml")
WORKFLOWS_DIR = Path(".github/workflows")

# `fetch(path)` returns the decoded JSON of `GET {api}/{path}`.
Fetch = Callable[[str], dict]


def github_fetch(api_url: str, token: str) -> Fetch:
    def fetch(path: str) -> dict:
        request = urllib.request.Request(
            f"{api_url.rstrip('/')}/{path}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)

    return fetch


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def job_minutes(job: dict) -> float | None:
    """A finished job's measured run time in minutes; None for a skipped or
    unfinished job, or one without both timestamps."""
    if job.get("status") != "completed" or job.get("conclusion") == "skipped":
        return None
    if not job.get("started_at") or not job.get("completed_at"):
        return None
    return (_time(job["completed_at"]) - _time(job["started_at"])).total_seconds() / 60


# GitHub's limit for a job that sets no timeout-minutes.
DEFAULT_TIMEOUT_MINUTES = 360.0
# GitHub stops a job within seconds of its timeout-minutes; a cancelled job
# that ran this close to its timeout is taken as stopped by it.
TIMEOUT_SLACK_MINUTES = 1.0

RAN = "ran"
TIMED_OUT = "timed out"


def job_outcome(job: dict, timeout: float) -> tuple[str, float] | None:
    """`(RAN or TIMED_OUT, minutes)` for a job whose run time counts; None for
    one that did not run or whose run time says nothing about it.

    Classified per job, never per run: when a job hits its timeout-minutes
    GitHub ends that job `cancelled` and the whole run `cancelled` too (perf
    run 42404558224: `micro` ran 60.3 minutes against `timeout-minutes: 60`),
    exactly as when a newer push supersedes the run (verify run 42395916805:
    every unfinished job `cancelled` after about 8 minutes). So a cancelled
    job counts as timed out, with its measured time, when it ran up to its
    configured timeout; a cancelled job that stopped earlier was superseded,
    cancelled by a person or stopped by a failing matrix sibling, and is left
    out. A job cancelled before it started (verify run 42405615116) has a
    start time equal to or after its completion time and is left out too.
    """
    minutes = job_minutes(job)
    if minutes is None or minutes <= 0:
        return None
    if job.get("conclusion") == "cancelled":
        return (TIMED_OUT, minutes) if minutes >= timeout - TIMEOUT_SLACK_MINUTES else None
    return (RAN, minutes)


def job_timeouts(root: Path, workflow_path: str) -> Callable[[str], float]:
    """A function from a job's display name to its configured timeout-minutes,
    read from the workflow file in the checkout, which must be there. A matrix
    leg is named `<job> (<values>)`; a job without timeout-minutes, or one the
    file does not define, gets GitHub's default."""
    path = root / workflow_path
    if not path.is_file():
        # Without the file every timeout would read as GitHub's default, and
        # a job that hit its own timeout would vanish from the report.
        raise TaskError(f"{workflow_path} is not in the checkout at {root}; the report reads each job's timeout-minutes from it")
    return timeouts_from_text(path.read_text(encoding="utf-8"))


def timeouts_from_text(text: str) -> Callable[[str], float]:
    """`job_timeouts` over a workflow file's text."""
    entries: list[tuple[str, float]] = []
    for job, body in job_bodies(text).items():
        keys = job_keys(body)
        name = _unquoted(" ".join(filter(None, keys.get("name", [])))) or job
        name = name.split("${{")[0].rstrip() or job
        try:
            timeout = float(_unquoted(" ".join(filter(None, keys.get("timeout-minutes", [])))))
        except ValueError:
            timeout = DEFAULT_TIMEOUT_MINUTES
        entries.append((name, timeout))

    def timeout_of(display: str) -> float:
        for name, timeout in entries:
            if display == name or display.startswith(name + " (") or display.startswith(name + " /"):
                return timeout
        return DEFAULT_TIMEOUT_MINUTES

    return timeout_of


def _paged(fetch: Fetch, path: str, key: str, limit: int | None = None) -> list[dict]:
    """Every item of a paginated listing (`jobs`, `workflow_runs`), up to `limit`."""
    items: list[dict] = []
    page = 1
    while True:
        separator = "&" if "?" in path else "?"
        body = fetch(f"{path}{separator}per_page=100&page={page}")
        items.extend(body.get(key, []))
        if not body.get(key) or len(items) >= body.get("total_count", 0) or (limit is not None and len(items) >= limit):
            return items if limit is None else items[:limit]
        page += 1


def _jobs(fetch: Fetch, path: str) -> list[dict]:
    return _paged(fetch, path, "jobs")


def _timed_out(jobs: Iterable[dict], timeout_of: Callable[[str], float]) -> set[str]:
    return {job["name"] for job in jobs if (o := job_outcome(job, timeout_of(job["name"]))) and o[0] == TIMED_OUT}


def _durations(jobs: Iterable[dict], timeout_of: Callable[[str], float], *, successful_only: bool) -> dict[str, float]:
    """The run time of every job that counts; with `successful_only`, of the
    jobs that succeeded (the median baseline)."""
    out = {}
    for job in jobs:
        if successful_only and job.get("conclusion") != "success":
            continue
        outcome = job_outcome(job, timeout_of(job["name"]))
        if outcome is not None:
            out[job["name"]] = outcome[1]
    return out


@dataclass(frozen=True)
class JobBudget:
    name: str
    minutes: float
    median: float | None  # None when the baseline has fewer than MIN_BASELINE_SAMPLES runs of it
    samples: int
    timed_out: bool = False  # the job ran until its timeout-minutes stopped it

    @property
    def over_budget(self) -> bool:
        return self.minutes > BUDGET_MINUTES

    @property
    def regressed(self) -> bool:
        return _slower(self.minutes, self.median)

    def warning(self, baseline: str) -> str | None:
        reasons = []
        if self.over_budget:
            reasons.append(f"over the {BUDGET_MINUTES:g}-minute budget")
        if self.median is not None and self.regressed:
            reasons.append(f"{_percent_over(self.minutes, self.median)} slower than {baseline}")
        if not reasons:
            return None
        median = f"{baseline} median {self.median:.1f} min over {self.samples} runs" if self.median is not None else f"no {baseline} median yet"
        took = f"hit its timeout-minutes after {self.minutes:.1f} min" if self.timed_out else f"took {self.minutes:.1f} min"
        return f"{self.name} {took} ({median}): {' and '.join(reasons)}"


def _slower(minutes: float, median: float | None) -> bool:
    return median is not None and minutes > median * REGRESSION_RATIO


def _percent_over(minutes: float, median: float) -> str:
    """How far `minutes` is above `median`, as text; a zero median (a job that
    finishes within the API's one-second resolution) has no ratio."""
    return f"{(minutes / median - 1) * 100:.0f}%" if median > 0 else f"{minutes:.1f} min"


def _median(values: list[float]) -> float | None:
    return statistics.median(values) if len(values) >= MIN_BASELINE_SAMPLES else None


def _budgets(current: dict[str, float], history: list[dict[str, float]], timed_out: set[str] = frozenset()) -> list[JobBudget]:
    budgets = []
    for name, minutes in sorted(current.items()):
        samples = [run[name] for run in history if name in run]
        budgets.append(JobBudget(name, minutes, _median(samples), len(samples), name in timed_out))
    return budgets


@dataclass(frozen=True)
class Report:
    summary: str  # Markdown for the step summary
    warnings: tuple[str, ...]


def _fmt(value: float | None) -> str:
    return "–" if value is None else f"{value:.1f}"


def run_report(fetch: Fetch, repo: str, run_id: int, root: Path | None = None) -> Report:
    """This run attempt's jobs against their `main` medians. `root` is the
    checkout the workflow's timeout-minutes are read from."""
    run = fetch(f"repos/{repo}/actions/runs/{run_id}")
    timeout_of = job_timeouts(root or repo_root(), run.get("path", BUDGET_WORKFLOW.as_posix()))
    attempt = run.get("run_attempt", 1)
    current_jobs = _jobs(fetch, f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs")
    current = _durations(current_jobs, timeout_of, successful_only=False)
    current.pop(BUDGET_JOB, None)

    # Every completed run counts, whatever its conclusion; the baseline takes
    # only the jobs in it that succeeded.
    runs = _paged(fetch, f"repos/{repo}/actions/workflows/{run['workflow_id']}/runs?branch=main&event=push&status=completed", "workflow_runs", limit=BASELINE_RUNS + 1)
    baseline_runs = [r for r in runs if r["id"] != run_id][:BASELINE_RUNS]
    history = [_durations(_jobs(fetch, f"repos/{repo}/actions/runs/{r['id']}/jobs?filter=latest"), timeout_of, successful_only=True) for r in baseline_runs]

    budgets = _budgets(current, history, _timed_out(current_jobs, timeout_of))
    warnings = tuple(w for b in budgets if (w := b.warning("main")))
    lines = [
        f"### CI time budget: {run.get('name', 'workflow')} run {run_id} attempt {attempt}",
        "",
        f"Budget {BUDGET_MINUTES:g} min per job; a job is flagged above that, or above {REGRESSION_RATIO:g}× its median "
        f"over the last {len(baseline_runs)} completed `main` runs (successful jobs only, at least {MIN_BASELINE_SAMPLES} samples).",
        "",
        "| job | minutes | main median | runs | flag |",
        "|---|---:|---:|---:|---|",
    ]
    for b in sorted(budgets, key=lambda b: -b.minutes):
        flag = ", ".join(f for f, on in (("over budget", b.over_budget), ("slower", b.regressed), ("timed out", b.timed_out)) if on)
        lines.append(f"| {b.name} | {_fmt(b.minutes)} | {_fmt(b.median)} | {b.samples} | {flag} |")
    return Report("\n".join(lines) + "\n", warnings)


def run_timeouts(fetch: Fetch, repo: str, workflow_path: str, fallback: Callable[[str], float]) -> Callable[[dict], tuple[Callable[[str], float], bool]]:
    """For a run, the timeouts of the workflow revision it ran (read at its
    `head_sha` through the contents API, once per revision) and True; or the
    checkout's timeouts and False when that revision cannot be read. A
    timeout raised inside the reporting period would otherwise turn an older
    run's timed-out job into one that stopped short of its timeout."""
    cache: dict[str, Callable[[str], float] | None] = {}

    def for_run(run: dict) -> tuple[Callable[[str], float], bool]:
        sha = run.get("head_sha")
        if sha and sha not in cache:
            try:
                body = fetch(f"repos/{repo}/contents/{workflow_path}?ref={sha}")
                cache[sha] = timeouts_from_text(base64.b64decode(body["content"]).decode("utf-8"))
            except Exception:  # a missing revision, a rate limit: fall back, and say so
                cache[sha] = None
        found = cache.get(sha) if sha else None
        return (found, True) if found is not None else (fallback, False)

    return for_run


def period_report(
    fetch: Fetch, repo: str, workflows: list[str], days: int, now: datetime | None = None, root: Path | None = None
) -> Report:
    """Each workflow's jobs over the last `days` days, every branch and event.
    Each run's jobs are judged against the timeout-minutes of the workflow
    revision that run used; `root` is the checkout read when that revision
    cannot be fetched, and the summary counts those runs."""
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=days)).strftime("%Y-%m-%d")
    lines = [
        f"### CI time budget: last {days} days (since {since})",
        "",
        f"Budget {BUDGET_MINUTES:g} min per job; a job is flagged when its slowest run was over that, or when its latest "
        f"run was above {REGRESSION_RATIO:g}× its median for the period (the median over successful jobs only).",
        "",
    ]
    warnings: list[str] = []
    for workflow in workflows:
        query = urllib.parse.quote(f">={since}")
        runs = _paged(fetch, f"repos/{repo}/actions/workflows/{workflow}/runs?status=completed&created={query}", "workflow_runs")
        # Every completed run, whatever its conclusion: a run whose job hit
        # its timeout ends `cancelled` too, and job_outcome sorts the jobs.
        workflow_path = (WORKFLOWS_DIR / workflow).as_posix()
        for_run = run_timeouts(fetch, repo, workflow_path, job_timeouts(root or repo_root(), workflow_path))
        lines.append(f"#### {workflow}: {len(runs)} completed runs")
        lines.append("")
        if not runs:
            lines += ["No completed runs in the period.", ""]
            continue
        run_timeout = [for_run(r) for r in runs]
        fallbacks = sum(not exact for _, exact in run_timeout)
        if fallbacks:
            lines += [f"{fallbacks} of these runs are judged against the current workflow's timeout-minutes: their own revision could not be read.", ""]
        # Newest first, as the API lists them. The slowest and latest runs
        # count every finished job, so a run that hung into its timeout is
        # seen; the median counts successful jobs only, as in run_report.
        jobs = [_jobs(fetch, f"repos/{repo}/actions/runs/{r['id']}/jobs?filter=latest") for r in runs]
        history = [_durations(j, t, successful_only=False) for j, (t, _) in zip(jobs, run_timeout)]
        baseline = [_durations(j, t, successful_only=True) for j, (t, _) in zip(jobs, run_timeout)]
        timed_out_runs = [_timed_out(j, t) for j, (t, _) in zip(jobs, run_timeout)]
        names = sorted({name for run in history for name in run})
        if not names:
            lines += ["No job of these runs ran.", ""]
            continue
        lines += ["| job | runs | median | max | latest | flag |", "|---|---:|---:|---:|---:|---|"]
        for name in names:
            samples = [run[name] for run in history if name in run]
            timed_out = sum(name in t for t in timed_out_runs)
            latest = samples[0]
            median = _median([run[name] for run in baseline if name in run])
            worst = max(samples)
            over = worst > BUDGET_MINUTES
            slower = _slower(latest, median)
            flag = ", ".join(f for f, on in (("over budget", over), ("slower", slower), (f"{timed_out} timed out", timed_out)) if on)
            lines.append(f"| {name} | {len(samples)} | {_fmt(median)} | {_fmt(worst)} | {_fmt(latest)} | {flag} |")
            if over or slower or timed_out:
                reasons = []
                if over:
                    reasons.append(f"slowest run {worst:.1f} min, over the {BUDGET_MINUTES:g}-minute budget")
                if median is not None and slower:
                    reasons.append(f"latest run {latest:.1f} min, {_percent_over(latest, median)} over its median {median:.1f} min")
                if timed_out:
                    reasons.append(f"{timed_out} run(s) hit timeout-minutes")
                warnings.append(f"{workflow} {name} ({len(samples)} runs): {'; '.join(reasons)}")
        lines.append("")
    return Report("\n".join(lines), tuple(warnings))


def emit(report: Report) -> None:
    """Write the summary to the step summary (stdout outside Actions) and each
    warning as an annotation."""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(report.summary + "\n")
    print(report.summary)
    for warning in report.warnings:
        print(f"::warning title=CI time budget::{warning}")


# --- the lint -----------------------------------------------------------------


def job_keys(body: list[str]) -> dict[str, list[str]]:
    """The job-level keys of a job body, comments dropped."""
    return _keys(["" if not line.strip() else _without_comment(line) for line in body if not line.strip().startswith("#")])


def _list_value(value: list[str]) -> list[str]:
    """A YAML list given inline (`[a, b]`), as a block (`- a`), or as one scalar."""
    entries = [v for v in value if v]
    if len(entries) == 1 and entries[0].startswith("["):
        return [_unquoted(v) for v in entries[0].strip("[]").split(",") if v.strip()]
    if all(v.startswith("-") for v in entries):
        return [_unquoted(v[1:]) for v in entries]
    return [_unquoted(v) for v in entries]


def validate(root: Path) -> None:
    problems = []
    for path in sorted((root / WORKFLOWS_DIR).glob("*.yml")):
        rel = path.relative_to(root).as_posix()
        for job, body in job_bodies(path.read_text(encoding="utf-8")).items():
            keys = job_keys(body)
            # A job that calls a reusable workflow cannot set a timeout; the
            # called workflow's own jobs carry theirs.
            if "uses" in keys:
                continue
            if "timeout-minutes" not in keys:
                problems.append(
                    f"{rel}: job `{job}` sets no `timeout-minutes`, so a hang runs until GitHub's 6-hour limit; "
                    "set one (45 unless the job needs longer)"
                )
    verify = root / BUDGET_WORKFLOW
    if verify.is_file() and BUDGET_JOB not in job_bodies(verify.read_text(encoding="utf-8")):
        problems.append(f"{BUDGET_WORKFLOW.as_posix()} has no `{BUDGET_JOB}` job")
    for path in sorted((root / WORKFLOWS_DIR).glob("*.yml")):
        rel = path.relative_to(root).as_posix()
        jobs = job_bodies(path.read_text(encoding="utf-8"))
        if BUDGET_JOB not in jobs:
            continue
        keys = job_keys(jobs[BUDGET_JOB])
        needs = set(_list_value(keys.get("needs", [])))
        missing = sorted(set(jobs) - needs - {BUDGET_JOB})
        if missing:
            problems.append(
                f"{rel}: `{BUDGET_JOB}` does not wait for {', '.join(f'`{j}`' for j in missing)}; "
                "it reads every job's duration, so `needs:` lists every other job"
            )
        if "always()" not in " ".join(keys.get("if", [])):
            problems.append(
                f"{rel}: `{BUDGET_JOB}` must run `if: always()`: a failed job would hide every "
                "duration, and a job that hits its timeout-minutes cancels the run, which `!cancelled()` would skip"
            )
    problems += cancel_in_progress_problems(root)
    if problems:
        raise TaskError("CI time budget:\n" + "".join(f"  {p}\n" for p in problems))


def cancel_in_progress_problems(root: Path) -> list[str]:
    """Every `cancel-in-progress` (workflow or job level) that is not `false`.

    A concurrency group is one string, and `cancel-in-progress` cancels every
    other run in it. Keyed by ref, a second run or a re-run of one head cancels
    the other run of that head, so neither finishes; keyed by
    head commit, a newer commit cancels nothing. No key yields "cancel older
    heads, keep this head", so superseding goes through `ci_supersede.py`,
    which compares each run's head with the branch tip (`_ci_supersede`).
    """
    problems = []
    for path in sorted((root / WORKFLOWS_DIR).glob("*.yml")):
        rel = path.relative_to(root).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = re.match(r"\s*cancel-in-progress:(.*)$", _without_comment(line))
            if match and _unquoted(match.group(1)) != "false":
                problems.append(
                    f"{rel}:{number}: `cancel-in-progress: {_unquoted(match.group(1))}` cancels other runs of the same head "
                    "commit (a re-run, a second trigger), not only older commits; set it to `false` and run "
                    "`tools/ovtasks/ci_supersede.py` in a job to cancel runs of older commits"
                )
    return problems
