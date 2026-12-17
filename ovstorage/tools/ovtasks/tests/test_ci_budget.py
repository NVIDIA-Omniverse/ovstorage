# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the CI time-budget reports and their lint.

The reports run over Actions API responses recorded from this repository
(fixtures/ci_budget/*.json, keyed by request path, trimmed to the fields the
reports read, with the repository renamed `example/ovstorage`): `verify_pr_run.json` is pull-request verify run 42372260020,
attempt 2, whose `c-source-windows` took 55.8 minutes against a 31.6-minute
main median; `weekly.json` is a week of cloud-live, perf and release-candidate
runs up to 2026-11-07.
"""

import base64
import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import _ci_budget as budget
from _repo import TaskError

FIXTURES = Path(__file__).parent / "fixtures" / "ci_budget"
# A tree whose workflows give each job's timeout-minutes as this repository's
# workflows set them, so the tests do not depend on the checkout's.
WORKFLOW_ROOT = FIXTURES / "root"
REPO = "example/ovstorage"


def _recorded(name: str):
    responses = json.loads((FIXTURES / name).read_text())

    def fetch(path: str) -> dict:
        if path not in responses:
            raise AssertionError(f"no recorded response for {path}")
        return responses[path]

    return fetch


def test_job_minutes_ignores_jobs_that_did_not_run() -> None:
    job = {"status": "completed", "conclusion": "success", "started_at": "2026-11-07T10:00:00Z", "completed_at": "2026-11-07T10:31:30Z"}
    assert budget.job_minutes(job) == pytest.approx(31.5)
    assert budget.job_minutes({**job, "conclusion": "skipped"}) is None
    assert budget.job_minutes({**job, "status": "in_progress", "completed_at": None}) is None


def _cancelled_runs() -> dict:
    return json.loads((FIXTURES / "cancelled_runs.json").read_text())


def _outcomes(responses: dict, run_id: int) -> dict:
    run = responses[f"repos/{REPO}/actions/runs/{run_id}"]
    timeout_of = budget.job_timeouts(WORKFLOW_ROOT, run["path"])
    jobs = responses[f"repos/{REPO}/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page=1"]["jobs"]
    return {job["name"]: budget.job_outcome(job, timeout_of(job["name"])) for job in jobs}


def test_job_outcome_over_real_cancelled_runs() -> None:
    responses = _cancelled_runs()
    # Every one of these runs ended `cancelled`; only the job level tells them apart.
    for run_id in (42404558224, 42395916805, 42405615116):
        assert responses[f"repos/{REPO}/actions/runs/{run_id}"]["conclusion"] == "cancelled"
    # perf `micro` ran into its `timeout-minutes: 60`.
    timed_out = _outcomes(responses, 42404558224)
    assert timed_out["micro"][0] == budget.TIMED_OUT
    assert timed_out["micro"][1] == pytest.approx(60.28, abs=0.01)
    assert timed_out["live"] is None  # skipped
    # A newer push superseded this verify run after about 8 minutes: its
    # cancelled jobs are left out, its finished jobs count.
    superseded = _outcomes(responses, 42395916805)
    assert superseded["c-source-windows"] is None
    assert superseded["test-python-interpreter (3.12)"] is None
    assert superseded["integration"][0] == budget.RAN
    # Cancelled before its jobs started; only the `test-python` aggregator,
    # which runs whatever the legs did, ran (and failed).
    jobs = responses[f"repos/{REPO}/actions/runs/42405615116/jobs?filter=latest&per_page=100&page=1"]["jobs"]
    outcomes = _outcomes(responses, 42405615116)
    assert all(outcomes[j["name"]] is None for j in jobs if j["conclusion"] == "cancelled")
    assert outcomes["test-python"][0] == budget.RAN


def test_job_timeouts_read_the_workflow() -> None:
    timeout_of = budget.job_timeouts(WORKFLOW_ROOT, ".github/workflows/verify.yml")
    assert timeout_of("c-source-windows") == 90
    assert timeout_of("dist (windows-x86_64)") == 45
    assert timeout_of("no-such-job") == budget.DEFAULT_TIMEOUT_MINUTES


def test_period_report_flags_a_job_that_hit_its_timeout_in_a_real_run() -> None:
    responses = _cancelled_runs()
    responses[f"repos/{REPO}/actions/workflows/perf.yml/runs?status=completed&created=%3E%3D2026-10-31&per_page=100&page=1"] = {
        "total_count": 1,
        "workflow_runs": [responses[f"repos/{REPO}/actions/runs/42404558224"]],
    }
    report = budget.period_report(lambda p: responses[p], REPO, ["perf.yml"], 7, now=datetime(2026, 11, 7, 17, tzinfo=timezone.utc), root=WORKFLOW_ROOT)
    assert report.warnings == ("perf.yml micro (1 runs): slowest run 60.3 min, over the 30-minute budget; 1 run(s) hit timeout-minutes",)
    assert "| micro | 1 | – | 60.3 | 60.3 | over budget, 1 timed out |" in report.summary


def test_period_report_leaves_out_a_superseded_run_s_cancelled_jobs() -> None:
    responses = _cancelled_runs()
    responses[f"repos/{REPO}/actions/workflows/verify.yml/runs?status=completed&created=%3E%3D2026-10-31&per_page=100&page=1"] = {
        "total_count": 1,
        "workflow_runs": [responses[f"repos/{REPO}/actions/runs/42395916805"]],
    }
    report = budget.period_report(lambda p: responses[p], REPO, ["verify.yml"], 7, now=datetime(2026, 11, 7, 17, tzinfo=timezone.utc), root=WORKFLOW_ROOT)
    assert "| integration |" in report.summary
    assert "| c-source-windows |" not in report.summary
    assert not report.warnings


def _sparse_checkout(workflow: Path, job: str) -> list[str]:
    """The `sparse-checkout` paths of the checkout step in `job`."""
    body = budget.job_bodies(workflow.read_text(encoding="utf-8"))[job]
    paths, collecting = [], False
    for line in body:
        if line.strip().startswith("sparse-checkout:"):
            value = line.split(":", 1)[1].strip()
            if value and value not in ("|", ">"):
                return [value]
            collecting = True
        elif collecting:
            if line.strip() and not line.strip().startswith("#") and ":" not in line:
                paths.append(line.strip())
            elif line.strip():
                break
    return paths


@pytest.mark.parametrize(
    "workflow, job", [("verify.yml", "ci-budget"), ("perf.yml", "ci-budget"), ("ci-budget-weekly.yml", "report")]
)
def test_the_reports_see_a_timeout_in_the_checkout_their_job_makes(tmp_path: Path, workflow: str, job: str) -> None:
    # Build the tree the job's sparse checkout gives it, from the live
    # workflow's list, and run the reports there: if the list stops covering
    # what the classifier reads, the recorded perf timeout disappears.
    live = Path(__file__).resolve().parents[3]
    if not (live / ".github/workflows" / workflow).is_file():
        pytest.skip("no .github/workflows in this tree (the exported public source)")
    paths = _sparse_checkout(live / ".github/workflows" / workflow, job)
    assert paths, f"{workflow}#{job} has no sparse-checkout list"
    for rel in paths:
        shutil.copytree(live / rel, tmp_path / rel)
    responses = _cancelled_runs()
    responses[f"repos/{REPO}/actions/workflows/perf.yml/runs?status=completed&created=%3E%3D2026-10-31&per_page=100&page=1"] = {
        "total_count": 1,
        "workflow_runs": [responses[f"repos/{REPO}/actions/runs/42404558224"]],
    }
    report = budget.period_report(lambda p: responses[p], REPO, ["perf.yml"], 7, now=datetime(2026, 11, 7, 17, tzinfo=timezone.utc), root=tmp_path)
    assert any("1 run(s) hit timeout-minutes" in w for w in report.warnings)


def _perf_week_with_head_sha(tmp_path: Path, current_timeout: int) -> tuple[dict, Path]:
    """The recorded perf timeout run (micro cancelled after 60.3 min at
    `timeout-minutes: 60`), with a checkout whose perf.yml now sets
    `current_timeout`."""
    responses = _cancelled_runs()
    run = dict(responses[f"repos/{REPO}/actions/runs/42404558224"], head_sha="0123abcd")
    responses[f"repos/{REPO}/actions/workflows/perf.yml/runs?status=completed&created=%3E%3D2026-10-31&per_page=100&page=1"] = {
        "total_count": 1,
        "workflow_runs": [run],
    }
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    (workflows / "perf.yml").write_text(f"jobs:\n  micro:\n    timeout-minutes: {current_timeout}\n")
    return responses, tmp_path


def test_period_report_uses_the_timeout_each_run_had(tmp_path: Path) -> None:
    # The timeout was raised to 90 after the run: judged against its own
    # revision's 60, the 60.3-minute cancellation is still a timeout.
    responses, root = _perf_week_with_head_sha(tmp_path, 90)
    revision = "jobs:\n  micro:\n    timeout-minutes: 60\n"
    responses[f"repos/{REPO}/contents/.github/workflows/perf.yml?ref=0123abcd"] = {
        "content": base64.b64encode(revision.encode()).decode()
    }
    report = budget.period_report(lambda p: responses[p], REPO, ["perf.yml"], 7, now=datetime(2026, 11, 7, 17, tzinfo=timezone.utc), root=root)
    assert any("1 run(s) hit timeout-minutes" in w for w in report.warnings)
    assert "current workflow's timeout-minutes" not in report.summary


def test_period_report_says_when_it_falls_back_to_the_current_timeouts(tmp_path: Path) -> None:
    # The revision cannot be read: the current 90 applies, and the summary says so.
    responses, root = _perf_week_with_head_sha(tmp_path, 90)
    report = budget.period_report(lambda p: responses[p], REPO, ["perf.yml"], 7, now=datetime(2026, 11, 7, 17, tzinfo=timezone.utc), root=root)
    assert "1 of these runs are judged against the current workflow's timeout-minutes" in report.summary
    assert not report.warnings


def test_a_missing_workflow_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(TaskError, match="is not in the checkout"):
        budget.job_timeouts(tmp_path, ".github/workflows/perf.yml")


def test_job_budget_flags() -> None:
    assert budget.JobBudget("j", 31.0, 30.0, 10).over_budget
    assert not budget.JobBudget("j", 31.0, 30.0, 10).regressed
    assert budget.JobBudget("j", 13.0, 10.0, 10).regressed
    # Any job more than 25% over its median, however short.
    assert budget.JobBudget("j", 6.5, 5.0, 10).warning("main") == (
        "j took 6.5 min (main median 5.0 min over 10 runs): 30% slower than main"
    )
    assert not budget.JobBudget("j", 6.2, 5.0, 10).regressed
    assert budget.JobBudget("j", 20.0, None, 2).warning("main") is None
    assert "no main median yet" in budget.JobBudget("j", 40.0, None, 2).warning("main")


def test_a_zero_minute_median_does_not_divide_by_zero() -> None:
    assert budget.JobBudget("j", 3.0, 0.0, 5).warning("main") == (
        "j took 3.0 min (main median 0.0 min over 5 runs): 3.0 min slower than main"
    )


def test_run_report_flags_the_slow_windows_job() -> None:
    report = budget.run_report(_recorded("verify_pr_run.json"), REPO, 42372260020, root=WORKFLOW_ROOT)
    windows = [w for w in report.warnings if w.startswith("c-source-windows ")]
    assert windows == [
        "c-source-windows took 55.8 min (main median 31.6 min over 10 runs): "
        "over the 30-minute budget and 76% slower than main"
    ]
    # Every job of the run is in the table, the slowest first.
    rows = [line for line in report.summary.splitlines() if line.startswith("| ") and not line.startswith("| job")]
    assert rows[0].startswith("| c-source-windows | 55.8 | 31.6 | 10 | over budget, slower |")
    assert len(rows) == 20
    # Jobs within their median are not flagged.
    assert not any(w.startswith(("integration ", "verify ", "dist ")) for w in report.warnings)


def test_run_report_handles_a_job_with_no_main_history() -> None:
    # A job the pull request adds or renames has no main baseline: it is
    # reported without a median and still held to the absolute budget.
    responses = json.loads((FIXTURES / "verify_pr_run.json").read_text())
    jobs_path = next(p for p in responses if "/attempts/" in p)
    for job in responses[jobs_path]["jobs"]:
        if job["name"] == "c-source-windows":
            job["name"] = "c-source-windows-new"
    report = budget.run_report(lambda path: responses[path], REPO, 42372260020, root=WORKFLOW_ROOT)
    assert "| c-source-windows-new | 55.8 | – | 0 | over budget |" in report.summary
    assert "c-source-windows-new took 55.8 min (no main median yet): over the 30-minute budget" in report.warnings


def test_run_report_reports_a_job_that_hit_its_timeout() -> None:
    # A job that reaches its timeout-minutes (90 for c-source-windows) ends
    # `cancelled` and is reported with its measured time.
    responses = json.loads((FIXTURES / "verify_pr_run.json").read_text())
    jobs_path = next(p for p in responses if "/attempts/" in p)
    for job in responses[jobs_path]["jobs"]:
        if job["name"] == "c-source-windows":
            job["conclusion"] = "cancelled"
            job["completed_at"] = (budget._time(job["started_at"]) + timedelta(minutes=90)).isoformat()
    report = budget.run_report(lambda path: responses[path], REPO, 42372260020, root=WORKFLOW_ROOT)
    assert (
        "c-source-windows hit its timeout-minutes after 90.0 min "
        "(main median 31.6 min over 10 runs): over the 30-minute budget and 185% slower than main"
    ) in report.warnings
    assert "| c-source-windows | 90.0 | 31.6 | 10 | over budget, slower, timed out |" in report.summary


def test_run_report_never_reports_itself() -> None:
    responses = json.loads((FIXTURES / "verify_pr_run.json").read_text())
    jobs_path = next(p for p in responses if "/attempts/" in p)
    job = dict(responses[jobs_path]["jobs"][0], name=budget.BUDGET_JOB)
    responses[jobs_path] = {"total_count": responses[jobs_path]["total_count"] + 1, "jobs": [*responses[jobs_path]["jobs"], job]}
    report = budget.run_report(lambda path: responses[path], REPO, 42372260020, root=WORKFLOW_ROOT)
    assert budget.BUDGET_JOB not in report.summary


def test_period_report_summarises_each_workflow() -> None:
    workflows = ["cloud-live.yml", "perf.yml", "release-candidate.yml", "release-candidate-macos.yml"]
    report = budget.period_report(
        _recorded("weekly.json"), REPO, workflows, 7, now=datetime(2026, 11, 7, 17, tzinfo=timezone.utc), root=WORKFLOW_ROOT
    )
    assert "since 2026-10-31" in report.summary
    for workflow in workflows:
        assert f"#### {workflow}:" in report.summary
    assert "| live (direct) |" in report.summary
    assert "No completed runs in the period." in report.summary
    # cloud-live's live jobs run 21-27 minutes, under the budget.
    assert not any(w.startswith("cloud-live.yml") for w in report.warnings)


def test_period_report_flags_a_slow_latest_run() -> None:
    responses = json.loads((FIXTURES / "weekly.json").read_text())
    runs_path = next(p for p in responses if "/workflows/cloud-live.yml/runs" in p)
    latest = next(r["id"] for r in responses[runs_path]["workflow_runs"] if r["conclusion"] != "cancelled")
    jobs_path = next(p for p in responses if f"/runs/{latest}/jobs" in p)
    for job in responses[jobs_path]["jobs"]:
        if job["name"] == "live (direct)":
            job["completed_at"] = (budget._time(job["started_at"]) + timedelta(minutes=40)).isoformat()
    report = budget.period_report(
        lambda path: responses[path], REPO, ["cloud-live.yml"], 7, now=datetime(2026, 11, 7, 17, tzinfo=timezone.utc), root=WORKFLOW_ROOT
    )
    assert len(report.warnings) == 1
    assert report.warnings[0] == ("cloud-live.yml live (direct) (22 runs): slowest run 40.0 min, over the 30-minute budget; latest run 40.0 min, 101% over its median 19.9 min")


def _weekly_with(minutes: float, *, page: int, conclusion: str) -> dict:
    """weekly.json with cloud-live's `live (direct)` set to `minutes` in the
    newest non-cancelled run of the given listing page."""
    responses = json.loads((FIXTURES / "weekly.json").read_text())
    runs_path = next(p for p in responses if "/workflows/cloud-live.yml/runs" in p and p.endswith(f"&page={page}"))
    run = next(r["id"] for r in responses[runs_path]["workflow_runs"] if r["conclusion"] != "cancelled")
    jobs_path = next(p for p in responses if f"/runs/{run}/jobs" in p)
    for job in responses[jobs_path]["jobs"]:
        if job["name"] == "live (direct)":
            job["completed_at"] = (budget._time(job["started_at"]) + timedelta(minutes=minutes)).isoformat()
            job["conclusion"] = conclusion
    return responses


def _cloud_live_report(responses: dict) -> budget.Report:
    return budget.period_report(
        lambda path: responses[path], REPO, ["cloud-live.yml"], 7, now=datetime(2026, 11, 7, 17, tzinfo=timezone.utc), root=WORKFLOW_ROOT
    )


def test_period_report_reads_every_page() -> None:
    # The cloud-live listing spans two pages; a slow run on the second one is seen.
    report = _cloud_live_report(_weekly_with(40, page=2, conclusion="success"))
    # 24 runs over two pages, the cancelled ones included: runs are not
    # filtered by conclusion, their jobs are classified one by one.
    assert "#### cloud-live.yml: 24 completed runs" in report.summary
    assert [w for w in report.warnings if "slowest run 40.0 min" in w]


def test_period_report_counts_a_failed_latest_run() -> None:
    # A run that hung into its timeout fails; it still counts as the slowest
    # and latest run, while the median stays over successful runs.
    report = _cloud_live_report(_weekly_with(45, page=1, conclusion="failure"))
    warning = next(w for w in report.warnings if w.startswith("cloud-live.yml live (direct)"))
    assert "slowest run 45.0 min, over the 30-minute budget; latest run 45.0 min" in warning


def test_period_report_counts_a_job_that_hit_its_timeout() -> None:
    report = _cloud_live_report(_weekly_with(45, page=1, conclusion="cancelled"))
    warning = next(w for w in report.warnings if w.startswith("cloud-live.yml live (direct)"))
    assert "slowest run 45.0 min, over the 30-minute budget" in warning
    assert "1 run(s) hit timeout-minutes" in warning


def test_period_report_leaves_out_a_job_cancelled_before_its_timeout() -> None:
    # Cancelled after 40 of its 45 minutes: superseded, not timed out.
    report = _cloud_live_report(_weekly_with(40, page=1, conclusion="cancelled"))
    assert not [w for w in report.warnings if w.startswith("cloud-live.yml live (direct)")]


def test_emit_writes_summary_and_annotations(tmp_path: Path, monkeypatch, capsys) -> None:
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    budget.emit(budget.Report("table\n", ("job x took 40 min",)))
    assert summary.read_text() == "table\n\n"
    assert "::warning title=CI time budget::job x took 40 min" in capsys.readouterr().out


_VERIFY = """\
name: verify
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 45
    steps:
      - run: true
  b:
    runs-on: ubuntu-latest
    # comment
    timeout-minutes: 90
    steps:
      - run: true
  ci-budget:
    needs: [a, b]
    if: always()
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: true
"""

_OTHER = """\
name: other
jobs:
  called:
    uses: ./.github/workflows/reusable.yml
  plain:
    runs-on: ubuntu-latest
    timeout-minutes: 45
    steps:
      - run: true
"""


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    (workflows / "verify.yml").write_text(_VERIFY)
    (workflows / "other.yml").write_text(_OTHER)
    return tmp_path


def test_lint_accepts_the_synthetic_tree(tree: Path) -> None:
    budget.validate(tree)


def test_lint_rejects_a_job_without_timeout(tree: Path) -> None:
    path = tree / ".github/workflows/other.yml"
    path.write_text(path.read_text().replace("    timeout-minutes: 45\n", ""))
    with pytest.raises(TaskError, match="other.yml: job `plain` sets no `timeout-minutes`"):
        budget.validate(tree)


def test_lint_reads_block_needs_and_rejects_a_missing_one(tree: Path) -> None:
    path = tree / ".github/workflows/verify.yml"
    path.write_text(path.read_text().replace("    needs: [a, b]\n", "    needs:\n      - a\n"))
    with pytest.raises(TaskError, match="does not wait for `b`"):
        budget.validate(tree)


def test_lint_sees_job_headers_with_a_trailing_comment(tree: Path) -> None:
    path = tree / ".github/workflows/other.yml"
    path.write_text(
        path.read_text().replace("jobs:\n", "jobs: # all of them\n").replace("  plain:\n", "  plain: # a plain job\n").replace("    timeout-minutes: 45\n", "")
    )
    with pytest.raises(TaskError, match="other.yml: job `plain` sets no `timeout-minutes`"):
        budget.validate(tree)


@pytest.mark.parametrize("replacement", ["", "    if: ${{ !cancelled() }}\n"])
def test_lint_requires_always(tree: Path, replacement: str) -> None:
    path = tree / ".github/workflows/verify.yml"
    path.write_text(path.read_text().replace("    if: always()\n", replacement))
    with pytest.raises(TaskError, match=r"must run `if: always\(\)`"):
        budget.validate(tree)


def test_lint_checks_a_ci_budget_job_in_any_workflow(tree: Path) -> None:
    path = tree / ".github/workflows/other.yml"
    path.write_text(path.read_text() + "  ci-budget:\n    needs: [plain]\n    if: always()\n    timeout-minutes: 10\n    steps:\n      - run: true\n")
    with pytest.raises(TaskError, match="other.yml: `ci-budget` does not wait for `called`"):
        budget.validate(tree)
    path.write_text(path.read_text().replace("    needs: [plain]\n    if: always()\n", "    needs: [called, plain]\n"))
    with pytest.raises(TaskError, match=r"other.yml: `ci-budget` must run `if: always\(\)`"):
        budget.validate(tree)


def test_the_live_tree_passes() -> None:
    budget.validate(Path(__file__).resolve().parents[3])


@pytest.mark.parametrize(
    "value",
    ["true", "${{ github.ref != 'refs/heads/main' }}", "'true' # quoted"],
)
@pytest.mark.parametrize("indent", ["", "    "])
def test_lint_rejects_cancel_in_progress(tree: Path, value: str, indent: str) -> None:
    # A group keyed by ref with cancel-in-progress lets a re-run of one head
    # cancel the other run of that head.
    path = tree / ".github/workflows/other.yml"
    block = f"{indent}concurrency:\n{indent}  group: ${{{{ github.workflow }}}}-${{{{ github.ref }}}}\n{indent}  cancel-in-progress: {value}\n"
    text = path.read_text()
    path.write_text(block + text if not indent else text.replace("    timeout-minutes: 45\n", "    timeout-minutes: 45\n" + block))
    with pytest.raises(TaskError, match=r"other.yml:\d+: `cancel-in-progress: .*` cancels other runs of the same head"):
        budget.validate(tree)


def test_lint_accepts_cancel_in_progress_false(tree: Path) -> None:
    path = tree / ".github/workflows/other.yml"
    path.write_text("concurrency:\n  group: release\n  cancel-in-progress: false # serialize\n" + path.read_text())
    budget.validate(tree)
