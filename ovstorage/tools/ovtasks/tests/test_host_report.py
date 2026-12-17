# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the host report `make test-c-source` prints before the cc-tests."""

import _host_report


def test_report_names_the_runner_os_and_temp_directory(monkeypatch, capsys):
    monkeypatch.setenv("RUNNER_NAME", "pool-runner-1")
    _host_report.report()
    lines = capsys.readouterr().out.splitlines()
    keys = [line.split(": ", 2)[1] for line in lines]
    assert keys[:4] == ["runner", "machine", "os", "temp directory"]
    assert lines[0] == "host report: runner: pool-runner-1"


def test_a_failing_probe_is_reported_not_raised():
    def broken() -> str:
        raise OSError(5, "denied")

    assert _host_report._best_effort(broken).startswith("unavailable (OSError")
