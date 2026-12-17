# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the mechanical verify fixer.

The parser tests run on cargo-deny's JSON as 0.19.9 (the version CI pins)
emits it for RUSTSEC-2026-0414, trimmed. The ones that matter most are where
the task could report a clean tree it did not check: a cargo-deny run that
failed without a diagnostic, an advisory `cargo update` cannot clear, and a
make target this module claims to repair that `verify` no longer runs.
"""

import json
import re
import subprocess
from pathlib import Path

import _autofix as autofix

_VULNERABILITY = {
    "fields": {
        "advisory": {
            "id": "RUSTSEC-2026-0414",
            "package": "pulldown-cmark",
            "title": "Exponential event growth with `ENABLE_WIKILINKS`",
        },
        "code": "vulnerability",
        "graphs": [
            {
                "Krate": {"name": "pulldown-cmark", "version": "0.13.4"},
                "parents": [
                    {
                        "Krate": {"name": "prost-build", "version": "0.14.4"},
                        "parents": [
                            {
                                "Krate": {"name": "tonic-prost-build", "version": "0.14.6"},
                                "parents": [
                                    {
                                        "Krate": {
                                            "kind": "build",
                                            "name": "ovstorage-services-protos",
                                            "version": "0.4.0",
                                        }
                                    }
                                ],
                            }
                        ],
                    },
                    {
                        "Krate": {"name": "pulldown-cmark-to-cmark", "version": "22.0.1"},
                        "parents": [
                            {"Krate": {"name": "prost-build", "version": "0.14.4"}, "repeat": True}
                        ],
                    },
                ],
            }
        ],
        "labels": [
            {
                "column": 1,
                "line": 403,
                "message": "security vulnerability detected",
                "span": "pulldown-cmark 0.13.4 registry+https://github.com/rust-lang/crates.io-index",
            }
        ],
        "message": "Exponential event growth with `ENABLE_WIKILINKS`",
        "notes": [
            "ID: RUSTSEC-2026-0414",
            "Advisory: https://rustsec.org/advisories/RUSTSEC-2026-0414",
            "Solution: Upgrade to >=0.13.5 (try `cargo update -p pulldown-cmark`)",
        ],
        "severity": "error",
    },
    "type": "diagnostic",
}

_SUMMARY = {
    "fields": {"advisories": {"errors": 1, "helps": 0, "notes": 16, "warnings": 0}},
    "type": "summary",
}


def _lines(*entries: dict) -> str:
    return "\n".join(json.dumps(e) for e in entries) + "\n"


def _finding(name="pulldown-cmark", version="0.13.4", advisory="RUSTSEC-2026-0414"):
    return autofix.Finding(
        check="vulnerability",
        message="Exponential event growth with `ENABLE_WIKILINKS`",
        crate=name,
        version=version,
        advisory=advisory,
    )


# --- parse_deny_output -------------------------------------------------------


def test_vulnerability_names_the_crate_the_fix_and_who_pulls_it_in():
    text = "    Updating crates.io index\n" + _lines(_VULNERABILITY, _SUMMARY)
    [finding] = autofix.parse_deny_output(text)
    assert finding.spec == "pulldown-cmark@0.13.4"
    assert finding.advisory == "RUSTSEC-2026-0414"
    assert finding.check == "vulnerability"
    assert finding.solution == "Upgrade to >=0.13.5 (try `cargo update -p pulldown-cmark`)"
    assert finding.path == (
        "prost-build 0.14.4",
        "tonic-prost-build 0.14.6",
        "ovstorage-services-protos 0.4.0",
    )


def test_diagnostics_below_error_severity_do_not_fail_the_gate():
    warning = json.loads(json.dumps(_VULNERABILITY))
    warning["fields"]["severity"] = "warning"
    note = json.loads(json.dumps(_VULNERABILITY))
    note["fields"]["severity"] = "note"
    assert autofix.parse_deny_output(_lines(warning, note, _SUMMARY)) == []


def test_yanked_crate_has_no_advisory_but_still_names_its_spec():
    yanked = {
        "fields": {
            "code": "yanked",
            "graphs": [{"Krate": {"name": "yoke-derive", "version": "0.8.3"}}],
            "message": "detected yanked crate (try `cargo update -p yoke-derive`)",
            "severity": "error",
        },
        "type": "diagnostic",
    }
    [finding] = autofix.parse_deny_output(_lines(yanked))
    assert (finding.check, finding.advisory, finding.spec) == ("yanked", None, "yoke-derive@0.8.3")


def test_label_span_is_the_fallback_but_a_license_expression_is_not_a_crate():
    by_label = {
        "fields": {
            "code": "yanked",
            "labels": [{"span": "yoke 0.8.0 registry+https://github.com/rust-lang/crates.io-index"}],
            "message": "detected yanked crate",
            "severity": "error",
        },
        "type": "diagnostic",
    }
    license_only = {
        "fields": {
            "code": "rejected",
            "labels": [{"span": "MIT OR Apache-2.0"}],
            "message": "failed to satisfy license requirements",
            "severity": "error",
        },
        "type": "diagnostic",
    }
    first, second = autofix.parse_deny_output(_lines(by_label, license_only))
    assert first.spec == "yoke@0.8.0"
    assert second.spec is None
    assert second.check == "rejected"


def test_error_log_line_is_a_finding_of_its_own():
    log = {"fields": {"level": "ERROR", "message": "failed to fetch advisory database"}, "type": "log"}
    [finding] = autofix.parse_deny_output(_lines(log))
    assert finding.spec is None
    assert "advisory database" in finding.message


def test_failed_run_without_a_diagnostic_is_never_clean(monkeypatch, tmp_path):
    def fake_run(args, **_kwargs):
        return subprocess.CompletedProcess(args, 2, b"", b"error: could not open advisory db\n")

    monkeypatch.setattr(autofix.subprocess, "run", fake_run)
    [finding] = autofix._deny(tmp_path, "advisories")
    assert finding.check == "error"
    assert "exited 2" in finding.message
    assert "could not open advisory db" in finding.message


# --- lock_changes ------------------------------------------------------------

_LOCK = """\
[[package]]
name = "pulldown-cmark"
version = "{pc}"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "bitflags"
version = "1.3.2"

[[package]]
name = "bitflags"
version = "2.6.0"
"""


def test_lock_changes_reports_only_crates_whose_versions_moved():
    before = _LOCK.format(pc="0.13.4")
    after = _LOCK.format(pc="0.13.5")
    assert autofix.lock_changes(before, after) == [("pulldown-cmark", ["0.13.4"], ["0.13.5"])]


def test_lock_changes_keeps_multi_version_crates_apart_and_reads_crlf():
    before = _LOCK.format(pc="0.13.4").replace("\n", "\r\n")
    after = before.replace('version = "2.6.0"', 'version = "2.6.1"')
    assert autofix.lock_changes(before, after) == [("bitflags", ["2.6.0"], ["2.6.1"])]


# --- the advisory pass ---------------------------------------------------------


def _scripted_deny(monkeypatch, rounds):
    calls = iter(rounds)
    monkeypatch.setattr(autofix, "_deny", lambda _root, *_checks: next(calls))


def test_advisory_pass_updates_each_flagged_spec_and_rechecks(monkeypatch, tmp_path):
    _scripted_deny(monkeypatch, [[_finding()], []])
    updated = []
    monkeypatch.setattr(autofix, "_cargo_update", lambda _root, spec: updated.append(spec))
    result = autofix.Result(base="abc")
    autofix._advisory_pass(tmp_path, result)
    assert updated == ["pulldown-cmark@0.13.4"]
    assert result.initial == [_finding()]


def test_advisory_pass_does_not_retry_a_spec_cargo_cannot_move(monkeypatch, tmp_path):
    stuck = _finding("crypto-bigint", "0.5.5", "RUSTSEC-2026-0387")
    _scripted_deny(monkeypatch, [[stuck], [stuck], [stuck]])
    updated = []
    monkeypatch.setattr(autofix, "_cargo_update", lambda _root, spec: updated.append(spec))
    autofix._advisory_pass(tmp_path, autofix.Result(base="abc"))
    assert updated == ["crypto-bigint@0.5.5"]


def test_advisory_pass_follows_a_fix_that_pulls_in_another_flagged_crate(monkeypatch, tmp_path):
    first = _finding("a", "1.0.0", "RUSTSEC-2026-0001")
    second = _finding("b", "2.0.0", "RUSTSEC-2026-0002")
    _scripted_deny(monkeypatch, [[first], [second], []])
    updated = []
    monkeypatch.setattr(autofix, "_cargo_update", lambda _root, spec: updated.append(spec))
    autofix._advisory_pass(tmp_path, autofix.Result(base="abc"))
    assert updated == ["a@1.0.0", "b@2.0.0"]


def test_recheck_explains_an_advisory_cargo_update_could_not_clear(monkeypatch, tmp_path):
    stuck = autofix.Finding(
        check="vulnerability",
        message="timing variability",
        crate="crypto-bigint",
        version="0.5.5",
        advisory="RUSTSEC-2026-0387",
        solution="Upgrade to >=0.7.0",
        path=("rsa 0.9.8", "ovstorage-plugin-gcs 0.4.0"),
    )
    monkeypatch.setattr(autofix, "_deny", lambda _root, *_checks: [stuck])
    monkeypatch.setattr(autofix._notices, "verify_clean", lambda: None)
    monkeypatch.setattr(
        autofix.subprocess, "run", lambda args, **_kw: subprocess.CompletedProcess(args, 0)
    )
    result = autofix.Result(base="abc")
    autofix._recheck(tmp_path, result)
    [line] = result.residual
    assert "RUSTSEC-2026-0387" in line
    assert "timing variability. `cargo update -p crypto-bigint@0.5.5` found no semver-compatible release" in line
    assert "Upgrade to >=0.7.0" in line
    assert "rsa 0.9.8 ← ovstorage-plugin-gcs 0.4.0" in line


# --- report and title ----------------------------------------------------------


def _fixed_result(base="abc1234"):
    result = autofix.Result(base=base, initial=[_finding()])
    result.lock_changes = [("pulldown-cmark", ["0.13.4"], ["0.13.5"])]
    result.regenerated = ["notices"]
    return result


_DESCRIPTIONS = {"notices": "the `THIRD_PARTY_NOTICES.md` dependency table"}


def test_title_names_the_crate_and_the_advisory():
    assert autofix.title(_fixed_result()) == "fix(deps): update pulldown-cmark for RUSTSEC-2026-0414"


def test_title_for_a_regeneration_alone():
    result = autofix.Result(base="abc", regenerated=["rustfmt", "taplo"])
    assert autofix.title(result) == "chore: rerun verify's regenerators (rustfmt, taplo)"


def test_report_lists_the_bump_with_its_advisory_and_nothing_still_failing():
    report = autofix.render(_fixed_result(), _DESCRIPTIONS)
    assert "`pulldown-cmark` 0.13.4 → 0.13.5, clearing [RUSTSEC-2026-0414]" in report
    assert "Regenerated the `THIRD_PARTY_NOTICES.md` dependency table." in report
    assert "Nothing among the gates this task re-checks" in report


def test_report_digest_ignores_the_base_commit_but_not_the_findings():
    def digest(report):
        return re.match(r"<!-- verify-autofix digest=(\w+) -->", report).group(1)

    one = digest(autofix.render(_fixed_result("aaaaaaa"), _DESCRIPTIONS))
    two = digest(autofix.render(_fixed_result("bbbbbbb"), _DESCRIPTIONS))
    stuck = _fixed_result("aaaaaaa")
    stuck.residual = ["cargo-deny: something"]
    assert one == two
    assert digest(autofix.render(stuck, _DESCRIPTIONS)) != one


def test_a_finding_still_present_is_not_reported_as_cleared():
    result = _fixed_result()
    result.final_deny = [_finding()]
    assert result.cleared() == []


def test_an_advisory_still_flagged_after_a_version_move_is_not_cleared():
    # `cargo update` moved the crate, but the advisory's fix is a newer major,
    # so the re-check flags the same advisory on the new version.
    result = _fixed_result()
    result.lock_changes = [("pulldown-cmark", ["0.13.4"], ["0.13.9"])]
    result.final_deny = [_finding(version="0.13.9")]
    assert result.cleared() == []
    report = autofix.render(result, _DESCRIPTIONS)
    assert "`pulldown-cmark` 0.13.4 → 0.13.9\n" in report
    assert "clearing" not in report
    assert autofix.title(result) == "fix(deps): update pulldown-cmark for cargo-deny"


# --- the targets the workflow trusts this module with ------------------------


def test_every_mechanical_target_is_a_verify_prerequisite():
    makefile = (Path(__file__).resolve().parents[3] / "Makefile").read_text(encoding="utf-8")
    match = re.search(r"^verify:((?:[^\n]*\\\n)*[^\n]*)$", makefile, re.MULTILINE)
    assert match, "no verify target in the Makefile"
    prerequisites = match.group(1).replace("\\\n", " ").split()
    missing = [t for t in autofix.MECHANICAL_TARGETS if t not in prerequisites]
    assert missing == [], f"verify no longer runs {missing}; update MECHANICAL_TARGETS"
