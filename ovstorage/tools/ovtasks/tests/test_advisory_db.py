# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The advisory database fetch `make cargo-deny` runs before the check.

The fetch command is a real subprocess here: a script that stands in for
`cargo deny fetch db index` and does what each case needs to a real git clone of a
local stand-in for the database's upstream.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import time

import pytest

import _advisory_db as db
from _repo import TaskError, repo_root

pytestmark = [
    pytest.mark.skipif(sys.platform == "win32", reason="the stand-in fetch is a POSIX shell script"),
    pytest.mark.skipif(shutil.which("git") is None, reason="the database is a git clone"),
]

DATABASE = "advisory-db-0123456789abcdef"


def _git(*args, cwd):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=cwd,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _ref_format(ref_format):
    """The `git init`/`git clone` arguments for `ref_format`; none for git's default."""
    return [f"--ref-format={ref_format}"] if ref_format else []


def _reftable_supported():
    probe = subprocess.run(["git", "init", "-h"], capture_output=True, text=True)
    return "--ref-format" in probe.stdout + probe.stderr


REF_FORMATS = [
    None,
    pytest.param(
        "reftable",
        marks=pytest.mark.skipif(
            shutil.which("git") is None or not _reftable_supported(),
            reason="this git has no reftable support (`--ref-format`, git 2.45+)",
        ),
    ),
]


def _remote(tmp_path, ref_format=None):
    """A stand-in for the database's upstream repository, with one commit."""
    remote = tmp_path / "remote"
    remote.mkdir()
    _git("init", "-q", *_ref_format(ref_format), cwd=remote)
    (remote / "advisory.md").write_text("one\n", encoding="utf-8")
    _git("add", "-A", cwd=remote)
    _git("commit", "-q", "-m", "one", cwd=remote)
    return remote


def _advance(remote):
    """Give `remote` a commit its clones have not fetched."""
    path = remote / "advisory.md"
    path.write_text(path.read_text(encoding="utf-8") + "more\n", encoding="utf-8")
    _git("commit", "-q", "-am", "more", cwd=remote)


def _clone(tmp_path, ref_format=None):
    """`(remote, home, database)`: an advisory database cloned under `home` from
    `remote`, its `FETCH_HEAD` last written an hour ago."""
    remote = _remote(tmp_path, ref_format)
    home = tmp_path / "home"
    database = home / "advisory-dbs" / DATABASE
    database.parent.mkdir(parents=True)
    _git("clone", "-q", *_ref_format(ref_format), str(remote), str(database), cwd=tmp_path)
    _git("fetch", "-q", "origin", cwd=database)
    old = time.time() - 3600
    os.utime(database / ".git" / "FETCH_HEAD", (old, old))
    return remote, home, database


def _fetcher(tmp_path, body):
    """A stand-in fetch command running `body`; `$COUNT` is the file counting its runs."""
    count = tmp_path / "count"
    script = tmp_path / "fetch.sh"
    script.write_text(f'#!/bin/sh\nCOUNT="{count}"\necho run >> "$COUNT"\n{body}\n', encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return [str(script)], count


def _runs(count):
    return len(count.read_text(encoding="utf-8").splitlines())


def _fast_forward(database, then=""):
    """A stand-in body that fetches and moves the checkout, as a working cargo-deny
    does, then runs `then`."""
    moved = f'git -C "{database}" fetch -q origin && git -C "{database}" merge -q --ff-only "@{{upstream}}"'
    return f"{moved}{f' && {then}' if then else ''}; exit 0"


def _commit_on(remote):
    """A stand-in command giving `remote` a commit its clones have not fetched."""
    return (
        f'echo later >> "{remote / "advisory.md"}" && '
        f'git -C "{remote}" -c user.name=t -c user.email=t@example.invalid commit -q -am later'
    )


def _default_branch(remote):
    out = subprocess.run(["git", "-C", str(remote), "symbolic-ref", "--short", "HEAD"], capture_output=True, text=True)
    return out.stdout.strip()


STALE = r"is not the\s+remote's current commit(?s:.*)but \w+ is checked out"


def test_a_fetch_that_refreshes_the_database_is_not_repeated(tmp_path):
    remote, home, database = _clone(tmp_path)
    _advance(remote)
    command, count = _fetcher(tmp_path, _fast_forward(database))
    pauses = []
    assert db.fetch(command, home, pauses.append) == 1
    assert _runs(count) == 1
    assert pauses == []


def test_a_transient_failure_is_retried_after_a_growing_pause(tmp_path):
    remote, home, database = _clone(tmp_path)
    _advance(remote)
    command, count = _fetcher(
        tmp_path,
        f'if [ "$(wc -l < "$COUNT")" -lt 3 ]; then echo "fatal: unable to access the remote" >&2; exit 1; fi\n'
        + _fast_forward(database),
    )
    pauses = []
    assert db.fetch(command, home, pauses.append) == 3
    assert _runs(count) == 3
    assert pauses == [db.PAUSE_STEP, db.PAUSE_STEP * 2]


def test_a_git_fetch_that_fails_is_not_taken_for_a_refresh(tmp_path):
    # Git truncates FETCH_HEAD when a fetch starts, so a failed one leaves it
    # new and empty. The stand-in exits zero either way, as cargo-deny 0.19
    # does over an existing database.
    _, home, database = _clone(tmp_path)
    fetch_head = database / ".git" / "FETCH_HEAD"
    unreachable = tmp_path / "no-such-remote"
    failing, failing_count = _fetcher(tmp_path, f'git -C "{database}" fetch -q "{unreachable}" 2>/dev/null; exit 0')
    with pytest.raises(TaskError, match="exited 0 without refreshing a database"):
        db.fetch(failing, home, lambda _: None)
    assert _runs(failing_count) == db.ATTEMPTS
    assert fetch_head.read_text(encoding="utf-8") == ""

    working = tmp_path / "working"
    working.mkdir()
    succeeding, succeeding_count = _fetcher(working, f'git -C "{database}" fetch -q origin; exit 0')
    assert db.fetch(succeeding, home, lambda _: None) == 1
    assert _runs(succeeding_count) == 1


@pytest.mark.parametrize("ref_format", REF_FORMATS)
def test_a_fetch_that_left_the_old_commit_checked_out_is_an_error(tmp_path, ref_format):
    # cargo-deny 0.19 exits zero when it fetched new commits but could not move
    # the checkout onto them, e.g. past an `index.lock` an interrupted run left.
    # Git resolves both commits, so a reftable clone is checked like any other.
    remote, home, database = _clone(tmp_path, ref_format)
    _advance(remote)
    (database / ".git" / "index.lock").touch()

    stuck, stuck_count = _fetcher(tmp_path, f'git -C "{database}" fetch -q origin; exit 0')
    with pytest.raises(TaskError, match=STALE) as raised:
        db.fetch(stuck, home, lambda _: None)
    assert f"{database / '.git' / 'index.lock'} is present" in str(raised.value)
    # Retrying would leave the checkout just as stuck.
    assert _runs(stuck_count) == 1
    assert "delete that directory" in str(raised.value)

    (database / ".git" / "index.lock").unlink()
    working = tmp_path / "working"
    working.mkdir()
    moving, moving_count = _fetcher(working, _fast_forward(database))
    assert db.fetch(moving, home, lambda _: None) == 1
    assert _runs(moving_count) == 1


@pytest.mark.parametrize("ref_format", REF_FORMATS)
def test_a_fast_forwarded_checkout_passes_in_any_ref_storage(tmp_path, ref_format):
    remote, home, database = _clone(tmp_path, ref_format)
    _advance(remote)
    command, count = _fetcher(tmp_path, _fast_forward(database))
    assert db.fetch(command, home, lambda _: None) == 1
    assert _runs(count) == 1


def test_a_detached_checkout_is_compared_with_what_the_remote_serves(tmp_path):
    # On a detached HEAD a fetch with the configured pattern refspec marks no
    # ref for merge in FETCH_HEAD; the checkout is still compared.
    remote, home, database = _clone(tmp_path)
    _git("checkout", "-q", "--detach", cwd=database)
    _advance(remote)
    (database / ".git" / "index.lock").touch()
    stuck, stuck_count = _fetcher(tmp_path, f'git -C "{database}" fetch -q origin; exit 0')
    with pytest.raises(TaskError, match=STALE):
        db.fetch(stuck, home, lambda _: None)
    assert _runs(stuck_count) == 1
    fetched = (database / ".git" / "FETCH_HEAD").read_text(encoding="utf-8").splitlines()
    assert fetched and all("\tnot-for-merge\t" in line for line in fetched)

    (database / ".git" / "index.lock").unlink()
    working = tmp_path / "working"
    working.mkdir()
    moving, _ = _fetcher(
        working, f'git -C "{database}" fetch -q origin && git -C "{database}" checkout -q --detach origin/HEAD; exit 0'
    )
    assert db.fetch(moving, home, lambda _: None) == 1


def test_a_locked_remote_tracking_ref_does_not_hide_a_stale_checkout(tmp_path):
    # A lock an interrupted run left on the tracking ref keeps it, and so the
    # checkout's upstream, at the old commit; the two still agree.
    remote, home, database = _clone(tmp_path)
    branch = _default_branch(remote)
    (database / ".git" / "refs" / "remotes" / "origin" / f"{branch}.lock").touch()
    _advance(remote)
    command, count = _fetcher(tmp_path, _fast_forward(database).replace(" && ", "; "))
    with pytest.raises(TaskError, match=STALE):
        db.fetch(command, home, lambda _: None)
    assert _runs(count) == 1
    ok = subprocess.run(["git", "-C", str(database), "rev-parse", "HEAD", "@{upstream}"], capture_output=True, text=True)
    head, upstream = ok.stdout.split()
    assert head == upstream


def test_a_cached_remote_head_naming_a_retired_branch_does_not_hide_a_stale_checkout(tmp_path):
    # The remote's default branch moved on, but the clone's cached origin/HEAD
    # still names an old branch whose tip is checked out.
    remote, home, database = _clone(tmp_path)
    _git("branch", "retired", cwd=remote)
    _git("fetch", "-q", "origin", cwd=database)
    _git("remote", "set-head", "origin", "retired", cwd=database)
    _git("config", "remote.origin.followRemoteHEAD", "never", cwd=database)
    _git("checkout", "-q", "--detach", "origin/HEAD", cwd=database)
    _advance(remote)
    command, count = _fetcher(
        tmp_path, f'git -C "{database}" fetch -q origin && git -C "{database}" checkout -q --detach origin/HEAD; exit 0'
    )
    with pytest.raises(TaskError, match=STALE):
        db.fetch(command, home, lambda _: None)
    assert _runs(count) == 1


def test_a_remote_that_moves_on_after_the_fetch_is_tolerated(tmp_path):
    # The checkout is what this fetch recorded for the branch, though the
    # remote has a newer commit by the time it is asked.
    remote, home, database = _clone(tmp_path)
    _advance(remote)
    command, count = _fetcher(tmp_path, _fast_forward(database, _commit_on(remote)))
    assert db.fetch(command, home, lambda _: None) == 1
    assert _runs(count) == 1


UNCONFIRMED = r"checkout still could not be compared with the remote's current commit"


def _cargo_deny(database, first_clone_then=""):
    """A stand-in body that does what cargo-deny does: clone the database when it is
    absent, running `first_clone_then` after the clone, else fetch and move the
    checkout. Its remote is the `remote` beside the database's home."""
    remote = database.parents[2] / "remote"
    clone = f'mkdir -p "{database.parent}" && git clone -q "{remote}" "{database}"'
    if first_clone_then:
        clone += f" && {first_clone_then}"
    return f'if [ -d "{database}" ]; then {_fast_forward(database)}; fi\n{clone}; exit 0'


def test_a_remote_git_cannot_reach_after_the_fetch_is_retried(tmp_path):
    # The fetch succeeded, so a failure to ask the remote says nothing about the
    # checkout: the attempt fails and is retried like a failed fetch.
    remote, home, database = _clone(tmp_path)
    _advance(remote)
    gone = f"{remote}-gone"
    command, count = _fetcher(
        tmp_path,
        f'if [ -d "{gone}" ]; then mv "{gone}" "{remote}"; {_fast_forward(database)}; fi\n'
        + _fast_forward(database, f'mv "{remote}" "{gone}"'),
    )
    pauses = []
    assert db.fetch(command, home, pauses.append) == 2
    assert _runs(count) == 2
    assert pauses == [db.PAUSE_STEP]


@pytest.mark.parametrize("why", ["git cannot reach it", "it names no HEAD commit"])
def test_a_remote_that_cannot_be_compared_is_never_called_stale(tmp_path, monkeypatch, why):
    remote, home, database = _clone(tmp_path)
    _advance(remote)
    body = _fast_forward(database)
    if why == "git cannot reach it":
        # The git CLI is configured differently from the fetch, as when its proxy
        # or credentials differ from cargo-deny's own.
        monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
        monkeypatch.setenv("GIT_CONFIG_KEY_0", "protocol.file.allow")
        monkeypatch.setenv("GIT_CONFIG_VALUE_0", "never")
        body = f"unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0\n{body}"
        expected = "git cannot ask origin for its HEAD"
    else:
        _git("symbolic-ref", "HEAD", "refs/heads/unborn", cwd=remote)
        expected = "origin names no HEAD commit"
    command, count = _fetcher(tmp_path, body)
    pauses = []
    with pytest.raises(TaskError, match=UNCONFIRMED) as raised:
        db.fetch(command, home, pauses.append)
    assert _runs(count) == db.ATTEMPTS
    assert pauses == [db.PAUSE_STEP * n for n in range(1, db.ATTEMPTS)]
    message = str(raised.value)
    assert expected in message
    assert "delete that directory" not in message
    assert "None of this shows the checkout is stale" in message


@pytest.mark.parametrize("then", ["stays unreachable", "answers", "is deleted"])
def test_a_database_left_unconfirmed_is_compared_again_when_a_retry_refreshes_another(tmp_path, then):
    # A retry that refreshes only database B must not drop database A, which an
    # earlier attempt could not compare: A is compared until a comparison settles it.
    remote_a, home, database_a = _clone(tmp_path)
    (tmp_path / "b").mkdir()
    remote_b = _remote(tmp_path / "b")
    database_b = home / "advisory-dbs" / "advisory-db-fedcba9876543210"
    _git("clone", "-q", str(remote_b), str(database_b), cwd=tmp_path)
    _advance(remote_a)
    _advance(remote_b)
    gone = f"{remote_a}-gone"
    later = f'mv "{gone}" "{remote_a}"; ' if then == "answers" else ""
    fetch_b = f'git -C "{database_b}" fetch -q origin && git -C "{database_b}" merge -q --ff-only "@{{upstream}}"'
    command, count = _fetcher(
        tmp_path,
        f'if [ -d "{gone}" ]; then {later}{fetch_b}; exit 0; fi\n'
        + _fast_forward(database_a, f'mv "{remote_a}" "{gone}" && {fetch_b}'),
    )

    def pause(_):
        if then == "is deleted":
            shutil.rmtree(database_a, ignore_errors=True)
            return
        # The pause outlasts the file-time slack, so A's FETCH_HEAD is older
        # than the next attempt, as it is with the real pause.
        old = time.time() - 3600
        os.utime(database_a / ".git" / "FETCH_HEAD", (old, old))

    if then == "answers":
        assert db.fetch(command, home, pause) == 2
        assert _runs(count) == 2
        return
    with pytest.raises(TaskError, match=UNCONFIRMED) as raised:
        db.fetch(command, home, pause)
    assert _runs(count) == db.ATTEMPTS
    why = "is gone" if then == "is deleted" else "git cannot ask origin"
    assert f"{database_a}: {why}" in str(raised.value)
    assert str(database_b) not in str(raised.value)


def test_a_git_that_cannot_be_run_is_not_a_stale_database(tmp_path, monkeypatch):
    remote, home, database = _clone(tmp_path)
    _advance(remote)
    # The stand-in fetch keeps git, as cargo-deny's own fetch needs none.
    command, count = _fetcher(tmp_path, f'PATH="{os.environ["PATH"]}"; export PATH\n{_fast_forward(database)}')
    no_git = tmp_path / "no-git"
    no_git.mkdir()
    monkeypatch.setenv("PATH", str(no_git))
    with pytest.raises(TaskError, match=r"git could not be run .*Put a `git` executable on PATH") as raised:
        db.fetch(command, home, lambda _: None)
    assert _runs(count) == 1
    assert "delete that directory" not in str(raised.value)


def test_a_first_clone_counts_as_refreshed_and_is_compared(tmp_path):
    _remote(tmp_path)
    new = tmp_path / "home" / "advisory-dbs" / "advisory-db-fedcba9876543210"
    command, count = _fetcher(tmp_path, _cargo_deny(new))
    assert db.fetch(command, tmp_path / "home", lambda _: None) == 1
    assert _runs(count) == 1


def test_a_remote_that_moves_on_after_a_first_clone_is_tolerated(tmp_path):
    # A clone writes no FETCH_HEAD, so a checkout behind the remote's new tip
    # could be stuck or merely overtaken; the retry fetches and records which.
    remote = _remote(tmp_path)
    new = tmp_path / "home" / "advisory-dbs" / "advisory-db-fedcba9876543210"
    command, count = _fetcher(tmp_path, _cargo_deny(new, _commit_on(remote)))
    pauses = []
    assert db.fetch(command, tmp_path / "home", pauses.append) == 2
    assert _runs(count) == 2
    assert pauses == [db.PAUSE_STEP]


def test_a_first_clone_left_at_an_old_commit_is_an_error_once_a_fetch_records_the_tip(tmp_path):
    remote = _remote(tmp_path)
    _advance(remote)
    new = tmp_path / "home" / "advisory-dbs" / "advisory-db-fedcba9876543210"
    # The clone's checkout is an old commit, and the next run fetches but cannot
    # move it, as past an `index.lock`.
    command, count = _fetcher(
        tmp_path,
        f'if [ -d "{new}" ]; then git -C "{new}" fetch -q origin; exit 0; fi\n'
        f'mkdir -p "{new.parent}" && git clone -q "{remote}" "{new}" && git -C "{new}" reset -q --hard HEAD~1; exit 0',
    )
    with pytest.raises(TaskError, match=STALE) as raised:
        db.fetch(command, tmp_path / "home", lambda _: None)
    assert _runs(count) == 2
    assert "delete that directory" in str(raised.value)


def test_a_first_clone_that_is_not_a_repository_is_an_error(tmp_path):
    # Every refreshed database is compared; one git cannot read is never skipped.
    home = tmp_path / "home"
    new = home / "advisory-dbs" / "advisory-db-fedcba9876543210" / ".git"
    command, count = _fetcher(tmp_path, f'mkdir -p "{new}"')
    with pytest.raises(TaskError, match="git cannot resolve the checked-out commit"):
        db.fetch(command, home, lambda _: None)
    assert _runs(count) == 1


def test_an_exit_of_zero_that_left_the_database_stale_is_a_failed_attempt(tmp_path, capsys):
    # cargo-deny 0.19 exits zero when git's fetch fails and a database already exists.
    _, home, _ = _clone(tmp_path)
    command, count = _fetcher(tmp_path, "exit 0")
    pauses = []
    with pytest.raises(TaskError, match="exited 0 without refreshing a database"):
        db.fetch(command, home, pauses.append)
    assert _runs(count) == db.ATTEMPTS
    # No pause follows the last attempt.
    assert len(pauses) == db.ATTEMPTS - 1
    assert "exited 0 without refreshing" in capsys.readouterr().err


def test_a_lasting_failure_points_at_cargo_denys_own_error(tmp_path, capfd):
    _, home, _ = _clone(tmp_path)
    command, count = _fetcher(tmp_path, 'echo "fatal: unable to access the remote" >&2; exit 1')
    with pytest.raises(TaskError) as raised:
        db.fetch(command, home, lambda _: None)
    assert _runs(count) == db.ATTEMPTS
    message = str(raised.value)
    assert "could not fetch the RustSec advisory database" in message
    assert "cargo-deny's error, if any, is above" in message
    # The command's own stderr reaches the log.
    assert "fatal: unable to access the remote" in capfd.readouterr().err


def test_a_configuration_cargo_deny_cannot_load_is_not_retried(tmp_path):
    _, home, _ = _clone(tmp_path)
    command, count = _fetcher(
        tmp_path,
        "echo \"[ERROR] failed to parse config from '/repo/deny.toml': unexpected eof encountered\" >&2; exit 1",
    )
    pauses = []
    with pytest.raises(TaskError, match="could not load deny.toml.*not a fetch failure"):
        db.fetch(command, home, pauses.append)
    assert _runs(count) == 1
    assert pauses == []


def test_the_check_reads_only_the_database_the_fetch_step_fetched():
    recipe = []
    lines = (repo_root() / "Makefile").read_text(encoding="utf-8").splitlines()
    start = lines.index("cargo-deny:")
    for line in lines[start + 1 :]:
        if not line.startswith("\t"):
            break
        if not line.strip().startswith("#"):
            recipe.append(line.strip())
    assert recipe == ["$(OV)/fetch_advisory_db.py", "cargo deny --all-features --offline check"]


def test_the_fetch_step_fetches_what_an_offline_check_needs():
    # `--offline` keeps cargo off the network as well as cargo-deny, so the check
    # fails on a locked crate the registry cache lacks unless this step fetched it.
    assert db.FETCH[:3] == ("cargo", "deny", "fetch")
    assert set(db.FETCH[3:]) == {"db", "index"}


_INSTALL = re.compile(r"\b(?:binstall|cargo install)\b")
# The crate as a whole argument, so prose such as "cargo-deny," is not an install.
_CARGO_DENY = re.compile(r"(?<![\w-])cargo-deny(?=@|\s|$)(?:@(\S+)|\s+--version[ =](\S+))?")


def _cargo_deny_installs(text):
    """The version of every cargo-deny install in `text`, in either spelling
    (`cargo-deny@X`, `cargo-deny --version X`); "" for an install that names none."""
    versions = []
    for line in text.splitlines():
        if line.lstrip().startswith("#") or not _INSTALL.search(line):
            continue
        versions += [at or flag for at, flag in _CARGO_DENY.findall(line)]
    return versions


def test_both_spellings_of_a_cargo_deny_pin_are_read():
    text = (
        "run: cargo binstall --force taplo-cli@0.9.3 cargo-deny@0.19.9 cbindgen\n"
        "\tcargo install cargo-deny --version 0.19.9 --locked\n"
        "\tcargo install cargo-deny --version=0.19.8\n"
        "\tcargo install cargo-deny\n"
        "# cargo install cargo-deny@9.9.9\n"
        '\t@echo "install-tools: cargo install taplo-cli, cargo-deny, cbindgen"\n'
        "run: make cargo-deny\n"
    )
    assert _cargo_deny_installs(text) == ["0.19.9", "0.19.9", "0.19.8", ""]


def test_every_install_of_cargo_deny_is_the_version_the_recipe_is_written_for():
    # `--offline` before `check` is the spelling of cargo-deny 0.20.0 and later,
    # so the recipe and every place that installs the tool name one version.
    root = repo_root()
    if not (root / ".github" / "workflows").is_dir():
        pytest.skip("the public source export carries no workflows")
    local = _cargo_deny_installs((root / "Makefile").read_text(encoding="utf-8"))
    assert len(local) == 1 and local[0], "`make install-tools` pins cargo-deny"
    # Every install on every line counts, and an unpinned one counts as "".
    pins = [
        (workflow.name, version)
        for workflow in sorted((root / ".github" / "workflows").glob("*.yml"))
        for version in _cargo_deny_installs(workflow.read_text(encoding="utf-8"))
    ]
    assert pins, "the workflows install cargo-deny"
    assert {version for _, version in pins} == {local[0]}, pins
