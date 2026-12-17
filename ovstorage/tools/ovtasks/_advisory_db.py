# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fetch the RustSec advisory database and the locked crates for `cargo deny`, retrying.

`cargo deny check` fetches the database and checks against it in one step. A
fetch that fails then fails the required `verify` job on a pull request whose
change has nothing to do with it, and cargo-deny reports a follow-on error (a
missing database directory) instead of the fetch. `make cargo-deny` runs this
first and then `cargo deny --offline check`, so the check reads the database
this step fetched.

`--offline` is the only way cargo-deny 0.20.0 and later offers to keep the
check from fetching the database, and it also runs cargo itself offline: the
check's `cargo metadata --offline` fails when a crate `Cargo.lock` names is not
in the local registry cache. So this step fetches the crates as well (`cargo
deny fetch db index`; `index` runs `cargo fetch`), and a failure of either
fetch fails the attempt.

An attempt counts only when the database was refreshed: cargo-deny 0.19 exited
zero after a failed git fetch when a database already existed, so the exit code
alone is not taken as proof of a fresh copy. Git truncates the database's
`FETCH_HEAD` when a fetch starts and writes the fetched refs into it only when
the fetch succeeds, so a failed fetch leaves a new but empty file. An attempt therefore
succeeds when it exits zero and a database under `$CARGO_HOME/advisory-dbs`
either appeared during the attempt (a first clone) or has a `FETCH_HEAD` that
is at least as new as the attempt and names what was fetched.

A refreshed `FETCH_HEAD` is not yet a refreshed database: `cargo deny check`
reads the checked-out files, and cargo-deny 0.19 exited zero when it fetched the
new commits but could not move the checkout onto them (for example past a
`.git/index.lock` an interrupted run left behind). The checkout then stays at
an old commit on every later run while each fetch looks successful, and the
check passes against advisories that are weeks old. So after a fetch, every
database the attempt refreshed must have the remote's current default branch
checked out. Local refs cannot say what that is: a lock an interrupted run left
on a remote-tracking ref keeps it at the old commit, and a cached
`refs/remotes/<remote>/HEAD` can still name a retired default branch. So the
remote itself names its default branch and that branch's tip (`git ls-remote
--symref <remote> HEAD`), and the checkout must be that tip, or the commit this
fetch recorded in `FETCH_HEAD` for that same branch, in case the remote moved on
after the fetch. Git resolves `HEAD`, so any ref storage (files, packed-refs,
reftable) works, and this step needs a `git` executable.

Only a confirmed mismatch makes a database stale: a checkout git cannot read, or
one that is neither the served tip nor the commit this fetch recorded for the
branch. That is an error at once, not a retried attempt, because the next fetch
would leave it just as stuck; only this error advises deleting the database.
When the comparison cannot be made, the attempt fails and is retried like a
failed fetch: git cannot ask the remote (a network blip, or a proxy or
credential setup the git CLI does not share with cargo-deny's own fetch), or the
checkout is not the served tip and the fetch recorded no commit to compare it
with. A first clone records none, as it writes no `FETCH_HEAD`, and the remote
may have moved on since; the retry fetches into that clone and so records one.
A database left unconfirmed is compared again on every later attempt until a
comparison settles it, even when that attempt refreshed only another database
or the database has disappeared since.
A `git` that cannot be run at all is an error of its own, not a stale database.

A failed attempt is retried with a growing pause, except when cargo-deny's
error names `deny.toml`: `cargo deny fetch` loads the configuration first, and
a configuration it cannot load is not a fetch failure and is not retried. When
every attempt fails, the error points at cargo-deny's own message instead of
guessing the cause. The check never runs against a database this run did not
refresh.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

from _repo import TaskError, eprint, repo_root

FETCH = ("cargo", "deny", "fetch", "db", "index")
CONFIG = "deny.toml"
ATTEMPTS = 4
# Seconds before the second attempt; each later pause is one step longer.
PAUSE_STEP = 15.0
# File times are coarser than the clock on some filesystems.
TIME_SLACK = 2.0


def cargo_home() -> Path:
    home = os.environ.get("CARGO_HOME")
    return Path(home) if home else Path.home() / ".cargo"


def databases(home: Path) -> set[Path]:
    """The advisory database checkouts under `home`."""
    return {git.parent for git in (home / "advisory-dbs").glob("*/.git")}


def refreshed_since(home: Path, started: float, before: set[Path]) -> bool:
    """Whether an advisory database under `home` was fetched at or after `started`:
    one that was not in `before` (a first clone), or one whose `FETCH_HEAD` is that
    new and lists a fetched ref. A fetch that failed leaves `FETCH_HEAD` new and empty."""
    for database in databases(home):
        if database not in before:
            return True
        fetch_head = database / ".git" / "FETCH_HEAD"
        if not fetch_head.is_file():
            continue
        status = fetch_head.stat()
        if status.st_mtime >= started - TIME_SLACK and status.st_size > 0 and fetch_head.read_text("utf-8", "replace").strip():
            return True
    return False


def _git(database: Path, *args: str) -> tuple[bool, str]:
    """Run git on `database`'s own repository: whether it succeeded, and its output
    (its error when it failed). `--git-dir` keeps git from falling through to an
    enclosing repository when the database's is unreadable, and git never prompts
    for credentials. A git that cannot be run says nothing about the database, so
    it raises instead."""
    try:
        completed = subprocess.run(
            ["git", f"--git-dir={database / '.git'}", *args],
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as error:
        raise TaskError(
            f"the advisory fetch compares each database's checkout with its remote using git, "
            f"and git could not be run ({error}). Put a `git` executable on PATH and rerun."
        ) from error
    if completed.returncode != 0:
        return False, completed.stderr.strip() or f"`git {' '.join(args)}` exited {completed.returncode}"
    return True, completed.stdout.strip()


def _remote(database: Path) -> str | None:
    """The remote `database` fetches from: its branch's remote, else its only remote."""
    ok, branch = _git(database, "symbolic-ref", "--quiet", "--short", "HEAD")
    if ok and branch:
        ok, remote = _git(database, "config", f"branch.{branch}.remote")
        if ok and remote and remote != ".":
            return remote
    ok, out = _git(database, "remote")
    remotes = out.split() if ok else []
    return remotes[0] if len(remotes) == 1 else None


def _remote_tip(database: Path, remote: str) -> tuple[str, str | None] | str:
    """`(commit, branch)`: what `remote` serves as `HEAD` now, and the branch its
    `HEAD` names (None when the server does not say); or why git cannot tell."""
    ok, out = _git(database, "ls-remote", "--symref", remote, "HEAD")
    if not ok:
        return f"git cannot ask {remote} for its HEAD: {out}"
    commit, branch = None, None
    for line in out.splitlines():
        value, _, name = line.partition("\t")
        if name != "HEAD":
            continue
        if value.startswith("ref: refs/heads/"):
            branch = value[len("ref: refs/heads/") :]
        elif value:
            commit = value
    if commit is None:
        return f"{remote} names no HEAD commit"
    return commit, branch


def _fetched(database: Path, branch: str | None) -> str | None:
    """The commit this fetch recorded in `FETCH_HEAD` for the remote's `branch`.
    `FETCH_HEAD` is a file git writes on every fetch, whatever the ref storage; an
    entry reads `<commit> TAB <not-for-merge or empty> TAB branch '<name>' of <url>`,
    and one fetch names one remote."""
    fetch_head = database / ".git" / "FETCH_HEAD"
    if branch is None or not fetch_head.is_file():
        return None
    for line in fetch_head.read_text("utf-8", "replace").splitlines():
        fields = line.split("\t")
        if len(fields) == 3 and fields[2].startswith(f"branch '{branch}' of "):
            return fields[0]
    return None


def _refreshed(home: Path, started: float, before: set[Path]) -> list[Path]:
    """The databases under `home` an attempt that began at `started` refreshed:
    ones not in `before` (a first clone) and ones whose `FETCH_HEAD` is that new."""
    refreshed = []
    for database in sorted(databases(home)):
        fetch_head = database / ".git" / "FETCH_HEAD"
        if database not in before or (fetch_head.is_file() and fetch_head.stat().st_mtime >= started - TIME_SLACK):
            refreshed.append(database)
    return refreshed


def check_checkouts(checkouts: Iterable[Path]) -> tuple[list[str], dict[Path, str]]:
    """`(stale, unconfirmed)`: one line per database in `checkouts` whose checkout is
    confirmed wrong, and each database whose checkout could not be compared, with
    its line. A checkout is right when it is what its remote serves as `HEAD`
    now, or what this fetch recorded for that branch. It is confirmed wrong when
    git cannot resolve it or name its remote, or when it is neither commit and the
    fetch recorded one. It is unconfirmed when git cannot get the remote's tip, or
    when it is not that tip and the fetch recorded nothing for the branch, or when
    it is gone. None is skipped."""
    stale: list[str] = []
    unconfirmed: dict[Path, str] = {}
    for database in checkouts:
        if not (database / ".git").is_dir():
            unconfirmed[database] = f"{database}: is gone, so nothing confirms the database `cargo deny check` reads"
            continue
        lock = database / ".git" / "index.lock"
        blocker = f"; {lock} is present" if lock.exists() else ""
        ok, head = _git(database, "rev-parse", "--verify", "HEAD^{commit}")
        if not ok:
            stale.append(f"{database}: git cannot resolve the checked-out commit ({head}){blocker}")
            continue
        remote = _remote(database)
        if remote is None:
            stale.append(f"{database}: cannot tell which remote it fetches from (no branch remote, not exactly one remote)")
            continue
        tip = _remote_tip(database, remote)
        if isinstance(tip, str):
            unconfirmed[database] = f"{database}: {tip}{blocker}"
            continue
        served, branch = tip
        fetched = _fetched(database, branch)
        if head in (served, fetched):
            continue
        where = f"{remote}'s {branch or 'HEAD'} is {served[:12]}"
        if fetched is None:
            unconfirmed[database] = (
                f"{database}: {where} but {head[:12]} is checked out, and this fetch recorded no commit "
                f"for that branch to tell a stuck checkout from a remote that moved on{blocker}"
            )
            continue
        if fetched != served:
            where += f" (this fetch recorded {fetched[:12]})"
        stale.append(f"{database}: {where} but {head[:12]} is checked out{blocker}")
    return stale, unconfirmed


def _run(command: Sequence[str]) -> tuple[int, str]:
    """Run one fetch, passing its stderr through, and return its exit code and stderr."""
    completed = subprocess.run(list(command), cwd=str(repo_root()), stderr=subprocess.PIPE)
    stderr = completed.stderr.decode("utf-8", "replace")
    sys.stderr.write(stderr)
    sys.stderr.flush()
    return completed.returncode, stderr


def fetch(
    command: Sequence[str] = FETCH,
    home: Path | None = None,
    sleep: Callable[[float], None] = time.sleep,
    attempts: int = ATTEMPTS,
) -> int:
    """Fetch the database and the crates, returning the attempt that refreshed the database."""
    home = cargo_home() if home is None else home
    # Databases a comparison left unconfirmed, compared again on every later check,
    # present or not.
    pending: dict[Path, str] = {}
    unconfirmed: list[str] = []
    for attempt in range(1, attempts + 1):
        started = time.time()
        before = databases(home)
        code, stderr = _run(command)
        unconfirmed = []
        if code == 0 and refreshed_since(home, started, before):
            checkouts = set(_refreshed(home, started, before)) | pending.keys()
            stale, pending = check_checkouts(sorted(checkouts))
            if stale:
                raise TaskError(
                    "the RustSec advisory database was fetched but its checkout is not the "
                    "remote's current commit, so `cargo deny check` could read an older "
                    "database:\n  "
                    + "\n  ".join(stale)
                    + "\nIf no other cargo-deny run is using it, delete that directory and "
                    "rerun; the next fetch clones the database again."
                )
            if not pending:
                return attempt
            unconfirmed = list(pending.values())
            why = "refreshed the database but its checkout could not be confirmed: " + "; ".join(unconfirmed)
        elif code != 0 and CONFIG in stderr:
            raise TaskError(
                f"`{' '.join(command)}` could not load {CONFIG}; its error is above. "
                "This is not a fetch failure, so it is not retried."
            )
        else:
            why = (
                f"exited {code}"
                if code != 0
                else f"exited 0 without refreshing a database under {home / 'advisory-dbs'}"
            )
        if attempt < attempts:
            eprint(f"`{' '.join(command)}` {why} (attempt {attempt} of {attempts}); retrying")
            sleep(PAUSE_STEP * attempt)
    if unconfirmed:
        raise TaskError(
            f"the RustSec advisory database was fetched, but after {attempts} attempts its "
            "checkout still could not be compared with the remote's current commit:\n  "
            + "\n  ".join(unconfirmed)
            + "\nNone of this shows the checkout is stale. A line that names git or the network "
            "means the git CLI cannot ask the remote: check its proxy and credentials, which "
            "cargo-deny's own fetch does not use, and rerun."
        )
    raise TaskError(
        f"could not fetch the RustSec advisory database and the locked crates after {attempts} "
        f"attempts (the last one {why}); cargo-deny's error, if any, is above. If it names the "
        "network or git, rerun the job; otherwise fix what it names."
    )
