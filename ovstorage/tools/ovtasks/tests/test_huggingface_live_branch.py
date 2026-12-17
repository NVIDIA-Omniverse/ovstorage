# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the run-branch script of the live Hugging Face write target.

Every request goes to a server on a loopback port. Each subprocess gets an
environment built here from nothing, so no token or repository the calling
shell exports can reach the script, and nothing here can reach the Hub.
"""

from __future__ import annotations

import http.server
import json
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import _huggingface_live_branch as branches
import pytest
import yaml
from _repo import TaskError

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools/ovtasks/huggingface_live_branch.py"
HARNESS = ROOT / "ovstorage-integration-tests/src/lib.rs"

TOKEN = "hf_unit-test-token-0123456789"
REPO = "acme/scratch"
# The bucket the prelude tests name. It shares the repository's id, as a
# bucket and a dataset of one name do on the Hub, and has routes of its own.
BUCKET = "acme/scratch"
BUCKET_SCRIPT = "huggingface_live_bucket.py"
# The scripts run as subprocesses read the real clock, so the ages below are
# measured from it.
NOW = int(time.time())
HOUR = 60 * 60
# The four shapes of a name the suite must never act on: the default branch,
# a full ref, the bare namespace, and a name outside the namespace.
FOREIGN_NAMES = ("main", "refs/heads/x", "ovstorage-it/", "scratch")


def branch(age_seconds: int, label: str, nonce: str = "0a1b2c3d") -> str:
    return f"ovstorage-it/{NOW - age_seconds}-{label}-{nonce}"


class Hub:
    """A loopback stand-in for the four Hub routes the script uses.

    Like the Hub, it answers 404 for every route of a repository it does not
    hold, the repository's own route included.

    It also holds one Storage Bucket, with the listing and the batch route
    the run-prefix script of the bucket target uses, so the live prelude can
    be run with both scripts against one server.

    ``repo`` and ``bucket`` name the one dataset and the one bucket it holds.
    A repository of the same name and another type is one it does not hold.
    """

    def __init__(self, repo: str = REPO, bucket: str = BUCKET) -> None:
        self.repo = repo
        self.bucket = bucket
        self.branches: list[str] = ["main"]
        # The keys of the bucket.
        self.bucket_keys: list[str] = []
        self.requests: list[tuple[str, str, str | None, object]] = []
        # Statuses to answer with instead of doing the work, keyed by
        # (method, route) where route is "repo", "refs" or "branch".
        self.fail: dict[tuple[str, str], int] = {}
        # Requests to do the work for and then hang up on without an answer,
        # keyed the same way.
        self.lose_answer: set[tuple[str, str]] = set()
        self.redirect_to: str | None = None
        hub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                return

            def _answer(self, status: int, body: object = None) -> None:
                raw = json.dumps({} if body is None else body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                bucket_prefix = f"/api/buckets/{hub.bucket}/"
                if self.path.startswith(bucket_prefix):
                    lines = [json.loads(line) for line in raw.decode().splitlines() if line]
                    hub.requests.append(
                        (self.command, self.path, self.headers.get("Authorization"), lines)
                    )
                    return self._bucket(self.path[len(bucket_prefix) :], lines)
                body = json.loads(raw) if raw else None
                hub.requests.append(
                    (self.command, self.path, self.headers.get("Authorization"), body)
                )
                if hub.redirect_to is not None and not self.path.startswith("/elsewhere"):
                    self.send_response(302)
                    self.send_header("Location", hub.redirect_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                prefix = f"/api/datasets/{hub.repo}/"
                if self.path == prefix.rstrip("/"):
                    status = hub.fail.get((self.command, "repo"))
                    if status is not None:
                        return self._answer(status, {"error": f"refused with {TOKEN}"})
                    if self.command == "GET":
                        return self._answer(200, {"id": hub.repo})
                    return self._answer(404)
                if not self.path.startswith(prefix):
                    return self._answer(404)
                rest = self.path[len(prefix) :]
                route = "refs" if rest == "refs" else "branch"
                status = hub.fail.get((self.command, route))
                if status is not None:
                    return self._answer(status, {"error": f"refused with {TOKEN}"})
                if (self.command, route) in hub.lose_answer:
                    if self.command == "POST" and rest.startswith("branch/"):
                        hub.branches.append(urllib.parse.unquote(rest[len("branch/") :]))
                    self.close_connection = True
                    return
                if self.command == "GET" and rest == "refs":
                    listed = [
                        {"name": name, "ref": f"refs/heads/{name}", "targetCommit": "0" * 40}
                        for name in hub.branches
                    ]
                    return self._answer(200, {"branches": listed, "tags": [], "converts": []})
                if rest.startswith("branch/") and "/" not in rest[len("branch/") :]:
                    name = urllib.parse.unquote(rest[len("branch/") :])
                    if self.command == "POST":
                        if name in hub.branches:
                            return self._answer(409)
                        hub.branches.append(name)
                        return self._answer(200)
                    if self.command == "DELETE":
                        if name not in hub.branches:
                            return self._answer(404)
                        hub.branches.remove(name)
                        return self._answer(200)
                return self._answer(404)

            def _bucket(self, rest: str, lines: list[dict[str, str]]) -> None:
                route = "tree" if rest.startswith("tree") else rest
                status = hub.fail.get((self.command, route))
                if status is not None:
                    return self._answer(status, {"error": f"refused with {TOKEN}"})
                if self.command == "GET" and rest.startswith("tree/"):
                    encoded, _, query = rest[len("tree/") :].partition("?")
                    prefix = urllib.parse.unquote(encoded)
                    listed: list[dict[str, str]] = []
                    for key in sorted(hub.bucket_keys):
                        if not key.startswith(prefix):
                            continue
                        below = key[len(prefix) :]
                        if "recursive=true" in query or "/" not in below:
                            listed.append({"type": "file", "path": key})
                            continue
                        entry = {"type": "directory", "path": prefix + below.split("/", 1)[0]}
                        if entry not in listed:
                            listed.append(entry)
                    return self._answer(200, listed)
                if self.command == "POST" and rest == "batch":
                    for line in lines:
                        if line["type"] == "deleteFile" and line["path"] in hub.bucket_keys:
                            hub.bucket_keys.remove(line["path"])
                    count = len(lines)
                    return self._answer(
                        200,
                        {"success": True, "processed": count, "succeeded": count, "failed": []},
                    )
                return self._answer(404)

            do_GET = do_POST = do_DELETE = _handle

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        # A short poll keeps `shutdown` from waiting half a second per test.
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def sent(self, method: str) -> list[str]:
        return [path for verb, path, _auth, _body in self.requests if verb == method]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@pytest.fixture
def hub():
    server = Hub()
    try:
        yield server
    finally:
        server.close()


def env_for(hub: Hub, **extra: str) -> dict[str, str]:
    """The whole environment of one script run: nothing is inherited."""

    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        branches.REPO_ID_VAR: REPO,
        branches.REPO_TYPE_VAR: "dataset",
        branches.TOKEN_VAR: TOKEN,
        branches.TEST_ENDPOINT_VAR: hub.endpoint,
    }
    env.update(extra)
    return {key: value for key, value in env.items() if value is not None}


def settings(hub: Hub) -> branches.Settings:
    return branches.settings_from_env(env_for(hub))


def run_script(hub: Hub, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        env=env_for(hub, **extra),
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


def path_of(name: str) -> str:
    return f"/api/datasets/{REPO}/branch/{urllib.parse.quote(name, safe='')}"


# === the naming scheme ===


def test_a_generated_name_carries_its_epoch_label_and_nonce() -> None:
    name = branches.new_branch_name("gh123.1.direct", NOW, "deadbeef")
    assert name == f"ovstorage-it/{NOW}-gh123.1.direct-deadbeef"
    assert name.startswith(branches.BRANCH_PREFIX)
    parsed = branches.parse_branch_name(name)
    assert parsed == branches.BranchName(name=name, epoch=NOW, label="gh123.1.direct")


def test_a_label_with_a_hyphen_still_parses() -> None:
    name = branches.new_branch_name("gh123.2.content-cache", NOW, "00ff00ff")
    parsed = branches.parse_branch_name(name)
    assert parsed is not None
    assert (parsed.epoch, parsed.label) == (NOW, "gh123.2.content-cache")


def test_two_names_of_one_label_and_second_differ() -> None:
    assert branches.new_branch_name("local.1", NOW) != branches.new_branch_name("local.1", NOW)


@pytest.mark.parametrize(
    "name",
    [
        "ovstorage-it/probe-123.1.direct",
        "ovstorage-it/1800000000-local.1",
        "ovstorage-it/1800000000--0a1b2c3d",
        "ovstorage-it/1800000000-local.1-0A1B2C3D",
        "ovstorage-it/1800000000-Local.1-0a1b2c3d",
        "ovstorage-it/x1800000000-local.1-0a1b2c3d",
        "ovstorage-it/1800000000-local.1-0a1b2c3d/more",
        "other/1800000000-local.1-0a1b2c3d",
    ],
)
def test_names_outside_the_scheme_do_not_parse(name: str) -> None:
    assert branches.parse_branch_name(name) is None


@pytest.mark.parametrize("label", ["", "Upper", "under_score", "a/b", "a b", "x" * 81])
def test_an_unusable_label_is_refused(label: str) -> None:
    with pytest.raises(TaskError):
        branches.new_branch_name(label, NOW)


def test_the_default_label_names_this_process_unless_one_is_given() -> None:
    assert re.fullmatch(r"local\.[0-9]+", branches.default_label({}))
    assert branches.default_label({branches.LABEL_VAR: "gh9.1.direct"}) == "gh9.1.direct"
    with pytest.raises(TaskError):
        branches.default_label({branches.LABEL_VAR: "Not Usable"})


def test_the_prefix_is_the_one_the_harness_enforces() -> None:
    declared = re.search(
        r'pub const HUGGINGFACE_WRITE_BRANCH_PREFIX: &str = "([^"]+)";',
        HARNESS.read_text(encoding="utf-8"),
    )
    assert declared is not None, "the harness no longer declares the branch prefix"
    assert branches.BRANCH_PREFIX == declared.group(1)
    assert branches.BRANCH_PREFIX.endswith("/")


# === names the script must never act on ===


@pytest.mark.parametrize("name", FOREIGN_NAMES)
def test_a_foreign_name_is_refused_before_any_request(hub: Hub, name: str) -> None:
    with pytest.raises(TaskError, match="refusing"):
        branches.delete_branch(settings(hub), name)
    assert hub.requests == []


@pytest.mark.parametrize("name", FOREIGN_NAMES)
def test_the_delete_command_refuses_a_foreign_name(hub: Hub, name: str) -> None:
    hub.branches.append("scratch")
    done = run_script(hub, "delete", name)
    assert done.returncode == 1
    assert "refusing" in done.stderr
    assert hub.requests == []
    assert hub.branches == ["main", "scratch"]


@pytest.mark.parametrize("name", ["ovstorage-it/a b", " ovstorage-it/x", "ovstorage-it/x\n"])
def test_a_name_with_whitespace_is_refused(hub: Hub, name: str) -> None:
    with pytest.raises(TaskError):
        branches.delete_branch(settings(hub), name)
    assert hub.requests == []


def test_a_sweep_never_selects_a_name_outside_the_namespace() -> None:
    names = ["main", "dev", "refs/heads/x", "ovstorage-it", branch(10 * HOUR, "local.1")]
    selected, unparsed = branches.select_for_sweep(
        names, label=None, older_than=6 * HOUR, now=NOW
    )
    assert selected == [branch(10 * HOUR, "local.1")]
    assert unparsed == []


# === create ===


def test_create_cuts_the_branch_from_main_and_prints_only_its_name(hub: Hub) -> None:
    done = run_script(hub, "create", **{branches.LABEL_VAR: "gh7.1.direct"})
    assert done.returncode == 0, done.stderr
    name = done.stdout.strip()
    assert done.stdout == name + "\n"
    parsed = branches.parse_branch_name(name)
    assert parsed is not None and parsed.label == "gh7.1.direct"
    assert hub.branches == ["main", name]

    posts = [request for request in hub.requests if request[0] == "POST"]
    assert len(posts) == 1
    _verb, path, auth, body = posts[0]
    # The name is one path segment: its slash is percent-encoded.
    assert path == path_of(name)
    assert "%2F" in path
    assert auth == f"Bearer {TOKEN}"
    assert body == {"startingPoint": "main"}


def test_create_without_a_label_names_the_creating_process(hub: Hub) -> None:
    done = run_script(hub, "create")
    assert done.returncode == 0, done.stderr
    parsed = branches.parse_branch_name(done.stdout.strip())
    assert parsed is not None and re.fullmatch(r"local\.[0-9]+", parsed.label)


def test_create_sweeps_stale_branches_of_any_label_first(hub: Hub) -> None:
    stale = branch(7 * HOUR, "gh1.1.direct")
    fresh = branch(5 * HOUR, "gh2.1.direct", "11111111")
    odd = "ovstorage-it/probe-1.1.direct"
    hub.branches += [stale, fresh, odd, "dev"]
    name = branches.create(settings(hub), "local.1", now=NOW, nonce="feedface")
    assert hub.branches == ["main", fresh, odd, "dev", name]
    assert hub.sent("DELETE") == [path_of(stale)]


@pytest.mark.parametrize("route", ["refs", "branch"])
def test_a_failed_stale_sweep_does_not_fail_create(hub: Hub, route: str) -> None:
    hub.branches.append(branch(7 * HOUR, "gh1.1.direct"))
    hub.fail[("GET" if route == "refs" else "DELETE", route)] = 500
    done = run_script(hub, "create")
    assert done.returncode == 0, done.stderr
    assert "warning" in done.stderr
    name = done.stdout.strip()
    assert done.stdout == name + "\n"
    assert name in hub.branches


@pytest.mark.parametrize("status", [401, 403, 409, 500])
def test_a_failed_create_exits_non_zero_and_prints_no_name(hub: Hub, status: int) -> None:
    hub.fail[("POST", "branch")] = status
    done = run_script(hub, "create")
    assert done.returncode == 1
    assert done.stdout == ""
    assert f"HTTP {status}" in done.stderr
    assert hub.branches == ["main"]


# === delete ===


def test_a_create_that_got_no_answer_names_the_branch_it_may_have_made(hub: Hub) -> None:
    hub.lose_answer.add(("POST", "branch"))
    done = run_script(hub, "create")
    assert done.returncode == 1
    assert done.stdout == ""
    # The Hub made the branch and the answer was lost.
    assert len(hub.branches) == 2
    name = hub.branches[1]
    assert f"creating branch {name} got no answer" in done.stderr
    assert f"huggingface_live_branch.py delete {name}" in done.stderr
    assert TOKEN not in done.stderr


def test_delete_removes_the_named_branch(hub: Hub) -> None:
    name = branch(60, "local.1")
    hub.branches.append(name)
    done = run_script(hub, "delete", name)
    assert done.returncode == 0, done.stderr
    assert done.stdout == ""
    assert hub.branches == ["main"]
    assert hub.sent("DELETE") == [path_of(name)]


def test_deleting_a_branch_that_is_gone_is_a_success(hub: Hub) -> None:
    name = branch(60, "local.1")
    done = run_script(hub, "delete", name)
    assert done.returncode == 0, done.stderr
    assert hub.sent("DELETE") == [path_of(name)]
    # The 404 is believed only because the repository answered this token.
    assert hub.sent("GET") == [f"/api/datasets/{REPO}"]
    assert done.stderr.strip() == f"already gone {name}: HTTP 404"
    assert "deleted" not in done.stderr
    assert branches.delete_branch(settings(hub), name) == 404


@pytest.mark.parametrize(
    "extra",
    [
        # The repository type left unset, so the script asks for a model.
        {branches.REPO_TYPE_VAR: None},
        {branches.REPO_TYPE_VAR: "model"},
        {branches.REPO_ID_VAR: "acme/another"},
    ],
)
def test_a_404_from_a_repository_the_caller_cannot_see_is_not_a_success(
    hub: Hub, extra: dict[str, str | None]
) -> None:
    name = branch(60, "local.1")
    hub.branches.append(name)
    done = run_script(hub, "delete", name, **extra)
    assert done.returncode == 1, done.stderr
    assert "deleted" not in done.stderr and "already gone" not in done.stderr
    assert "the branch may still exist" in done.stderr
    assert branches.REPO_TYPE_VAR in done.stderr
    assert name in hub.branches


@pytest.mark.parametrize("status", [401, 403, 404, 500])
def test_a_404_is_a_success_only_when_the_repository_answers_200(hub: Hub, status: int) -> None:
    name = branch(60, "local.1")
    hub.fail[("GET", "repo")] = status
    with pytest.raises(TaskError, match=f"the repository itself answered HTTP {status}"):
        branches.delete_branch(settings(hub), name)


def test_a_deleted_branch_needs_no_look_at_the_repository(hub: Hub) -> None:
    name = branch(60, "local.1")
    hub.branches.append(name)
    assert branches.delete_branch(settings(hub), name) == 200
    assert hub.sent("GET") == []


@pytest.mark.parametrize("status", [401, 429, 500])
def test_a_refused_delete_exits_non_zero(hub: Hub, status: int) -> None:
    name = branch(60, "local.1")
    hub.branches.append(name)
    hub.fail[("DELETE", "branch")] = status
    done = run_script(hub, "delete", name)
    assert done.returncode == 1
    assert f"HTTP {status}" in done.stderr
    assert name in hub.branches


def test_a_branch_outside_the_scheme_can_still_be_deleted_by_name(hub: Hub) -> None:
    name = "ovstorage-it/probe-1.1.direct"
    hub.branches.append(name)
    assert branches.delete_branch(settings(hub), name) == 200
    assert hub.branches == ["main"]


# === the record of created branches ===


def test_create_records_the_name_before_it_asks_for_the_branch(hub: Hub, tmp_path: Path) -> None:
    record = tmp_path / "branches"
    first = run_script(hub, "create", **{branches.RECORD_VAR: str(record)})
    assert first.returncode == 0, first.stderr
    # A create the Hub refuses is on record too: its answer may have been lost.
    hub.fail[("POST", "branch")] = 504
    second = run_script(hub, "create", **{branches.RECORD_VAR: str(record)})
    assert second.returncode == 1
    names = record.read_text(encoding="utf-8").splitlines()
    assert len(names) == 2 and names[0] == first.stdout.strip()
    assert all(branches.parse_branch_name(name) is not None for name in names)
    assert hub.branches == ["main", names[0]]


def test_create_without_a_record_variable_writes_no_file(hub: Hub, tmp_path: Path) -> None:
    done = run_script(hub, "create")
    assert done.returncode == 0, done.stderr
    assert branches.record_path(env_for(hub)) is None
    assert list(tmp_path.iterdir()) == []


def test_a_record_that_cannot_be_written_fails_create_before_any_request(
    hub: Hub, tmp_path: Path
) -> None:
    done = run_script(hub, "create", **{branches.RECORD_VAR: str(tmp_path / "missing" / "file")})
    assert done.returncode == 1
    assert done.stdout == ""
    assert branches.RECORD_VAR in done.stderr
    assert hub.requests == []


def test_delete_recorded_deletes_each_name_without_listing(hub: Hub, tmp_path: Path) -> None:
    mine = branch(60, "gh7.1.direct")
    gone = branch(90, "gh7.1.direct", "22222222")
    other = branch(60, "gh7.1.content-cache", "33333333")
    hub.branches += [mine, other]
    record = tmp_path / "branches"
    record.write_text(f"{mine}\n\n{gone}\n{mine}\n", encoding="utf-8")
    # The listing is refused, as it is to a token that may only write.
    hub.fail[("GET", "refs")] = 401
    done = run_script(hub, "delete-recorded", **{branches.RECORD_VAR: str(record)})
    assert done.returncode == 0, done.stderr
    assert hub.branches == ["main", other]
    # No listing: the one GET asks whether the repository is visible, for the
    # name that answered 404.
    assert hub.sent("GET") == [f"/api/datasets/{REPO}"]
    assert hub.sent("DELETE") == [path_of(mine), path_of(gone)]
    assert f"deleted {mine}: HTTP 200" in done.stdout
    assert f"already gone {gone}: HTTP 404" in done.stdout


def test_delete_recorded_with_nothing_on_record_needs_no_repository_or_token(
    hub: Hub, tmp_path: Path
) -> None:
    for record in (tmp_path / "never-written", tmp_path / "empty"):
        if record.name == "empty":
            record.write_text("\n", encoding="utf-8")
        done = run_script(
            hub,
            "delete-recorded",
            **{
                branches.RECORD_VAR: str(record),
                branches.REPO_ID_VAR: None,
                branches.TOKEN_VAR: None,
            },
        )
        assert done.returncode == 0, done.stderr
        assert "no branch is on record" in done.stdout
    assert hub.requests == []


def test_delete_recorded_reports_every_failure_and_exits_non_zero(
    hub: Hub, tmp_path: Path
) -> None:
    first = branch(60, "gh7.1.direct")
    second = branch(61, "gh7.1.direct", "44444444")
    hub.branches += [first, second]
    hub.fail[("DELETE", "branch")] = 500
    record = tmp_path / "branches"
    record.write_text(f"{first}\n{second}\n", encoding="utf-8")
    done = run_script(hub, "delete-recorded", **{branches.RECORD_VAR: str(record)})
    assert done.returncode == 1
    assert f"failed {first}" in done.stdout and f"failed {second}" in done.stdout
    assert "2 recorded branch(es) could not be deleted" in done.stderr
    assert TOKEN not in done.stdout + done.stderr


@pytest.mark.parametrize("name", FOREIGN_NAMES)
def test_delete_recorded_never_sends_a_foreign_name(hub: Hub, tmp_path: Path, name: str) -> None:
    mine = branch(60, "gh7.1.direct")
    hub.branches.append(mine)
    record = tmp_path / "branches"
    record.write_text(f"{name}\n{mine}\n", encoding="utf-8")
    done = run_script(hub, "delete-recorded", **{branches.RECORD_VAR: str(record)})
    assert done.returncode == 1
    assert hub.sent("DELETE") == [path_of(mine)]
    assert "main" in hub.branches


def test_delete_recorded_without_the_variable_is_an_error(hub: Hub) -> None:
    done = run_script(hub, "delete-recorded")
    assert done.returncode == 1
    assert branches.RECORD_VAR in done.stderr
    assert hub.requests == []


# === sweep ===


def sweep_fixture(hub: Hub) -> dict[str, str]:
    names = {
        "mine_old": branch(7 * HOUR, "gh5.1.direct", "aaaaaaaa"),
        "mine_new": branch(60, "gh5.1.direct", "bbbbbbbb"),
        "other_old": branch(7 * HOUR, "gh5.1.content-cache", "cccccccc"),
        "other_new": branch(60, "gh5.1.content-cache", "dddddddd"),
        "odd": "ovstorage-it/probe-5.1.direct",
    }
    hub.branches += [*names.values(), "dev"]
    return names


def test_a_sweep_by_label_alone_deletes_that_label_at_any_age(hub: Hub) -> None:
    names = sweep_fixture(hub)
    report = branches.sweep(settings(hub), label="gh5.1.direct", older_than=None, now=NOW)
    assert set(report.deleted) == {names["mine_old"], names["mine_new"]}
    assert report.unparsed == (names["odd"],)
    assert hub.branches == ["main", names["other_old"], names["other_new"], names["odd"], "dev"]


def test_a_label_matches_exactly_and_not_by_prefix(hub: Hub) -> None:
    sweep_fixture(hub)
    before = list(hub.branches)
    report = branches.sweep(settings(hub), label="gh5.1", older_than=None, now=NOW)
    assert report.deleted == ()
    assert hub.branches == before


def test_a_sweep_by_age_alone_deletes_every_label_older_than_it(hub: Hub) -> None:
    names = sweep_fixture(hub)
    report = branches.sweep(settings(hub), label=None, older_than=6 * HOUR, now=NOW)
    assert set(report.deleted) == {names["mine_old"], names["other_old"]}
    assert hub.branches == ["main", names["mine_new"], names["other_new"], names["odd"], "dev"]


def test_a_sweep_by_age_alone_leaves_a_kept_branch(hub: Hub) -> None:
    kept = branch(30 * 24 * HOUR, "keep.dev", "eeeeeeee")
    stale = branch(7 * HOUR, "local.9", "ffffffff")
    hub.branches += [kept, stale]
    report = branches.sweep(settings(hub), label=None, older_than=6 * HOUR, now=NOW)
    assert report.deleted == (stale,)
    assert kept in hub.branches
    # The sweep every create runs is that same sweep by age alone.
    done = run_script(hub, "create")
    assert done.returncode == 0, done.stderr
    assert kept in hub.branches


def test_a_kept_branch_goes_by_its_own_label_or_by_name(hub: Hub) -> None:
    first = branch(30 * 24 * HOUR, "keep.dev", "eeeeeeee")
    second = branch(60, "keep.dev", "ffffffff")
    hub.branches += [first, second]
    assert branches.delete_branch(settings(hub), first) == 200
    report = branches.sweep(settings(hub), label="keep.dev", older_than=None, now=NOW)
    assert report.deleted == (second,)
    assert hub.branches == ["main"]


def test_a_sweep_by_both_filters_deletes_only_their_intersection(hub: Hub) -> None:
    names = sweep_fixture(hub)
    report = branches.sweep(settings(hub), label="gh5.1.direct", older_than=6 * HOUR, now=NOW)
    assert report.deleted == (names["mine_old"],)
    # The label's younger branch survives, and so does the older branch of
    # the other label.
    assert names["mine_new"] in hub.branches
    assert names["other_old"] in hub.branches


def test_a_short_age_is_accepted_with_a_label(hub: Hub) -> None:
    names = sweep_fixture(hub)
    report = branches.sweep(settings(hub), label="gh5.1.direct", older_than=30, now=NOW)
    assert set(report.deleted) == {names["mine_old"], names["mine_new"]}


def test_a_branch_exactly_as_old_as_the_age_is_kept(hub: Hub) -> None:
    edge = branch(6 * HOUR, "local.1")
    hub.branches.append(edge)
    report = branches.sweep(settings(hub), label=None, older_than=6 * HOUR, now=NOW)
    assert report.deleted == ()
    assert edge in hub.branches


@pytest.mark.parametrize("age", ["44m", "2699s", "0s", "1m"])
def test_an_age_under_the_run_limit_is_refused_without_a_label(hub: Hub, age: str) -> None:
    sweep_fixture(hub)
    before = list(hub.branches)
    done = run_script(hub, "sweep", "--older-than", age)
    assert done.returncode == 1
    assert "45 minutes" in done.stderr
    assert hub.requests == []
    assert hub.branches == before


def test_the_run_limit_itself_is_accepted_without_a_label(hub: Hub) -> None:
    names = sweep_fixture(hub)
    done = run_script(hub, "sweep", "--older-than", "45m")
    assert done.returncode == 0, done.stderr
    assert names["mine_old"] not in hub.branches
    assert names["mine_new"] in hub.branches


def test_a_sweep_without_a_filter_is_a_usage_error(hub: Hub) -> None:
    sweep_fixture(hub)
    before = list(hub.branches)
    done = run_script(hub, "sweep")
    assert done.returncode == 1
    assert "--label" in done.stderr and "--older-than" in done.stderr
    assert hub.requests == []
    assert hub.branches == before


@pytest.mark.parametrize("age", ["6", "6 hours", "h", "-1h", "1.5h", ""])
def test_a_malformed_age_is_refused(hub: Hub, age: str) -> None:
    done = run_script(hub, "sweep", "--label", "gh5.1.direct", f"--older-than={age}")
    assert done.returncode != 0
    assert hub.requests == []


def test_durations_read_in_seconds() -> None:
    assert branches.parse_duration("6h") == 6 * HOUR
    assert branches.parse_duration("45m") == 45 * 60
    assert branches.parse_duration("90s") == 90
    assert branches.parse_duration("2d") == 48 * HOUR
    assert branches.STALE_AFTER_SECONDS == 6 * HOUR
    assert branches.MINIMUM_UNLABELLED_AGE_SECONDS == 45 * 60


def test_a_name_that_does_not_parse_is_reported_and_kept(hub: Hub) -> None:
    names = sweep_fixture(hub)
    done = run_script(hub, "sweep", "--older-than", "6h")
    assert done.returncode == 0, done.stderr
    assert f"kept {names['odd']}" in done.stdout
    assert names["odd"] in hub.branches
    assert path_of(names["odd"]) not in hub.sent("DELETE")


def test_a_sweep_reports_each_branch_and_fails_when_a_delete_does(hub: Hub) -> None:
    names = sweep_fixture(hub)
    done = run_script(hub, "sweep", "--label", "gh5.1.direct")
    assert done.returncode == 0, done.stderr
    assert f"deleted {names['mine_old']}: HTTP 200" in done.stdout
    assert f"deleted {names['mine_new']}: HTTP 200" in done.stdout

    hub.fail[("DELETE", "branch")] = 500
    done = run_script(hub, "sweep", "--label", "gh5.1.content-cache")
    assert done.returncode == 1
    assert f"failed {names['other_old']}" in done.stdout
    assert "HTTP 500" in done.stdout
    assert names["other_old"] in hub.branches


def test_a_failed_listing_fails_the_sweep(hub: Hub) -> None:
    hub.fail[("GET", "refs")] = 503
    done = run_script(hub, "sweep", "--label", "gh5.1.direct")
    assert done.returncode == 1
    assert "HTTP 503" in done.stderr


def test_two_sweeps_racing_for_one_branch_both_succeed(hub: Hub) -> None:
    stale = branch(7 * HOUR, "gh1.1.direct")
    hub.branches.append(stale)
    selected, _ = branches.select_for_sweep(
        branches.list_branches(settings(hub)), label=None, older_than=6 * HOUR, now=NOW
    )
    assert branches.delete_branch(settings(hub), selected[0]) == 200
    # The second sweep listed the branch before the first deleted it.
    assert branches.delete_branch(settings(hub), selected[0]) == 404
    lines: list[str] = []
    branches.delete_recorded([stale], lambda: settings(hub), report=lines.append)
    assert lines == [f"already gone {stale}: HTTP 404"]


# === the token ===


def test_the_token_is_never_an_argument() -> None:
    for command in (["create"], ["delete", "ovstorage-it/x"], ["sweep", "--label", "a"]):
        done = subprocess.run(
            [sys.executable, str(SCRIPT), *command, "--token", TOKEN],
            env={"PATH": "/usr/bin:/bin"},
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert done.returncode == 2, command
        assert "unrecognized arguments" in done.stderr


def test_no_output_carries_the_token(hub: Hub) -> None:
    names = sweep_fixture(hub)
    outputs = []
    for args in (
        ["create"],
        ["delete", names["mine_new"]],
        ["sweep", "--label", "gh5.1.direct"],
    ):
        done = run_script(hub, *args)
        assert done.returncode == 0, done.stderr
        outputs.append(done.stdout + done.stderr)
    # The stand-in echoes the token in the body of every refusal, as a
    # service might echo a header.
    hub.fail[("POST", "branch")] = 403
    hub.fail[("DELETE", "branch")] = 500
    hub.fail[("GET", "refs")] = 500
    for args in (["create"], ["delete", names["other_new"]], ["sweep", "--older-than", "6h"]):
        done = run_script(hub, *args)
        assert done.returncode == 1
        outputs.append(done.stdout + done.stderr)
    assert all(TOKEN not in output for output in outputs)
    assert all(auth == f"Bearer {TOKEN}" for _verb, _path, auth, _body in hub.requests)
    assert TOKEN not in repr(settings(hub))


def test_the_token_comes_from_the_variable_then_the_file_then_the_fallback(
    hub: Hub, tmp_path: Path
) -> None:
    token_file = tmp_path / "token"
    token_file.write_text("hf_from-the-file\n", encoding="utf-8")
    base = env_for(hub)
    base[branches.TOKEN_FILE_VAR] = str(token_file)
    base[branches.FALLBACK_TOKEN_VAR] = "hf_fallback"
    assert branches.settings_from_env(base).token == TOKEN

    del base[branches.TOKEN_VAR]
    assert branches.settings_from_env(base).token == "hf_from-the-file"

    del base[branches.TOKEN_FILE_VAR]
    assert branches.settings_from_env(base).token == "hf_fallback"

    del base[branches.FALLBACK_TOKEN_VAR]
    with pytest.raises(TaskError, match="no Hugging Face token"):
        branches.settings_from_env(base)


def test_a_token_source_that_is_set_and_empty_counts_as_not_set(hub: Hub, tmp_path: Path) -> None:
    token_file = tmp_path / "token"
    token_file.write_text("hf_from-the-file\n", encoding="utf-8")
    base = env_for(hub)
    base[branches.TOKEN_VAR] = ""
    base[branches.TOKEN_FILE_VAR] = str(token_file)
    base[branches.FALLBACK_TOKEN_VAR] = "hf_fallback"
    assert branches.settings_from_env(base).token == "hf_from-the-file"

    base[branches.TOKEN_FILE_VAR] = ""
    assert branches.settings_from_env(base).token == "hf_fallback"

    base[branches.FALLBACK_TOKEN_VAR] = ""
    with pytest.raises(TaskError, match="no Hugging Face token"):
        branches.settings_from_env(base)


def test_a_token_file_that_is_missing_or_empty_is_an_error(hub: Hub, tmp_path: Path) -> None:
    base = env_for(hub)
    del base[branches.TOKEN_VAR]
    base[branches.FALLBACK_TOKEN_VAR] = "hf_fallback"
    base[branches.TOKEN_FILE_VAR] = str(tmp_path / "absent")
    with pytest.raises(TaskError, match="cannot be read"):
        branches.settings_from_env(base)
    empty = tmp_path / "empty"
    empty.write_text("\n", encoding="utf-8")
    base[branches.TOKEN_FILE_VAR] = str(empty)
    with pytest.raises(TaskError, match="holds no usable token"):
        branches.settings_from_env(base)


# Values that are set and are no token: white space alone, a non-breaking
# space, which is not ASCII white space and is not dropped, a token with a
# space or a line break inside it, and a character outside ASCII.
UNUSABLE_TOKENS = {
    "spaces": "  ",
    "tab": "\t",
    "blank-crlf-line": " \r\n",
    "nbsp": "\u00a0",
    "nbsp-after": "hf_token\u00a0",
    "inner-space": "hf_to ken",
    "inner-line-break": "hf_to\nken",
    "not-ascii": "hf_tok\u00e9n",
}
TOKEN_SOURCES = (branches.TOKEN_VAR, branches.TOKEN_FILE_VAR, branches.FALLBACK_TOKEN_VAR)


def source_env(tmp_path: Path, source: str, value: str) -> tuple[dict[str, str], str]:
    """What sets ``source`` to ``value``, and how an error names it."""

    if not source.endswith("_FILE"):
        return {source: value}, source
    token_file = tmp_path / "token-file"
    token_file.write_bytes(value.encode())
    return {source: str(token_file)}, f"the file named by {source}"


@pytest.mark.parametrize("source", TOKEN_SOURCES)
@pytest.mark.parametrize("value", list(UNUSABLE_TOKENS.values()), ids=list(UNUSABLE_TOKENS))
def test_a_source_that_holds_no_usable_token_is_an_error_and_the_next_is_not_tried(
    hub: Hub, tmp_path: Path, source: str, value: str
) -> None:
    base = env_for(hub)
    del base[branches.TOKEN_VAR]
    base[branches.FALLBACK_TOKEN_VAR] = "hf_fallback"
    named, what = source_env(tmp_path, source, value)
    base.update(named)
    with pytest.raises(TaskError, match=f"^{what} holds no usable token"):
        branches.settings_from_env(base)


@pytest.mark.parametrize("value", ["hf_to\0ken\n", "h\0f\0_\0t\0\n\0", "\0"])
def test_a_token_file_with_a_nul_byte_holds_no_usable_token(
    hub: Hub, tmp_path: Path, value: str
) -> None:
    # A shell that reads the file drops the byte and would see a token.
    base = env_for(hub)
    del base[branches.TOKEN_VAR]
    base[branches.FALLBACK_TOKEN_VAR] = "hf_fallback"
    named, what = source_env(tmp_path, branches.TOKEN_FILE_VAR, value)
    base.update(named)
    with pytest.raises(TaskError, match=f"^{what} holds no usable token"):
        branches.settings_from_env(base)


@pytest.mark.parametrize("source", TOKEN_SOURCES)
@pytest.mark.parametrize("value", ["hf_token\r\n", "  hf_token \t\n", "\v\fhf_token"])
def test_a_token_is_read_without_the_ascii_white_space_around_it(
    hub: Hub, tmp_path: Path, source: str, value: str
) -> None:
    base = env_for(hub)
    del base[branches.TOKEN_VAR]
    named, _what = source_env(tmp_path, source, value)
    base.update(named)
    assert branches.settings_from_env(base).token == "hf_token"


@pytest.mark.parametrize("value", list(UNUSABLE_TOKENS.values()), ids=list(UNUSABLE_TOKENS))
def test_the_script_sends_nothing_for_a_token_that_is_not_usable(hub: Hub, value: str) -> None:
    done = run_script(hub, "create", **{branches.TOKEN_VAR: value, "HF_TOKEN": "hf_fallback"})
    assert done.returncode != 0
    assert f"{branches.TOKEN_VAR} holds no usable token" in done.stderr
    assert hub.requests == []


def test_a_token_read_from_a_file_reaches_the_request(hub: Hub, tmp_path: Path) -> None:
    token_file = tmp_path / "token"
    token_file.write_text("hf_from-the-file\n", encoding="utf-8")
    done = run_script(
        hub, "create", **{branches.TOKEN_VAR: None, branches.TOKEN_FILE_VAR: str(token_file)}
    )
    assert done.returncode == 0, done.stderr
    assert {auth for _verb, _path, auth, _body in hub.requests} == {"Bearer hf_from-the-file"}
    assert "hf_from-the-file" not in done.stdout + done.stderr


def test_a_redirect_is_a_failure_and_the_token_does_not_follow_it(hub: Hub) -> None:
    hub.redirect_to = f"{hub.endpoint}/elsewhere"
    name = branch(60, "local.1")
    hub.branches.append(name)
    with pytest.raises(TaskError, match="HTTP 302"):
        branches.delete_branch(settings(hub), name)
    assert [path for _verb, path, _auth, _body in hub.requests] == [path_of(name)]
    assert name in hub.branches


# === which repository ===


def test_the_repository_comes_from_the_environment(hub: Hub) -> None:
    base = env_for(hub)
    resolved = branches.settings_from_env(base)
    assert (resolved.repo_type, resolved.repo_id) == ("dataset", REPO)

    del base[branches.REPO_TYPE_VAR]
    assert branches.settings_from_env(base).repo_type == "model"

    del base[branches.TEST_ENDPOINT_VAR]
    assert branches.settings_from_env(base).endpoint == "https://huggingface.co"


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        (branches.REPO_ID_VAR, ""),
        (branches.REPO_ID_VAR, "a/b/c"),
        (branches.REPO_ID_VAR, "../b"),
        (branches.REPO_ID_VAR, "a b"),
        (branches.REPO_TYPE_VAR, "bucket"),
        (branches.REPO_TYPE_VAR, "datasets"),
    ],
)
def test_a_repository_that_cannot_have_branches_is_refused(
    hub: Hub, variable: str, value: str
) -> None:
    base = env_for(hub)
    base[variable] = value
    with pytest.raises(TaskError):
        branches.settings_from_env(base)


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://127.0.0.1:1",
        "http://example.com",
        "http://localhost:1",
        "http://10.0.0.1:1",
        "http://127.0.0.1:1/api",
    ],
)
def test_the_endpoint_override_takes_only_a_loopback_address(hub: Hub, endpoint: str) -> None:
    base = env_for(hub)
    base[branches.TEST_ENDPOINT_VAR] = endpoint
    with pytest.raises(TaskError, match="loopback"):
        branches.settings_from_env(base)


# === the live prelude of the Makefile ===

MAKE = shutil.which("make")
BASH = shutil.which("bash")
needs_make = pytest.mark.skipif(
    sys.platform == "win32" or MAKE is None or BASH is None,
    reason="the live prelude is a bash line expanded by make",
)
needs_bash = pytest.mark.skipif(BASH is None, reason="needs bash")


def expand_prelude(directory: Path, live_env_script: str | None) -> str:
    """The live prelude as make expands it for a recipe.

    ``live_env_script`` is the credential mapper the prelude sources, or
    ``None`` for the one the Makefile names by default.
    """

    makefile = directory / "print.mk"
    makefile.write_text(
        f"include {ROOT / 'Makefile'}\n"
        "print-live-env-prelude:\n"
        "\t@: $(info $(LIVE_ENV_PRELUDE))\n",
        encoding="utf-8",
    )
    done = subprocess.run(
        [
            MAKE,
            "-s",
            "--no-print-directory",
            "-C",
            str(ROOT),
            "-f",
            str(makefile),
            f"PYTHON={sys.executable}",
            *([] if live_env_script is None else [f"LIVE_ENV_SCRIPT={live_env_script}"]),
            "print-live-env-prelude",
        ],
        env={"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"},
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    lines = [line for line in done.stdout.splitlines() if line.startswith("set -euo pipefail;")]
    assert len(lines) == 1, done.stdout
    return lines[0]


@pytest.fixture(scope="module")
def prelude(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The live prelude of a checkout that has no credential mapper."""

    return expand_prelude(
        tmp_path_factory.mktemp("prelude"), "/nonexistent/credential-mapper.sh"
    )


# What the stand-in mapper prints when it is sourced, the variable a test sets
# to say which token the stand-in has, that token, the shell variable in which
# a mapper says where it looked for a token and found none, and what the
# stand-in says there.
MAPPER_RAN = "stand-in mapper sourced"
MAPPER_TOKEN_VAR = "STAND_IN_MAPPER_TOKEN"
MAPPER_TOKEN = "hf_from-the-mapper-0123456789"
MAPPER_MISSING_VAR = "ovstorage_huggingface_token_missing"
MAPPER_MISSING = "the field stand_in_field of the entry kv/stand-in gave no token. Ask for it"
# Set to make the stand-in a mapper that does not say where it looked.
MAPPER_QUIET_VAR = "STAND_IN_MAPPER_QUIET"


@pytest.fixture(scope="module")
def mapped_prelude(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The live prelude of a checkout whose credential mapper is a stand-in.

    The stand-in keeps the contract of a mapper: it exports the write token
    it has unless the caller already exported one or named a token file, it
    prints nothing and succeeds when it has none, leaving where it looked in
    a shell variable it does not export, and it never sets ``HF_TOKEN``.
    """

    directory = tmp_path_factory.mktemp("mapped-prelude")
    mapper = directory / "mapper.sh"
    mapper.write_text(
        f'echo "{MAPPER_RAN}"\n'
        'echo "narrowed to [${OVSTORAGE_LIVE_ENV_ONLY:-}]"\n'
        'echo "bucket token [${OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN:+set}]"\n'
        f'if [ -z "${{{branches.TOKEN_VAR}:-}}${{{branches.TOKEN_FILE_VAR}:-}}" ]; then\n'
        f'  if [ -n "${{{MAPPER_TOKEN_VAR}:-}}" ]; then\n'
        f'    export {branches.TOKEN_VAR}="${MAPPER_TOKEN_VAR}"\n'
        f'  elif [ -z "${{{MAPPER_QUIET_VAR}:-}}" ]; then\n'
        f'    {MAPPER_MISSING_VAR}="{MAPPER_MISSING}"\n'
        "  fi\n"
        "fi\n",
        encoding="utf-8",
    )
    return expand_prelude(directory, str(mapper))


def run_prelude(
    prelude: str, hub: Hub, suite: str, **extra: str
) -> subprocess.CompletedProcess[str]:
    """Run the prelude and then ``suite`` in one shell, as a live recipe does."""

    env = env_for(hub, **{"OVSTORAGE_REQUIRE_LIVE_BACKENDS": "huggingface-write", **extra})
    return subprocess.run(
        [BASH, "-c", f"{prelude}; {suite}"],
        env=env,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )


@needs_make
def test_the_prelude_fits_inside_a_single_quoted_recipe(prelude: str) -> None:
    # A recipe passes the prelude as one single-quoted word. The only single
    # quotes it may hold are the pair around the selector separator.
    assert prelude.count("'") == 2
    assert "IFS=','" in prelude


@needs_make
def test_the_prelude_trap_cannot_fail_the_run(prelude: str) -> None:
    # One handler, built in `live_exit` by the branch block and then the
    # bucket block, and set again each time a part is added.
    traps = re.findall(r'trap "(.*?)" EXIT', prelude)
    # The bucket block's handler first keeps the status the shell is exiting
    # with, which the first delete would otherwise replace.
    assert traps == ["$live_exit", r"live_status=\$?; $live_exit"], prelude
    assert prelude.count("trap ") == 2
    assert "live_exit=; " in prelude
    parts = re.findall(r'live_exit="(.*?)"; trap', prelude)
    assert len(parts) == 2, prelude
    branch_part, bucket_part = parts
    # The bucket block keeps whatever the handler already holds.
    carried = "${live_exit:+$live_exit; }"
    assert bucket_part.startswith(carried)
    assert carried not in branch_part
    deletes = (
        "huggingface_live_branch.py delete $OVSTORAGE_HUGGINGFACE_WRITE_BRANCH",
        f"{BUCKET_SCRIPT} delete --suite-status \\$live_status "
        "$OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX",
    )
    for part, expected in zip((branch_part, bucket_part[len(carried) :]), deletes):
        delete, separator, fallback = part.partition(" || ")
        assert delete.endswith(expected), part
        assert separator == " || "
        assert fallback.startswith("echo ") and fallback.endswith(">&2")
        # One command and its guard: nothing after the guard could fail.
        assert ";" not in part.replace("; delete ", " ")


@needs_bash
def test_a_composed_handler_runs_every_part_and_keeps_the_exit_status() -> None:
    composed = subprocess.run(
        [
            BASH,
            "-c",
            'set -euo pipefail; live_exit=; live_exit="false || echo first >&2"; '
            'trap "$live_exit" EXIT; '
            'live_exit="${live_exit:+$live_exit; }false || echo second >&2"; '
            'trap "$live_exit" EXIT; exit 7',
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert (composed.returncode, composed.stderr) == (7, "first\nsecond\n")


@needs_bash
@pytest.mark.parametrize("status", [0, 7])
def test_a_handler_that_keeps_the_status_first_hands_it_to_a_later_part(status: int) -> None:
    # The shape the bucket block sets: the status is kept before the first
    # part runs, so the second part still sees the one the shell exits with.
    composed = subprocess.run(
        [
            BASH,
            "-c",
            'set -euo pipefail; live_exit=; live_exit="false || echo first >&2"; '
            'trap "$live_exit" EXIT; '
            'live_exit="${live_exit:+$live_exit; }echo second saw \\$live_status >&2"; '
            f'trap "live_status=\\$?; $live_exit" EXIT; exit {status}',
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert (composed.returncode, composed.stderr) == (status, f"first\nsecond saw {status}\n")


@needs_bash
def test_a_failing_trap_guarded_by_an_echo_keeps_the_exit_status() -> None:
    guarded = subprocess.run(
        [BASH, "-c", 'set -euo pipefail; trap "false || echo w >&2" EXIT; exit 7'],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert (guarded.returncode, guarded.stderr) == (7, "w\n")
    green = subprocess.run(
        [BASH, "-c", 'set -euo pipefail; trap "false || echo w >&2" EXIT; true'],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert green.returncode == 0
    # What the guard is for: without it the trap's failure is the status.
    bare = subprocess.run(
        [BASH, "-c", 'set -euo pipefail; trap "false" EXIT; true'],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert bare.returncode != 0


@needs_make
def test_the_prelude_creates_a_branch_for_the_run_and_deletes_it_after(
    prelude: str, hub: Hub
) -> None:
    done = run_prelude(prelude, hub, 'echo "suite ran on $OVSTORAGE_HUGGINGFACE_WRITE_BRANCH"')
    assert done.returncode == 0, done.stderr
    ran = re.search(r"suite ran on (\S+)", done.stdout)
    assert ran is not None, done.stdout
    name = ran.group(1)
    assert branches.parse_branch_name(name) is not None
    assert hub.sent("POST") == [path_of(name)]
    assert hub.sent("DELETE") == [path_of(name)]
    assert hub.branches == ["main"]
    assert TOKEN not in done.stdout + done.stderr
    # The name is printed as soon as the branch exists, before the suite
    # starts, so a run that is killed outright has still named its branch.
    announced = f"Hugging Face run branch: {name}\n"
    assert done.stderr.startswith(announced) or f"\n{announced}" in done.stderr
    assert "Hugging Face run branch" not in done.stdout


@needs_make
def test_the_prelude_names_the_branch_of_a_run_that_is_killed(prelude: str, hub: Hub) -> None:
    done = run_prelude(prelude, hub, "kill -KILL $$")
    assert done.returncode == -9
    assert len(hub.branches) == 2
    # Nothing ran after the kill, so the branch is left; the output names it.
    assert hub.sent("DELETE") == []
    assert f"Hugging Face run branch: {hub.branches[1]}\n" in done.stderr


@needs_make
@pytest.mark.parametrize("status", [0, 7])
def test_the_prelude_keeps_the_suite_status_when_the_delete_fails(
    prelude: str, hub: Hub, status: int
) -> None:
    hub.fail[("DELETE", "branch")] = 500
    done = run_prelude(prelude, hub, f"exit {status}")
    assert done.returncode == status, done.stderr
    assert "warning: the Hugging Face run branch ovstorage-it/" in done.stderr
    name = hub.branches[1]
    assert f"huggingface_live_branch.py delete {name}" in done.stderr
    # A sweep is not promised: no token of a CI job may list branches.
    assert "next sweep" not in done.stderr
    assert len(hub.sent("DELETE")) == 1
    assert len(hub.branches) == 2


@needs_make
def test_the_prelude_deletes_the_branch_when_the_suite_fails(prelude: str, hub: Hub) -> None:
    done = run_prelude(prelude, hub, "false; echo unreachable")
    assert done.returncode == 1
    assert "unreachable" not in done.stdout
    assert len(hub.sent("POST")) == 1
    assert hub.branches == ["main"]


@needs_make
def test_the_prelude_does_not_start_the_suite_when_create_fails(prelude: str, hub: Hub) -> None:
    hub.fail[("POST", "branch")] = 403
    done = run_prelude(prelude, hub, "echo suite-ran")
    assert done.returncode != 0
    assert "suite-ran" not in done.stdout
    assert "HTTP 403" in done.stderr
    assert hub.sent("DELETE") == []


@needs_make
def test_the_prelude_leaves_a_branch_the_caller_exported_alone(prelude: str, hub: Hub) -> None:
    own = "ovstorage-it/my-own-branch"
    hub.branches.append(own)
    done = run_prelude(
        prelude,
        hub,
        'echo "suite ran on $OVSTORAGE_HUGGINGFACE_WRITE_BRANCH"',
        OVSTORAGE_HUGGINGFACE_WRITE_BRANCH=own,
    )
    assert done.returncode == 0, done.stderr
    assert f"suite ran on {own}" in done.stdout
    assert hub.requests == []
    assert hub.branches == ["main", own]


@needs_make
@pytest.mark.parametrize(
    "content", ["hf_from-the-file\n", "hf_from-the-file\r\n", "  hf_from-the-file \t\n"]
)
def test_the_prelude_turns_a_token_file_into_the_variable(
    prelude: str, hub: Hub, tmp_path: Path, content: str
) -> None:
    # The white space around the token is dropped, as the branch script drops
    # it, so the suite and the script send the same token.
    token_file = tmp_path / "token"
    token_file.write_bytes(content.encode())
    done = run_prelude(
        prelude,
        hub,
        'test "$OVSTORAGE_HUGGINGFACE_WRITE_TOKEN" = hf_from-the-file && echo token-exported',
        **{branches.TOKEN_VAR: None, branches.TOKEN_FILE_VAR: str(token_file)},
    )
    assert done.returncode == 0, done.stderr
    assert "token-exported" in done.stdout
    assert {auth for _verb, _path, auth, _body in hub.requests} == {"Bearer hf_from-the-file"}
    assert "hf_from-the-file" not in done.stdout + done.stderr


@needs_make
@pytest.mark.parametrize(
    "selectors", ["huggingface", "huggingface,azure:hns", "huggingface-public-bucket"]
)
def test_the_prelude_makes_no_branch_unless_the_write_target_is_required(
    prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_prelude(
        prelude,
        hub,
        'echo "branch=[${OVSTORAGE_HUGGINGFACE_WRITE_BRANCH:-}]"',
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        OVSTORAGE_LIVE_AUTO_ENV="0",
    )
    assert done.returncode == 0, done.stderr
    assert "branch=[]" in done.stdout
    assert hub.requests == []


@needs_make
@pytest.mark.parametrize(
    "selectors",
    ["huggingface-write", " huggingface-write:versioned ", "s3,huggingface-write:default"],
)
def test_the_prelude_reads_the_write_selector_in_every_spelling(
    prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_prelude(
        prelude,
        hub,
        "true",
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        OVSTORAGE_LIVE_AUTO_ENV="0",
    )
    assert done.returncode == 0, done.stderr
    assert len(hub.sent("POST")) == 1
    assert hub.branches == ["main"]


# === the credential mapper and the two write targets ===

NO_TOKEN = dict.fromkeys(
    (
        branches.TOKEN_VAR,
        branches.TOKEN_FILE_VAR,
        branches.FALLBACK_TOKEN_VAR,
        "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN",
        "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE",
    )
)
SHOW_HF_TOKEN = 'echo "hf_token=[${HF_TOKEN:-}]"'


@needs_make
@pytest.mark.parametrize(
    "selectors",
    [
        "huggingface-write",
        "huggingface-bucket",
        "huggingface,huggingface-write:versioned",
        " huggingface-bucket:default ",
    ],
)
def test_a_write_selector_brings_the_credential_mapper_in(
    mapped_prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_prelude(
        mapped_prelude,
        hub,
        "true",
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        OVSTORAGE_HUGGINGFACE_BUCKET=BUCKET,
    )
    assert done.returncode == 0, done.stderr
    assert MAPPER_RAN in done.stdout
    assert "skipping the credential mapper" not in done.stdout


@needs_make
@pytest.mark.parametrize(
    ("selectors", "narrowed"),
    [
        ("huggingface-write", "huggingface-write"),
        ("huggingface-bucket:default", "huggingface-bucket"),
        (
            "huggingface,huggingface-write:versioned,huggingface-bucket",
            "huggingface-write,huggingface-bucket",
        ),
        ("azure,huggingface-write", "azure,huggingface-write"),
        ("huggingface-bucket, s3:versioned ", "huggingface-bucket,s3"),
        ("gcs:default,huggingface-write", "gcs,huggingface-write"),
        ("azure:hns", "azure"),
        # The public bucket is anonymous, like `huggingface`: the mapper does
        # not know its label and is never handed it.
        ("huggingface-public-bucket,huggingface-write", "huggingface-write"),
        (
            "huggingface,huggingface-public-bucket:default,huggingface-bucket",
            "huggingface-bucket",
        ),
        ("huggingface-public-bucket, s3:versioned ", "s3"),
    ],
)
def test_the_mapper_is_narrowed_to_the_mapped_targets_the_run_names(
    mapped_prelude: str, hub: Hub, selectors: str, narrowed: str
) -> None:
    # The mapper is told which of its targets the run names, by label alone,
    # so a run that named no azure, s3 or gcs target takes none of their
    # fixtures live, and a mapper asks for no credential the run does not
    # need. The variable is set for the sourcing only and is not left in
    # the suite.
    done = run_prelude(
        mapped_prelude,
        hub,
        'echo "suite sees [${OVSTORAGE_LIVE_ENV_ONLY-unset}]"',
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        OVSTORAGE_HUGGINGFACE_BUCKET=BUCKET,
    )
    assert done.returncode == 0, done.stderr
    assert f"narrowed to [{narrowed}]" in done.stdout
    assert "suite sees [unset]" in done.stdout


@needs_make
@pytest.mark.parametrize(
    "selectors",
    [
        "huggingface-bucket:versioned",
        "huggingface-bucket:hns",
        "huggingface-write:hns",
        "huggingface,huggingface-write:hns,huggingface-bucket:versioned",
        "azure,huggingface-bucket:versioned",
        "huggingface-public-bucket:versioned",
        "huggingface-public-bucket:hns",
        "huggingface,huggingface-public-bucket:versioned",
        "huggingface-public-bucket:",
    ],
)
def test_a_selector_in_a_form_its_target_does_not_have_stops_the_run_before_the_mapper(
    mapped_prelude: str, hub: Hub, selectors: str
) -> None:
    # No branch is made and no prefix minted for such a selector, so the
    # run would name a target and never set it up.
    done = run_prelude(
        mapped_prelude,
        hub,
        "echo suite-ran",
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        **{MAPPER_TOKEN_VAR: MAPPER_TOKEN},
    )
    assert done.returncode == 2, done.stderr
    assert done.stdout == ""
    assert "a form that target does not have" in done.stderr
    assert "huggingface-write takes :default or :versioned" in done.stderr
    assert "huggingface-bucket takes :default" in done.stderr
    assert "huggingface-public-bucket takes :default" in done.stderr
    assert hub.requests == []


@needs_make
@pytest.mark.parametrize(
    "selectors",
    [
        "huggingface",
        "huggingface-public-bucket",
        " huggingface-public-bucket:default ",
        "huggingface,huggingface-public-bucket",
        "huggingface:versioned,file,huggingface-public-bucket:default",
    ],
)
def test_the_anonymous_targets_alone_do_not_bring_the_credential_mapper_in(
    mapped_prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_prelude(
        mapped_prelude,
        hub,
        "echo suite-ran",
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        **{MAPPER_TOKEN_VAR: MAPPER_TOKEN},
    )
    assert done.returncode == 0, done.stderr
    assert "suite-ran" in done.stdout
    assert "skipping the credential mapper" in done.stdout
    assert MAPPER_RAN not in done.stdout
    assert hub.requests == []


@needs_make
@pytest.mark.parametrize("selectors", ["huggingface-write", "huggingface-bucket", "azure"])
def test_auto_env_off_keeps_the_credential_mapper_out(
    mapped_prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_prelude(
        mapped_prelude,
        hub,
        f'test "${branches.TOKEN_VAR}" = {TOKEN} && echo caller-token-kept',
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        OVSTORAGE_HUGGINGFACE_BUCKET=BUCKET,
        OVSTORAGE_LIVE_AUTO_ENV="0",
        **{MAPPER_TOKEN_VAR: MAPPER_TOKEN},
    )
    assert done.returncode == 0, done.stderr
    assert "caller-token-kept" in done.stdout
    assert MAPPER_RAN not in done.stdout
    assert "OVSTORAGE_LIVE_AUTO_ENV=0: using the credentials already in the environment" in (
        done.stdout
    )
    assert {auth for _verb, _path, auth, _body in hub.requests} <= {f"Bearer {TOKEN}"}


@needs_make
@pytest.mark.parametrize("selectors", ["huggingface-write", "huggingface-bucket"])
def test_the_token_of_the_mapper_reaches_the_hub_and_never_hf_token(
    mapped_prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_prelude(
        mapped_prelude,
        hub,
        SHOW_HF_TOKEN,
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        OVSTORAGE_HUGGINGFACE_BUCKET=BUCKET,
        **{**NO_TOKEN, MAPPER_TOKEN_VAR: MAPPER_TOKEN},
    )
    assert done.returncode == 0, done.stderr
    assert "hf_token=[]" in done.stdout
    assert hub.requests != []
    assert {auth for _verb, _path, auth, _body in hub.requests} == {f"Bearer {MAPPER_TOKEN}"}
    assert MAPPER_TOKEN not in done.stdout + done.stderr


@needs_make
def test_a_token_the_caller_exported_wins_over_the_mapper(mapped_prelude: str, hub: Hub) -> None:
    done = run_prelude(mapped_prelude, hub, "true", **{MAPPER_TOKEN_VAR: MAPPER_TOKEN})
    assert done.returncode == 0, done.stderr
    assert MAPPER_RAN in done.stdout
    assert {auth for _verb, _path, auth, _body in hub.requests} == {f"Bearer {TOKEN}"}


@needs_make
@pytest.mark.parametrize(
    "selectors",
    ["huggingface-write", "huggingface-bucket", "huggingface-write,huggingface-bucket"],
)
def test_a_write_selector_with_no_token_stops_before_the_suite_and_says_where_the_mapper_looked(
    mapped_prelude: str, hub: Hub, selectors: str
) -> None:
    # The mapper ran, found no token and printed nothing: the prelude is what
    # tells the developer where the mapper looked.
    done = run_prelude(
        mapped_prelude,
        hub,
        "echo suite-ran",
        OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors,
        OVSTORAGE_HUGGINGFACE_BUCKET=BUCKET,
        **NO_TOKEN,
    )
    assert done.returncode == 2
    assert "suite-ran" not in done.stdout
    assert MAPPER_RAN in done.stdout
    target = selectors.split(",")[0]
    assert f"{target} is named and no Hugging Face token is set" in done.stderr
    assert f"the credential mapper supplied none: {MAPPER_MISSING}. Or set " in done.stderr
    assert branches.TOKEN_VAR in done.stderr
    # The mapper itself printed nothing about the token it did not find.
    assert MAPPER_MISSING not in done.stdout
    assert done.stderr.count(MAPPER_MISSING) == 1
    # Nothing was created: no branch, no run prefix, no request at all.
    assert "Hugging Face run branch" not in done.stderr
    assert "Hugging Face bucket run prefix" not in done.stderr
    assert hub.requests == []
    assert hub.branches == ["main"]


@needs_make
def test_a_mapper_that_does_not_say_where_it_looked_is_named_instead(
    mapped_prelude: str, hub: Hub
) -> None:
    done = run_prelude(
        mapped_prelude, hub, "echo suite-ran", **{**NO_TOKEN, MAPPER_QUIET_VAR: "1"}
    )
    assert done.returncode == 2
    assert "suite-ran" not in done.stdout
    assert re.search(
        r"the credential mapper supplied none: \S+/mapper\.sh does not say where it looked\. "
        r"Or set ",
        done.stderr,
    ), done.stderr
    assert hub.requests == []


@needs_make
def test_a_token_file_the_caller_named_wins_over_the_mapper(
    mapped_prelude: str, hub: Hub, tmp_path: Path
) -> None:
    token_file = tmp_path / "token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    done = run_prelude(
        mapped_prelude,
        hub,
        "true",
        **{
            **NO_TOKEN,
            branches.TOKEN_FILE_VAR: str(token_file),
            MAPPER_TOKEN_VAR: MAPPER_TOKEN,
        },
    )
    assert done.returncode == 0, done.stderr
    assert MAPPER_RAN in done.stdout
    assert hub.requests != []
    assert {auth for _verb, _path, auth, _body in hub.requests} == {f"Bearer {TOKEN}"}


@needs_make
def test_the_missing_token_message_says_why_no_mapper_supplied_one(
    prelude: str, mapped_prelude: str, hub: Hub
) -> None:
    # With no mapper in the checkout, and with the mapper switched off, no
    # mapper looked anywhere, so the message does not send the developer to
    # the place one would have looked.
    absent = run_prelude(prelude, hub, "echo suite-ran", **NO_TOKEN)
    assert absent.returncode == 2
    assert "there is no credential mapper at /nonexistent/credential-mapper.sh" in absent.stderr
    switched_off = run_prelude(
        mapped_prelude, hub, "echo suite-ran", OVSTORAGE_LIVE_AUTO_ENV="0", **NO_TOKEN
    )
    assert switched_off.returncode == 2
    assert "OVSTORAGE_LIVE_AUTO_ENV=0 kept the credential mapper from running" in (
        switched_off.stderr
    )
    for done in (absent, switched_off):
        assert "suite-ran" not in done.stdout
        assert "the credential mapper supplied none" not in done.stderr
        assert MAPPER_MISSING not in done.stderr
        assert branches.TOKEN_VAR in done.stderr
    assert hub.requests == []


@needs_make
@pytest.mark.parametrize("selectors", ["", "file", "huggingface-writes", "write"])
def test_the_prelude_refuses_a_run_that_names_no_live_target(
    prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_prelude(prelude, hub, "echo suite-ran", OVSTORAGE_REQUIRE_LIVE_BACKENDS=selectors)
    assert done.returncode == 2
    assert "huggingface-write" in done.stderr
    assert "suite-ran" not in done.stdout
    assert hub.requests == []


def test_the_hermetic_guard_forbids_every_hub_target() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    forbid = re.findall(r"^\s*OVSTORAGE_FORBID_LIVE_BACKENDS=(\S+)$", makefile, re.M)
    assert forbid == [
        "azure,s3,gcs,huggingface,huggingface-public-bucket,huggingface-write,huggingface-bucket"
    ]


VERIFY_WORKFLOW = ROOT / ".github/workflows/verify.yml"
#: The job of that workflow that runs the hermetic integration legs.
HERMETIC_CI_JOB = "integration"


# The exported public tree carries the Makefile and not the workflows.
@pytest.mark.skipif(not VERIFY_WORKFLOW.is_file(), reason="the tree has no CI workflows")
def test_the_hermetic_ci_job_forbids_what_the_makefile_forbids() -> None:
    # The job states the list at job level, which is what a step outside the
    # guarded make targets inherits. The job's own env is read, so the list
    # stated on one step only does not pass.
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    workflow = yaml.safe_load(VERIFY_WORKFLOW.read_text(encoding="utf-8"))
    in_makefile = re.findall(r"^\s*OVSTORAGE_FORBID_LIVE_BACKENDS=(\S+)$", makefile, re.M)
    job_env = workflow["jobs"][HERMETIC_CI_JOB].get("env", {})
    assert len(in_makefile) == 1
    assert job_env.get("OVSTORAGE_FORBID_LIVE_BACKENDS") == in_makefile[0]


# === the bucket block of the live prelude ===

BUCKET_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET"
BUCKET_TOKEN_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN"
BUCKET_TOKEN_FILE_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE"
BUCKET_RUN_PREFIX_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX"
BUCKET_WITHHELD_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_WITHHELD"
BUCKET_TOKEN_SOURCES = (
    BUCKET_TOKEN_VAR,
    BUCKET_TOKEN_FILE_VAR,
    branches.TOKEN_VAR,
    branches.TOKEN_FILE_VAR,
    branches.FALLBACK_TOKEN_VAR,
)
# What a token file can hold that is no token: nothing, or white space alone.
# The scripts strip a file before they judge it, and so does the prelude. The
# last is a token with a NUL byte inside it, which a shell drops as it reads
# a file and the scripts keep.
NO_TOKEN_CONTENTS = [
    "",
    "\n",
    "\r\n",
    "  \n",
    "\t",
    "\u00a0\n",
    "hf_to ken\n",
    "hf_to\0ken\n",
]
RUN_PREFIX_RE = re.compile(r"ovstorage-it/[0-9]+-[a-z0-9.-]+-[0-9a-f]{8}/")
SHOW_BUCKET_RUN = 'echo "suite ran under ${OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX:-} "'


def run_bucket_prelude(
    prelude: str, hub: Hub, suite: str, selectors: str = "huggingface-bucket", **extra: str | None
) -> subprocess.CompletedProcess[str]:
    """Run the prelude for the bucket target, with the bucket named and the
    token in the write target's variable unless ``extra`` says otherwise."""

    return run_prelude(
        prelude,
        hub,
        suite,
        **{"OVSTORAGE_REQUIRE_LIVE_BACKENDS": selectors, BUCKET_VAR: BUCKET, **extra},
    )


def a_utf8_locale() -> dict[str, str]:
    """``LC_ALL`` for a UTF-8 locale of this machine, or nothing without one.

    In such a locale the shell's character classes hold more than ASCII: a
    letter with an accent is printable and an em space is white space. A
    token is judged in the C locale whatever the caller's is.
    """

    listed = subprocess.run(["locale", "-a"], capture_output=True, text=True, check=False)
    for name in ("C.UTF-8", "C.utf8", "en_US.UTF-8", "en_US.utf8"):
        if name in listed.stdout.split():
            return {"LC_ALL": name}
    return {}


UNUSABLE_VARIABLES = [
    (BUCKET_TOKEN_VAR, "huggingface-bucket"),
    (BUCKET_TOKEN_VAR, "huggingface-write,huggingface-bucket"),
    (BUCKET_TOKEN_VAR, "huggingface-write"),
    (branches.TOKEN_VAR, "huggingface-write"),
    (branches.TOKEN_VAR, "huggingface-bucket"),
    (branches.TOKEN_VAR, "huggingface-write,huggingface-bucket"),
    (branches.FALLBACK_TOKEN_VAR, "huggingface-write"),
    (branches.FALLBACK_TOKEN_VAR, "huggingface-bucket"),
]


@needs_make
@pytest.mark.parametrize(("variable", "selectors"), UNUSABLE_VARIABLES)
@pytest.mark.parametrize("value", list(UNUSABLE_TOKENS.values()), ids=list(UNUSABLE_TOKENS))
def test_a_token_variable_that_holds_no_usable_token_stops_the_run_by_its_name(
    prelude: str, hub: Hub, tmp_path: Path, variable: str, selectors: str, value: str
) -> None:
    # No mapper here, so the prelude is the only judge. Every source after
    # the variable holds a good token, and none of them is used in its
    # place: the suite would send the variable as it is.
    order = [
        BUCKET_TOKEN_VAR,
        BUCKET_TOKEN_FILE_VAR,
        branches.TOKEN_VAR,
        branches.TOKEN_FILE_VAR,
        branches.FALLBACK_TOKEN_VAR,
    ]
    later: dict[str, str | None] = dict(NO_TOKEN)
    for name in order[order.index(variable) + 1 :]:
        if name.endswith("_FILE"):
            token_file = tmp_path / name
            token_file.write_text("hf_later\n", encoding="utf-8")
            later[name] = str(token_file)
        else:
            later[name] = "hf_later"
    done = run_bucket_prelude(
        prelude,
        hub,
        "echo suite-ran",
        selectors=selectors,
        **{**later, variable: value},
        **a_utf8_locale(),
    )
    assert done.returncode == 2
    assert "suite-ran" not in done.stdout
    assert f"{variable} holds no usable token" in done.stderr
    assert "Hugging Face run branch" not in done.stderr
    assert "Hugging Face bucket run prefix" not in done.stderr
    assert hub.requests == []


@needs_make
@pytest.mark.parametrize(
    "selectors", ["huggingface-bucket", "huggingface-write,huggingface-bucket", "huggingface-write"]
)
@pytest.mark.parametrize("value", list(UNUSABLE_TOKENS.values()), ids=list(UNUSABLE_TOKENS))
def test_a_bucket_token_that_holds_no_usable_token_stops_the_run_before_the_mapper(
    mapped_prelude: str, hub: Hub, tmp_path: Path, selectors: str, value: str
) -> None:
    # The mapper has a write token to give, and the bucket token file beside
    # the variable is good. The variable is what the suite would send, so
    # the run stops on it, and the file is not read in its place.
    token_file = tmp_path / "bucket-token"
    token_file.write_text("hf_bucket-file\n", encoding="utf-8")
    done = run_bucket_prelude(
        mapped_prelude,
        hub,
        "echo suite-ran",
        selectors=selectors,
        **{
            **NO_TOKEN,
            BUCKET_TOKEN_VAR: value,
            BUCKET_TOKEN_FILE_VAR: str(token_file),
            MAPPER_TOKEN_VAR: MAPPER_TOKEN,
        },
    )
    assert done.returncode == 2
    assert "suite-ran" not in done.stdout
    assert f"{BUCKET_TOKEN_VAR} holds no usable token" in done.stderr
    assert MAPPER_RAN not in done.stdout
    assert hub.requests == []


def bucket_tree(prefix: str, *, recursive: bool = True) -> str:
    encoded = urllib.parse.quote(prefix[:-1], safe="/")
    flag = "true" if recursive else "false"
    return f"/api/buckets/{BUCKET}/tree/{encoded}%2F?recursive={flag}&sort=path"


def minted_prefix(done: subprocess.CompletedProcess[str]) -> str:
    announced = re.findall(r"^Hugging Face bucket run prefix: (\S+)$", done.stderr, re.M)
    assert len(announced) == 1, done.stderr
    assert RUN_PREFIX_RE.fullmatch(announced[0]) is not None, announced[0]
    return announced[0]


@needs_make
def test_the_prelude_mints_a_run_prefix_and_empties_it_after(prelude: str, hub: Hub) -> None:
    hub.bucket_keys = ["data/keep.bin"]
    done = run_bucket_prelude(prelude, hub, SHOW_BUCKET_RUN)
    assert done.returncode == 0, done.stderr
    prefix = minted_prefix(done)
    assert f"suite ran under {prefix} " in done.stdout
    # The sweep of `new`, then the delete of the trap: both only list.
    assert hub.sent("GET") == [bucket_tree("ovstorage-it/", recursive=False), bucket_tree(prefix)]
    assert hub.sent("POST") == [] and hub.sent("DELETE") == []
    assert f"empty {prefix}" in done.stderr
    assert hub.bucket_keys == ["data/keep.bin"]
    assert hub.branches == ["main"]
    assert TOKEN not in done.stdout + done.stderr
    assert "Hugging Face bucket run prefix" not in done.stdout


@needs_make
@pytest.mark.parametrize(("ending", "status"), [("false", 1), ("true", 0), ("exit 7", 7)])
def test_the_trap_deletes_what_a_run_left_under_its_prefix(
    prelude: str, hub: Hub, tmp_path: Path, ending: str, status: int
) -> None:
    # The suite stands in for a run that left an object: it asks this test's
    # server to hold one under the prefix the prelude minted.
    marker = tmp_path / "prefix"
    watcher_done = threading.Event()

    def leave_an_object() -> None:
        for _ in range(2000):
            if marker.exists() and marker.read_text(encoding="utf-8").endswith("\n"):
                prefix = marker.read_text(encoding="utf-8").strip()
                hub.bucket_keys.extend([prefix + "ovstorage-it/copy/1-2-3/dst.bin", "data/keep.bin"])
                (tmp_path / "left").write_text("left\n", encoding="utf-8")
                break
            time.sleep(0.005)
        watcher_done.set()

    watcher = threading.Thread(target=leave_an_object, daemon=True)
    watcher.start()
    suite = (
        f'echo "$OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX" > {marker}; '
        f"while [ ! -e {tmp_path / 'left'} ]; do sleep 0.01; done; {ending}"
    )
    done = run_bucket_prelude(prelude, hub, suite)
    watcher_done.wait(30)
    assert done.returncode == status, done.stderr
    prefix = minted_prefix(done)
    assert f"deleted {prefix}: 1 object(s)" in done.stderr
    assert hub.bucket_keys == ["data/keep.bin"]
    # A suite that passed deletes what it wrote, so only its leftovers are
    # worth a warning; a suite that failed is expected to leave some.
    warning = f"warning: the suite passed and left 1 object(s) under {prefix}."
    assert (warning in done.stderr) == (status == 0), done.stderr


@needs_make
def test_the_trap_of_a_passing_run_that_left_nothing_does_not_warn(prelude: str, hub: Hub) -> None:
    done = run_bucket_prelude(prelude, hub, "true")
    assert done.returncode == 0, done.stderr
    assert f"empty {minted_prefix(done)}" in done.stderr
    assert "warning" not in done.stderr


@needs_make
def test_the_handler_of_both_targets_reports_what_a_passing_run_left(
    prelude: str, hub: Hub, tmp_path: Path
) -> None:
    # The branch delete runs first and ends 0 whatever the suite did, so the
    # status the bucket delete is given has to be the one kept before it.
    marker = tmp_path / "prefix"

    def leave_an_object() -> None:
        for _ in range(2000):
            if marker.exists() and marker.read_text(encoding="utf-8").endswith("\n"):
                hub.bucket_keys.append(marker.read_text(encoding="utf-8").strip() + "left.bin")
                (tmp_path / "left").write_text("left\n", encoding="utf-8")
                return
            time.sleep(0.005)

    for ending, status in (("true", 0), ("exit 7", 7)):
        marker.unlink(missing_ok=True)
        (tmp_path / "left").unlink(missing_ok=True)
        watcher = threading.Thread(target=leave_an_object, daemon=True)
        watcher.start()
        suite = (
            f'echo "$OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX" > {marker}; '
            f"while [ ! -e {tmp_path / 'left'} ]; do sleep 0.01; done; {ending}"
        )
        done = run_bucket_prelude(
            prelude, hub, suite, selectors="huggingface-write,huggingface-bucket"
        )
        watcher.join(30)
        assert done.returncode == status, done.stderr
        prefix = minted_prefix(done)
        assert f"deleted {prefix}: 1 object(s)" in done.stderr
        assert ("the suite passed and left 1 object(s)" in done.stderr) == (status == 0)
        assert hub.bucket_keys == [] and hub.branches == ["main"]


@needs_make
def test_one_handler_deletes_the_branch_and_the_run_prefix(prelude: str, hub: Hub) -> None:
    done = run_bucket_prelude(
        prelude, hub, SHOW_BUCKET_RUN, selectors="huggingface-write,huggingface-bucket"
    )
    assert done.returncode == 0, done.stderr
    prefix = minted_prefix(done)
    (name,) = re.findall(r"^Hugging Face run branch: (\S+)$", done.stderr, re.M)
    assert hub.sent("POST") == [path_of(name)]
    assert hub.sent("DELETE") == [path_of(name)]
    assert hub.sent("GET")[-1] == bucket_tree(prefix)
    assert hub.branches == ["main"]
    # The branch is deleted first, then the prefix: the order they were made.
    order = [path for _verb, path, _auth, _body in hub.requests]
    assert order.index(path_of(name), 1) < order.index(bucket_tree(prefix))


@needs_make
def test_the_prelude_names_the_run_prefix_of_a_run_that_is_killed(prelude: str, hub: Hub) -> None:
    done = run_bucket_prelude(prelude, hub, "kill -KILL $$")
    assert done.returncode == -9
    prefix = minted_prefix(done)
    # Nothing ran after the kill: the prefix was never listed for a delete.
    assert hub.sent("GET") == [bucket_tree("ovstorage-it/", recursive=False)]
    assert bucket_tree(prefix) not in hub.sent("GET")


@needs_make
@pytest.mark.parametrize("status", [0, 7])
def test_the_prelude_keeps_the_suite_status_when_the_prefix_delete_fails(
    prelude: str, hub: Hub, status: int
) -> None:
    hub.fail[("GET", "tree")] = 500
    done = run_bucket_prelude(prelude, hub, f"exit {status}")
    assert done.returncode == status, done.stderr
    prefix = minted_prefix(done)
    assert (
        f"warning: objects may be left under the Hugging Face bucket run prefix {prefix}; "
        "delete them with: "
    ) in done.stderr
    assert f"{BUCKET_SCRIPT} delete {prefix}" in done.stderr
    assert TOKEN not in done.stdout + done.stderr


@needs_make
def test_the_prelude_leaves_a_run_prefix_the_caller_exported_alone(prelude: str, hub: Hub) -> None:
    own = "ovstorage-it/my-own-run/"
    hub.bucket_keys = [own + "a.bin"]
    done = run_bucket_prelude(prelude, hub, SHOW_BUCKET_RUN, **{BUCKET_RUN_PREFIX_VAR: own})
    assert done.returncode == 0, done.stderr
    assert f"suite ran under {own} " in done.stdout
    assert "Hugging Face bucket run prefix" not in done.stderr
    assert hub.requests == []
    assert hub.bucket_keys == [own + "a.bin"]


@needs_make
def test_a_failing_bucket_block_still_deletes_the_branch(prelude: str, hub: Hub) -> None:
    # The bucket is not named, so minting a prefix fails after the branch
    # block has made its branch.
    done = run_bucket_prelude(
        prelude,
        hub,
        "echo suite-ran",
        selectors="huggingface-write,huggingface-bucket",
        **{BUCKET_VAR: None},
    )
    assert done.returncode != 0
    assert "suite-ran" not in done.stdout
    assert BUCKET_VAR in done.stderr
    assert len(hub.sent("POST")) == 1
    assert len(hub.sent("DELETE")) == 1
    assert hub.branches == ["main"]


@needs_make
@pytest.mark.parametrize(
    "selectors",
    ["huggingface-bucket", " huggingface-bucket:default ", "s3,huggingface-bucket"],
)
def test_the_prelude_reads_the_bucket_selector_in_every_spelling(
    prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_bucket_prelude(
        prelude, hub, "true", selectors=selectors, OVSTORAGE_LIVE_AUTO_ENV="0"
    )
    assert done.returncode == 0, done.stderr
    minted_prefix(done)
    assert hub.branches == ["main"] and hub.sent("POST") == []


@needs_make
@pytest.mark.parametrize(
    "selectors",
    ["huggingface", "huggingface-write", "huggingface:versioned", "azure"],
)
def test_the_prelude_mints_no_prefix_unless_the_bucket_target_is_required(
    prelude: str, hub: Hub, selectors: str
) -> None:
    done = run_bucket_prelude(
        prelude,
        hub,
        'echo "prefix=[${OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX:-}]"',
        selectors=selectors,
        OVSTORAGE_LIVE_AUTO_ENV="0",
    )
    assert done.returncode == 0, done.stderr
    assert "prefix=[]" in done.stdout
    assert "Hugging Face bucket run prefix" not in done.stderr
    assert not any("/api/buckets/" in path for _verb, path, _auth, _body in hub.requests)


def _bucket_token_env(tmp_path: Path, **present: str) -> dict[str, str | None]:
    """An environment in which exactly the named token sources are set."""

    env: dict[str, str | None] = dict.fromkeys(BUCKET_TOKEN_SOURCES)
    for variable, token in present.items():
        if variable.endswith("_FILE"):
            path = tmp_path / variable
            path.write_text(token + "\n", encoding="utf-8")
            env[variable] = str(path)
        else:
            env[variable] = token
    return env


@needs_make
def test_the_prelude_reads_the_write_token_file_into_the_bucket_variable(
    prelude: str, hub: Hub, tmp_path: Path
) -> None:
    env = _bucket_token_env(tmp_path, **{branches.TOKEN_FILE_VAR: "hf_write-file"})
    # The file's token is in the bucket target's own variable, and the write
    # target's variable stays unset.
    done = run_bucket_prelude(
        prelude,
        hub,
        'test "$OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN" = hf_write-file '
        '&& test -z "${OVSTORAGE_HUGGINGFACE_WRITE_TOKEN:-}" && echo token-exported',
        **env,
    )
    assert done.returncode == 0, done.stderr
    assert "token-exported" in done.stdout
    assert {auth for _verb, _path, auth, _body in hub.requests} == {"Bearer hf_write-file"}
    assert "hf_write-file" not in done.stdout + done.stderr


@needs_make
def test_the_bucket_token_file_wins_over_the_write_token_file(
    prelude: str, hub: Hub, tmp_path: Path
) -> None:
    env = _bucket_token_env(
        tmp_path,
        **{BUCKET_TOKEN_FILE_VAR: "hf_bucket-file", branches.TOKEN_FILE_VAR: "hf_write-file"},
    )
    done = run_bucket_prelude(
        prelude,
        hub,
        'test "$OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN" = hf_bucket-file && echo suite-ran',
        **env,
    )
    assert done.returncode == 0, done.stderr
    assert "suite-ran" in done.stdout
    assert {auth for _verb, _path, auth, _body in hub.requests} == {"Bearer hf_bucket-file"}
    assert "hf_bucket-file" not in done.stdout + done.stderr


@needs_make
def test_the_bucket_token_file_is_in_its_variable_when_the_mapper_is_sourced(
    mapped_prelude: str, hub: Hub, tmp_path: Path
) -> None:
    # A mapper judges the bucket by its variable, so the file is read first.
    env = _bucket_token_env(tmp_path, **{BUCKET_TOKEN_FILE_VAR: "hf_bucket-file"})
    done = run_bucket_prelude(mapped_prelude, hub, "true", **env)
    assert done.returncode == 0, done.stderr
    assert MAPPER_RAN in done.stdout
    assert "bucket token [set]" in done.stdout
    assert {auth for _verb, _path, auth, _body in hub.requests} == {"Bearer hf_bucket-file"}
    assert "hf_bucket-file" not in done.stdout + done.stderr


@needs_make
@pytest.mark.parametrize(
    "selectors",
    ["huggingface-write", "huggingface-bucket", "huggingface-write,huggingface-bucket"],
)
@pytest.mark.parametrize("content", NO_TOKEN_CONTENTS)
@pytest.mark.parametrize("owned", [False, True])
def test_a_write_token_file_that_holds_nothing_stops_the_run_beside_hf_token(
    mapped_prelude: str, hub: Hub, tmp_path: Path, selectors: str, content: str, owned: bool
) -> None:
    # The branch script and the run-prefix script read the file before
    # HF_TOKEN and refuse an empty one. The prelude stops first, by the name
    # of the variable, and it stops for a branch and a prefix of the caller
    # too, which would otherwise reach the suite on HF_TOKEN.
    empty = tmp_path / "empty-write-token"
    empty.write_text(content, encoding="utf-8")
    names = {
        "OVSTORAGE_HUGGINGFACE_WRITE_BRANCH": "ovstorage-it/1700000000-keep.unit-0a1b2c3d",
        BUCKET_RUN_PREFIX_VAR: "ovstorage-it/1700000000-keep.unit-0a1b2c3d/",
    }
    done = run_bucket_prelude(
        mapped_prelude,
        hub,
        "echo suite-ran",
        selectors=selectors,
        **{
            **NO_TOKEN,
            branches.TOKEN_FILE_VAR: str(empty),
            branches.FALLBACK_TOKEN_VAR: "hf_ambient",
            **(names if owned else {}),
        },
    )
    target = selectors.split(",")[0]
    assert done.returncode == 2
    assert "suite-ran" not in done.stdout
    assert (
        f"the file named by {branches.TOKEN_FILE_VAR} holds no usable token"
        in done.stderr
    )
    assert "names an empty file" not in done.stderr
    assert "Hugging Face run branch" not in done.stderr
    assert "Hugging Face bucket run prefix" not in done.stderr
    assert hub.requests == []


@needs_make
@pytest.mark.parametrize(
    "selectors", ["huggingface-bucket", "huggingface-write,huggingface-bucket"]
)
@pytest.mark.parametrize("content", NO_TOKEN_CONTENTS)
def test_a_bucket_token_file_that_holds_nothing_stops_the_run_before_the_mapper(
    mapped_prelude: str, hub: Hub, tmp_path: Path, selectors: str, content: str
) -> None:
    # Going on, the bucket would be sent the write target's token, the
    # mapper's here, in place of the one the caller meant it to have.
    empty = tmp_path / "empty-bucket-token"
    empty.write_text(content, encoding="utf-8")
    done = run_bucket_prelude(
        mapped_prelude,
        hub,
        "echo suite-ran",
        selectors=selectors,
        **{
            **NO_TOKEN,
            BUCKET_TOKEN_FILE_VAR: str(empty),
            MAPPER_TOKEN_VAR: MAPPER_TOKEN,
            branches.FALLBACK_TOKEN_VAR: "hf_ambient",
        },
    )
    assert done.returncode == 2
    assert "suite-ran" not in done.stdout
    assert f"the file named by {BUCKET_TOKEN_FILE_VAR} holds no usable token" in done.stderr
    assert MAPPER_RAN not in done.stdout
    assert "Hugging Face run branch" not in done.stderr
    assert "Hugging Face bucket run prefix" not in done.stderr
    assert hub.requests == []


@needs_make
def test_an_exported_bucket_token_wins_over_both_files(
    prelude: str, hub: Hub, tmp_path: Path
) -> None:
    env = _bucket_token_env(
        tmp_path,
        **{
            BUCKET_TOKEN_VAR: "hf_bucket-var",
            BUCKET_TOKEN_FILE_VAR: "hf_bucket-file",
            branches.TOKEN_FILE_VAR: "hf_write-file",
        },
    )
    done = run_bucket_prelude(
        prelude,
        hub,
        'test "$OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN" = hf_bucket-var && echo suite-ran',
        **env,
    )
    assert done.returncode == 0, done.stderr
    assert "suite-ran" in done.stdout
    assert {auth for _verb, _path, auth, _body in hub.requests} == {"Bearer hf_bucket-var"}


@needs_make
def test_an_exported_write_token_wins_over_the_write_token_file(
    prelude: str, hub: Hub, tmp_path: Path
) -> None:
    env = _bucket_token_env(
        tmp_path,
        **{branches.TOKEN_VAR: "hf_write-var", branches.TOKEN_FILE_VAR: "hf_write-file"},
    )
    done = run_bucket_prelude(
        prelude, hub, 'test -z "${OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN:-}" && echo bucket-unset', **env
    )
    assert done.returncode == 0, done.stderr
    assert "bucket-unset" in done.stdout
    assert {auth for _verb, _path, auth, _body in hub.requests} == {"Bearer hf_write-var"}


@needs_make
def test_the_prelude_stops_when_the_bucket_target_is_named_without_a_token(
    prelude: str, hub: Hub, tmp_path: Path
) -> None:
    done = run_bucket_prelude(prelude, hub, "echo suite-ran", **_bucket_token_env(tmp_path))
    assert done.returncode == 2
    assert "suite-ran" not in done.stdout
    assert "huggingface-bucket is named and no Hugging Face token is set" in done.stderr
    for variable in BUCKET_TOKEN_SOURCES:
        assert variable in done.stderr
    assert "Hugging Face bucket run prefix" not in done.stderr
    assert hub.requests == []


@needs_make
def test_both_selectors_share_the_token_the_write_block_read_from_its_file(
    prelude: str, hub: Hub, tmp_path: Path
) -> None:
    env = _bucket_token_env(tmp_path, **{branches.TOKEN_FILE_VAR: "hf_write-file"})
    done = run_bucket_prelude(
        prelude,
        hub,
        'test "$OVSTORAGE_HUGGINGFACE_WRITE_TOKEN" = hf_write-file '
        '&& test -z "${OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN:-}" && echo suite-ran',
        selectors="huggingface-write,huggingface-bucket",
        **env,
    )
    assert done.returncode == 0, done.stderr
    assert "suite-ran" in done.stdout
    assert {auth for _verb, _path, auth, _body in hub.requests} == {"Bearer hf_write-file"}
    assert hub.branches == ["main"]


@needs_make
@pytest.mark.parametrize("selectors", ["huggingface-bucket", "huggingface-write,huggingface-bucket"])
def test_a_withheld_bucket_token_stops_the_run_before_anything_is_sent(
    prelude: str, hub: Hub, selectors: str
) -> None:
    reason = "tree answered HTTP 401 to the exchanged bucket token"
    done = run_bucket_prelude(
        prelude, hub, "echo suite-ran", selectors=selectors, **{BUCKET_WITHHELD_VAR: reason}
    )
    assert done.returncode == 2
    assert "suite-ran" not in done.stdout
    assert f"the Hugging Face bucket token was withheld: {reason}" in done.stderr
    # No prefix is minted and no branch is made either.
    assert hub.requests == []
    assert hub.branches == ["main"]


@needs_make
def test_a_withheld_bucket_token_is_ignored_when_the_bucket_target_is_not_named(
    prelude: str, hub: Hub
) -> None:
    done = run_bucket_prelude(
        prelude,
        hub,
        "echo suite-ran",
        selectors="huggingface-write",
        **{BUCKET_WITHHELD_VAR: "tree answered HTTP 401"},
    )
    assert done.returncode == 0, done.stderr
    assert "suite-ran" in done.stdout
    assert "withheld" not in done.stderr
    assert hub.branches == ["main"]
