# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the run-prefix script of the live Hugging Face bucket target.

Every request goes to a server on a loopback port. Each subprocess gets an
environment built here from nothing, so no token or bucket the calling shell
exports can reach the script, and nothing here can reach the Hub.
"""

from __future__ import annotations

import http.server
import json
import re
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import _huggingface_live_bucket as buckets
import pytest
from _repo import TaskError
from test_huggingface_live_branch import UNUSABLE_TOKENS, source_env

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools/ovtasks/huggingface_live_bucket.py"
HARNESS = ROOT / "ovstorage-integration-tests/src/lib.rs"

TOKEN = "hf_unit-test-token-0123456789"
BUCKET = "acme/scratch"
API = f"/api/buckets/{BUCKET}"
# The scripts run as subprocesses read the real clock, so the ages below are
# measured from it.
NOW = int(time.time())
HOUR = 60 * 60
# Shapes of a prefix the tool must never act on: another directory, the bare
# namespace, two segments, no closing slash, and names outside the alphabet.
FOREIGN_PREFIXES = (
    "main/",
    "data/",
    "ovstorage-it/",
    "ovstorage-it",
    "ovstorage-it//",
    "ovstorage-it/run/extra/",
    "ovstorage-it/run",
    "ovstorage-it/../",
    "ovstorage-it/./",
    "ovstorage-it/Run/",
    "ovstorage-it/a b/",
    "ovstorage-itx/run/",
    "/ovstorage-it/run/",
    "ovstorage-it/" + "a" * 121 + "/",
)


def run_prefix(age_seconds: int, label: str, nonce: str = "0a1b2c3d") -> str:
    return f"ovstorage-it/{NOW - age_seconds}-{label}-{nonce}/"


class Hub:
    """A loopback stand-in for the two bucket routes the script uses.

    ``tree`` lists the keys that start with the raw prefix the path names,
    one ``directory`` entry per collapsed prefix when the walk is not
    recursive, and ``batch`` applies ``deleteFile`` lines. A page holds
    ``page_size`` entries and names the next one in a ``Link`` header.
    """

    def __init__(self) -> None:
        self.keys: list[str] = []
        self.requests: list[tuple[str, str, str | None, bytes]] = []
        # Statuses to answer with instead of doing the work, keyed by
        # (method, route) where route is "tree" or "batch".
        self.fail: dict[tuple[str, str], int] = {}
        self.page_size = 1000
        # What the `Link` header of the first page says instead of the real
        # next page, when set. `{self}` stands for the request's own URL.
        self.next_link: str | None = None
        # Paths a listing adds to its answer although they are elsewhere.
        self.stray: list[str] = []
        # A batch answers 200 with `success: false` and deletes nothing.
        self.partial_failure = False
        # A batch reports success and leaves the keys in place.
        self.ignore_deletes = False
        # How many listings after a batch still show the deleted keys.
        self.lagging_listings = 0
        self._lagged: list[str] = []
        self.redirect_to: str | None = None
        # How far this server's clock, as its `Date` header states it, is
        # from the real one; and whether an answer carries the header at all.
        self.clock_offset = 0
        self.send_date = True
        hub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                return

            def _answer(self, status: int, body: object = None, link: str | None = None) -> None:
                raw = json.dumps({} if body is None else body).encode()
                # `send_response` would add a `Date` of the real clock.
                self.send_response_only(status)
                if hub.send_date:
                    self.send_header("Date", self.date_time_string(time.time() + hub.clock_offset))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if link is not None:
                    self.send_header("Link", link)
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                hub.requests.append(
                    (self.command, self.path, self.headers.get("Authorization"), raw)
                )
                if hub.redirect_to is not None:
                    self.send_response(302)
                    self.send_header("Location", hub.redirect_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                url = urllib.parse.urlsplit(self.path)
                if not url.path.startswith(API + "/"):
                    return self._answer(404)
                rest = url.path[len(API) + 1 :]
                if self.command == "GET" and (rest == "tree" or rest.startswith("tree/")):
                    return self._tree(url, rest[len("tree/") :])
                if self.command == "POST" and rest == "batch":
                    return self._batch(raw)
                return self._answer(404)

            def _tree(self, url: urllib.parse.SplitResult, encoded: str) -> None:
                status = hub.fail.get(("GET", "tree"))
                if status is not None:
                    return self._answer(status, {"error": f"refused with {TOKEN}"})
                query = urllib.parse.parse_qs(url.query)
                prefix = urllib.parse.unquote(encoded)
                recursive = query.get("recursive") == ["true"]
                keys = sorted(key for key in [*hub.keys, *hub._lagged_now()] if key.startswith(prefix))
                entries: list[dict[str, object]] = []
                for key in keys:
                    below = key[len(prefix) :]
                    if recursive or "/" not in below:
                        entries.append({"type": "file", "path": key, "size": 1})
                        continue
                    directory = prefix + below.split("/", 1)[0]
                    if not any(entry["path"] == directory for entry in entries):
                        entries.append({"type": "directory", "path": directory})
                entries.extend({"type": "file", "path": path, "size": 1} for path in hub.stray)
                start = int(query.get("cursor", ["0"])[0])
                page = entries[start : start + hub.page_size]
                link = None
                here = f"http://127.0.0.1:{hub.server.server_address[1]}{self.path}"
                if hub.next_link is not None and start == 0:
                    link = f'<{hub.next_link.replace("{self}", here)}>; rel="next"'
                elif start + hub.page_size < len(entries):
                    separator = "&" if url.query else "?"
                    base = here.split("&cursor=")[0]
                    link = f'<{base}{separator}cursor={start + hub.page_size}>; rel="next"'
                return self._answer(200, page, link)

            def _batch(self, raw: bytes) -> None:
                status = hub.fail.get(("POST", "batch"))
                lines = [json.loads(line) for line in raw.decode().splitlines() if line]
                if status == 422:
                    return self._answer(
                        422,
                        {
                            "success": False,
                            "processed": len(lines),
                            "succeeded": 0,
                            "failed": [{"path": line["path"]} for line in lines],
                        },
                    )
                if status is not None:
                    return self._answer(status, {"error": f"refused with {TOKEN}"})
                if hub.partial_failure:
                    return self._answer(
                        200,
                        {
                            "success": False,
                            "processed": len(lines),
                            "succeeded": len(lines) - 1,
                            "failed": [{"path": lines[0]["path"]}],
                        },
                    )
                for line in lines:
                    assert line["type"] == "deleteFile", line
                    if hub.ignore_deletes:
                        continue
                    if line["path"] in hub.keys:
                        hub.keys.remove(line["path"])
                        if hub.lagging_listings:
                            hub._lagged.append(line["path"])
                return self._answer(
                    200,
                    {"success": True, "processed": len(lines), "succeeded": len(lines), "failed": []},
                )

            do_GET = do_POST = do_DELETE = _handle

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        # A short poll keeps `shutdown` from waiting half a second per test.
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()

    def _lagged_now(self) -> list[str]:
        """The deleted keys a listing still shows, for as many listings as
        ``lagging_listings`` says."""

        if not self._lagged:
            return []
        if self.lagging_listings <= 0:
            self._lagged = []
            return []
        self.lagging_listings -= 1
        return list(self._lagged)

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def sent(self, method: str) -> list[str]:
        return [path for verb, path, _auth, _body in self.requests if verb == method]

    def deleted_lines(self) -> list[str]:
        """Every path a ``deleteFile`` line named, in the order sent."""

        return [
            json.loads(line)["path"]
            for verb, path, _auth, body in self.requests
            if verb == "POST" and path == f"{API}/batch"
            for line in body.decode().splitlines()
        ]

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


def env_for(hub: Hub, **extra: str | None) -> dict[str, str]:
    """The whole environment of one script run: nothing is inherited."""

    env: dict[str, str | None] = {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        buckets.BUCKET_VAR: BUCKET,
        buckets.TOKEN_VAR: TOKEN,
        buckets.TEST_ENDPOINT_VAR: hub.endpoint,
    }
    env.update(extra)
    return {key: value for key, value in env.items() if value is not None}


def settings(hub: Hub) -> buckets.Settings:
    return buckets.settings_from_env(env_for(hub))


def run_script(hub: Hub, *args: str, **extra: str | None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        env=env_for(hub, **extra),
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


def tree_path(prefix: str, *, recursive: bool = True) -> str:
    encoded = urllib.parse.quote(prefix[:-1], safe="/")
    return f"{API}/tree/{encoded}%2F?recursive={'true' if recursive else 'false'}&sort=path"


class Sleeps:
    """A stand-in for ``time.sleep`` that records what it was asked to wait."""

    def __init__(self) -> None:
        self.waits: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)


# === the naming scheme ===


def test_a_generated_prefix_carries_its_epoch_label_and_nonce() -> None:
    prefix = buckets.new_run_prefix("gh123.1.direct", NOW, "deadbeef")
    assert prefix == f"ovstorage-it/{NOW}-gh123.1.direct-deadbeef/"
    assert buckets.is_run_prefix(prefix)
    parsed = buckets.parse_run_prefix(prefix)
    assert parsed == buckets.RunPrefix(prefix=prefix, epoch=NOW, label="gh123.1.direct")


def test_a_label_with_a_hyphen_still_parses() -> None:
    parsed = buckets.parse_run_prefix(buckets.new_run_prefix("gh1.2.content-cache", NOW, "00ff00ff"))
    assert parsed is not None
    assert (parsed.epoch, parsed.label) == (NOW, "gh1.2.content-cache")


def test_two_prefixes_of_one_label_and_second_differ() -> None:
    assert buckets.new_run_prefix("local.1", NOW) != buckets.new_run_prefix("local.1", NOW)


@pytest.mark.parametrize(
    "prefix",
    [
        "ovstorage-it/probe-123.1.direct/",
        "ovstorage-it/1800000000-local.1/",
        "ovstorage-it/1800000000-local.1-0A1B2C3D/",
        "ovstorage-it/1800000000-local.1-0a1b2c3d",
        "ovstorage-it/1800000000-local.1-0a1b2c3d/more/",
        "other/1800000000-local.1-0a1b2c3d/",
    ],
)
def test_prefixes_outside_the_scheme_do_not_parse(prefix: str) -> None:
    assert buckets.parse_run_prefix(prefix) is None


@pytest.mark.parametrize("label", ["", "Upper", "under_score", "a/b", "a b", "x" * 81])
def test_an_unusable_label_is_refused(label: str) -> None:
    with pytest.raises(TaskError):
        buckets.new_run_prefix(label, NOW)


def test_the_default_label_names_this_process_unless_one_is_given() -> None:
    assert re.fullmatch(r"local\.[0-9]+", buckets.default_label({}))
    assert buckets.default_label({buckets.LABEL_VAR: "gh9.1.direct"}) == "gh9.1.direct"
    with pytest.raises(TaskError):
        buckets.default_label({buckets.LABEL_VAR: "Not Usable"})


def test_the_namespace_is_the_one_the_harness_enforces() -> None:
    declared = re.search(
        r'pub const HUGGINGFACE_BUCKET_RUN_NAMESPACE: &str = "([^"]+)";',
        HARNESS.read_text(encoding="utf-8"),
    )
    assert declared is not None, "the harness no longer declares the run namespace"
    assert buckets.RUN_NAMESPACE == declared.group(1)
    assert buckets.RUN_NAMESPACE.endswith("/")


def test_the_run_name_limit_is_the_one_the_harness_enforces() -> None:
    declared = re.search(
        r"^pub const HUGGINGFACE_BUCKET_RUN_NAME_MAX: usize = ([0-9]+);",
        HARNESS.read_text(encoding="utf-8"),
        re.M,
    )
    assert declared is not None, "the harness no longer declares the run name limit"
    assert buckets.MAX_RUN_NAME_LENGTH == int(declared.group(1))
    assert buckets.is_run_prefix("ovstorage-it/" + "a" * buckets.MAX_RUN_NAME_LENGTH + "/")


# === prefixes the script must never act on ===


@pytest.mark.parametrize("prefix", FOREIGN_PREFIXES)
def test_delete_refuses_a_prefix_that_is_not_one_run_directory(hub: Hub, prefix: str) -> None:
    hub.keys = ["main/a.bin", "ovstorage-it/run/a.bin"]
    assert not buckets.is_run_prefix(prefix)
    with pytest.raises(TaskError, match="refusing"):
        buckets.delete_prefix(settings(hub), prefix)
    done = run_script(hub, "delete", prefix)
    assert done.returncode == 1
    assert "refusing" in done.stderr
    assert hub.requests == []
    assert hub.keys == ["main/a.bin", "ovstorage-it/run/a.bin"]


def test_delete_refuses_a_prefix_before_it_reads_a_token(hub: Hub) -> None:
    done = run_script(hub, "delete", "main/", **{buckets.TOKEN_VAR: None})
    assert done.returncode == 1
    assert "refusing" in done.stderr
    assert hub.requests == []


# === new ===


def test_new_prints_a_prefix_and_creates_nothing(hub: Hub) -> None:
    hub.keys = ["data/keep.bin"]
    done = run_script(hub, "new", **{buckets.LABEL_VAR: "gh7.1.direct"})
    assert done.returncode == 0, done.stderr
    prefix = done.stdout.strip()
    parsed = buckets.parse_run_prefix(prefix)
    assert parsed is not None and parsed.label == "gh7.1.direct"
    assert done.stdout == prefix + "\n"
    # The sweep's one listing and nothing else.
    assert hub.sent("GET") == [tree_path("ovstorage-it/", recursive=False)]
    assert hub.sent("POST") == []
    assert hub.keys == ["data/keep.bin"]
    assert TOKEN not in done.stdout + done.stderr


def test_new_records_the_prefix_before_it_sends_anything(hub: Hub, tmp_path: Path) -> None:
    record = tmp_path / "prefixes"
    hub.fail[("GET", "tree")] = 500
    done = run_script(hub, "new", **{buckets.RECORD_VAR: str(record)})
    # A failed sweep is a warning: the prefix is still minted.
    assert done.returncode == 0, done.stderr
    assert "warning: the sweep of stale run prefixes failed" in done.stderr
    assert record.read_text(encoding="utf-8") == done.stdout
    second = run_script(hub, "new", **{buckets.RECORD_VAR: str(record)})
    assert record.read_text(encoding="utf-8") == done.stdout + second.stdout


def test_new_mints_nothing_when_the_record_cannot_be_written(hub: Hub, tmp_path: Path) -> None:
    done = run_script(hub, "new", **{buckets.RECORD_VAR: str(tmp_path / "missing" / "prefixes")})
    assert done.returncode == 1
    assert done.stdout == ""
    assert buckets.RECORD_VAR in done.stderr
    assert hub.requests == []


def test_new_sweeps_stale_prefixes_and_leaves_young_and_kept_ones(hub: Hub) -> None:
    stale = run_prefix(7 * HOUR, "gh1.1.direct")
    young = run_prefix(HOUR, "gh2.1.direct")
    kept = run_prefix(30 * HOUR, "keep.mine")
    odd = "ovstorage-it/probe/"
    hub.keys = [stale + "a.bin", stale + "sub/b.bin", young + "a.bin", kept + "a.bin", odd + "a"]
    done = run_script(hub, "new")
    assert done.returncode == 0, done.stderr
    assert sorted(hub.deleted_lines()) == [stale + "a.bin", stale + "sub/b.bin"]
    assert hub.keys == [young + "a.bin", kept + "a.bin", odd + "a"]
    assert f"deleted {stale}: 2 object(s)" in done.stderr
    assert f"kept {odd}: the name does not follow the naming scheme" in done.stderr


@pytest.mark.parametrize("offset", [7 * HOUR, -7 * HOUR, 6 * 60, -6 * 60])
def test_new_hands_out_no_prefix_when_the_host_clock_is_not_the_hubs(
    hub: Hub, tmp_path: Path, offset: int
) -> None:
    # A prefix named by a clock hours behind the Hub's is stale from its
    # first second: another run's sweep would empty it while it is in use.
    hub.clock_offset = offset
    young = run_prefix(HOUR, "gh2.1.direct")
    hub.keys = [young + "a.bin"]
    done = run_script(hub, "new")
    assert done.returncode == 1, done.stderr
    assert done.stdout == ""
    direction = "behind" if offset > 0 else "ahead of"
    assert f"seconds {direction} the Hub's" in done.stderr
    assert "No run prefix was handed out" in done.stderr
    assert TOKEN not in done.stderr


@pytest.mark.parametrize("offset", [0, 4 * 60, -4 * 60])
def test_new_accepts_a_host_clock_within_the_allowed_skew(hub: Hub, offset: int) -> None:
    hub.clock_offset = offset
    done = run_script(hub, "new")
    assert done.returncode == 0, done.stderr
    assert buckets.parse_run_prefix(done.stdout.strip()) is not None


def test_the_allowed_skew_is_far_below_the_stale_age() -> None:
    assert buckets.MAX_CLOCK_SKEW_SECONDS == 5 * 60
    assert buckets.MAX_CLOCK_SKEW_SECONDS * 10 < buckets.STALE_AFTER_SECONDS


def test_new_leaves_the_clock_unchecked_when_the_listing_carries_no_date(hub: Hub) -> None:
    hub.send_date = False
    done = run_script(hub, "new")
    assert done.returncode == 0, done.stderr
    assert buckets.parse_run_prefix(done.stdout.strip()) is not None


def test_a_date_that_cannot_be_read_is_no_date() -> None:
    assert buckets._hub_time(None) is None
    assert buckets._hub_time("") is None
    assert buckets._hub_time("yesterday, around noon") is None
    assert buckets._hub_time("Tue, 14 Nov 2023 22:13:20 GMT") == 1700000000


@pytest.mark.parametrize("missing", [buckets.BUCKET_VAR, buckets.TOKEN_VAR])
def test_new_needs_a_bucket_and_a_token(hub: Hub, missing: str) -> None:
    done = run_script(hub, "new", **{missing: None})
    assert done.returncode == 1
    assert done.stdout == ""
    assert hub.requests == []


# === delete ===


@pytest.mark.parametrize(
    ("status", "github", "expected"),
    [
        ("0", None, "warning: the suite passed and left 2 object(s) under "),
        ("0", "true", "::warning::the suite passed and left 2 object(s) under "),
        ("1", None, None),
        ("130", "true", None),
        (None, "true", None),
    ],
)
def test_delete_warns_about_what_a_passing_suite_left(
    hub: Hub, status: str | None, github: str | None, expected: str | None
) -> None:
    prefix = run_prefix(60, "gh7.1.direct")
    hub.keys = [prefix + "a.bin", prefix + "sub/b.bin", "data/keep.bin"]
    flag = () if status is None else ("--suite-status", status)
    done = run_script(hub, "delete", *flag, prefix, GITHUB_ACTIONS=github)
    # The warning never changes the result: the delete succeeded.
    assert done.returncode == 0, done.stderr
    assert f"deleted {prefix}: 2 object(s)" in done.stderr
    assert hub.keys == ["data/keep.bin"]
    if expected is None:
        assert "the suite passed" not in done.stderr
    else:
        assert expected + prefix in done.stderr
        assert ("::warning::" in done.stderr) == (github == "true")


def test_delete_of_an_empty_prefix_after_a_passing_suite_does_not_warn(hub: Hub) -> None:
    prefix = run_prefix(60, "gh7.1.direct")
    done = run_script(hub, "delete", "--suite-status", "0", prefix)
    assert done.returncode == 0, done.stderr
    assert done.stderr.strip() == f"empty {prefix}"


def test_delete_removes_exactly_the_keys_under_the_prefix(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    sibling = prefix[:-1] + "x/"
    under = [prefix + "ovstorage-it/copy/1-2-3/src.bin", prefix + "ovstorage-it-py/a b%?#.txt"]
    others = ["main.bin", "ovstorage-it/other/a.bin", sibling + "a.bin"]
    hub.keys = [*under, *others]
    done = run_script(hub, "delete", prefix)
    assert done.returncode == 0, done.stderr
    assert done.stderr.strip() == f"deleted {prefix}: 2 object(s)"
    assert sorted(hub.deleted_lines()) == sorted(under)
    assert hub.keys == others
    # One listing before, one batch, one listing after.
    assert hub.sent("GET") == [tree_path(prefix)] * 2
    assert hub.sent("POST") == [f"{API}/batch"]
    assert {auth for _verb, _path, auth, _body in hub.requests} == {f"Bearer {TOKEN}"}
    assert TOKEN not in done.stdout + done.stderr


def test_the_batch_is_ndjson_one_delete_per_line(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin", prefix + "b.bin"]
    buckets.delete_prefix(settings(hub), prefix)
    (body,) = [body for verb, _path, _auth, body in hub.requests if verb == "POST"]
    assert body.endswith(b"\n")
    assert [json.loads(line) for line in body.decode().splitlines()] == [
        {"type": "deleteFile", "path": prefix + "a.bin"},
        {"type": "deleteFile", "path": prefix + "b.bin"},
    ]


def test_delete_of_an_empty_prefix_is_a_success_with_one_listing(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    done = run_script(hub, "delete", prefix)
    assert done.returncode == 0, done.stderr
    assert done.stderr.strip() == f"empty {prefix}"
    assert hub.sent("GET") == [tree_path(prefix)]
    assert hub.sent("POST") == []


def test_delete_sends_a_hundred_lines_per_batch_and_reads_every_page(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [f"{prefix}{index:04d}.bin" for index in range(250)]
    hub.page_size = 60
    deletion = buckets.delete_prefix(settings(hub), prefix)
    assert deletion == buckets.Deletion(prefix=prefix, objects=250, lagged=False)
    sizes = [
        len(body.decode().splitlines()) for verb, _path, _auth, body in hub.requests if verb == "POST"
    ]
    assert sizes == [100, 100, 50]
    assert hub.keys == []
    # Five pages of the first listing, one of the second.
    assert len(hub.sent("GET")) == 6


def test_delete_stops_when_the_listing_returns_a_path_outside_the_prefix(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin", "main.bin"]
    hub.stray = ["main.bin"]
    done = run_script(hub, "delete", prefix)
    assert done.returncode == 1
    assert "outside the prefix; nothing was deleted" in done.stderr
    assert hub.sent("POST") == []
    assert hub.keys == [prefix + "a.bin", "main.bin"]


@pytest.mark.parametrize("status", [401, 403, 404, 500])
def test_a_refused_listing_is_a_failure_and_never_empty(hub: Hub, status: int) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin"]
    hub.fail[("GET", "tree")] = status
    done = run_script(hub, "delete", prefix)
    assert done.returncode == 1
    assert f"HTTP {status}" in done.stderr
    assert buckets.BUCKET_VAR in done.stderr and buckets.TOKEN_VAR in done.stderr
    assert "empty" not in done.stderr
    assert hub.sent("POST") == []
    # The body of the refusal is not printed.
    assert TOKEN not in done.stdout + done.stderr


def test_a_422_batch_is_a_failure(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin", prefix + "b.bin"]
    hub.fail[("POST", "batch")] = 422
    with pytest.raises(TaskError, match=r"HTTP 422, the Hub reported 2 key\(s\) as not deleted"):
        buckets.delete_prefix(settings(hub), prefix)
    assert len(hub.keys) == 2


def test_a_200_batch_that_reports_failure_is_a_failure(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin", prefix + "b.bin"]
    hub.partial_failure = True
    with pytest.raises(TaskError, match=r"HTTP 200, the Hub reported 1 key\(s\) as not deleted"):
        buckets.delete_prefix(settings(hub), prefix)


@pytest.mark.parametrize("status", [401, 403, 500])
def test_a_refused_batch_is_a_failure(hub: Hub, status: int) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin"]
    hub.fail[("POST", "batch")] = status
    done = run_script(hub, "delete", prefix)
    assert done.returncode == 1
    assert f"HTTP {status}" in done.stderr
    assert TOKEN not in done.stdout + done.stderr


def test_delete_fails_when_objects_remain(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin", prefix + "b.bin"]
    hub.ignore_deletes = True
    sleeps = Sleeps()
    with pytest.raises(TaskError, match=r"still shows 2 key\(s\)"):
        buckets.delete_prefix(settings(hub), prefix, sleep=sleeps)
    assert sleeps.waits == [buckets.RELIST_WAIT_SECONDS]
    # The listing before, the listing after, and the one second look.
    assert len(hub.sent("GET")) == 3


def test_a_listing_that_lags_once_is_a_success_marked_as_lagged(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin", prefix + "b.bin"]
    hub.lagging_listings = 1
    sleeps = Sleeps()
    deletion = buckets.delete_prefix(settings(hub), prefix, sleep=sleeps)
    assert deletion == buckets.Deletion(prefix=prefix, objects=2, lagged=True)
    assert buckets._deletion_line(deletion) == f"deleted {prefix}: 2 object(s) (listing lagged)"
    assert sleeps.waits == [2.0]
    assert len(hub.sent("GET")) == 3
    assert len(hub.sent("POST")) == 1


def test_a_listing_that_lags_twice_is_a_failure_with_the_count(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin", prefix + "b.bin"]
    hub.lagging_listings = 2
    sleeps = Sleeps()
    with pytest.raises(TaskError, match=r"still shows 2 key\(s\)"):
        buckets.delete_prefix(settings(hub), prefix, sleep=sleeps)
    assert sleeps.waits == [2.0]


def test_a_redirect_is_not_followed(hub: Hub) -> None:
    other = Hub()
    try:
        prefix = run_prefix(60, "local.1")
        other.keys = [prefix + "a.bin"]
        hub.redirect_to = other.endpoint + tree_path(prefix)
        done = run_script(hub, "delete", prefix)
        assert done.returncode == 1
        assert "HTTP 302" in done.stderr
        assert other.requests == []
    finally:
        other.close()


def test_a_request_that_gets_no_answer_is_a_failure(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    endpoint = hub.endpoint
    hub.close()
    env = env_for(hub)
    env[buckets.TEST_ENDPOINT_VAR] = endpoint
    with pytest.raises(TaskError, match="got no answer"):
        buckets.delete_prefix(buckets.settings_from_env(env), prefix)
    # `close` runs again in the fixture; a second server keeps it harmless.
    hub.__init__()


# === pagination ===


def test_a_same_origin_next_link_under_the_tree_route_is_followed(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [f"{prefix}{index}.bin" for index in range(5)]
    hub.page_size = 2
    assert len(buckets._files_under(settings(hub), prefix)) == 5
    paths = hub.sent("GET")
    assert len(paths) == 3
    assert all(path.startswith(f"{API}/tree/") for path in paths)
    assert {auth for _verb, _path, auth, _body in hub.requests} == {f"Bearer {TOKEN}"}


@pytest.mark.parametrize("kind", ["host", "port", "scheme"])
def test_an_off_origin_next_link_is_refused_and_nothing_is_sent_to_it(hub: Hub, kind: str) -> None:
    other = Hub()
    try:
        prefix = run_prefix(60, "local.1")
        hub.keys = [prefix + "a.bin"]
        other_port = other.server.server_address[1]
        own_port = hub.server.server_address[1]
        hub.next_link = {
            # Another loopback address is another host.
            "host": f"http://127.0.0.2:{own_port}{tree_path(prefix)}&cursor=1",
            "port": f"http://127.0.0.1:{other_port}{tree_path(prefix)}&cursor=1",
            "scheme": f"https://127.0.0.1:{own_port}{tree_path(prefix)}&cursor=1",
        }[kind]
        done = run_script(hub, "delete", prefix)
        assert done.returncode == 1
        assert "next-page link leaves the bucket's listing route" in done.stderr
        assert "nothing was sent to it" in done.stderr
        # The refusal names no part of the link, its cursor included.
        assert "cursor" not in done.stderr
        assert other.requests == []
        assert len(hub.requests) == 1
        assert hub.keys == [prefix + "a.bin"]
    finally:
        other.close()


@pytest.mark.parametrize(
    "path",
    [
        "/api/buckets/acme/other/tree/x%2F?cursor=1",
        "/api/buckets/acme/scratch/batch?cursor=1",
        "/api/buckets/acme/scratch/treehouse?cursor=1",
        "/api/whoami-v2",
        "/",
    ],
)
def test_a_next_link_outside_the_tree_route_is_refused_with_nothing_sent(
    hub: Hub, path: str
) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin"]
    hub.next_link = hub.endpoint + path
    with pytest.raises(TaskError, match="leaves the bucket's listing route"):
        buckets.delete_prefix(settings(hub), prefix)
    assert len(hub.requests) == 1


def test_a_next_link_to_the_same_page_is_refused(hub: Hub) -> None:
    prefix = run_prefix(60, "local.1")
    hub.keys = [prefix + "a.bin"]
    hub.next_link = "{self}"
    with pytest.raises(TaskError, match="repeats a page already read"):
        buckets.delete_prefix(settings(hub), prefix)
    assert len(hub.requests) == 1


def test_a_next_link_seen_earlier_in_the_walk_is_refused(hub: Hub, monkeypatch) -> None:
    prefix = run_prefix(60, "local.1")
    first = hub.endpoint + tree_path(prefix)
    second = first + "&cursor=2"
    answers = {first: second, second: first}
    sent: list[str] = []

    def fake_send(_settings, _method, url, **_kwargs):
        sent.append(url)
        return 200, b"[]", f'<{answers[url]}>; rel="next"', None

    monkeypatch.setattr(buckets, "_send", fake_send)
    with pytest.raises(TaskError, match="repeats a page already read"):
        buckets._files_under(settings(hub), prefix)
    assert sent == [first, second]


def test_a_walk_stops_at_the_page_cap(hub: Hub, monkeypatch) -> None:
    prefix = run_prefix(60, "local.1")
    base = hub.endpoint + tree_path(prefix)
    sent: list[str] = []

    def fake_send(_settings, _method, url, **_kwargs):
        sent.append(url)
        return 200, b"[]", f'<{base}&cursor={len(sent)}>; rel="next"', None

    monkeypatch.setattr(buckets, "MAX_LISTING_PAGES", 7)
    monkeypatch.setattr(buckets, "_send", fake_send)
    with pytest.raises(TaskError, match="more than 7 pages"):
        buckets._files_under(settings(hub), prefix)
    assert len(sent) == 7
    assert buckets.MAX_LISTING_PAGES == 7


def test_the_page_cap_is_a_thousand() -> None:
    assert buckets.MAX_LISTING_PAGES == 1000
    assert buckets.BATCH_LINES == 100


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, None),
        ("", None),
        ('<http://h/a>; rel="next"', "http://h/a"),
        ("<http://h/a>; rel=next", "http://h/a"),
        ('<http://h/p>; rel="prev", <http://h/n>; rel="next"', "http://h/n"),
        ('<http://h/p>; rel="prev"', None),
        ('<http://h/a>; title="x"; rel="next"', "http://h/a"),
    ],
)
def test_the_next_link_is_read_from_the_link_header(header: str | None, expected: str | None) -> None:
    assert buckets._next_link(header) == expected


# === delete-recorded ===


def test_delete_recorded_deletes_each_recorded_prefix(hub: Hub, tmp_path: Path) -> None:
    first = run_prefix(60, "gh1.1.direct")
    second = run_prefix(61, "gh1.1.direct", "11111111")
    hub.keys = [first + "a.bin", "data/keep.bin"]
    record = tmp_path / "prefixes"
    record.write_text(f"{first}\n{second}\n{first}\n", encoding="utf-8")
    done = run_script(hub, "delete-recorded", **{buckets.RECORD_VAR: str(record)})
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines() == [f"deleted {first}: 1 object(s)", f"empty {second}"]
    assert hub.keys == ["data/keep.bin"]


def test_delete_recorded_does_not_trust_the_record(hub: Hub, tmp_path: Path) -> None:
    good = run_prefix(60, "gh1.1.direct")
    hub.keys = [good + "a.bin", "main/a.bin", "ovstorage-it/x/y/a.bin"]
    record = tmp_path / "prefixes"
    record.write_text(f"main/\novstorage-it/\n{good}\novstorage-it/x/y/\n", encoding="utf-8")
    done = run_script(hub, "delete-recorded", **{buckets.RECORD_VAR: str(record)})
    assert done.returncode == 1
    assert done.stdout.count("kept one recorded line") == 3
    assert "main/" not in done.stdout.replace(good, "")
    assert hub.keys == ["main/a.bin", "ovstorage-it/x/y/a.bin"]
    assert hub.sent("GET") == [tree_path(good)] * 2


def test_delete_recorded_with_no_record_needs_no_token(hub: Hub, tmp_path: Path) -> None:
    done = run_script(
        hub,
        "delete-recorded",
        **{buckets.RECORD_VAR: str(tmp_path / "absent"), buckets.TOKEN_VAR: None},
    )
    assert done.returncode == 0, done.stderr
    assert "no run prefix is on record" in done.stdout
    assert hub.requests == []


def test_delete_recorded_needs_the_record_variable(hub: Hub) -> None:
    done = run_script(hub, "delete-recorded")
    assert done.returncode == 1
    assert buckets.RECORD_VAR in done.stderr


def test_delete_recorded_reports_a_prefix_it_could_not_empty(hub: Hub, tmp_path: Path) -> None:
    prefix = run_prefix(60, "gh1.1.direct")
    hub.keys = [prefix + "a.bin"]
    hub.fail[("POST", "batch")] = 500
    record = tmp_path / "prefixes"
    record.write_text(prefix + "\n", encoding="utf-8")
    done = run_script(hub, "delete-recorded", **{buckets.RECORD_VAR: str(record)})
    assert done.returncode == 1
    assert f"failed {prefix}" in done.stdout
    assert "1 recorded run prefix(es) could not be emptied" in done.stderr


# === sweep ===


def test_sweep_honours_age_label_and_keep(hub: Hub) -> None:
    stale = run_prefix(7 * HOUR, "gh1.1.direct")
    young = run_prefix(HOUR, "gh1.1.direct", "11111111")
    kept = run_prefix(30 * HOUR, "keep.mine")
    other = run_prefix(7 * HOUR, "gh2.1.direct", "22222222")
    everything = [stale + "a.bin", young + "a.bin", kept + "a.bin", other + "a.bin", "data/a.bin"]

    hub.keys = list(everything)
    done = run_script(hub, "sweep", "--older-than", "6h")
    assert done.returncode == 0, done.stderr
    assert hub.keys == [young + "a.bin", kept + "a.bin", "data/a.bin"]
    assert hub.sent("GET")[0] == tree_path("ovstorage-it/", recursive=False)

    hub.keys = list(everything)
    done = run_script(hub, "sweep", "--label", "gh1.1.direct")
    assert done.returncode == 0, done.stderr
    assert hub.keys == [kept + "a.bin", other + "a.bin", "data/a.bin"]

    hub.keys = list(everything)
    done = run_script(hub, "sweep", "--label", "gh1.1.direct", "--older-than", "6h")
    assert done.returncode == 0, done.stderr
    assert hub.keys == [young + "a.bin", kept + "a.bin", other + "a.bin", "data/a.bin"]

    hub.keys = list(everything)
    done = run_script(hub, "sweep", "--label", "keep.mine")
    assert done.returncode == 0, done.stderr
    assert hub.keys == [stale + "a.bin", young + "a.bin", other + "a.bin", "data/a.bin"]


@pytest.mark.parametrize("command", [("sweep", "--older-than", "6h"), ("new",)])
def test_a_sweep_measures_age_by_the_hubs_clock(hub: Hub, command: tuple[str, ...]) -> None:
    # This host's clock is seven hours ahead of the Hub's. By it both
    # prefixes are stale; by the Hub's only one is, and the other belongs to
    # a run that started an hour ago.
    hub.clock_offset = -7 * HOUR
    in_flight = run_prefix(8 * HOUR, "gh1.1.direct")
    stale = run_prefix(14 * HOUR, "gh2.1.direct", "22222222")
    hub.keys = [in_flight + "a.bin", stale + "a.bin"]
    run_script(hub, *command)
    assert hub.deleted_lines() == [stale + "a.bin"]
    assert hub.keys == [in_flight + "a.bin"]


def test_a_sweep_falls_back_to_the_host_clock_when_the_listing_carries_no_date(hub: Hub) -> None:
    hub.send_date = False
    stale = run_prefix(7 * HOUR, "gh1.1.direct")
    young = run_prefix(HOUR, "gh1.1.direct", "11111111")
    hub.keys = [stale + "a.bin", young + "a.bin"]
    done = run_script(hub, "sweep", "--older-than", "6h")
    assert done.returncode == 0, done.stderr
    assert hub.keys == [young + "a.bin"]


def test_a_sweep_given_a_time_measures_from_it(hub: Hub) -> None:
    hub.clock_offset = 30 * HOUR
    young = run_prefix(HOUR, "gh1.1.direct")
    hub.keys = [young + "a.bin"]
    report = buckets.sweep(
        settings(hub), label=None, older_than=6 * HOUR, now=float(NOW), report=lambda _line: None
    )
    assert report.deleted == () and hub.keys == [young + "a.bin"]
    assert report.hub_time is not None and report.hub_time - NOW > 29 * HOUR


@pytest.mark.parametrize("args", [(), ("--older-than", "44m"), ("--older-than", "soon")])
def test_sweep_refuses_a_filter_before_it_sends_anything(hub: Hub, args: tuple[str, ...]) -> None:
    done = run_script(hub, "sweep", *args, **{buckets.TOKEN_VAR: None})
    assert done.returncode == 1
    assert hub.requests == []


def test_sweep_ignores_a_file_in_the_namespace_and_reports_an_odd_directory(hub: Hub) -> None:
    hub.keys = ["ovstorage-it/loose.bin", "ovstorage-it/probe/a.bin"]
    done = run_script(hub, "sweep", "--older-than", "6h")
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "kept ovstorage-it/probe/: the name does not follow the naming scheme"
    assert hub.sent("POST") == []


def test_sweep_reports_a_prefix_it_could_not_empty(hub: Hub) -> None:
    stale = run_prefix(7 * HOUR, "gh1.1.direct")
    hub.keys = [stale + "a.bin"]
    hub.fail[("POST", "batch")] = 500
    done = run_script(hub, "sweep", "--older-than", "6h")
    assert done.returncode == 1
    assert f"failed {stale}" in done.stdout
    assert "1 run prefix(es) could not be emptied" in done.stderr


def test_a_refused_namespace_listing_fails_the_sweep(hub: Hub) -> None:
    hub.fail[("GET", "tree")] = 401
    done = run_script(hub, "sweep", "--older-than", "6h")
    assert done.returncode == 1
    assert "HTTP 401" in done.stderr


# === the token and the settings ===


def _token_env(tmp_path: Path, **present: str) -> dict[str, str]:
    env: dict[str, str] = {buckets.BUCKET_VAR: BUCKET}
    for variable, token in present.items():
        if variable.endswith("_FILE"):
            path = tmp_path / variable
            path.write_text(token + "\n", encoding="utf-8")
            env[variable] = str(path)
        else:
            env[variable] = token
    return env


def test_the_token_is_read_from_each_source_in_order(tmp_path: Path) -> None:
    assert buckets.TOKEN_SOURCES == (
        "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN",
        "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE",
        "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN",
        "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE",
        "HF_TOKEN",
    )
    tokens = {variable: f"hf_from-{index}" for index, variable in enumerate(buckets.TOKEN_SOURCES)}
    for index, variable in enumerate(buckets.TOKEN_SOURCES):
        present = {name: tokens[name] for name in buckets.TOKEN_SOURCES[index:]}
        env = _token_env(tmp_path, **present)
        assert buckets.settings_from_env(env).token == tokens[variable], variable


def test_the_write_token_file_is_used_only_when_the_three_before_it_are_unset(
    tmp_path: Path,
) -> None:
    file_var = buckets.WRITE_TOKEN_FILE_VAR
    alone = _token_env(tmp_path, **{file_var: "hf_write-file", "HF_TOKEN": "hf_fallback"})
    assert buckets.settings_from_env(alone).token == "hf_write-file"
    for earlier in buckets.TOKEN_SOURCES[:3]:
        env = _token_env(tmp_path, **{file_var: "hf_write-file", earlier: "hf_earlier"})
        assert buckets.settings_from_env(env).token == "hf_earlier", earlier


def test_the_harness_reads_the_variables_of_the_same_order() -> None:
    declared = re.search(
        r"pub const HUGGINGFACE_BUCKET_TOKEN_VARS: \[&str; 3\] = \[([^\]]*)\];",
        HARNESS.read_text(encoding="utf-8"),
    )
    assert declared is not None, "the harness no longer declares the bucket token variables"
    harness = tuple(re.findall(r'"([A-Z_]+)"', declared.group(1)))
    assert harness == tuple(
        variable for variable in buckets.TOKEN_SOURCES if not variable.endswith("_FILE")
    )


@pytest.mark.parametrize("variable", [buckets.TOKEN_FILE_VAR, buckets.WRITE_TOKEN_FILE_VAR])
def test_an_empty_or_unreadable_token_file_fails_by_variable_name(
    tmp_path: Path, variable: str
) -> None:
    empty = tmp_path / "empty"
    empty.write_text("\n", encoding="utf-8")
    later = {"HF_TOKEN": "hf_fallback"}
    with pytest.raises(TaskError, match=f"the file named by {variable} holds no usable token"):
        buckets.settings_from_env({buckets.BUCKET_VAR: BUCKET, variable: str(empty), **later})
    with pytest.raises(TaskError, match=f"{variable} names a file that cannot be read"):
        buckets.settings_from_env(
            {buckets.BUCKET_VAR: BUCKET, variable: str(tmp_path / "absent"), **later}
        )


@pytest.mark.parametrize("source", buckets.TOKEN_SOURCES)
@pytest.mark.parametrize("value", list(UNUSABLE_TOKENS.values()), ids=list(UNUSABLE_TOKENS))
def test_a_source_that_holds_no_usable_token_is_an_error_and_the_next_is_not_tried(
    tmp_path: Path, source: str, value: str
) -> None:
    # Every source after it holds a good token, and none of them is used.
    later = buckets.TOKEN_SOURCES[buckets.TOKEN_SOURCES.index(source) + 1 :]
    env = _token_env(tmp_path, **{variable: "hf_later" for variable in later})
    named, what = source_env(tmp_path, source, value)
    env.update(named)
    with pytest.raises(TaskError, match=f"^{what} holds no usable token"):
        buckets.settings_from_env(env)


@pytest.mark.parametrize("source", buckets.TOKEN_SOURCES)
@pytest.mark.parametrize("value", ["hf_token\r\n", "  hf_token \t\n"])
def test_a_token_is_read_without_the_ascii_white_space_around_it(
    tmp_path: Path, source: str, value: str
) -> None:
    named, _what = source_env(tmp_path, source, value)
    env = {buckets.BUCKET_VAR: BUCKET, **named}
    assert buckets.settings_from_env(env).token == "hf_token"


def test_no_token_at_all_names_the_five_sources() -> None:
    with pytest.raises(TaskError) as refusal:
        buckets.settings_from_env({buckets.BUCKET_VAR: BUCKET})
    for variable in buckets.TOKEN_SOURCES:
        assert variable in str(refusal.value)


@pytest.mark.parametrize("bucket", ["", "scratch", "a/b/c", "acme/", "/scratch", "acme/scr atch"])
def test_a_value_that_is_not_a_bucket_id_is_refused(bucket: str) -> None:
    with pytest.raises(TaskError, match=buckets.BUCKET_VAR):
        buckets.settings_from_env({buckets.BUCKET_VAR: bucket, buckets.TOKEN_VAR: TOKEN})


def test_the_settings_do_not_print_the_token(hub: Hub) -> None:
    text = repr(settings(hub))
    assert TOKEN not in text
    assert BUCKET in text


@pytest.mark.parametrize(
    "endpoint",
    ["https://127.0.0.1:1", "http://example.com", "http://localhost:1", "http://127.0.0.1:1/api"],
)
def test_the_endpoint_override_takes_only_a_loopback_address(hub: Hub, endpoint: str) -> None:
    base = env_for(hub)
    base[buckets.TEST_ENDPOINT_VAR] = endpoint
    with pytest.raises(TaskError, match="loopback"):
        buckets.settings_from_env(base)


def test_the_tree_address_anchors_the_prefix_with_an_encoded_slash(hub: Hub) -> None:
    url = buckets._tree_url(settings(hub), "ovstorage-it/1-a.b-0a1b2c3d/", recursive=True)
    assert url == (
        f"{hub.endpoint}/api/buckets/acme/scratch/tree/ovstorage-it/1-a.b-0a1b2c3d%2F"
        "?recursive=true&sort=path"
    )
    listing = buckets._tree_url(settings(hub), buckets.RUN_NAMESPACE, recursive=False)
    assert listing.endswith("/tree/ovstorage-it%2F?recursive=false&sort=path")
