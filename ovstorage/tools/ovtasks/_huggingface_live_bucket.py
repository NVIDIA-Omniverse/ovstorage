# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Mint, delete and sweep the run prefixes of the live Hugging Face bucket target.

The integration suite writes to a Hugging Face Storage Bucket only under a key
prefix that exists for one run. A bucket has no branch to drop, so this module
owns what happens to such a prefix outside the suite: it is named before the
run, the objects left under it are deleted after the run, and prefixes whose
run died without deleting its own are swept.

Every run prefix lives under ``ovstorage-it/`` and is named

    ovstorage-it/<utc epoch seconds>-<label>-<8 hex>/

which is the naming scheme of the write target's run branches with a trailing
slash, for the same reasons: a listing gives a name and no creation time, the
label says which run made the prefix, and the eight hex characters keep two
prefixes of one label and one second apart.

A sweep by age alone deletes every prefix of the scheme that is old enough,
whoever made it, so a prefix that has to outlive a run carries a label that
starts with ``keep.``: it is deleted only by name or by a sweep that names its
label.

The epoch in a name is the clock of the host that minted it, and it is all a
sweep has to judge an age by. A sweep therefore measures ages against the
Hub's clock, taken from the ``Date`` header of its listing, and ``new``
refuses to hand out a prefix when this host's clock and the Hub's are more
than a few minutes apart: a prefix named by a clock that runs hours behind
would look stale from its first second, and another run's sweep would delete
its keys while its own run was writing them.

Minting a prefix creates nothing in the bucket: a prefix exists once an object
is written under it. A caller that runs many jobs names a record file in
``OVSTORAGE_HUGGINGFACE_BUCKET_RUN_RECORD``: ``new`` appends each prefix to it
before anything else, and ``delete-recorded`` deletes what is under each.

No function here deletes a key outside one validated run prefix: a prefix is
``ovstorage-it/``, exactly one run name and a closing slash, and a listing
that returns a path outside the prefix it was asked for stops the delete
before any key is removed. Everything else the bucket holds is out of reach
whatever the caller passes.

The bucket comes from ``OVSTORAGE_HUGGINGFACE_BUCKET``. The token comes from
the first of ``OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN``, the file named by
``OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE``,
``OVSTORAGE_HUGGINGFACE_WRITE_TOKEN``, the file named by
``OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE``, and ``HF_TOKEN``. It travels in a
request header and is never an argument, so it cannot show up in a process
listing, and nothing this module prints contains it: output is prefixes,
counts and HTTP statuses.

A listing is paginated, and the address of the next page comes from a response
header. That address is requested with the token, so it is followed only when
it stays on the endpoint and under the bucket's tree route.
"""

from __future__ import annotations

import email.utils
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence

from _huggingface_live_branch import (
    KEPT_LABEL_PREFIX,
    MINIMUM_UNLABELLED_AGE_SECONDS,
    STALE_AFTER_SECONDS,
    TEST_ENDPOINT_VAR,
    _loopback_endpoint,
    _NoRedirect,
    check_label,
    parse_duration,
    token_from,
)
from _repo import TaskError, eprint

# Every run prefix this module will name starts with this. It equals the
# integration harness's `HUGGINGFACE_BUCKET_RUN_NAMESPACE`; a test compares
# the two, because this script ships without that crate and cannot read it.
RUN_NAMESPACE = "ovstorage-it/"

BUCKET_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET"
TOKEN_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN"
TOKEN_FILE_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE"
WRITE_TOKEN_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN"
WRITE_TOKEN_FILE_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE"
FALLBACK_TOKEN_VAR = "HF_TOKEN"
# Every place a token is read from, in the order they are tried.
TOKEN_SOURCES = (
    TOKEN_VAR,
    TOKEN_FILE_VAR,
    WRITE_TOKEN_VAR,
    WRITE_TOKEN_FILE_VAR,
    FALLBACK_TOKEN_VAR,
)
LABEL_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET_RUN_LABEL"
# A file `new` appends each run prefix to and `delete-recorded` reads.
RECORD_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET_RUN_RECORD"

ENDPOINT = "https://huggingface.co"
REQUEST_TIMEOUT_SECONDS = 30
NDJSON_CONTENT_TYPE = "application/x-ndjson"

# The longest run name a run prefix may carry. It equals the harness's
# `HUGGINGFACE_BUCKET_RUN_NAME_MAX`; a test compares the two.
MAX_RUN_NAME_LENGTH = 120
# How far this host's clock may be from the Hub's when a prefix is minted. A
# prefix is stale once the epoch in its name is `STALE_AFTER_SECONDS` old by
# the Hub's clock, so a minting clock that is off by hours gives a prefix that
# is swept while in use, or one that outlives every sweep.
MAX_CLOCK_SKEW_SECONDS = 5 * 60
# How many `deleteFile` lines one batch request carries.
BATCH_LINES = 100
# A listing that needs more pages than this is not one this module made.
MAX_LISTING_PAGES = 1000
# How long to wait before the one second look at a prefix whose listing
# still showed a key right after the delete.
RELIST_WAIT_SECONDS = 2.0

_RUN_NAME = r"[a-z0-9.-]+"
_RUN_NAME_RE = re.compile(_RUN_NAME)
# The epoch is the leading digits and the nonce the trailing eight hex
# characters, so a label that itself contains a hyphen still parses.
_GENERATED_RE = re.compile(
    re.escape(RUN_NAMESPACE)
    + r"(?P<epoch>[0-9]{1,12})-(?P<label>[a-z0-9.-]+)-(?P<nonce>[0-9a-f]{8})/"
)
_BUCKET_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")
_LINK_NEXT_RE = re.compile(r"<([^>]*)>\s*((?:;[^,]*)?)")


@dataclass(frozen=True)
class RunPrefix:
    """A generated run prefix, taken apart."""

    prefix: str
    epoch: int
    label: str


@dataclass(frozen=True)
class Settings:
    """Which bucket to act on, and as whom."""

    endpoint: str
    bucket: str
    token: str

    def __repr__(self) -> str:
        # The default repr would print the token into any traceback or log
        # line that formats this object.
        return f"Settings(endpoint={self.endpoint!r}, bucket={self.bucket})"


@dataclass(frozen=True)
class Deletion:
    """What deleting one run prefix did."""

    prefix: str
    objects: int
    lagged: bool


@dataclass(frozen=True)
class SweepReport:
    """What one sweep did."""

    deleted: tuple[str, ...]
    failed: tuple[str, ...]
    unparsed: tuple[str, ...]
    # The Hub's clock at the listing, when the answer carried one.
    hub_time: float | None = None


def is_run_prefix(prefix: str) -> bool:
    """Whether ``prefix`` is one run directory inside the scratch namespace:
    the namespace, exactly one run name, and a closing slash."""

    if not (prefix.startswith(RUN_NAMESPACE) and prefix.endswith("/")):
        return False
    run = prefix[len(RUN_NAMESPACE) : -1]
    return (
        _RUN_NAME_RE.fullmatch(run) is not None
        and len(run) <= MAX_RUN_NAME_LENGTH
        and run not in (".", "..")
    )


def require_run_prefix(prefix: str) -> str:
    """Return ``prefix``, or refuse it when it is not one run directory."""

    if not is_run_prefix(prefix):
        raise TaskError(
            f"refusing to act on prefix {prefix!r}: only {RUN_NAMESPACE!r} followed by one run "
            f"name of 1 to {MAX_RUN_NAME_LENGTH} characters of lowercase letters, digits, '.' "
            "and '-' and a closing '/' belongs to the integration suite"
        )
    return prefix


def parse_run_prefix(prefix: str) -> RunPrefix | None:
    """Take a prefix of the generated scheme apart, or return ``None``."""

    match = _GENERATED_RE.fullmatch(prefix)
    if match is None or not is_run_prefix(prefix):
        return None
    return RunPrefix(prefix=prefix, epoch=int(match["epoch"]), label=match["label"])


def default_label(env: Mapping[str, str]) -> str:
    """The label of a prefix this process mints.

    A caller that runs many jobs sets the variable so each job's prefixes can
    be told apart. Without it the label names this process, so two local runs
    never share one.
    """

    label = env.get(LABEL_VAR, "").strip()
    return check_label(label) if label else f"local.{os.getpid()}"


def new_run_prefix(label: str, now: float, nonce: str | None = None) -> str:
    """A fresh prefix of the scheme for ``label`` at ``now``."""

    nonce = secrets.token_hex(4) if nonce is None else nonce
    prefix = f"{RUN_NAMESPACE}{int(now)}-{check_label(label)}-{nonce}/"
    if parse_run_prefix(prefix) is None:
        raise TaskError(f"generated run prefix {prefix!r} does not follow the naming scheme")
    return prefix


def _read_token(env: Mapping[str, str]) -> str:
    """The token, from the first source that names one.

    A token for this target alone wins, as a variable and then as a file. The
    write target's token follows, as a variable and then as a file, and
    ``HF_TOKEN`` is last. The first source that is set decides: one that
    holds no usable token is an error by its name, and the next is not
    tried.
    """

    for variable in TOKEN_SOURCES:
        token = token_from(env, variable)
        if token is not None:
            return token
    raise TaskError("no Hugging Face token: set " + ", ".join(TOKEN_SOURCES[:-1]) + " or HF_TOKEN")


def settings_from_env(env: Mapping[str, str] | None = None) -> Settings:
    """Read the bucket and the token from the environment."""

    env = os.environ if env is None else env
    bucket = env.get(BUCKET_VAR, "").strip()
    if not bucket:
        raise TaskError(f"{BUCKET_VAR} is not set: it names the bucket the suite writes to")
    if _BUCKET_RE.fullmatch(bucket) is None:
        raise TaskError(f"{BUCKET_VAR}={bucket!r} is not a bucket id (<namespace>/<name>)")
    override = env.get(TEST_ENDPOINT_VAR, "").strip()
    endpoint = _loopback_endpoint(override) if override else ENDPOINT
    return Settings(endpoint=endpoint, bucket=bucket, token=_read_token(env))


def _opener(settings: Settings) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
    if settings.endpoint != ENDPOINT:
        # A loopback test server is never behind the environment's proxy.
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _bucket_path(settings: Settings) -> str:
    # The bucket id keeps its own slash: it is two path segments.
    return "/api/buckets/" + urllib.parse.quote(settings.bucket, safe="/")


def _tree_url(settings: Settings, directory: str, *, recursive: bool) -> str:
    """The listing of the keys under ``directory``, which ends in a slash.

    The Hub reads the path after ``tree/`` as a raw key prefix and redirects a
    literal trailing slash away, so the slash that closes the directory is
    percent-encoded: that is what keeps a listing of ``ovstorage-it/1-a-b/``
    from also returning ``ovstorage-it/1-a-bc/``.
    """

    encoded = urllib.parse.quote(directory[:-1], safe="/")
    query = urllib.parse.urlencode(
        {"recursive": "true" if recursive else "false", "sort": "path"}
    )
    return f"{settings.endpoint}{_bucket_path(settings)}/tree/{encoded}%2F?{query}"


def _send(
    settings: Settings,
    method: str,
    url: str,
    *,
    data: bytes | None = None,
    content_type: str | None = None,
    read_error_statuses: Sequence[int] = (),
) -> tuple[int, bytes, str | None, str | None]:
    """Send one request and return its status, its body and its ``Link`` and
    ``Date`` headers.

    An HTTP error status is returned, not raised: each caller decides which
    statuses are a success. The body of an error answer is dropped unless the
    caller names its status, since nothing in it is needed and it is not this
    module's to print. A request that got no answer raises ``TaskError``.
    """

    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Authorization", f"Bearer {settings.token}")
    request.add_header("Accept", "application/json")
    if content_type is not None:
        request.add_header("Content-Type", content_type)
    try:
        with _opener(settings).open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            headers = response.headers
            return response.status, response.read(), headers.get("Link"), headers.get("Date")
    except urllib.error.HTTPError as err:
        try:
            body = err.read() if err.code in read_error_statuses else b""
        finally:
            err.close()
        return err.code, body, None, None
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        reason = getattr(err, "reason", err)
        raise TaskError(f"{method} request to the Hub got no answer: {reason}")


def _next_link(header: str | None) -> str | None:
    """The ``rel="next"`` target of a ``Link`` header, or ``None``."""

    if not header:
        return None
    for target, parameters in _LINK_NEXT_RE.findall(header):
        relations = [parameter.strip() for parameter in parameters.split(";")]
        if 'rel="next"' in relations or "rel=next" in relations:
            return target
    return None


def _origin(url: urllib.parse.SplitResult) -> tuple[str, str, int | None]:
    port = url.port
    if port is None:
        port = {"http": 80, "https": 443}.get(url.scheme)
    return url.scheme, (url.hostname or "").lower(), port


def _checked_next_page(settings: Settings, target: str, seen: Sequence[str], what: str) -> str:
    """Return the next-page address, or refuse it.

    The next page is requested with the token, so a response header must not
    be able to send it anywhere but the bucket's own tree route on the
    endpoint, and a listing that points back at a page already read would
    never end. The refusal does not print the address: its query is the Hub's
    cursor and none of it is needed.
    """

    try:
        parsed = urllib.parse.urlsplit(target)
        next_origin = _origin(parsed)
    except ValueError:
        raise TaskError(f"{what} failed: the next-page link is not a URL; nothing was sent to it")
    tree = f"{_bucket_path(settings)}/tree"
    on_tree = parsed.path == tree or parsed.path.startswith(tree + "/")
    if next_origin != _origin(urllib.parse.urlsplit(settings.endpoint)) or not on_tree:
        raise TaskError(
            f"{what} failed: the next-page link leaves the bucket's listing route on the "
            "endpoint; nothing was sent to it"
        )
    if target in seen:
        raise TaskError(f"{what} failed: the next-page link repeats a page already read")
    return target


def _hub_time(date: str | None) -> float | None:
    """The time a ``Date`` header states, as epoch seconds, or ``None`` when
    the answer carried no date this module can read."""

    if not date:
        return None
    try:
        return email.utils.parsedate_to_datetime(date).timestamp()
    except (TypeError, ValueError):
        return None


def _list(settings: Settings, directory: str, *, recursive: bool) -> list[dict[str, object]]:
    """Every entry the bucket lists under ``directory``, all pages.

    A refused or missing listing is a failure and never an empty one: a token
    the bucket does not accept and a wrong bucket id answer the same way an
    empty prefix would not.
    """

    return _list_dated(settings, directory, recursive=recursive)[0]


def _list_dated(
    settings: Settings, directory: str, *, recursive: bool
) -> tuple[list[dict[str, object]], float | None]:
    """The entries of :func:`_list`, and the Hub's clock when the first page
    was answered."""

    what = f"listing {directory}"
    url = _tree_url(settings, directory, recursive=recursive)
    seen: list[str] = []
    entries: list[dict[str, object]] = []
    hub_time: float | None = None
    while True:
        if len(seen) >= MAX_LISTING_PAGES:
            raise TaskError(f"{what} failed: more than {MAX_LISTING_PAGES} pages")
        seen.append(url)
        status, body, link, date = _send(settings, "GET", url)
        if len(seen) == 1:
            hub_time = _hub_time(date)
        if status != 200:
            raise TaskError(
                f"{what} failed: HTTP {status}. Check {BUCKET_VAR} and the token "
                f"({TOKEN_VAR} and its fallbacks)"
            )
        try:
            page = json.loads(body)
            if not isinstance(page, list):
                raise ValueError
            for entry in page:
                if not isinstance(entry.get("type"), str) or not isinstance(entry.get("path"), str):
                    raise ValueError
                entries.append(entry)
        except (ValueError, AttributeError):
            raise TaskError(f"{what} failed: the listing is not in the expected shape")
        target = _next_link(link)
        if target is None:
            return entries, hub_time
        url = _checked_next_page(settings, target, seen, what)


def _files_under(settings: Settings, prefix: str) -> list[str]:
    """The keys of the files under ``prefix``, or a refusal when the listing
    returned anything that is not under it."""

    entries = _list(settings, prefix, recursive=True)
    outside = sum(1 for entry in entries if not str(entry["path"]).startswith(prefix))
    if outside:
        raise TaskError(
            f"listing {prefix} returned {outside} path(s) outside the prefix; nothing was deleted"
        )
    return [str(entry["path"]) for entry in entries if entry["type"] == "file"]


def _delete_keys(settings: Settings, prefix: str, keys: Sequence[str]) -> None:
    """Delete ``keys`` in batches. Any batch the Hub does not report as a
    whole success is a failure.

    The Hub answers ``200`` and ``422`` with the same body. ``422`` means no
    line succeeded, and a partial failure is ``200`` with ``success`` false. A
    ``deleteFile`` for a key that is already gone counts as succeeded.
    """

    url = f"{settings.endpoint}{_bucket_path(settings)}/batch"
    for start in range(0, len(keys), BATCH_LINES):
        lines = "".join(
            json.dumps({"type": "deleteFile", "path": key}) + "\n"
            for key in keys[start : start + BATCH_LINES]
        )
        status, body, _link, _date = _send(
            settings,
            "POST",
            url,
            data=lines.encode("utf-8"),
            content_type=NDJSON_CONTENT_TYPE,
            read_error_statuses=(422,),
        )
        if status not in (200, 422):
            raise TaskError(f"deleting under {prefix} failed: HTTP {status}")
        try:
            answer = json.loads(body)
            succeeded = answer["success"] is True
            failed = len(answer.get("failed") or ())
        except (ValueError, KeyError, TypeError, AttributeError):
            raise TaskError(
                f"deleting under {prefix} failed: HTTP {status} with an answer that is not in "
                "the expected shape"
            )
        if status == 422 or not succeeded:
            raise TaskError(
                f"deleting under {prefix} failed: HTTP {status}, the Hub reported {failed} "
                "key(s) as not deleted"
            )


def delete_prefix(
    settings: Settings, prefix: str, *, sleep: Callable[[float], None] = time.sleep
) -> Deletion:
    """Delete every object under one run prefix.

    The prefix is listed again after the delete. A listing taken right after
    a batch may still show a key the batch removed, so one that does is
    repeated once after a short wait, and only a key that is still listed
    then is a failure.
    """

    require_run_prefix(prefix)
    keys = _files_under(settings, prefix)
    if not keys:
        return Deletion(prefix=prefix, objects=0, lagged=False)
    _delete_keys(settings, prefix, keys)
    lagged = False
    left = _files_under(settings, prefix)
    if left:
        lagged = True
        sleep(RELIST_WAIT_SECONDS)
        left = _files_under(settings, prefix)
    if left:
        raise TaskError(
            f"deleting under {prefix} failed: the listing still shows {len(left)} key(s) after "
            "the delete"
        )
    return Deletion(prefix=prefix, objects=len(keys), lagged=lagged)


def _left_by_a_passing_run(deletion: Deletion, github_actions: bool) -> str:
    """The warning for objects found under the prefix of a run that passed.

    Every scenario deletes the objects it writes, so a passing run leaves its
    prefix empty. Deleting the prefix afterwards would hide a scenario that
    stopped doing so; this line is what shows it.
    """

    marker = "::warning::" if github_actions else "warning: "
    return (
        f"{marker}the suite passed and left {deletion.objects} object(s) under "
        f"{deletion.prefix}. Each scenario deletes what it writes, so one of them no longer "
        "does. The objects are deleted now."
    )


def _deletion_line(deletion: Deletion) -> str:
    """What to print for a delete that counted as a success."""

    if deletion.objects == 0:
        return f"empty {deletion.prefix}"
    lagged = " (listing lagged)" if deletion.lagged else ""
    return f"deleted {deletion.prefix}: {deletion.objects} object(s){lagged}"


def select_for_sweep(
    prefixes: Sequence[str], *, label: str | None, older_than: int | None, now: float
) -> tuple[list[str], list[str]]:
    """Split ``prefixes`` into the ones a sweep deletes and the ones it cannot read.

    The two filters narrow and never add: with both, a prefix must carry the
    label and be older than the age. A prefix that does not follow the
    generated scheme is returned in the second list and is never selected,
    since its age and owner are unknown. A prefix whose label starts with
    ``keep.`` is selected only by a sweep that names that label: its maker
    said it outlives a run, and a sweep by age alone cannot tell it from a
    prefix a dead run left.

    An age is ``now`` less the epoch in the name, which is the clock of the
    host that minted the prefix. The two are comparable only as far as that
    clock and the one ``now`` came from agree.
    """

    if label is None and older_than is None:
        raise TaskError("a sweep needs --label, --older-than, or both")
    if label is not None:
        check_label(label)
    if label is None and older_than is not None and older_than < MINIMUM_UNLABELLED_AGE_SECONDS:
        raise TaskError(
            f"a sweep by age alone must use at least {MINIMUM_UNLABELLED_AGE_SECONDS // 60} "
            "minutes: a shorter one would delete under the prefixes of runs still in flight. "
            "Name a label to sweep younger prefixes."
        )
    selected: list[str] = []
    unparsed: list[str] = []
    for prefix in prefixes:
        parsed = parse_run_prefix(prefix)
        if parsed is None:
            unparsed.append(prefix)
            continue
        if label is not None and parsed.label != label:
            continue
        if label is None and parsed.label.startswith(KEPT_LABEL_PREFIX):
            continue
        if older_than is not None and now - parsed.epoch <= older_than:
            continue
        selected.append(prefix)
    return selected, unparsed


def list_run_prefixes(settings: Settings) -> tuple[list[str], float | None]:
    """Every directory directly under the scratch namespace, as a prefix, and
    the Hub's clock when it answered."""

    entries, hub_time = _list_dated(settings, RUN_NAMESPACE, recursive=False)
    prefixes: list[str] = []
    for entry in entries:
        path = str(entry["path"]).rstrip("/") + "/"
        if entry["type"] == "directory" and path.startswith(RUN_NAMESPACE):
            prefixes.append(path)
    return prefixes, hub_time


def sweep(
    settings: Settings,
    *,
    label: str | None,
    older_than: int | None,
    now: float | None = None,
    report: Callable[[str], None] = print,
    sleep: Callable[[float], None] = time.sleep,
) -> SweepReport:
    """Delete what is under the run prefixes the filters select.

    Ages are measured from ``now``. Without it they are measured from the
    Hub's clock, read from the listing's ``Date`` header, so a sweeping host
    whose own clock runs ahead cannot take a prefix that is still in use for
    a stale one. This host's clock is used only when the answer has no date.
    """

    # Checked before the listing, so a refused filter sends nothing.
    select_for_sweep((), label=label, older_than=older_than, now=0.0)
    prefixes, hub_time = list_run_prefixes(settings)
    if now is None:
        now = time.time() if hub_time is None else hub_time
    selected, unparsed = select_for_sweep(prefixes, label=label, older_than=older_than, now=now)
    for prefix in unparsed:
        report(f"kept {prefix}: the name does not follow the naming scheme")
    deleted: list[str] = []
    failed: list[str] = []
    for prefix in selected:
        try:
            deletion = delete_prefix(settings, prefix, sleep=sleep)
        except TaskError as err:
            failed.append(prefix)
            report(f"failed {prefix}: {err}")
        else:
            deleted.append(prefix)
            report(_deletion_line(deletion))
    return SweepReport(
        deleted=tuple(deleted),
        failed=tuple(failed),
        unparsed=tuple(unparsed),
        hub_time=hub_time,
    )


def record_path(env: Mapping[str, str]) -> Path | None:
    """The record file the environment names, if it names one."""

    raw = env.get(RECORD_VAR, "").strip()
    return Path(raw) if raw else None


def _record(path: Path, prefix: str) -> None:
    try:
        with path.open("a", encoding="utf-8") as record:
            record.write(prefix + "\n")
    except OSError as err:
        raise TaskError(f"{RECORD_VAR} names a file that cannot be written: {err.strerror}")


def recorded_prefixes(path: Path) -> list[str]:
    """The prefixes in a record file, each once, in the order they were recorded.

    A file that does not exist records nothing: no prefix was minted.
    """

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    except OSError as err:
        raise TaskError(f"{RECORD_VAR} names a file that cannot be read: {err.strerror}")
    prefixes: list[str] = []
    for line in lines:
        prefix = line.strip()
        if prefix and prefix not in prefixes:
            prefixes.append(prefix)
    return prefixes


def delete_recorded(
    prefixes: Sequence[str],
    settings: Callable[[], Settings],
    report: Callable[[str], None] = print,
    sleep: Callable[[float], None] = time.sleep,
) -> SweepReport:
    """Delete what is under each recorded prefix.

    A line that is not a run prefix is reported and never sent: the record is
    trusted no further than an argument is. ``settings`` is called only when
    there is a prefix to delete, so an empty record needs neither a bucket nor
    a token.
    """

    deleted: list[str] = []
    failed: list[str] = []
    unparsed: list[str] = []
    resolved: Settings | None = None
    for prefix in prefixes:
        if not is_run_prefix(prefix):
            unparsed.append(prefix)
            report("kept one recorded line: it is not a run prefix under " + RUN_NAMESPACE)
            continue
        try:
            resolved = settings() if resolved is None else resolved
            deletion = delete_prefix(resolved, prefix, sleep=sleep)
        except TaskError as err:
            failed.append(prefix)
            report(f"failed {prefix}: {err}")
        else:
            deleted.append(prefix)
            report(_deletion_line(deletion))
    return SweepReport(deleted=tuple(deleted), failed=tuple(failed), unparsed=tuple(unparsed))


def new(
    settings: Settings,
    label: str,
    *,
    now: float | None = None,
    nonce: str | None = None,
    record: Path | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    """Mint a run prefix and return it. Nothing is created in the bucket.

    With ``record``, the prefix is appended to that file before anything is
    sent, and a record that cannot be written fails here with no prefix
    minted.

    Prefixes left by runs that died are swept on the way. That sweep is a
    convenience of being here anyway: when it fails, the failure is a warning
    and the prefix is still returned.

    The sweep's listing also says what time the Hub has. A prefix is named
    by this host's clock and judged stale by the Hub's, so when the two are
    more than ``MAX_CLOCK_SKEW_SECONDS`` apart no prefix is returned: a run
    under it could lose its keys to another run's sweep. A listing that
    failed or carried no date leaves the clock unchecked.
    """

    now = time.time() if now is None else now
    prefix = new_run_prefix(label, now, nonce)
    if record is not None:
        _record(record, prefix)
    hub_time: float | None = None
    try:
        report = sweep(
            settings,
            label=None,
            older_than=STALE_AFTER_SECONDS,
            report=eprint,
            sleep=sleep,
        )
        hub_time = report.hub_time
        if report.failed:
            eprint(f"warning: {len(report.failed)} stale run prefix(es) could not be emptied")
    except TaskError as err:
        eprint(f"warning: the sweep of stale run prefixes failed: {err}")
    if hub_time is not None and abs(now - hub_time) > MAX_CLOCK_SKEW_SECONDS:
        skew = int(abs(now - hub_time))
        direction = "behind" if now < hub_time else "ahead of"
        raise TaskError(
            f"this host's clock is {skew} seconds {direction} the Hub's, more than the "
            f"{MAX_CLOCK_SKEW_SECONDS} a run prefix allows: the prefix is named by this clock "
            "and swept by the Hub's, so a run under it could have its objects deleted while "
            "it writes them, or leave objects no sweep finds. Correct the clock and run "
            "again. No run prefix was handed out."
        )
    return prefix


def new_command() -> None:
    settings = settings_from_env()
    # The prefix alone on stdout: the caller captures it.
    print(new(settings, default_label(os.environ), record=record_path(os.environ)))


def delete_command(prefix: str, suite_status: int | None = None) -> None:
    """Delete what is under ``prefix`` and say what was there.

    ``suite_status`` is the exit status of the suite that ran under the
    prefix, when the caller is the shell that ran it. With ``0``, objects
    found under the prefix add a warning: the delete still counts as a
    success, and the exit status is not changed.
    """

    require_run_prefix(prefix)
    deletion = delete_prefix(settings_from_env(), prefix)
    eprint(_deletion_line(deletion))
    if suite_status == 0 and deletion.objects:
        eprint(_left_by_a_passing_run(deletion, os.environ.get("GITHUB_ACTIONS") == "true"))


def delete_recorded_command() -> None:
    path = record_path(os.environ)
    if path is None:
        raise TaskError(f"{RECORD_VAR} is not set: it names the file of run prefixes to delete")
    prefixes = recorded_prefixes(path)
    if not prefixes:
        print("no run prefix is on record")
        return
    report = delete_recorded(prefixes, settings_from_env)
    if report.failed or report.unparsed:
        raise TaskError(
            f"{len(report.failed) + len(report.unparsed)} recorded run prefix(es) could not be "
            "emptied"
        )


def sweep_command(label: str | None, older_than: str | None) -> None:
    age = None if older_than is None else parse_duration(older_than)
    # Refuse a bad filter before reading the token or sending anything.
    select_for_sweep((), label=label, older_than=age, now=time.time())
    report = sweep(settings_from_env(), label=label, older_than=age)
    if report.failed:
        raise TaskError(f"{len(report.failed)} run prefix(es) could not be emptied")
