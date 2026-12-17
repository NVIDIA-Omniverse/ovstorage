# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Create, delete and sweep the run branches of the live Hugging Face write target.

The integration suite writes to a Hugging Face repository only on a branch
that exists for one run. This module owns the three things that happen to
such a branch outside the suite: it is created from ``main`` before the run,
deleted after it, and swept when a run died without deleting its own.

Every branch lives under ``ovstorage-it/`` and is named

    ovstorage-it/<utc epoch seconds>-<label>-<8 hex>

The epoch is in the name because a branch listing gives a name and a commit
and no creation time, and a sweep by age needs one. The label says which run
made the branch. The eight hex characters keep two branches of one label and
one second apart.

A sweep by age alone deletes every branch of the scheme that is old enough,
whoever made it, so a branch that has to outlive a run carries a label that
starts with ``keep.``: such a branch is deleted only by name or by a sweep
that names its label.

A sweep needs the repository's branch listing, and the Hub does not give that
listing to every token that may create and delete a branch. A caller that
holds such a token names a record file in
``OVSTORAGE_HUGGINGFACE_WRITE_BRANCH_RECORD``: ``create`` appends each name to
it before asking for the branch, and ``delete-recorded`` deletes the names in
it, which needs no listing.

No function here sends a request for a name outside ``ovstorage-it/``, so
``main`` and every other long-lived ref are out of reach whatever the caller
passes. Creating a branch from ``main`` reads ``main`` and does not move it.

The repository comes from ``OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID`` and
``OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE``. The token comes from
``OVSTORAGE_HUGGINGFACE_WRITE_TOKEN``, else from the file named by
``OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE``, else from ``HF_TOKEN``. The first
of them that is set decides: a value that is no usable token (see
``usable_token``) is an error by the name of its variable and is never passed
over for the next. It travels
in a request header and is never an argument, so it cannot show up in a
process listing, and nothing this module prints contains it: output is branch
names and HTTP statuses.
"""

from __future__ import annotations

import ipaddress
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

from _repo import TaskError, eprint

# Every branch this module will name starts with this. It equals the
# integration harness's `HUGGINGFACE_WRITE_BRANCH_PREFIX`; a test compares the
# two, because this script ships without that crate and cannot read it.
BRANCH_PREFIX = "ovstorage-it/"
# The ref a run branch is cut from, so the branch carries the repository's
# `.gitattributes`, which decides how the Hub stores each path.
STARTING_POINT = "main"

REPO_ID_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID"
REPO_TYPE_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE"
TOKEN_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN"
TOKEN_FILE_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE"
FALLBACK_TOKEN_VAR = "HF_TOKEN"
LABEL_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_BRANCH_LABEL"
# A file `create` appends each branch name to and `delete-recorded` reads.
RECORD_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_BRANCH_RECORD"
# Points the requests at a loopback server instead of the Hub. It exists for
# the unit tests and is refused for any address that is not a loopback IP.
TEST_ENDPOINT_VAR = "OVSTORAGE_HUGGINGFACE_LIVE_BRANCH_TEST_ENDPOINT"

ENDPOINT = "https://huggingface.co"
# The plugin's default when no repository type is configured.
DEFAULT_REPO_TYPE = "model"
REPO_TYPES = ("model", "dataset", "space")
REQUEST_TIMEOUT_SECONDS = 30

# A branch older than this was left by a run that died: no run lasts this long.
STALE_AFTER_SECONDS = 6 * 60 * 60
# The longest a run may still be in flight. A sweep by age alone below this
# would delete the branches of runs that are still going, so it is refused.
MINIMUM_UNLABELLED_AGE_SECONDS = 45 * 60

# A label that starts with this marks a branch its maker keeps across runs. A
# sweep by age alone never selects it.
KEPT_LABEL_PREFIX = "keep."

_LABEL = r"[a-z0-9.-]+"
_LABEL_RE = re.compile(_LABEL)
MAX_LABEL_LENGTH = 80
# The epoch is the leading digits and the nonce the trailing eight hex
# characters, so a label that itself contains a hyphen still parses.
_NAME_RE = re.compile(
    re.escape(BRANCH_PREFIX) + rf"(?P<epoch>[0-9]{{1,12}})-(?P<label>{_LABEL})-(?P<nonce>[0-9a-f]{{8}})"
)
_REPO_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)?")
_DURATION_RE = re.compile(r"(?P<count>[0-9]+)(?P<unit>[smhd])")
_DURATION_UNITS = {"s": 1, "m": 60, "h": 60 * 60, "d": 24 * 60 * 60}


@dataclass(frozen=True)
class BranchName:
    """A run branch name, taken apart."""

    name: str
    epoch: int
    label: str


@dataclass(frozen=True)
class Settings:
    """Which repository to act on, and as whom."""

    endpoint: str
    repo_type: str
    repo_id: str
    token: str

    def __repr__(self) -> str:
        # The default repr would print the token into any traceback or log
        # line that formats this object.
        return f"Settings(endpoint={self.endpoint!r}, repo={self.repo_type}s/{self.repo_id})"


@dataclass(frozen=True)
class SweepReport:
    """What one sweep did."""

    deleted: tuple[str, ...]
    failed: tuple[str, ...]
    unparsed: tuple[str, ...]


def parse_branch_name(name: str) -> BranchName | None:
    """Take a name of the scheme apart, or return ``None`` for any other name."""

    match = _NAME_RE.fullmatch(name)
    if match is None:
        return None
    return BranchName(name=name, epoch=int(match["epoch"]), label=match["label"])


def is_run_branch(name: str) -> bool:
    """Whether ``name`` is under the scratch namespace, with a name after it."""

    return name.startswith(BRANCH_PREFIX) and len(name) > len(BRANCH_PREFIX)


def require_run_branch(name: str) -> str:
    """Return ``name``, or refuse it when it is outside the scratch namespace."""

    if not is_run_branch(name) or name != name.strip() or any(c.isspace() for c in name):
        raise TaskError(
            f"refusing to act on branch {name!r}: only branches under {BRANCH_PREFIX!r} "
            "belong to the integration suite"
        )
    return name


def check_label(label: str) -> str:
    if _LABEL_RE.fullmatch(label) is None or len(label) > MAX_LABEL_LENGTH:
        raise TaskError(
            f"branch label {label!r} is not usable: a label is 1 to {MAX_LABEL_LENGTH} "
            "characters of lowercase letters, digits, '.' and '-'"
        )
    return label


def default_label(env: Mapping[str, str]) -> str:
    """The label of a branch this process creates.

    A caller that runs many jobs sets the variable so each job's branches can
    be told apart. Without it the label names this process, so two local runs
    never share one.
    """

    label = env.get(LABEL_VAR, "").strip()
    return check_label(label) if label else f"local.{os.getpid()}"


def new_branch_name(label: str, now: float, nonce: str | None = None) -> str:
    """A fresh name of the scheme for ``label`` at ``now``."""

    nonce = secrets.token_hex(4) if nonce is None else nonce
    name = f"{BRANCH_PREFIX}{int(now)}-{check_label(label)}-{nonce}"
    if parse_branch_name(name) is None:
        raise TaskError(f"generated branch name {name!r} does not follow the naming scheme")
    return name


def parse_duration(text: str) -> int:
    """Seconds in ``text``: a count followed by ``s``, ``m``, ``h`` or ``d``."""

    match = _DURATION_RE.fullmatch(text.strip())
    if match is None:
        raise TaskError(
            f"{text!r} is not a duration: write a whole number followed by s, m, h or d (6h, 45m)"
        )
    return int(match["count"]) * _DURATION_UNITS[match["unit"]]


def _loopback_endpoint(raw: str) -> str:
    parsed = urllib.parse.urlsplit(raw)
    try:
        loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
    except ValueError:
        loopback = False
    if parsed.scheme != "http" or not loopback or parsed.path not in ("", "/"):
        raise TaskError(f"{TEST_ENDPOINT_VAR} must be an http:// URL of a loopback IP address")
    return raw.rstrip("/")


# The white space dropped from around a token, and what a token is made of:
# printable ASCII characters, no space among them.
_TOKEN_WHITE_SPACE = " \t\n\r\v\f"
_TOKEN_RE = re.compile(r"[!-~]+")


def usable_token(raw: str, source: str) -> str:
    """``raw`` as a token, or an error that names ``source``.

    A token is usable when, with the ASCII white space around it dropped, it
    is not empty and holds printable ASCII characters alone, no space among
    them, which is the form of a Hugging Face token. The live Make targets
    and the Vault credential mapper keep the same rule, so a value is a token
    to all of them or to none. A value that fails it is an error and never a
    reason to try the next token.
    """

    token = raw.strip(_TOKEN_WHITE_SPACE)
    if _TOKEN_RE.fullmatch(token) is None:
        raise TaskError(
            f"{source} holds no usable token: a token is printable ASCII characters "
            "with no space among them"
        )
    return token


def token_from(env: Mapping[str, str], variable: str) -> str | None:
    """The token ``variable`` gives, or ``None`` when it is unset or empty.

    A variable whose name ends in ``_FILE`` names a file that holds the
    token; any other holds the token itself.
    """

    if not variable.endswith("_FILE"):
        raw = env.get(variable, "")
        return usable_token(raw, variable) if raw else None
    path = env.get(variable, "").strip()
    if not path:
        return None
    try:
        raw = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as err:
        raise TaskError(f"{variable} names a file that cannot be read: {err.strerror}")
    return usable_token(raw, f"the file named by {variable}")


def _read_token(env: Mapping[str, str]) -> str:
    for variable in (TOKEN_VAR, TOKEN_FILE_VAR, FALLBACK_TOKEN_VAR):
        token = token_from(env, variable)
        if token is not None:
            return token
    raise TaskError(
        f"no Hugging Face token: set {TOKEN_VAR}, {TOKEN_FILE_VAR} or {FALLBACK_TOKEN_VAR}"
    )


def settings_from_env(env: Mapping[str, str] | None = None) -> Settings:
    """Read the repository and the token from the environment."""

    env = os.environ if env is None else env
    repo_id = env.get(REPO_ID_VAR, "").strip()
    if not repo_id:
        raise TaskError(f"{REPO_ID_VAR} is not set: it names the repository the suite writes to")
    if _REPO_ID_RE.fullmatch(repo_id) is None:
        raise TaskError(f"{REPO_ID_VAR}={repo_id!r} is not a repository id (<namespace>/<name>)")
    repo_type = env.get(REPO_TYPE_VAR, "").strip() or DEFAULT_REPO_TYPE
    if repo_type not in REPO_TYPES:
        raise TaskError(
            f"{REPO_TYPE_VAR}={repo_type!r} has no branches: use one of {', '.join(REPO_TYPES)}"
        )
    override = env.get(TEST_ENDPOINT_VAR, "").strip()
    endpoint = _loopback_endpoint(override) if override else ENDPOINT
    return Settings(
        endpoint=endpoint, repo_type=repo_type, repo_id=repo_id, token=_read_token(env)
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Answer a redirect as the error it is here.

    The default handler would repeat the request, token included, against
    whatever host the redirect names.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(settings: Settings) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
    if settings.endpoint != ENDPOINT:
        # A loopback test server is never behind the environment's proxy.
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _api(settings: Settings, *segments: str) -> str:
    path = "/".join(urllib.parse.quote(segment, safe="") for segment in segments)
    # The repository id keeps its own slash: it is two path segments.
    repo = urllib.parse.quote(settings.repo_id, safe="/")
    return f"{settings.endpoint}/api/{settings.repo_type}s/{repo}/{path}"


def _send(
    settings: Settings, method: str, url: str, body: Mapping[str, object] | None = None
) -> tuple[int, bytes]:
    """Send one request and return its status and body.

    An HTTP error status is returned, not raised: each caller decides which
    statuses are a success. A request that got no answer raises ``TaskError``.
    """

    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Authorization", f"Bearer {settings.token}")
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with _opener(settings).open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as err:
        # The body of an error answer is dropped: nothing in it is needed,
        # and it is not this module's to print.
        err.close()
        return err.code, b""
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        reason = getattr(err, "reason", err)
        raise TaskError(f"{method} request to the Hub got no answer: {reason}")


def _branch_url(settings: Settings, name: str) -> str:
    # The whole name is one path segment, so its slash is percent-encoded.
    return _api(settings, "branch", require_run_branch(name))


def _repository_url(settings: Settings) -> str:
    repo = urllib.parse.quote(settings.repo_id, safe="/")
    return f"{settings.endpoint}/api/{settings.repo_type}s/{repo}"


def list_branches(settings: Settings) -> list[str]:
    """Every branch name of the repository."""

    status, body = _send(settings, "GET", _api(settings, "refs"))
    if status != 200:
        raise TaskError(f"listing the repository's branches failed: HTTP {status}")
    try:
        branches = json.loads(body)["branches"]
        return [str(branch["name"]) for branch in branches]
    except (ValueError, KeyError, TypeError):
        raise TaskError("the repository's branch listing is not in the expected shape")


def delete_branch(settings: Settings, name: str) -> int:
    """Delete one run branch and return the HTTP status.

    A branch that is already gone is a success: two sweeps may race for one
    stale branch, and a retried delete must not fail on its own first attempt.

    The Hub answers 404 for a missing branch and also for a repository this
    token cannot see, which is what a wrong repository id, a wrong repository
    type or a token of another account looks like. The branch may well exist
    then, so a 404 counts as "already gone" only after the repository itself
    answered this token.
    """

    status, _ = _send(settings, "DELETE", _branch_url(settings, name))
    if 200 <= status < 300:
        return status
    if status == 404:
        seen, _ = _send(settings, "GET", _repository_url(settings))
        if seen == 200:
            return status
        raise TaskError(
            f"deleting branch {name} failed: HTTP 404, and the repository itself answered "
            f"HTTP {seen}, so the branch may still exist. Check {REPO_ID_VAR}, "
            f"{REPO_TYPE_VAR} (a {settings.repo_type} repository was asked for) and the token"
        )
    raise TaskError(f"deleting branch {name} failed: HTTP {status}")


def _deletion_line(name: str, status: int) -> str:
    """What to print for a delete that counted as a success."""

    if status == 404:
        return f"already gone {name}: HTTP {status}"
    return f"deleted {name}: HTTP {status}"


def select_for_sweep(
    names: Sequence[str], *, label: str | None, older_than: int | None, now: float
) -> tuple[list[str], list[str]]:
    """Split ``names`` into the branches a sweep deletes and the ones it cannot read.

    The two filters narrow and never add: with both, a branch must carry the
    label and be older than the age. Names outside the scratch namespace are
    ignored. A name inside it that does not follow the scheme is returned in
    the second list and is never selected, since its age and owner are
    unknown. A branch whose label starts with ``keep.`` is selected only by a
    sweep that names that label: its maker said it outlives a run, and a sweep
    by age alone cannot tell it from a branch a dead run left.
    """

    if label is None and older_than is None:
        raise TaskError("a sweep needs --label, --older-than, or both")
    if label is not None:
        check_label(label)
    if label is None and older_than is not None and older_than < MINIMUM_UNLABELLED_AGE_SECONDS:
        raise TaskError(
            f"a sweep by age alone must use at least {MINIMUM_UNLABELLED_AGE_SECONDS // 60} "
            "minutes: a shorter one would delete the branches of runs still in flight. "
            "Name a label to sweep younger branches."
        )
    selected: list[str] = []
    unparsed: list[str] = []
    for name in names:
        if not is_run_branch(name):
            continue
        parsed = parse_branch_name(name)
        if parsed is None:
            unparsed.append(name)
            continue
        if label is not None and parsed.label != label:
            continue
        if label is None and parsed.label.startswith(KEPT_LABEL_PREFIX):
            continue
        if older_than is not None and now - parsed.epoch <= older_than:
            continue
        selected.append(name)
    return selected, unparsed


def sweep(
    settings: Settings,
    *,
    label: str | None,
    older_than: int | None,
    now: float | None = None,
    report: Callable[[str], None] = print,
) -> SweepReport:
    """Delete the run branches the filters select."""

    now = time.time() if now is None else now
    # Checked before the listing, so a refused filter sends nothing.
    select_for_sweep((), label=label, older_than=older_than, now=now)
    selected, unparsed = select_for_sweep(
        list_branches(settings), label=label, older_than=older_than, now=now
    )
    for name in unparsed:
        report(f"kept {name}: the name does not follow the naming scheme")
    deleted: list[str] = []
    failed: list[str] = []
    for name in selected:
        try:
            status = delete_branch(settings, name)
        except TaskError as err:
            failed.append(name)
            report(f"failed {name}: {err}")
        else:
            deleted.append(name)
            report(_deletion_line(name, status))
    return SweepReport(deleted=tuple(deleted), failed=tuple(failed), unparsed=tuple(unparsed))


def record_path(env: Mapping[str, str]) -> Path | None:
    """The record file the environment names, if it names one."""

    raw = env.get(RECORD_VAR, "").strip()
    return Path(raw) if raw else None


def _record(path: Path, name: str) -> None:
    try:
        with path.open("a", encoding="utf-8") as record:
            record.write(name + "\n")
    except OSError as err:
        raise TaskError(f"{RECORD_VAR} names a file that cannot be written: {err.strerror}")


def recorded_branches(path: Path) -> list[str]:
    """The names in a record file, each once, in the order they were recorded.

    A file that does not exist records nothing: no branch was asked for.
    """

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    except OSError as err:
        raise TaskError(f"{RECORD_VAR} names a file that cannot be read: {err.strerror}")
    names: list[str] = []
    for line in lines:
        name = line.strip()
        if name and name not in names:
            names.append(name)
    return names


def delete_recorded(
    names: Sequence[str],
    settings: Callable[[], Settings],
    report: Callable[[str], None] = print,
) -> SweepReport:
    """Delete each recorded branch by name.

    A line that is not a run branch name is reported and never sent, like a
    name a sweep cannot read. ``settings`` is called only when there is a
    name to delete, so an empty record needs neither a repository nor a token.
    """

    deleted: list[str] = []
    failed: list[str] = []
    unparsed: list[str] = []
    resolved: Settings | None = None
    for name in names:
        try:
            require_run_branch(name)
        except TaskError:
            unparsed.append(name)
            report("kept one recorded line: it is not a branch under " + BRANCH_PREFIX)
            continue
        try:
            resolved = settings() if resolved is None else resolved
            status = delete_branch(resolved, name)
        except TaskError as err:
            failed.append(name)
            report(f"failed {name}: {err}")
        else:
            deleted.append(name)
            report(_deletion_line(name, status))
    return SweepReport(deleted=tuple(deleted), failed=tuple(failed), unparsed=tuple(unparsed))


def create(
    settings: Settings,
    label: str,
    *,
    now: float | None = None,
    nonce: str | None = None,
    record: Path | None = None,
) -> str:
    """Create a run branch from ``main`` and return its name.

    With ``record``, the name is appended to that file before anything is
    sent, so a branch whose create answer was lost is still on record, and a
    record that cannot be written fails here with no branch made.

    Branches left by runs that died are swept first. That sweep is a
    convenience of being here anyway: when it fails, the failure is a warning
    and the branch is still created.
    """

    now = time.time() if now is None else now
    name = new_branch_name(label, now, nonce)
    if record is not None:
        _record(record, name)
    try:
        report = sweep(
            settings, label=None, older_than=STALE_AFTER_SECONDS, now=now, report=eprint
        )
        if report.failed:
            eprint(f"warning: {len(report.failed)} stale branch(es) could not be deleted")
    except TaskError as err:
        eprint(f"warning: the sweep of stale branches failed: {err}")
    try:
        status, _ = _send(
            settings, "POST", _branch_url(settings, name), {"startingPoint": STARTING_POINT}
        )
    except TaskError as err:
        # The Hub may have made the branch and lost the answer. Nothing else
        # prints the name, so this message is the only place to learn it.
        raise TaskError(
            f"creating branch {name} got no answer, so it may exist. Delete it with "
            f"`huggingface_live_branch.py delete {name}`. {err}"
        )
    if not 200 <= status < 300:
        raise TaskError(f"creating branch {name} failed: HTTP {status}")
    return name


def create_command() -> None:
    settings = settings_from_env()
    # The name alone on stdout: the caller captures it.
    print(create(settings, default_label(os.environ), record=record_path(os.environ)))


def delete_command(name: str) -> None:
    require_run_branch(name)
    status = delete_branch(settings_from_env(), name)
    eprint(_deletion_line(name, status))


def delete_recorded_command() -> None:
    path = record_path(os.environ)
    if path is None:
        raise TaskError(f"{RECORD_VAR} is not set: it names the file of branches to delete")
    names = recorded_branches(path)
    if not names:
        print("no branch is on record")
        return
    report = delete_recorded(names, settings_from_env)
    if report.failed or report.unparsed:
        raise TaskError(
            f"{len(report.failed) + len(report.unparsed)} recorded branch(es) could not be deleted"
        )


def sweep_command(label: str | None, older_than: str | None) -> None:
    age = None if older_than is None else parse_duration(older_than)
    # Refuse a bad filter before reading the token or sending anything.
    select_for_sweep((), label=label, older_than=age, now=time.time())
    report = sweep(settings_from_env(), label=label, older_than=age)
    if report.failed:
        raise TaskError(f"{len(report.failed)} branch(es) could not be deleted")
