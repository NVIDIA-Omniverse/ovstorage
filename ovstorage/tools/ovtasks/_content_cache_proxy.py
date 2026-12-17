# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Local usd-content-cache stand-in: build, run, probe, and audit the proxy.

The live integration suite routes storage-origin reads through a
usd-content-cache forward proxy when ``OVSTORAGE_CONTENT_CACHE_URL`` is set.
What such a deployment looks like on the wire is pinned by one nginx
configuration -- the image storage-core's CI runs its whole suite through --
and ``tools/docker/content-cache-proxy`` vendors that configuration so the same
proxy can be built from source here, on a developer machine or a hosted runner.
Nothing external is provisioned for it: no registry pull, no pre-deployed
cache, no repository variable.

This module is the one place that knows how that proxy is addressed.

* ``start`` / ``stop`` build the image from the vendored context and run it on
  loopback. The listeners inside the container are fixed by the vendored
  ``nginx.conf`` (:data:`CONTAINER_PLAIN_PORT`, :data:`CONTAINER_TLS_PORT`);
  the loopback ports they are published on are :func:`host_ports`, the same
  numbers unless :data:`PLAIN_PORT_VAR` / :data:`TLS_PORT_VAR` move them off a
  port another daemon owns. The container is deliberately not ``--rm``: a
  proxy that dies mid-suite has to keep its log for the diagnosis below.
* ``probe`` sends one absolute-form request through the proxy -- the request
  shape every cache-routed plugin client sends -- and treats the proxy's own
  ``X-Cache-Status`` header as readiness. Any HTTP status counts; only a
  refused connection or an answer without the header means the thing listening
  is not (yet) the proxy.
* ``check-logs`` prints an allowlisted access-log summary and asserts that a
  live run actually went through the cache: each required backend must have
  a metadata ``BYPASS`` and a successful payload ``HIT``. The vendored nginx
  stores only a GET carrying ``If-Match`` (usd-content-cache's default), so
  that HIT is a repeat of a read pinned with ``if_match``. A backend named in
  :data:`HEADER_AUTHORIZED_BACKENDS_VAR` must instead show no successful
  payload GET at all, and one named in :data:`UNCACHED_PAYLOAD_BACKENDS_VAR`
  only ``BYPASS`` payload GETs. No line may be a ``CONNECT``: the proxy does
  not tunnel, so a CONNECT means a client fell back to ordinary HTTPS-proxy
  behaviour and the cache saw nothing of it. Several selector labels can name
  one origin: ``huggingface-public-bucket``, ``huggingface-write`` and
  ``huggingface-bucket`` are counted under the ``huggingface`` hosts
  (:data:`BACKEND_ALIASES`), so the log cannot tell the targets' lines apart
  by host. Two rules cover what that leaves open. A Hub line that is neither
  a GET nor a HEAD fails the check, because a Hub write never takes the cache
  route: a repository commit, a bucket batch, a ``paths-info`` lookup and a
  Xet upload all go direct. And each Hub label that is named must have a
  metadata ``BYPASS`` of its own in the log: ``huggingface`` one for the
  repository it reads, ``huggingface-public-bucket`` one for the bucket it
  reads, ``huggingface-write`` one for the repository it writes to and
  ``huggingface-bucket`` one for the bucket it writes to, so no target's
  lines stand in for another's. An
  LFS upload goes to a presigned URL on another host and goes direct; one that
  reached the proxy would be counted under that host's backend as ``other``
  and is not asserted on.
* ``verify`` holds every restatement of these constants together: the compose
  file, the Containerfile's health check, the vendored nginx configuration, the
  Make defaults, and the harness variables both live legs read.

The readiness probe targets a neutral public origin and carries its own
User-Agent, and ``check-logs`` drops every line carrying that User-Agent before
counting. Otherwise the probe could count toward the very assertions it exists
to keep honest.
"""

from __future__ import annotations

import http.client
import os
import re
import ssl
import subprocess
import time
import urllib.parse
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from _repo import TaskError, repo_root

#: The vendored build context; its README records the upstream it mirrors.
CONTEXT = Path("tools/docker/content-cache-proxy")
CONTAINERFILE = "Containerfile"
#: The upstream nginx-proxy release the vendored files mirror. Apart from SPDX
#: header lines they are that release's files. Bump it together with the files
#: and the README.
UPSTREAM_TAG = "nginx-proxy-0.0.23"

IMAGE = "ovstorage-content-cache-proxy:local"
NAME = "ovstorage-content-cache-proxy"

#: The listeners inside the container. The vendored ``nginx.conf`` fixes them
#: and is not to be tuned here, so they are constants; ``verify`` checks the
#: configuration, the Containerfile, and the compose file still say so.
CONTAINER_PLAIN_PORT = 8080
CONTAINER_TLS_PORT = 8443

#: The vendored Containerfile's health check: a TCP connect to both listeners on
#: IPv4 loopback, so it sends no HTTP request and leaves no access-log line for
#: ``check-logs`` to count. ``verify`` holds it to the listeners above.
CONTAINER_HEALTHCHECK = (
    f"CMD nc -z 127.0.0.1 {CONTAINER_PLAIN_PORT} && nc -z 127.0.0.1 {CONTAINER_TLS_PORT}"
)

#: The vendored ``nginx.conf``'s proxy-to-origin TLS verification, the same
#: directives production usd-content-cache sets: the image's system CA bundle,
#: depth 2 (Azure Blob's chain has two intermediates), and the bare ``$host``
#: as the name sent and verified. ``verify`` refuses a configuration without them.
ORIGIN_TLS_VERIFY_DIRECTIVES = (
    "proxy_ssl_verify on;",
    "proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;",
    "proxy_ssl_verify_depth 2;",
    "proxy_ssl_name $host;",
)

#: The loopback ports those listeners are published on. They default to the
#: container's own numbers; these variables move them when another daemon owns
#: 8080 or 8443 on the machine. The Makefile exports the same two names, so
#: ``make content-cache-proxy-up`` and a direct ``start`` publish alike, and
#: the Make probe URL derives from the TLS one.
PLAIN_PORT_VAR = "OVSTORAGE_CONTENT_CACHE_PROXY_PLAIN_PORT"
TLS_PORT_VAR = "OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT"

#: The variables the Rust and Python harnesses read
#: (``ovstorage-integration-tests/src/lib.rs``, ``tests/python/conftest.py``).
URL_VAR = "OVSTORAGE_CONTENT_CACHE_URL"
TLS_VERIFY_VAR = "OVSTORAGE_CONTENT_CACHE_TLS_VERIFY"
REQUIRE_LIVE_BACKENDS_VAR = "OVSTORAGE_REQUIRE_LIVE_BACKENDS"
#: Backends whose live credential authorizes payload reads in a request header
#: (for example GCS under workload identity federation). Those reads go direct
#: to the origin, so `check-logs` asserts none of their payload GETs reached
#: the proxy instead of requiring a HIT.
HEADER_AUTHORIZED_BACKENDS_VAR = "OVSTORAGE_CONTENT_CACHE_HEADER_AUTHORIZED_BACKENDS"
#: Backends whose payload GETs go through the proxy but never carry `If-Match`,
#: pinned or not: Hugging Face settles a pin against the Hub's resolve, and
#: GCS redirects carry it as `x-goog-if-generation-match`, signed on the
#: service-account path. These reads still take the cache route. The cache
#: stores only an `If-Match` GET, so `check-logs` requires every such payload
#: GET it logged to be a BYPASS instead of requiring a HIT.
UNCACHED_PAYLOAD_BACKENDS_VAR = "OVSTORAGE_CONTENT_CACHE_UNCACHED_PAYLOAD_BACKENDS"

#: The Make defaults the `*-content-cache` live targets export. `verify`
#: checks the Makefile spells them exactly like this, so the target and this
#: module cannot drift onto different listeners: the port variables default to
#: the container's numbers, are exported to the python tasks, and the probe
#: URL is derived from the TLS one rather than restating a port.
MAKE_PLAIN_PORT_DEFAULT = f"{PLAIN_PORT_VAR} ?= {CONTAINER_PLAIN_PORT}"
MAKE_TLS_PORT_DEFAULT = f"{TLS_PORT_VAR} ?= {CONTAINER_TLS_PORT}"
MAKE_PORT_EXPORT = f"export {PLAIN_PORT_VAR} {TLS_PORT_VAR}"
MAKE_URL_DEFAULT = f"CONTENT_CACHE_PROXY_URL ?= https://127.0.0.1:$({TLS_PORT_VAR})"
MAKE_TLS_VERIFY_DEFAULT = "CONTENT_CACHE_PROXY_TLS_VERIFY ?= false"

CACHE_STATUS_HEADER = "X-Cache-Status"
#: A public origin that is none of the backends below, so a probe line can
#: never stand in for backend traffic even before the User-Agent filter.
PROBE_ORIGIN = "example.com"
PROBE_USER_AGENT = "ovstorage-content-cache-proxy-probe"

#: The origin host, as the proxy logs `$http_host`, per live backend selector.
#: Matched as the host itself or any subdomain of it: S3 and Azure address the
#: bucket or account as a subdomain, GCS and the Hub as the bare host.
BACKEND_HOSTS = {
    "azure": "blob.core.windows.net",
    "s3": "amazonaws.com",
    "gcs": "storage.googleapis.com",
    "huggingface": "huggingface.co",
}

#: Selector labels that name an origin another label already owns, by the
#: label whose hosts they are counted under. The pairs are the integration
#: harness's ``ALIASED_KINDS``; a test compares the two, because this module
#: cannot read that crate.
BACKEND_ALIASES = {
    "huggingface-public-bucket": "huggingface",
    "huggingface-write": "huggingface",
    "huggingface-bucket": "huggingface",
}

#: The label of the live Hub target that reads a repository anonymously, and
#: the variables that name the repository. They are the names the harness
#: reads.
HUB_READ_LABEL = "huggingface"
HUB_READ_REPO_ID_VAR = "OVSTORAGE_HUGGINGFACE_REPO_ID"
HUB_READ_REPO_TYPE_VAR = "OVSTORAGE_HUGGINGFACE_REPO_TYPE"

#: The label of the live Hub target that writes, and the variables that name
#: the repository it writes to. They are the names the harness reads.
HUB_WRITE_LABEL = "huggingface-write"
HUB_WRITE_REPO_ID_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID"
HUB_WRITE_REPO_TYPE_VAR = "OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE"
#: A repository type's API path segment and the prefix of its resolve route,
#: as the Hub plugin builds them: a model resolves at the site root.
HUB_REPO_ROUTES = {
    "model": ("models", ""),
    "dataset": ("datasets", "datasets/"),
    "space": ("spaces", "spaces/"),
}
#: The plugin's repository type when none is configured.
HUB_DEFAULT_REPO_TYPE = "model"
#: Both segments, as the plugin requires: a namespace alone would make a
#: prefix that every repository of the namespace satisfies.
_HUB_REPO_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")

#: The label of the live Hub target that writes to a Storage Bucket, and the
#: variable that names the bucket. They are the names the harness reads.
HUB_BUCKET_LABEL = "huggingface-bucket"
HUB_BUCKET_VAR = "OVSTORAGE_HUGGINGFACE_BUCKET"
_HUB_BUCKET_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")

#: The label of the live Hub target that reads a public Storage Bucket
#: anonymously, and the variable that names the bucket. They are the names
#: the harness reads.
HUB_PUBLIC_BUCKET_LABEL = "huggingface-public-bucket"
HUB_PUBLIC_BUCKET_VAR = "OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET"

#: What a metadata read is of, per label, for the message of a missing one.
_HUB_TARGET_RESOURCES = {
    HUB_READ_LABEL: ("repository that target reads", "another Hub repository or a bucket"),
    HUB_PUBLIC_BUCKET_LABEL: ("bucket that target reads", "another Hub repository or bucket"),
    HUB_WRITE_LABEL: ("repository that target writes to", "another Hub repository"),
    HUB_BUCKET_LABEL: ("bucket that target writes to", "another Hub repository or bucket"),
}

# One `with_headers` access-log line, as nginx.conf's log_format writes it:
#   $remote_addr [$time_local] $http_host - $status $body_bytes_sent -
#   "$request_method <path> $server_protocol" "$http_user_agent"
#   rt=... uct=... uht=... urt=... us=... ua=... cache=$upstream_cache_status
#   arg_alt=... arg_comp=... has_list_type=0|1 has_versions=0|1
#   has_versioning=0|1 has_location=0|1 if_match="..." amz_date="..." amz_user="..."
# The path is the request target without its query: signed URLs carry their
# credential there, so the proxy never logs it, and logs instead the few
# non-secret query keys `_metadata_request` classifies on. nginx escapes a
# quote inside a logged value as `\x22`, so `[^"]*` is exact, and an absent
# value is logged as `-`, which `\S+` accepts wherever one can occur
# ($http_host of a request nginx rejected, $upstream_cache_status of an answer
# nginx produced itself, an absent `alt`). The upstream timing and address
# fields are not modelled: with several upstream attempts nginx joins them
# with `, `, so the pattern skips from `rt=` to the `cache=` that the query
# fields follow -- the one place the status can be, whatever the fields before
# it contain. Lines that do not match (the entrypoint's xtrace, nginx's error
# log, docker noise) are simply not access-log lines.
_ACCESS_LINE = re.compile(
    r'^(?P<remote>\S+) \[(?P<time>[^\]]*)\] (?P<host>\S+) - (?P<status>\d{3}) (?P<bytes>\d+) - '
    r'"(?P<request>[^"]*)" "(?P<user_agent>[^"]*)" '
    r"rt=\S+ .*? cache=(?P<cache>\S+) arg_alt=(?P<alt>\S+) arg_comp=(?P<comp>\S+) "
    r"has_list_type=(?P<list_type>[01]) has_versions=(?P<versions>[01]) "
    r'has_versioning=(?P<versioning>[01]) has_location=(?P<location>[01]) if_match="'
)
#: The vendored ``nginx.conf``'s access-log fields that stand in for the
#: request target and its query, and the map that strips the query off the
#: path. ``verify`` pins them for :data:`_ACCESS_LINE`.
ACCESS_LOG_TARGET_FIELDS = (
    '"$request_method $log_path $server_protocol" ',
    '"~^(?<log_path_only>[^?]+)" $log_path_only;',
    "arg_alt=$arg_alt arg_comp=$arg_comp ",
    "has_list_type=$log_has_list_type has_versions=$log_has_versions ",
    "has_versioning=$log_has_versioning has_location=$log_has_location ",
)
#: A ``log_format`` directive in ``nginx.conf``. Its strings hold no `;`.
_LOG_FORMAT = re.compile(r"^\s*log_format\s[^;]*;", re.MULTILINE)
#: Variables a ``log_format`` must not name: the request target's query
#: (where a signed URL keeps its credential) in any spelling, a Referer that
#: can repeat one, a credential header, and any query argument but the two the
#: log is allowed.
_LOG_FORMAT_FORBIDDEN = re.compile(
    r"\$(?:request|request_uri|args|query_string|is_args|http_referer|http_authorization"
    r"|http_x_amz_security_token|arg_(?!(?:alt|comp)(?![A-Za-z0-9_]))[A-Za-z0-9_]+)"
    r"(?![A-Za-z0-9_])"
)
#: The S3 query keys whose presence makes a GET a listing or a bucket-state
#: read, by the `has_*` field nginx.conf logs each one as.
S3_METADATA_QUERY_KEYS = {
    "list_type": "list-type",
    "versions": "versions",
    "versioning": "versioning",
    "location": "location",
}
# `$http_host` is the Host header verbatim, port included when the client sent
# one; the backend match is on the name alone.
_HOST_PORT_SUFFIX = re.compile(r":\d+$")
_PORT = re.compile(r"[0-9]{1,5}")


class ProxyNotReady(Exception):
    """The endpoint did not answer an absolute-form request with the cache-status header."""


@dataclass(frozen=True)
class HostPorts:
    """The loopback ports the container's two listeners are published on."""

    plain: int
    tls: int

    @property
    def plain_endpoint(self) -> str:
        return f"http://127.0.0.1:{self.plain}"

    @property
    def tls_endpoint(self) -> str:
        # The certificate is minted at container start with CN=localhost, so it
        # can neither be pinned ahead of time nor verified against 127.0.0.1; a
        # client of this listener turns proxy-hop verification off.
        return f"https://127.0.0.1:{self.tls}"

    @property
    def endpoints(self) -> tuple[str, str]:
        return (self.plain_endpoint, self.tls_endpoint)


def _port_from_env(variable: str, default: int) -> int:
    raw = os.environ.get(variable, "").strip()
    if not raw:
        # Empty is unset, as the Make recipes treat every OVSTORAGE_* variable.
        return default
    # Not a bare `int()`: that would also accept `8_443`, `+8443`, and digits
    # from other scripts, none of which a shell or docker would read the same.
    if _PORT.fullmatch(raw) is None or not 1 <= int(raw) <= 65535:
        raise TaskError(
            f"{variable}={raw!r} is not a TCP port in 1-65535; it names the loopback port "
            f"the container's :{default} listener is published on"
        )
    return int(raw)


def host_ports() -> HostPorts:
    """Where the two listeners are published, read from the environment now.

    Read per call rather than at import so that whoever set the variables --
    a Make recipe for one target, a test, a shell -- is the one in force when
    the question is asked, not whoever was when the module loaded. A malformed
    value fails here, naming the variable, before any docker command runs.
    """
    ports = HostPorts(
        plain=_port_from_env(PLAIN_PORT_VAR, CONTAINER_PLAIN_PORT),
        tls=_port_from_env(TLS_PORT_VAR, CONTAINER_TLS_PORT),
    )
    if ports.plain == ports.tls:
        raise TaskError(
            f"{PLAIN_PORT_VAR} and {TLS_PORT_VAR} are both {ports.plain}; the plain and the "
            "TLS listener need two loopback ports"
        )
    return ports


@dataclass(frozen=True)
class AccessLogEntry:
    """The fields of one access-log line the assertions read."""

    host: str
    status: int
    #: ``METHOD path PROTOCOL``; the path carries no query.
    request: str
    user_agent: str
    cache: str
    #: The ``alt`` and ``comp`` query values, ``-`` when absent.
    alt: str = "-"
    comp: str = "-"
    #: The :data:`S3_METADATA_QUERY_KEYS` the query carried.
    s3_query_keys: frozenset[str] = frozenset()

    @property
    def method(self) -> str:
        return self.request.split(" ", 1)[0]

    @property
    def hostname(self) -> str:
        """``host`` without a ``:port`` suffix, the part a backend is matched on."""
        return _HOST_PORT_SUFFIX.sub("", self.host)


def parse_access_log(text: str) -> list[AccessLogEntry]:
    """Every access-log line in a container log, in order; other lines are skipped."""
    entries: list[AccessLogEntry] = []
    for line in text.splitlines():
        match = _ACCESS_LINE.match(line)
        if match is None:
            continue
        entries.append(
            AccessLogEntry(
                host=match["host"],
                status=int(match["status"]),
                request=match["request"],
                user_agent=match["user_agent"],
                cache=match["cache"],
                alt=match["alt"],
                comp=match["comp"],
                s3_query_keys=frozenset(
                    key for field, key in S3_METADATA_QUERY_KEYS.items() if match[field] == "1"
                ),
            )
        )
    return entries


def probe(endpoint: str, timeout: float = 5.0) -> str:
    """One absolute-form ``HEAD`` through the proxy at ``endpoint``.

    Returns the ``X-Cache-Status`` value. Raises :class:`ProxyNotReady` when
    nothing answers, or when whatever answered did not add the header -- the
    one thing that distinguishes this proxy from any other listener on the
    port. The HTTP status is deliberately not inspected: the origin's answer,
    or a 502 for an unreachable origin, both prove the proxy is serving.
    """
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme == "https":
        # Readiness, never a trust decision: the container mints its
        # certificate at start, so there is nothing it could be verified against.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname or "", parsed.port or 443, timeout=timeout, context=context
        )
    elif parsed.scheme == "http":
        connection = http.client.HTTPConnection(
            parsed.hostname or "", parsed.port or 80, timeout=timeout
        )
    else:
        raise TaskError(f"content-cache proxy endpoint must be http(s), got {endpoint!r}")
    try:
        # Absolute-form, the shape a forward proxy expects and the one every
        # cache-routed plugin client sends; the proxy resolves the origin from
        # the Host header and always speaks HTTPS to it.
        connection.putrequest(
            "HEAD", f"http://{PROBE_ORIGIN}/", skip_host=True, skip_accept_encoding=True
        )
        connection.putheader("Host", PROBE_ORIGIN)
        connection.putheader("User-Agent", PROBE_USER_AGENT)
        connection.putheader("Connection", "close")
        connection.endheaders()
        response = connection.getresponse()
        cache_status = response.getheader(CACHE_STATUS_HEADER)
        http_status = response.status
    except (OSError, http.client.HTTPException) as exc:
        raise ProxyNotReady(f"{endpoint}: {exc}") from exc
    finally:
        connection.close()
    if cache_status is None:
        raise ProxyNotReady(
            f"{endpoint}: answered HTTP {http_status} without {CACHE_STATUS_HEADER}; "
            "whatever is listening there is not the content-cache proxy"
        )
    return cache_status


def wait_for_ready(
    endpoints: tuple[str, ...] | None = None,
    attempts: int = 60,
    delay: float = 1.0,
) -> None:
    """Block until every listener answers a probe, or fail naming the last reason.

    ``endpoints`` defaults to both published listeners as :func:`host_ports`
    reads them now.
    """
    if endpoints is None:
        endpoints = host_ports().endpoints
    for endpoint in endpoints:
        last: ProxyNotReady | None = None
        for _ in range(attempts):
            try:
                probe(endpoint)
                break
            except ProxyNotReady as exc:
                last = exc
                time.sleep(delay)
        else:
            raise TaskError(f"{NAME} did not become ready: {last}")


def _remove_container() -> None:
    """``docker rm --force --volumes`` the named container, silently, whether or not it exists.

    ``--volumes`` also removes the anonymous ``/var/cache/nginx`` volume the
    image declares; without it every start/stop cycle leaves up to the cache's
    size limit behind on disk.
    """
    subprocess.run(
        ["docker", "rm", "--force", "--volumes", NAME],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def start() -> None:
    """Build the image from the vendored context, run it, and wait for readiness."""
    # Before any docker command: a malformed port override is this module's
    # error to report, by variable name, not a docker one to decode.
    ports = host_ports()
    root = repo_root()
    context = root / CONTEXT
    # Idempotent restart: a container left by an earlier `start` (or by
    # `docker compose up` from the same directory) holds the name and both ports.
    _remove_container()
    build = subprocess.run(
        [
            "docker",
            "build",
            "--file",
            str(context / CONTAINERFILE),
            "--tag",
            IMAGE,
            "--label",
            f"org.opencontainers.image.version={UPSTREAM_TAG}",
            str(context),
        ],
        check=False,
    )
    if build.returncode != 0:
        raise TaskError(f"docker build of {IMAGE} failed; the build output above is the reason")
    run = subprocess.run(
        [
            "docker",
            "run",
            "--detach",
            "--name",
            NAME,
            "--publish",
            f"127.0.0.1:{ports.plain}:{CONTAINER_PLAIN_PORT}",
            "--publish",
            f"127.0.0.1:{ports.tls}:{CONTAINER_TLS_PORT}",
            IMAGE,
        ],
        check=False,
        # stdout is the container id; stderr is docker's reason when it fails.
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    if run.returncode != 0:
        # `docker run` creates the container and then starts it, so a start
        # that fails -- a host port another daemon owns is the usual reason --
        # leaves a Created container holding the name. Remove it so nothing of
        # this attempt survives, then report docker's own words: they name the
        # port, and the variables are how to move off it.
        _remove_container()
        reason = run.stderr.decode("utf-8", "replace").strip() or f"exit status {run.returncode}"
        raise TaskError(
            f"docker run {NAME} failed: {reason}\n"
            f"  The listeners are published on 127.0.0.1:{ports.plain} (plain) and "
            f"127.0.0.1:{ports.tls} (TLS). If a port is already in use, set "
            f"{PLAIN_PORT_VAR} and/or {TLS_PORT_VAR} to free ones; the container's own "
            f"{CONTAINER_PLAIN_PORT}/{CONTAINER_TLS_PORT} listeners do not change."
        )
    try:
        wait_for_ready(ports.endpoints)
    except TaskError:
        # Only reachable for a proxy this function launched, so the
        # container's own log is the diagnosis.
        subprocess.run(["docker", "logs", NAME], check=False)
        raise
    print(
        f"content-cache proxy ready: {ports.plain_endpoint} (plain) and "
        f"{ports.tls_endpoint} (self-signed TLS)"
    )
    print(f"export {URL_VAR}={ports.tls_endpoint}")
    print(f"export {TLS_VERIFY_VAR}=false")


def stop() -> None:
    """Remove the container and its anonymous cache volume, whether it was
    started here or by compose.

    By name, not by port: whatever loopback ports a `start` published it on,
    there is one container called :data:`NAME`.
    """
    completed = subprocess.run(
        ["docker", "rm", "--force", "--volumes", NAME],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode == 0:
        print(f"removed {NAME}")
        return
    stderr = completed.stderr.decode("utf-8", "replace").strip()
    if "No such container" in stderr:
        print(f"{NAME} is not running")
        return
    raise TaskError(f"docker rm --force --volumes {NAME} failed: {stderr}")


def probe_command(endpoint: str | None) -> None:
    """The `probe` command: one readiness check against a proxy already running."""
    endpoint = endpoint or host_ports().tls_endpoint
    try:
        status = probe(endpoint)
    except ProxyNotReady as exc:
        raise TaskError(
            f"content-cache proxy is not answering: {exc}. "
            "Start it with `make content-cache-proxy-up`."
        ) from exc
    print(f"content-cache proxy at {endpoint} answered ({CACHE_STATUS_HEADER}: {status})")


def _selector_labels(selectors: str | None) -> list[str]:
    """The label of each selector in a comma-separated value, as written."""
    labels = [item.partition(":")[0].strip() for item in (selectors or "").split(",")]
    return [label for label in labels if label]


def _backend_of(label: str) -> str:
    """The backend whose hosts ``label`` is counted under."""
    return BACKEND_ALIASES.get(label, label)


def required_backends(selectors: str | None) -> list[str]:
    """The backends an ``OVSTORAGE_REQUIRE_LIVE_BACKENDS`` value names, deduplicated in order.

    Accepts the harness's selector grammar (``backend`` or ``backend:access``)
    and refuses anything that is not a live cloud backend: the question being
    asked is "did this origin's traffic go through the proxy", and there is no
    origin for ``file`` or for a typo. A label in :data:`BACKEND_ALIASES`
    counts as the backend it shares hosts with, so naming both gives one entry.
    """
    names = [item.strip() for item in (selectors or "").split(",") if item.strip()]
    if not names:
        raise TaskError(
            f"{REQUIRE_LIVE_BACKENDS_VAR} names no backend, so there is no origin whose "
            "traffic the proxy log could be required to show"
        )
    backends: list[str] = []
    for name in names:
        label = name.partition(":")[0].strip()
        backend = _backend_of(label)
        if backend not in BACKEND_HOSTS:
            raise TaskError(
                f"{REQUIRE_LIVE_BACKENDS_VAR}: {label!r} is not a live cloud backend the "
                f"proxy log can be asked about (expected one of {', '.join(_known_labels())})"
            )
        if backend not in backends:
            backends.append(backend)
    return backends


def _known_labels() -> list[str]:
    return [*BACKEND_HOSTS, *BACKEND_ALIASES]


def _optional_backends(variable: str, selectors: str | None) -> frozenset[str]:
    """The live cloud backends a comma-separated ``variable`` value names; empty is allowed."""
    backends: set[str] = set()
    for label in _selector_labels(selectors):
        backend = _backend_of(label)
        if backend not in BACKEND_HOSTS:
            raise TaskError(
                f"{variable}: {label!r} is not a live cloud backend "
                f"(expected one of {', '.join(_known_labels())})"
            )
        backends.add(backend)
    return frozenset(backends)


def _hub_repository_prefixes(
    label: str, id_var: str, type_var: str, repo_id: str | None, repo_type: str | None
) -> tuple[str, str]:
    """The two path prefixes a metadata read of the repository of ``label`` has.

    The first is the repository's API tree, the second its resolve route. An
    unset type is a model, the plugin's default, whose resolve route has no
    type prefix. ``id_var`` and ``type_var`` are the variables the values
    came from, for the message of a missing or malformed one.
    """
    repo_id = (repo_id or "").strip()
    if not repo_id:
        resource, _others = _HUB_TARGET_RESOURCES[label]
        raise TaskError(
            f"{REQUIRE_LIVE_BACKENDS_VAR} names {label}, so {id_var} "
            f"must name the {resource}: the proxy log is searched "
            "for a metadata read of it"
        )
    if _HUB_REPO_ID.fullmatch(repo_id) is None:
        raise TaskError(f"{id_var}={repo_id!r} is not a repository id (<namespace>/<name>)")
    repo_type = (repo_type or "").strip() or HUB_DEFAULT_REPO_TYPE
    if repo_type not in HUB_REPO_ROUTES:
        raise TaskError(
            f"{type_var}={repo_type!r} is not a repository type "
            f"(expected one of {', '.join(HUB_REPO_ROUTES)})"
        )
    plural, resolve_prefix = HUB_REPO_ROUTES[repo_type]
    return (f"/api/{plural}/{repo_id}/", f"/{resolve_prefix}{repo_id}/resolve/")


def _hub_bucket_prefixes(label: str, variable: str, bucket: str | None) -> tuple[str, str]:
    """The two path prefixes a metadata read of the bucket of ``label`` has.

    The first is the bucket's API tree, the second its resolve route. A
    bucket and a repository of one id still differ in both, and the slash
    that ends the id keeps a bucket whose id only starts the same apart.
    ``variable`` is where the value came from, for the message of a missing
    or malformed one.
    """
    bucket = (bucket or "").strip()
    if not bucket:
        resource, _others = _HUB_TARGET_RESOURCES[label]
        raise TaskError(
            f"{REQUIRE_LIVE_BACKENDS_VAR} names {label}, so {variable} "
            f"must name the {resource}: the proxy log is searched "
            "for a metadata read of it"
        )
    if _HUB_BUCKET_ID.fullmatch(bucket) is None:
        raise TaskError(f"{variable}={bucket!r} is not a bucket id (<namespace>/<name>)")
    return (f"/api/buckets/{bucket}/", f"/buckets/{bucket}/resolve/")


def hub_read_metadata_prefixes(repo_id: str | None, repo_type: str | None) -> tuple[str, str]:
    """The two path prefixes a metadata read of the Hub read target's repository has."""
    return _hub_repository_prefixes(
        HUB_READ_LABEL, HUB_READ_REPO_ID_VAR, HUB_READ_REPO_TYPE_VAR, repo_id, repo_type
    )


def hub_write_metadata_prefixes(repo_id: str | None, repo_type: str | None) -> tuple[str, str]:
    """The two path prefixes a metadata read of the Hub write target's repository has."""
    return _hub_repository_prefixes(
        HUB_WRITE_LABEL, HUB_WRITE_REPO_ID_VAR, HUB_WRITE_REPO_TYPE_VAR, repo_id, repo_type
    )


def hub_write_target(
    selectors: str | None, repo_id: str | None, repo_type: str | None
) -> tuple[str, str] | None:
    """The write target's metadata prefixes when ``selectors`` names it, else ``None``."""
    if HUB_WRITE_LABEL not in _selector_labels(selectors):
        return None
    return hub_write_metadata_prefixes(repo_id, repo_type)


def hub_bucket_metadata_prefixes(bucket: str | None) -> tuple[str, str]:
    """The two path prefixes a metadata read of the Hub bucket target's bucket has."""
    return _hub_bucket_prefixes(HUB_BUCKET_LABEL, HUB_BUCKET_VAR, bucket)


def hub_public_bucket_metadata_prefixes(bucket: str | None) -> tuple[str, str]:
    """The two path prefixes a metadata read of the Hub public bucket target's bucket has."""
    return _hub_bucket_prefixes(HUB_PUBLIC_BUCKET_LABEL, HUB_PUBLIC_BUCKET_VAR, bucket)


def hub_bucket_target(selectors: str | None, bucket: str | None) -> tuple[str, str] | None:
    """The bucket target's metadata prefixes when ``selectors`` names it, else ``None``."""
    if HUB_BUCKET_LABEL not in _selector_labels(selectors):
        return None
    return hub_bucket_metadata_prefixes(bucket)


def hub_targets(selectors: str | None, env: Mapping[str, str]) -> dict[str, tuple[str, str]]:
    """The metadata prefixes of each Hub target ``selectors`` names, by label.

    The two read targets and the two write targets each name their repository
    or bucket in variables of their own, which are the ones the harness
    reads. A target that is named and whose variable is missing or malformed
    is an error: the question could not be asked of the log.
    """
    labels = _selector_labels(selectors)
    targets: dict[str, tuple[str, str]] = {}
    if HUB_READ_LABEL in labels:
        targets[HUB_READ_LABEL] = hub_read_metadata_prefixes(
            env.get(HUB_READ_REPO_ID_VAR), env.get(HUB_READ_REPO_TYPE_VAR)
        )
    if HUB_PUBLIC_BUCKET_LABEL in labels:
        targets[HUB_PUBLIC_BUCKET_LABEL] = hub_public_bucket_metadata_prefixes(
            env.get(HUB_PUBLIC_BUCKET_VAR)
        )
    write = hub_write_target(
        selectors, env.get(HUB_WRITE_REPO_ID_VAR), env.get(HUB_WRITE_REPO_TYPE_VAR)
    )
    if write is not None:
        targets[HUB_WRITE_LABEL] = write
    bucket = hub_bucket_target(selectors, env.get(HUB_BUCKET_VAR))
    if bucket is not None:
        targets[HUB_BUCKET_LABEL] = bucket
    return targets


def header_authorized_backends(selectors: str | None) -> frozenset[str]:
    """The backends an ``OVSTORAGE_CONTENT_CACHE_HEADER_AUTHORIZED_BACKENDS`` value names.

    Empty is allowed: by default every required backend's payload reads are
    expected to reach the cache.
    """
    return _optional_backends(HEADER_AUTHORIZED_BACKENDS_VAR, selectors)


def uncached_payload_backends(selectors: str | None) -> frozenset[str]:
    """The backends an ``OVSTORAGE_CONTENT_CACHE_UNCACHED_PAYLOAD_BACKENDS`` value names.

    Empty is allowed: by default every required backend's pinned repeat reads
    are expected to be served from the cache.
    """
    return _optional_backends(UNCACHED_PAYLOAD_BACKENDS_VAR, selectors)


def _reached(entry: AccessLogEntry, host: str) -> bool:
    return entry.hostname == host or entry.hostname.endswith(f".{host}")


def _backend_entries(entries: list[AccessLogEntry], backend: str) -> list[AccessLogEntry]:
    # The Hub authorizes resolve requests; its signed payloads may live on
    # cdn-lfs.huggingface.co or the hf.co CDN/Xet subdomains.
    hosts = (
        (BACKEND_HOSTS[backend], "hf.co")
        if backend == "huggingface"
        else (BACKEND_HOSTS[backend],)
    )
    return [entry for entry in entries if any(_reached(entry, host) for host in hosts)]


def _metadata_request(entry: AccessLogEntry, backend: str) -> bool:
    if entry.method == "HEAD":
        return True
    fields = entry.request.split(" ")
    if entry.method != "GET" or len(fields) != 3:
        return False
    # The logged target is a path; the query it had is the `alt`, `comp`, and
    # S3 key fields alone.
    path = fields[1]
    if backend == "gcs":
        return path.startswith("/storage/v1/") and entry.alt != "media"
    if backend == "huggingface":
        # Hub metadata is the `/api/` tree plus the `/resolve/` request that
        # authorizes a download and hands it to the CDN. A Storage Bucket keeps
        # both shapes (`/api/buckets/...`, `/buckets/<ns>/<name>/resolve/<path>`),
        # so one rule covers repositories and buckets alike. The Hub's POSTs
        # (`paths-info`, and the `preupload` and `commit` a repository write
        # is made of) never take the cache route, so no write shape is
        # classified here: a logged one would be a routing defect, and it
        # reads as `other`. The events `GET` of a Storage Bucket watch, and
        # the bucket-info lookup a watch sends when that route answers
        # `404` or `410`, never take the cache route either.
        return _reached(entry, BACKEND_HOSTS[backend]) and (
            path.startswith("/api/") or "/resolve/" in path
        )
    if backend == "azure":
        return entry.comp in {"list", "metadata", "properties", "tags"}
    return bool(entry.s3_query_keys)


def _request_path(entry: AccessLogEntry) -> str:
    """The logged request target, or an empty string for a malformed request line."""
    fields = entry.request.split(" ")
    return fields[1] if len(fields) == 3 else ""


def _request_kind(entry: AccessLogEntry) -> str:
    """How ``check-logs`` reads ``entry``, for the routing diagnostics."""
    for backend in BACKEND_HOSTS:
        if _backend_entries([entry], backend):
            if _metadata_request(entry, backend):
                return "metadata"
            return "payload" if entry.method == "GET" else "other"
    return "-"


#: The request methods diagnostics and failure messages print by name. Anything
#: else in that position of a log line is printed as ``other``.
_LOGGED_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT"}
)


def access_log_diagnostics(text: str) -> str:
    """Print only routing/status fields, never request targets or arbitrary log text.

    The access log carries no query, but nginx's error lines quote the full
    request line and upstream URL, signed query included, so the container
    log as a whole is never echoed. ``kind`` is how ``check-logs`` counts the
    line: ``metadata``, ``payload`` (any other GET), ``other`` (a write, say),
    or ``-`` for a host no live backend owns.
    """
    lines = []
    entries = parse_access_log(text)
    for entry in entries:
        host = entry.host if re.fullmatch(r"[A-Za-z0-9_.:\[\]-]+", entry.host) else "other"
        method = entry.method if entry.method in _LOGGED_METHODS else "other"
        cache = entry.cache if entry.cache in {
            "HIT", "MISS", "BYPASS", "EXPIRED", "STALE", "UPDATING", "REVALIDATED", "-"
        } else "other"
        lines.append(
            f"host={host} method={method} status={entry.status} cache={cache} "
            f"kind={_request_kind(entry)}"
        )
    omitted = len(text.splitlines()) - len(entries)
    if omitted:
        lines.append(f"omitted {omitted} non-access log line(s)")
    return "\n".join(lines)


def _status_summary(entries: list[AccessLogEntry]) -> str:
    """``STATUS=count`` pairs of the cache statuses ``entries`` carry, sorted."""
    seen = Counter(entry.cache for entry in entries)
    return ", ".join(f"{status}={count}" for status, count in sorted(seen.items()))


def check_logs(
    text: str,
    backends: list[str],
    header_authorized: frozenset[str] = frozenset(),
    uncached_payloads: frozenset[str] = frozenset(),
    hub_target_prefixes: Mapping[str, tuple[str, str]] | None = None,
) -> dict[str, int]:
    """Assert that ``text`` (a container log) shows a live run routed through the cache.

    By default a backend's log must show a successful payload GET the cache
    served (a HIT). The cache stores only a GET carrying ``If-Match``, so that
    is a repeat read pinned with ``if_match``; unpinned reads are BYPASS.

    A backend in ``header_authorized`` authorizes its payload reads in a request
    header. Those reads go direct to the origin, so instead of a HIT its log must
    show no successful payload GET at all, whatever the cache answered: the
    header-authorized direct rule, observed live.

    A backend in ``uncached_payloads`` sends its payload reads through the cache
    without ``If-Match`` even when pinned, so the cache may never store or serve
    one: every successful payload GET it logged must be a BYPASS. None at all is
    accepted too.

    Metadata takes the cache for every backend, so the metadata BYPASS
    requirement holds for all of them.

    When ``huggingface`` is required, every Hub line must be a GET or a HEAD:
    a Hub write goes direct, so any other method at the proxy is write traffic
    that took the cache route.

    ``hub_target_prefixes`` is :func:`hub_targets`'s answer: the two path
    prefixes of each Hub target the run names, by label. For each entry the
    log must hold a metadata BYPASS whose path starts with one of the two
    prefixes, which only a read of that target's repository or bucket has.

    Returns the access-log line count per required backend on success. On
    failure every violated assertion is reported at once: a run that missed
    two backends and never HIT is one diagnosis, not three reruns.
    """
    both = sorted(header_authorized & uncached_payloads)
    if both:
        raise TaskError(
            f"{', '.join(both)} named in both {HEADER_AUTHORIZED_BACKENDS_VAR} and "
            f"{UNCACHED_PAYLOAD_BACKENDS_VAR}: a backend's payload reads either go direct "
            "or go through the cache uncached, not both"
        )
    entries = [
        entry for entry in parse_access_log(text) if entry.user_agent != PROBE_USER_AGENT
    ]
    problems: list[str] = []
    if not entries:
        problems.append(
            "no access-log lines other than the readiness probe: nothing was routed "
            "through the proxy"
        )
    routed = {backend: _backend_entries(entries, backend) for backend in backends}
    counts = {backend: len(observed) for backend, observed in routed.items()}
    for backend, observed in routed.items():
        if not observed:
            problems.append(f"no request for {backend} reached the proxy")
        payloads = [
            entry for entry in observed
            if entry.method == "GET" and entry.status in {200, 206}
            and not _metadata_request(entry, backend)
        ]
        if backend in header_authorized:
            if payloads:
                problems.append(
                    f"{backend}: header-authorized payload GETs must go direct to the origin, "
                    f"but {len(payloads)} reached the proxy (cache {_status_summary(payloads)})"
                )
        elif backend in uncached_payloads:
            kept = [entry for entry in payloads if entry.cache != "BYPASS"]
            if kept:
                problems.append(
                    f"{backend}: payload GETs carry no If-Match, so the cache must bypass every "
                    f"one, but {len(kept)} did not (cache {_status_summary(kept)})"
                )
        elif not any(entry.cache == "HIT" for entry in payloads):
            problems.append(
                f"{backend}: the cache never served a HIT for a successful payload GET; "
                "a repeat read pinned with if_match (an If-Match GET) must be served from "
                "the cache"
            )
        if not any(
            entry.cache == "BYPASS" and _metadata_request(entry, backend)
            for entry in observed
        ):
            problems.append(
                f"{backend}: the cache never recorded a BYPASS for metadata; "
                "write requests and other backends cannot satisfy this check"
            )
    if "huggingface" in routed:
        writes = [
            entry for entry in routed["huggingface"] if entry.method not in {"GET", "HEAD"}
        ]
        if writes:
            methods = Counter(
                entry.method if entry.method in _LOGGED_METHODS else "other" for entry in writes
            )
            summary = ", ".join(f"{method}={count}" for method, count in sorted(methods.items()))
            problems.append(
                f"huggingface: {len(writes)} request(s) that are neither GET nor HEAD reached "
                f"the proxy ({summary}); a Hub write must go direct to the origin"
            )
        for label, prefixes in (hub_target_prefixes or {}).items():
            if any(
                entry.cache == "BYPASS"
                and _metadata_request(entry, "huggingface")
                and _request_path(entry).startswith(prefixes)
                for entry in routed["huggingface"]
            ):
                continue
            resource, others = _HUB_TARGET_RESOURCES[label]
            problems.append(
                f"{label}: the cache never recorded a BYPASS for a metadata read of "
                f"the {resource}; requests for {others} "
                "cannot satisfy this check"
            )
    # Raw lines rather than parsed entries: a CONNECT nginx refused may be
    # logged in a shape the access-log pattern does not read.
    connects = [line for line in text.splitlines() if '"CONNECT ' in line]
    if connects:
        problems.append(
            f"{len(connects)} CONNECT request(s) reached the proxy; it does not tunnel, "
            "so a client used it as an ordinary HTTPS proxy and the cache saw nothing "
            "of that traffic"
        )
    if problems:
        raise TaskError(
            "content-cache proxy log assertions failed:\n  - " + "\n  - ".join(problems)
        )
    return counts


def check_container_logs(
    selectors: str | None,
    header_authorized: str | None = None,
    uncached_payloads: str | None = None,
) -> None:
    """The `check-logs` command: print safe routing diagnostics, then assert."""
    backends = required_backends(selectors)
    hub_target_prefixes = hub_targets(selectors, os.environ)
    header_authorized_set = header_authorized_backends(header_authorized)
    uncached_payload_set = uncached_payload_backends(uncached_payloads)
    completed = subprocess.run(
        ["docker", "logs", NAME],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    text = completed.stdout.decode("utf-8", "replace")
    # Print only allowlisted diagnostics even when Docker or an assertion
    # fails. Raw access and error logs can both contain signed credentials.
    print(f"--- proxy routing diagnostics {NAME} ---")
    print(access_log_diagnostics(text))
    print(f"--- end of proxy routing diagnostics {NAME} ---")
    if completed.returncode != 0:
        raise TaskError(f"docker logs {NAME} failed; is the content-cache proxy container running?")
    counts = check_logs(
        text, backends, header_authorized_set, uncached_payload_set, hub_target_prefixes
    )
    statuses = Counter(
        entry.cache for entry in parse_access_log(text) if entry.user_agent != PROBE_USER_AGENT
    )
    summary = ", ".join(f"{backend}={count}" for backend, count in counts.items())
    histogram = ", ".join(f"{status}={count}" for status, count in sorted(statuses.items()))
    print(f"content-cache proxy saw every required backend ({summary}); cache={{{histogram}}}")


def verify_repository(root: Path | None = None) -> int:
    """Hold every restatement of the proxy's identity together.

    The compose file publishes the container's listeners on the same loopback
    ports this module does by default; the Containerfile's health check still
    names both listeners; the vendored nginx configuration still
    has the listeners, the header the probe reads, the log fields `check-logs`
    reads, the absolute-form forward, and origin-certificate verification, and
    its access log names no query, Referer, or credential header; the README
    names the upstream release and the port override; the Makefile drives this
    module, defaults the published ports to the container's, exports the
    override to it, and derives the probe URL from the TLS one; and both
    harnesses read the variables the Make targets export. Each is a literal in
    a file that cannot read this one.
    """
    root = repo_root() if root is None else root
    checks: tuple[tuple[Path, tuple[str, ...]], ...] = (
        (
            CONTEXT / "compose.yaml",
            (
                f'"127.0.0.1:{CONTAINER_PLAIN_PORT}:{CONTAINER_PLAIN_PORT}"',
                f'"127.0.0.1:{CONTAINER_TLS_PORT}:{CONTAINER_TLS_PORT}"',
                f"dockerfile: {CONTAINERFILE}",
                f"image: {IMAGE}",
                f"container_name: {NAME}",
            ),
        ),
        (
            CONTEXT / CONTAINERFILE,
            (
                f"EXPOSE {CONTAINER_PLAIN_PORT}/tcp",
                f"EXPOSE {CONTAINER_TLS_PORT}/tcp",
                CONTAINER_HEALTHCHECK,
            ),
        ),
        (
            CONTEXT / "nginx.conf",
            (
                f"listen {CONTAINER_PLAIN_PORT};",
                f"listen {CONTAINER_TLS_PORT} ssl;",
                f"add_header {CACHE_STATUS_HEADER} $upstream_cache_status always;",
                # The two fields the access-log pattern anchors on, either
                # side of the status it reads.
                "rt=$request_time",
                "cache=$upstream_cache_status",
                *ACCESS_LOG_TARGET_FIELDS,
                'if_match="$http_if_match"',
                "proxy_pass https://$http_host;",
                # Origin-certificate verification, as production
                # usd-content-cache configures it, against the bare host name.
                *ORIGIN_TLS_VERIFY_DIRECTIVES,
            ),
        ),
        (CONTEXT / "README.md", (UPSTREAM_TAG, PLAIN_PORT_VAR, TLS_PORT_VAR)),
        (
            Path("Makefile"),
            (
                MAKE_PLAIN_PORT_DEFAULT,
                MAKE_TLS_PORT_DEFAULT,
                MAKE_PORT_EXPORT,
                MAKE_URL_DEFAULT,
                MAKE_TLS_VERIFY_DEFAULT,
                *(
                    f"$(OV)/content_cache_proxy.py {command}"
                    for command in ("start", "stop", "probe", "verify")
                ),
            ),
        ),
        (
            Path("ovstorage-integration-tests/src/lib.rs"),
            (f'"{URL_VAR}"', f'"{TLS_VERIFY_VAR}"'),
        ),
        (
            Path("ovstorage-integration-tests/tests/python/conftest.py"),
            (f'"{URL_VAR}"', f'"{TLS_VERIFY_VAR}"'),
        ),
        (
            Path("ovstorage-integration-tests/README.md"),
            ("content-cache-proxy-up", "test-integration-live-content-cache"),
        ),
    )
    for path, needles in checks:
        text = (root / path).read_text(encoding="utf-8")
        for needle in needles:
            if needle not in text:
                raise TaskError(
                    f"{path.as_posix()} must contain {needle!r}; it restates part of the "
                    "content-cache proxy fixture that tools/ovtasks/_content_cache_proxy.py "
                    "relies on"
                )
    conf = CONTEXT / "nginx.conf"
    for log_format in _LOG_FORMAT.findall((root / conf).read_text(encoding="utf-8")):
        leaked = _LOG_FORMAT_FORBIDDEN.search(log_format)
        if leaked is not None:
            raise TaskError(
                f"{conf.as_posix()} must not log {leaked.group(0)}: the container log would "
                "keep signed-URL query credentials (or a credential header) while they are "
                "still valid; log the path and the non-secret query fields instead"
            )
    print(f"content-cache proxy fixture is consistent across {len(checks)} files")
    return len(checks)
