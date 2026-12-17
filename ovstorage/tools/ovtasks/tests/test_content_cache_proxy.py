# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the local content-cache proxy fixture and its log assertions.

The assertions are the reason the `content-cache` live leg proves anything, so
most of these construct a log that should fail and require the failure. The
ones that matter most are where a green verdict could be vacuous: a HIT that
the readiness probe itself produced, a run that never touched one backend, and
a client that fell back to CONNECT.

The published-port override is covered from both ends: what `start` publishes
and probes, and what a bad value is refused as, before docker is involved.
"""

import re
import subprocess
import urllib.parse

import _content_cache_proxy as proxy
import pytest
from _repo import TaskError

#: The endpoints on the default ports, which every test below starts from.
PLAIN_ENDPOINT = "http://127.0.0.1:8080"
TLS_ENDPOINT = "https://127.0.0.1:8443"


@pytest.fixture(autouse=True)
def _default_host_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start every test on the default ports, whatever the developer's shell exports."""
    monkeypatch.delenv(proxy.PLAIN_PORT_VAR, raising=False)
    monkeypatch.delenv(proxy.TLS_PORT_VAR, raising=False)


# --- published ports ---------------------------------------------------------


def test_host_ports_default_to_the_container_listeners() -> None:
    ports = proxy.host_ports()
    assert (ports.plain, ports.tls) == (proxy.CONTAINER_PLAIN_PORT, proxy.CONTAINER_TLS_PORT)
    assert ports.endpoints == (PLAIN_ENDPOINT, TLS_ENDPOINT)


def test_host_ports_follow_the_override_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(proxy.PLAIN_PORT_VAR, "18080")
    monkeypatch.setenv(proxy.TLS_PORT_VAR, " 18443 ")
    ports = proxy.host_ports()
    assert (ports.plain, ports.tls) == (18080, 18443)
    assert ports.plain_endpoint == "http://127.0.0.1:18080"
    assert ports.tls_endpoint == "https://127.0.0.1:18443"


def test_host_ports_read_the_environment_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    assert proxy.host_ports().tls == 8443
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "18443")
    assert proxy.host_ports().tls == 18443
    # The overrides are independent: the other listener keeps its default.
    assert proxy.host_ports().plain == 8080


def test_host_ports_treat_an_empty_override_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(proxy.PLAIN_PORT_VAR, "   ")
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "")
    assert proxy.host_ports() == proxy.HostPorts(plain=8080, tls=8443)


@pytest.mark.parametrize(
    "value",
    ["0", "65536", "-1", "8_443", "+8443", "8443.0", "https://127.0.0.1:8443", "abc", "٨٤٤٣"],
)
def test_host_ports_reject_a_value_that_is_not_a_port(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv(proxy.TLS_PORT_VAR, value)
    with pytest.raises(TaskError, match=proxy.TLS_PORT_VAR) as failure:
        proxy.host_ports()
    # The offending value is quoted back, so a stray character is visible.
    assert repr(value) in str(failure.value)


def test_host_ports_name_the_variable_at_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(proxy.PLAIN_PORT_VAR, "eighty")
    with pytest.raises(TaskError, match=proxy.PLAIN_PORT_VAR) as failure:
        proxy.host_ports()
    assert proxy.TLS_PORT_VAR not in str(failure.value)


def test_host_ports_reject_one_port_for_both_listeners(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(proxy.PLAIN_PORT_VAR, "18443")
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "18443")
    with pytest.raises(TaskError, match=f"{proxy.PLAIN_PORT_VAR} and {proxy.TLS_PORT_VAR}"):
        proxy.host_ports()


# --- probe -------------------------------------------------------------------


class _Response:
    def __init__(self, status, headers):
        self.status = status
        self._headers = headers

    def getheader(self, name, default=None):
        return self._headers.get(name, default)


def _connection(calls, response=None, error=None):
    """A stand-in for http.client's connection classes that records the exchange."""

    class Connection:
        def __init__(self, host, port, timeout=None, context=None):
            calls.append(("connect", host, port, context is not None))

        def putrequest(self, method, url, skip_host=False, skip_accept_encoding=False):
            calls.append(("request", method, url, skip_host))

        def putheader(self, name, value):
            calls.append(("header", name, value))

        def endheaders(self):
            if error is not None:
                raise error

        def getresponse(self):
            return response

        def close(self):
            calls.append(("close",))

    return Connection


def test_probe_sends_an_absolute_form_request_and_reads_the_cache_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []
    monkeypatch.setattr(
        proxy.http.client,
        "HTTPConnection",
        _connection(calls, _Response(200, {proxy.CACHE_STATUS_HEADER: "MISS"})),
    )
    assert proxy.probe(PLAIN_ENDPOINT) == "MISS"
    assert ("connect", "127.0.0.1", 8080, False) in calls
    # Absolute-form with the origin in the request line AND the Host header,
    # which is what the proxy resolves the upstream from.
    assert ("request", "HEAD", f"http://{proxy.PROBE_ORIGIN}/", True) in calls
    assert ("header", "Host", proxy.PROBE_ORIGIN) in calls
    assert ("header", "User-Agent", proxy.PROBE_USER_AGENT) in calls
    assert calls[-1] == ("close",)


def test_probe_uses_an_unverified_tls_connection_for_the_https_listener(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []
    monkeypatch.setattr(
        proxy.http.client,
        "HTTPSConnection",
        _connection(calls, _Response(404, {proxy.CACHE_STATUS_HEADER: "MISS"})),
    )
    # A 404 from the origin is readiness: the proxy answered and stamped it.
    assert proxy.probe(TLS_ENDPOINT) == "MISS"
    assert ("connect", "127.0.0.1", 8443, True) in calls


def test_probe_connects_to_the_published_port_of_an_overridden_listener(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []
    monkeypatch.setattr(
        proxy.http.client,
        "HTTPSConnection",
        _connection(calls, _Response(200, {proxy.CACHE_STATUS_HEADER: "MISS"})),
    )
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "18443")
    assert proxy.probe(proxy.host_ports().tls_endpoint) == "MISS"
    assert ("connect", "127.0.0.1", 18443, True) in calls


def test_probe_rejects_an_answer_without_the_cache_status_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        proxy.http.client, "HTTPConnection", _connection([], _Response(200, {}))
    )
    with pytest.raises(proxy.ProxyNotReady, match=proxy.CACHE_STATUS_HEADER):
        proxy.probe(PLAIN_ENDPOINT)


def test_probe_reports_a_refused_connection_as_not_ready(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        proxy.http.client,
        "HTTPConnection",
        _connection([], error=ConnectionRefusedError("connection refused")),
    )
    with pytest.raises(proxy.ProxyNotReady, match="refused"):
        proxy.probe(PLAIN_ENDPOINT)


def test_probe_refuses_a_non_http_endpoint() -> None:
    with pytest.raises(TaskError, match="http\\(s\\)"):
        proxy.probe("ftp://127.0.0.1:21")


def test_wait_for_ready_retries_until_the_probe_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts = {"count": 0}

    def flaky(endpoint):
        attempts["count"] += 1
        if attempts["count"] < 3:
            raise proxy.ProxyNotReady("still starting")
        return "MISS"

    monkeypatch.setattr(proxy, "probe", flaky)
    monkeypatch.setattr(proxy.time, "sleep", lambda _seconds: None)
    proxy.wait_for_ready(endpoints=(PLAIN_ENDPOINT,), attempts=5)
    assert attempts["count"] == 3


def test_wait_for_ready_gives_up_naming_the_last_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def never(endpoint):
        raise proxy.ProxyNotReady(f"{endpoint}: connection refused")

    monkeypatch.setattr(proxy, "probe", never)
    monkeypatch.setattr(proxy.time, "sleep", lambda _seconds: None)
    with pytest.raises(TaskError, match="did not become ready.*connection refused"):
        proxy.wait_for_ready(endpoints=(TLS_ENDPOINT,), attempts=2)


def test_wait_for_ready_defaults_to_both_published_listeners(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probed = []
    monkeypatch.setattr(proxy, "probe", lambda endpoint: probed.append(endpoint) or "MISS")
    monkeypatch.setenv(proxy.PLAIN_PORT_VAR, "18080")
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "18443")
    proxy.wait_for_ready()
    assert probed == ["http://127.0.0.1:18080", "https://127.0.0.1:18443"]


def test_probe_command_defaults_to_the_published_tls_listener(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    probed = []
    monkeypatch.setattr(proxy, "probe", lambda endpoint: probed.append(endpoint) or "HIT")
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "18443")
    proxy.probe_command(None)
    assert probed == ["https://127.0.0.1:18443"]
    assert "https://127.0.0.1:18443" in capsys.readouterr().out


def test_probe_command_prefers_an_explicit_url(monkeypatch: pytest.MonkeyPatch) -> None:
    probed = []
    monkeypatch.setattr(proxy, "probe", lambda endpoint: probed.append(endpoint) or "HIT")
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "18443")
    proxy.probe_command("http://127.0.0.1:18080")
    assert probed == ["http://127.0.0.1:18080"]


# --- start / stop ------------------------------------------------------------


def _recording_run(commands, failing=None, stderr=b""):
    """A `subprocess.run` stand-in: records every command, fails the one whose
    first two words are ``failing`` (``["docker", "run"]``) with ``stderr``."""

    def run(args, **_kwargs):
        commands.append(list(args))
        if failing is not None and list(args[:2]) == failing:
            return subprocess.CompletedProcess(args, 125, stdout=b"", stderr=stderr)
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    return run


def test_start_builds_the_vendored_context_and_publishes_loopback_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands = []
    monkeypatch.setattr(proxy.subprocess, "run", _recording_run(commands))
    monkeypatch.setattr(proxy, "wait_for_ready", lambda endpoints: None)

    proxy.start()

    # A leftover container with the name is removed first, so `start` is safe
    # to rerun after a crashed suite or a compose-started proxy, together with
    # its anonymous cache volume so reruns do not accumulate disk.
    assert commands[0] == ["docker", "rm", "--force", "--volumes", proxy.NAME]
    root = proxy.repo_root()
    build = next(command for command in commands if command[:2] == ["docker", "build"])
    assert build[-1] == str(root / proxy.CONTEXT)
    assert str(root / proxy.CONTEXT / proxy.CONTAINERFILE) in build
    assert proxy.IMAGE in build
    run = next(command for command in commands if command[:2] == ["docker", "run"])
    assert run[-1] == proxy.IMAGE
    assert "127.0.0.1:8080:8080" in run
    assert "127.0.0.1:8443:8443" in run
    # Not `--rm`: a proxy that dies mid-suite must keep its log.
    assert "--rm" not in run
    # The image's own TCP health check applies; nothing replaces it at launch.
    assert "--health-cmd" not in run


def test_start_publishes_the_overridden_ports_onto_the_container_listeners(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    commands = []
    awaited = []
    monkeypatch.setattr(proxy.subprocess, "run", _recording_run(commands))
    monkeypatch.setattr(proxy, "wait_for_ready", lambda endpoints: awaited.append(endpoints))
    monkeypatch.setenv(proxy.PLAIN_PORT_VAR, "18080")
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "18443")

    proxy.start()

    run = next(command for command in commands if command[:2] == ["docker", "run"])
    # Host side moves; the container side is the fixed nginx listener.
    assert f"127.0.0.1:18080:{proxy.CONTAINER_PLAIN_PORT}" in run
    assert f"127.0.0.1:18443:{proxy.CONTAINER_TLS_PORT}" in run
    assert awaited == [("http://127.0.0.1:18080", "https://127.0.0.1:18443")]
    out = capsys.readouterr().out
    assert "http://127.0.0.1:18080 (plain)" in out
    assert f"export {proxy.URL_VAR}=https://127.0.0.1:18443" in out
    assert f"export {proxy.TLS_VERIFY_VAR}=false" in out


def test_start_rejects_a_malformed_override_before_touching_docker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands = []
    monkeypatch.setattr(proxy.subprocess, "run", _recording_run(commands))
    monkeypatch.setenv(proxy.TLS_PORT_VAR, "eighty-four-forty-three")
    with pytest.raises(TaskError, match=proxy.TLS_PORT_VAR):
        proxy.start()
    assert commands == []


def test_start_reports_a_failed_image_build_as_a_task_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands = []
    monkeypatch.setattr(
        proxy.subprocess, "run", _recording_run(commands, failing=["docker", "build"])
    )
    with pytest.raises(TaskError, match="docker build"):
        proxy.start()
    assert not any(command[:2] == ["docker", "run"] for command in commands)


_PORT_IN_USE = (
    b"docker: Error response from daemon: failed to bind host port for "
    b"127.0.0.1:8443:172.17.0.2:8443/tcp: address already in use.\n"
)


def test_start_removes_the_half_created_container_when_docker_run_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands = []
    monkeypatch.setattr(
        proxy.subprocess,
        "run",
        _recording_run(commands, failing=["docker", "run"], stderr=_PORT_IN_USE),
    )

    def unreachable(endpoints):
        raise AssertionError("readiness must not be awaited for a container that never started")

    monkeypatch.setattr(proxy, "wait_for_ready", unreachable)
    with pytest.raises(TaskError) as failure:
        proxy.start()
    message = str(failure.value)
    # docker's own words are the cause; the override variables are the hint.
    assert "address already in use" in message
    assert proxy.PLAIN_PORT_VAR in message
    assert proxy.TLS_PORT_VAR in message
    # `docker run` creates the container before it fails to start it: the
    # Created container holding the name is removed, and nothing else runs.
    run_index = next(i for i, command in enumerate(commands) if command[:2] == ["docker", "run"])
    assert commands[run_index + 1 :] == [["docker", "rm", "--force", "--volumes", proxy.NAME]]


def test_start_dumps_the_container_log_when_readiness_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands = []
    monkeypatch.setattr(proxy.subprocess, "run", _recording_run(commands))

    def not_ready(endpoints):
        raise TaskError("never ready")

    monkeypatch.setattr(proxy, "wait_for_ready", not_ready)
    with pytest.raises(TaskError, match="never ready"):
        proxy.start()
    assert ["docker", "logs", proxy.NAME] in commands


def test_stop_tolerates_a_container_that_is_not_there(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(args, **_kwargs):
        return subprocess.CompletedProcess(
            args, 1, stdout=b"", stderr=b"Error response from daemon: No such container: x"
        )

    monkeypatch.setattr(proxy.subprocess, "run", run)
    proxy.stop()


def test_stop_removes_the_container_with_its_cache_volume(monkeypatch: pytest.MonkeyPatch) -> None:
    commands: list[list[str]] = []

    def run(args, **_kwargs):
        commands.append(list(args))
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(proxy.subprocess, "run", run)
    proxy.stop()
    # The image declares an anonymous /var/cache/nginx volume; without
    # `--volumes` every start/stop cycle would leave it behind on disk.
    assert commands == [["docker", "rm", "--force", "--volumes", proxy.NAME]]


def test_stop_reports_any_other_docker_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(args, **_kwargs):
        return subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"daemon unreachable")

    monkeypatch.setattr(proxy.subprocess, "run", run)
    with pytest.raises(TaskError, match="daemon unreachable"):
        proxy.stop()


# --- check-logs --------------------------------------------------------------


def test_required_backends_follow_the_live_selectors() -> None:
    assert proxy.required_backends("azure,s3:versioned, gcs ,huggingface,azure:hns") == [
        "azure",
        "s3",
        "gcs",
        "huggingface",
    ]


@pytest.mark.parametrize("value", [None, "", " , ", "file", "azure,minio"])
def test_required_backends_reject_empty_or_unknown_selectors(value) -> None:
    with pytest.raises(TaskError, match=proxy.REQUIRE_LIVE_BACKENDS_VAR):
        proxy.required_backends(value)


#: The query fields of a request whose query names none of the logged keys.
_NO_QUERY_FIELDS = (
    "arg_alt=- arg_comp=- has_list_type=0 has_versions=0 has_versioning=0 has_location=0"
)


def _query_fields(query: str) -> str:
    """The query fields nginx.conf's maps derive from a request's ``query``."""
    args = urllib.parse.parse_qsl(query, keep_blank_values=True)
    values = {key: value for key, value in reversed(args)}  # the first one wins
    present = {key for key, _ in args}
    flags = " ".join(
        f"has_{field}={int(key in present)}"
        for field, key in proxy.S3_METADATA_QUERY_KEYS.items()
    )
    return f"arg_alt={values.get('alt') or '-'} arg_comp={values.get('comp') or '-'} {flags}"


def _line(
    host: str,
    cache: str,
    request: str = "GET /prefix/object HTTP/1.1",
    user_agent: str = "ovstorage-integration-tests",
    status: int = 200,
) -> str:
    """The access-log line nginx.conf writes for ``request``, the request line
    as the client sent it: its target's path, never its query, and the query
    fields derived from that query."""
    method, target, protocol = request.split(" ")
    path, _, query = target.partition("?")
    return (
        f"172.17.0.1 [04/Sep/2026:10:00:00 +0000] {host} - {status} 1234 - "
        f'"{method} {path} {protocol}" "{user_agent}" '
        f"rt=0.123 uct=0.010 uht=0.100 urt=0.120 us={status} ua=1.2.3.4:443 "
        f'cache={cache} {_query_fields(query)} if_match="-" amz_date="-" amz_user="-"'
    )


def _probe_line(cache: str) -> str:
    """The line the readiness probe itself leaves in the access log."""
    return _line(
        proxy.PROBE_ORIGIN, cache, request="HEAD / HTTP/1.1", user_agent=proxy.PROBE_USER_AGENT
    )


_NOISE = (
    "+ openssl req -x509 -nodes -days 9999 -newkey rsa:2048",
    "resolver 127.0.0.11 ipv6=off valid=300s;",
    "2026/09/04 10:00:00 [warn] 1#1: some nginx warning",
)

_AZURE = "omnihubtest.blob.core.windows.net"
_S3 = "bucket.s3.us-west-2.amazonaws.com"
_GCS = "storage.googleapis.com"
_HF = "huggingface.co"
_ALL = ["azure", "s3", "gcs", "huggingface"]


def _routed_run() -> str:
    return "\n".join(
        (
            *_NOISE,
            _line(_AZURE, "MISS"),
            _line(_AZURE, "HIT"),
            _line(_AZURE, "BYPASS", request="HEAD /prefix/object HTTP/1.1"),
            _line(_S3, "BYPASS", request="HEAD /prefix/object HTTP/1.1"),
            _line(_S3, "BYPASS", request="PUT /prefix/object HTTP/1.1"),
            _line(_S3, "HIT"),
            _line(_GCS, "BYPASS", request="GET /storage/v1/b/bucket/o?prefix=x HTTP/1.1"),
            _line(_GCS, "HIT", request="GET /bucket/object?generation=42 HTTP/1.1"),
            _line(_HF, "BYPASS", request="GET /api/models/org/repo HTTP/1.1"),
            _line(_HF, "BYPASS", request="GET /org/repo/resolve/main/config.json HTTP/1.1"),
            # A Storage Bucket keeps both Hub metadata shapes.
            _line(_HF, "BYPASS", request="GET /api/buckets/org/name/tree?recursive=false HTTP/1.1"),
            _line(_HF, "BYPASS", request="GET /buckets/org/name/resolve/data/part.bin HTTP/1.1"),
            _line("cas-bridge.xethub.hf.co", "HIT"),
            "",
        )
    )


def test_access_log_parser_reads_the_with_headers_format() -> None:
    entries = proxy.parse_access_log(
        "\n".join((*_NOISE, _line(_AZURE, "HIT", request="GET /c/o?comp=list&sig=x HTTP/1.1")))
    )
    assert len(entries) == 1
    entry = entries[0]
    assert entry.host == _AZURE
    assert entry.status == 200
    assert entry.method == "GET"
    assert entry.request == "GET /c/o HTTP/1.1"
    assert entry.user_agent == "ovstorage-integration-tests"
    assert entry.cache == "HIT"
    assert (entry.alt, entry.comp, entry.s3_query_keys) == ("-", "list", frozenset())


def test_access_log_parser_reads_the_query_fields_nginx_logs_in_place_of_the_query() -> None:
    (entry,) = proxy.parse_access_log(
        _line(_S3, "BYPASS", request="GET /?list-type=2&versions&X-Amz-Signature=x HTTP/1.1")
    )
    assert entry.request == "GET / HTTP/1.1"
    assert entry.s3_query_keys == {"list-type", "versions"}
    (entry,) = proxy.parse_access_log(
        _line(_GCS, "BYPASS", request="GET /storage/v1/b/b/o/a%2Fb?alt=media HTTP/1.1")
    )
    assert (entry.request, entry.alt) == ("GET /storage/v1/b/b/o/a%2Fb HTTP/1.1", "media")


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        pytest.param(
            "::ffff:172.17.0.1 [04/Sep/2026:10:00:00 +0000] omnihubtest.blob.core.windows.net - "
            '200 1234 - "GET /container/blob HTTP/2.0" '
            '"ovstorage/0.1.0 (linux; x86_64) reqwest/0.12" '
            "rt=0.123 uct=0.010 uht=0.100 urt=0.120 us=200 ua=20.60.1.1:443 "
            f'cache=MISS {_NO_QUERY_FIELDS} if_match="-" amz_date="-" amz_user="-"',
            (
                "omnihubtest.blob.core.windows.net",
                200,
                "GET",
                "ovstorage/0.1.0 (linux; x86_64) reqwest/0.12",
                "MISS",
            ),
            id="ipv6-remote-http2-request-line-spaced-user-agent",
        ),
        pytest.param(
            # Two upstream attempts: nginx joins every upstream field with ", ".
            # The If-Match value carries nginx's `\x22` escape of its quotes.
            "172.17.0.1 [04/Sep/2026:10:00:01 +0000] bucket.s3.us-west-2.amazonaws.com - 200 0 - "
            '"HEAD /key HTTP/1.1" "aws-sdk-rust/1.3 os/linux lang/rust/1.85 md/cfg#retry-mode" '
            "rt=0.500 uct=0.010, 0.020 uht=0.100, 0.200 urt=0.120, 0.220 us=502, 200 "
            "ua=3.5.1.1:443, 3.5.1.2:443 "
            f'cache=BYPASS {_NO_QUERY_FIELDS} if_match="\\x22etag\\x22" '
            'amz_date="20260904T100000Z" amz_user="aws-sdk-rust/1.3"',
            (
                "bucket.s3.us-west-2.amazonaws.com",
                200,
                "HEAD",
                "aws-sdk-rust/1.3 os/linux lang/rust/1.85 md/cfg#retry-mode",
                "BYPASS",
            ),
            id="multiple-upstream-attempts-escaped-if-match",
        ),
        pytest.param(
            # A request nginx rejected itself (a request line it could not
            # parse): no host, method, path, protocol, user agent, upstream,
            # or cache status -- every one a `-`.
            '172.17.0.1 [04/Sep/2026:10:00:02 +0000] - - 400 157 - "- - -" "-" '
            f'rt=0.000 uct=- uht=- urt=- us=- ua=- cache=- {_NO_QUERY_FIELDS} '
            'if_match="-" amz_date="-" amz_user="-"',
            ("-", 400, "-", "-", "-"),
            id="dash-fields",
        ),
        pytest.param(
            # An escaped quote inside the user agent, a Host header that names
            # the port, and a query field with a value.
            "2001:db8::1 [04/Sep/2026:10:00:03 +0000] storage.googleapis.com:443 - 206 65536 - "
            '"GET /storage/v1/b/bucket/o/object HTTP/1.1" '
            '"Mozilla/5.0 (X11; Linux x86_64) \\x22quoted\\x22" '
            "rt=0.2 uct=0.01 uht=0.1 urt=0.15 us=206 ua=142.250.1.1:443 "
            "cache=HIT arg_alt=media arg_comp=- has_list_type=0 has_versions=0 "
            'has_versioning=0 has_location=0 if_match="-" amz_date="-" amz_user="-"',
            (
                "storage.googleapis.com:443",
                206,
                "GET",
                "Mozilla/5.0 (X11; Linux x86_64) \\x22quoted\\x22",
                "HIT",
            ),
            id="ipv6-remote-escaped-quote-host-with-port",
        ),
    ],
)
def test_access_log_parser_reads_the_line_shapes_nginx_writes(line: str, expected) -> None:
    (entry,) = proxy.parse_access_log(line)
    assert (entry.host, entry.status, entry.method, entry.user_agent, entry.cache) == expected


def test_access_log_parser_refuses_the_pre_redaction_format() -> None:
    # The format that logged `$request` (query and all) and the Referer: a
    # container still running it is not read as if it were redacted.
    line = (
        '172.17.0.1 [04/Sep/2026:10:00:00 +0000] storage.googleapis.com - 200 9 - '
        '"GET /storage/v1/b/b/o/a?alt=media&X-Goog-Signature=x HTTP/1.1" "-" "agent" '
        'rt=0.1 uct=0.1 uht=0.1 urt=0.1 us=200 ua=1.2.3.4:443 cache=HIT '
        'if_match="-" amz_date="-" amz_user="-"'
    )
    assert proxy.parse_access_log(line) == []


def test_access_log_parser_takes_the_status_from_the_cache_field_alone() -> None:
    # A later quoted header value that happens to contain `cache=` must not
    # be mistaken for the status field.
    line = _line(_AZURE, "MISS").replace('amz_user="-"', 'amz_user="x cache=HIT y"')
    (entry,) = proxy.parse_access_log(line)
    assert entry.cache == "MISS"


def test_check_logs_accepts_a_run_that_reached_every_backend_through_the_cache() -> None:
    assert proxy.check_logs(_routed_run(), _ALL) == {
        "azure": 3,
        "s3": 3,
        "gcs": 2,
        "huggingface": 5,
    }


def test_check_logs_matches_a_backend_host_that_names_its_port() -> None:
    text = "\n".join((_line(f"{_GCS}:443", "HIT"), _line(f"{_GCS}:443", "BYPASS", request="HEAD /bucket/object HTTP/1.1")))
    assert proxy.check_logs(text, ["gcs"]) == {"gcs": 2}


def test_check_logs_names_every_backend_the_proxy_never_saw() -> None:
    text = "\n".join((_line(_AZURE, "HIT"), _line(_S3, "BYPASS")))
    with pytest.raises(TaskError) as failure:
        proxy.check_logs(text, _ALL)
    message = str(failure.value)
    assert "no request for gcs" in message
    assert "no request for huggingface" in message
    # Reported per missing backend, not as one verdict for the run.
    assert "no request for azure" not in message
    assert "no request for s3" not in message


def test_check_logs_rejects_connect_attempts() -> None:
    # What nginx logs for one: the authority in the Host field, `/` as the
    # path, and its own 405.
    connect = _line(
        "storage.googleapis.com:443",
        "-",
        request="CONNECT / HTTP/1.1",
        status=405,
    )
    with pytest.raises(TaskError, match="CONNECT"):
        proxy.check_logs(_routed_run() + connect + "\n", _ALL)


def test_check_logs_ignores_the_readiness_probe() -> None:
    # The only HIT is the probe's second look at the same URL. Counting it
    # would let a run that never hit the cache pass.
    text = "\n".join(
        (_probe_line("MISS"), _probe_line("HIT"), _line(_AZURE, "MISS"), _line(_AZURE, "BYPASS"))
    )
    with pytest.raises(TaskError, match="never served a HIT"):
        proxy.check_logs(text, ["azure"])


def test_check_logs_requires_a_bypass() -> None:
    text = "\n".join((_line(_AZURE, "MISS"), _line(_AZURE, "HIT")))
    with pytest.raises(TaskError, match="never recorded a BYPASS"):
        proxy.check_logs(text, ["azure"])


def test_check_logs_fails_when_nothing_but_the_probe_was_logged() -> None:
    text = "\n".join((*_NOISE, _probe_line("MISS")))
    with pytest.raises(TaskError, match="nothing was routed through the proxy"):
        proxy.check_logs(text, ["azure"])


_GCS_METADATA = "GET /storage/v1/b/bucket/o?prefix=x HTTP/1.1"
_GCS_BEARER_MEDIA = "GET /storage/v1/b/bucket/o/object?alt=media&generation=42 HTTP/1.1"


def test_check_logs_accepts_header_authorized_payloads_that_went_direct() -> None:
    # Bearer media goes straight to the origin, so the proxy logs only the
    # metadata, which bypassed the store.
    text = _line(_GCS, "BYPASS", request=_GCS_METADATA)
    with pytest.raises(TaskError, match="never served a HIT"):
        proxy.check_logs(text, ["gcs"])
    assert proxy.check_logs(text, ["gcs"], frozenset({"gcs"})) == {"gcs": 1}


@pytest.mark.parametrize("status", ["BYPASS", "HIT", "MISS"])
def test_check_logs_rejects_a_header_authorized_payload_that_reached_the_proxy(status: str) -> None:
    text = "\n".join(
        (
            _line(_GCS, "BYPASS", request=_GCS_METADATA),
            _line(_GCS, status, request=_GCS_BEARER_MEDIA),
        )
    )
    with pytest.raises(
        TaskError,
        match=rf"must go direct to the origin, but 1 reached the proxy \(cache {status}=1\)",
    ):
        proxy.check_logs(text, ["gcs"], frozenset({"gcs"}))


def test_check_logs_still_requires_a_metadata_bypass_for_a_header_authorized_backend() -> None:
    text = _line(_GCS, "MISS", request=_GCS_METADATA)
    with pytest.raises(TaskError, match="never recorded a BYPASS for metadata"):
        proxy.check_logs(text, ["gcs"], frozenset({"gcs"}))


def test_header_authorized_backends_accepts_empty_and_rejects_non_cloud_backends() -> None:
    assert proxy.header_authorized_backends(None) == frozenset()
    assert proxy.header_authorized_backends(" gcs , gcs:rw ,") == frozenset({"gcs"})
    with pytest.raises(TaskError, match="'file' is not a live cloud backend"):
        proxy.header_authorized_backends("file")


_HF_CDN = "cas-bridge.xethub.hf.co"
_HF_METADATA = "GET /api/models/org/repo HTTP/1.1"
# The repository the read target reads and the bucket the public bucket
# target reads, with a metadata read of each. The bucket's id starts like the
# scratch id of the write targets below, which is the case the slash that
# ends an id has to keep apart.
_HF_READ_REPO = "org/repo"
_HF_READ_TREE = "GET /api/models/org/repo/tree/main HTTP/1.1"
_HF_PUBLIC_BUCKET = "org/scratch-public"
_HF_PUBLIC_BUCKET_TREE = "GET /api/buckets/org/scratch-public/tree/ HTTP/1.1"
_HF_PUBLIC_BUCKET_RESOLVE = "GET /buckets/org/scratch-public/resolve/dir/obj.bin HTTP/1.1"


def _cloud_live_run() -> str:
    """The log the cloud-live content-cache leg leaves behind.

    S3 and Azure: unpinned reads BYPASS, and a read pinned with ``if_match`` is
    a MISS and then a HIT. GCS on a keyless credential: metadata only, its
    bearer media went direct. Hugging Face: its CDN payloads carry no
    If-Match, so every one is a BYPASS, and the two read targets each leave
    metadata reads of their own fixture.
    """
    return "\n".join(
        (
            _line(_AZURE, "BYPASS"),
            _line(_AZURE, "MISS"),
            _line(_AZURE, "HIT"),
            _line(_AZURE, "BYPASS", request="HEAD /prefix/object HTTP/1.1"),
            _line(_S3, "BYPASS"),
            _line(_S3, "MISS"),
            _line(_S3, "HIT"),
            _line(_S3, "BYPASS", request="HEAD /prefix/object HTTP/1.1"),
            _line(_GCS, "BYPASS", request=_GCS_METADATA),
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF, "BYPASS", request=_HF_READ_TREE),
            _line(_HF, "BYPASS", request=_HF_PUBLIC_BUCKET_TREE),
            _line(_HF, "BYPASS", request=_HF_PUBLIC_BUCKET_RESOLVE),
            _line(_HF_CDN, "BYPASS"),
            _line(_HF_CDN, "BYPASS"),
        )
    )


def test_check_logs_accepts_the_cloud_live_run() -> None:
    assert proxy.check_logs(
        _cloud_live_run(), _ALL, frozenset({"gcs"}), frozenset({"huggingface"})
    ) == {"azure": 4, "s3": 4, "gcs": 1, "huggingface": 6}
    # The same run holds what each read target is asked for.
    read_targets = proxy.hub_targets(
        "huggingface,huggingface-public-bucket",
        {
            proxy.HUB_READ_REPO_ID_VAR: _HF_READ_REPO,
            proxy.HUB_PUBLIC_BUCKET_VAR: _HF_PUBLIC_BUCKET,
        },
    )
    assert proxy.check_logs(
        _cloud_live_run(), _ALL, frozenset({"gcs"}), frozenset({"huggingface"}), read_targets
    ) == {"azure": 4, "s3": 4, "gcs": 1, "huggingface": 6}
    # Without the two knobs the same run fails, for those two backends only.
    with pytest.raises(TaskError) as failure:
        proxy.check_logs(_cloud_live_run(), _ALL)
    message = str(failure.value)
    assert "gcs: the cache never served a HIT" in message
    assert "huggingface: the cache never served a HIT" in message
    assert "azure:" not in message and "s3:" not in message


def test_check_logs_accepts_an_uncached_payload_backend_with_no_payload_at_the_proxy() -> None:
    text = _line(_HF, "BYPASS", request=_HF_METADATA)
    assert proxy.check_logs(
        text, ["huggingface"], uncached_payloads=frozenset({"huggingface"})
    ) == {"huggingface": 1}


@pytest.mark.parametrize("status", ["HIT", "MISS", "EXPIRED", "STALE"])
def test_check_logs_rejects_an_uncached_payload_the_cache_stored_or_served(status: str) -> None:
    text = "\n".join(
        (
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF_CDN, "BYPASS"),
            _line(_HF_CDN, status),
        )
    )
    with pytest.raises(
        TaskError, match=rf"must bypass every one, but 1 did not \(cache {status}=1\)"
    ):
        proxy.check_logs(text, ["huggingface"], uncached_payloads=frozenset({"huggingface"}))


def test_check_logs_still_requires_a_metadata_bypass_for_an_uncached_payload_backend() -> None:
    text = _line(_HF_CDN, "BYPASS")
    with pytest.raises(TaskError, match="never recorded a BYPASS for metadata"):
        proxy.check_logs(text, ["huggingface"], uncached_payloads=frozenset({"huggingface"}))


def test_check_logs_refuses_a_backend_named_both_header_authorized_and_uncached() -> None:
    with pytest.raises(TaskError, match="gcs named in both"):
        proxy.check_logs(
            _cloud_live_run(), _ALL, frozenset({"gcs"}), frozenset({"gcs", "huggingface"})
        )


def test_uncached_payload_backends_accepts_empty_and_rejects_non_cloud_backends() -> None:
    assert proxy.uncached_payload_backends(None) == frozenset()
    assert proxy.uncached_payload_backends(" huggingface , gcs:ro ,") == frozenset(
        {"huggingface", "gcs"}
    )
    with pytest.raises(
        TaskError, match=f"{proxy.UNCACHED_PAYLOAD_BACKENDS_VAR}: 'file' is not a live cloud"
    ):
        proxy.uncached_payload_backends("file")


def _name_the_read_repository(monkeypatch: pytest.MonkeyPatch) -> None:
    """Name the read target's repository as a live run's environment does."""
    monkeypatch.setenv(proxy.HUB_READ_REPO_ID_VAR, _HF_READ_REPO)
    monkeypatch.delenv(proxy.HUB_READ_REPO_TYPE_VAR, raising=False)


def test_check_container_logs_applies_the_uncached_payload_backends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = "\n".join((_line(_HF, "BYPASS", request=_HF_READ_TREE), _line(_HF_CDN, "BYPASS")))

    def run(args, **_kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=text.encode("utf-8"), stderr=b"")

    monkeypatch.setattr(proxy.subprocess, "run", run)
    _name_the_read_repository(monkeypatch)
    with pytest.raises(TaskError, match="never served a HIT"):
        proxy.check_container_logs("huggingface")
    proxy.check_container_logs("huggingface", None, "huggingface")


# --- the Hub write target ---------------------------------------------------

_HF_WRITE_REPO = "org/scratch"
_HF_WRITE_PREFIXES = ("/api/datasets/org/scratch/", "/datasets/org/scratch/resolve/")
_HF_WRITE_TARGET = {proxy.HUB_WRITE_LABEL: _HF_WRITE_PREFIXES}
_HF_WRITE_TREE = "GET /api/datasets/org/scratch/tree/ovstorage-it%2F1-ci-0a1b2c3d HTTP/1.1"
_HF_WRITE_RESOLVE = (
    "GET /datasets/org/scratch/resolve/ovstorage-it%2F1-ci-0a1b2c3d/obj.bin HTTP/1.1"
)
_HF_UNCACHED = frozenset({"huggingface"})


def test_the_write_label_counts_under_the_read_label() -> None:
    assert proxy.required_backends("huggingface-write") == ["huggingface"]
    assert proxy.required_backends("azure,huggingface,huggingface-write:versioned") == [
        "azure",
        "huggingface",
    ]
    assert proxy.uncached_payload_backends("huggingface-write") == _HF_UNCACHED
    assert proxy.header_authorized_backends("gcs,huggingface-write") == frozenset(
        {"gcs", "huggingface"}
    )


def test_the_bucket_label_is_counted_under_the_hub_hosts() -> None:
    assert proxy.required_backends("huggingface-bucket") == ["huggingface"]
    assert proxy.required_backends("huggingface,huggingface-write,huggingface-bucket:default") == [
        "huggingface"
    ]
    assert proxy.uncached_payload_backends("huggingface-bucket") == _HF_UNCACHED


def test_an_unknown_label_is_named_as_written_with_the_aliases_among_the_choices() -> None:
    with pytest.raises(TaskError, match="'huggingface-buckets' is not a live cloud") as failure:
        proxy.required_backends("huggingface-buckets")
    assert "huggingface-write" in str(failure.value)
    assert "huggingface-bucket" in str(failure.value)
    assert "huggingface-public-bucket" in str(failure.value)


def test_the_public_bucket_label_is_counted_under_the_hub_hosts() -> None:
    assert proxy.required_backends("huggingface-public-bucket") == ["huggingface"]
    assert proxy.required_backends(
        "huggingface,huggingface-public-bucket:default,huggingface-bucket"
    ) == ["huggingface"]
    assert proxy.uncached_payload_backends("huggingface-public-bucket") == _HF_UNCACHED


def test_the_aliases_are_the_pairs_the_harness_declares() -> None:
    source = (
        proxy.repo_root() / "ovstorage-integration-tests" / "src" / "lib.rs"
    ).read_text(encoding="utf-8")
    declarations = re.findall(r"pub const ALIASED_KINDS: [^=]*=\s*\[(.*?)\];", source, re.DOTALL)
    assert len(declarations) == 1
    pairs = dict(re.findall(r'\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)', declarations[0]))
    assert pairs == proxy.BACKEND_ALIASES
    assert set(pairs.values()) <= set(proxy.BACKEND_HOSTS)


@pytest.mark.parametrize(
    ("repo_type", "prefixes"),
    [
        ("dataset", ("/api/datasets/org/scratch/", "/datasets/org/scratch/resolve/")),
        ("space", ("/api/spaces/org/scratch/", "/spaces/org/scratch/resolve/")),
        # A model resolves at the site root, and it is the type when none is set.
        ("model", ("/api/models/org/scratch/", "/org/scratch/resolve/")),
        (None, ("/api/models/org/scratch/", "/org/scratch/resolve/")),
        ("", ("/api/models/org/scratch/", "/org/scratch/resolve/")),
    ],
)
def test_the_write_target_prefixes_follow_the_repository_type(repo_type, prefixes) -> None:
    assert proxy.hub_write_metadata_prefixes(_HF_WRITE_REPO, repo_type) == prefixes


def test_the_write_target_is_asked_about_only_when_its_label_is_named() -> None:
    assert proxy.hub_write_target("azure,huggingface", None, None) is None
    assert proxy.hub_write_target("huggingface-write:default", _HF_WRITE_REPO, "dataset") == (
        _HF_WRITE_PREFIXES
    )


@pytest.mark.parametrize("repo_id", [None, "", "  "])
def test_a_named_write_target_needs_its_repository(repo_id) -> None:
    with pytest.raises(TaskError, match=proxy.HUB_WRITE_REPO_ID_VAR):
        proxy.hub_write_target("huggingface-write", repo_id, "dataset")


@pytest.mark.parametrize(
    ("repo_id", "repo_type", "variable"),
    [
        ("org", "dataset", proxy.HUB_WRITE_REPO_ID_VAR),
        ("org/scratch/extra", "dataset", proxy.HUB_WRITE_REPO_ID_VAR),
        ("../scratch", "dataset", proxy.HUB_WRITE_REPO_ID_VAR),
        (_HF_WRITE_REPO, "bucket", proxy.HUB_WRITE_REPO_TYPE_VAR),
    ],
)
def test_a_malformed_write_target_is_refused(repo_id, repo_type, variable) -> None:
    with pytest.raises(TaskError, match=variable):
        proxy.hub_write_metadata_prefixes(repo_id, repo_type)


@pytest.mark.parametrize("request_line", [_HF_WRITE_TREE, _HF_WRITE_RESOLVE])
def test_a_metadata_bypass_for_the_write_repository_satisfies_the_write_target(
    request_line: str,
) -> None:
    text = "\n".join(
        (_line(_HF, "BYPASS", request=_HF_METADATA), _line(_HF, "BYPASS", request=request_line))
    )
    assert proxy.check_logs(
        text, ["huggingface"], frozenset(), _HF_UNCACHED, _HF_WRITE_TARGET
    ) == {"huggingface": 2}


@pytest.mark.parametrize(
    "lines",
    [
        # The read fixture's own traffic.
        (_line(_HF, "BYPASS", request=_HF_METADATA),),
        # The same repository id under another type.
        (_line(_HF, "BYPASS", request="GET /api/models/org/scratch/tree/main HTTP/1.1"),),
        (_line(_HF, "BYPASS", request="GET /org/scratch/resolve/main/obj.bin HTTP/1.1"),),
        # A repository whose id only starts the same.
        (_line(_HF, "BYPASS", request="GET /api/datasets/org/scratch-2/tree/main HTTP/1.1"),),
        # The write repository, but stored or served by the cache.
        (
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF, "HIT", request=_HF_WRITE_TREE),
        ),
        # The write repository's path on a CDN host is a payload, not metadata.
        (
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF_CDN, "BYPASS", request=_HF_WRITE_RESOLVE),
        ),
    ],
)
def test_other_hub_traffic_does_not_satisfy_the_write_target(lines) -> None:
    with pytest.raises(TaskError, match="huggingface-write: the cache never recorded a BYPASS"):
        proxy.check_logs(
            "\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED, _HF_WRITE_TARGET
        )
    # The same log passes when the write target is not asked about.
    proxy.check_logs("\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED)


@pytest.mark.parametrize(
    ("host", "request_line"),
    [
        (_HF, "POST /api/datasets/org/scratch/commit/ovstorage-it%2F1-ci-0a1b2c3d HTTP/1.1"),
        (_HF, "POST /api/datasets/org/scratch/preupload/main HTTP/1.1"),
        (_HF, "POST /api/models/org/repo/paths-info/main HTTP/1.1"),
        (_HF, "DELETE /api/datasets/org/scratch/branch/x HTTP/1.1"),
        (_HF_CDN, "PUT /xet/upload HTTP/1.1"),
        (_HF, "BREW /coffee HTTP/1.1"),
    ],
)
def test_a_hub_request_that_is_not_a_read_fails_the_check(host: str, request_line: str) -> None:
    text = "\n".join(
        (_line(_HF, "BYPASS", request=_HF_METADATA), _line(host, "BYPASS", request=request_line))
    )
    with pytest.raises(TaskError, match="neither GET nor HEAD reached the proxy") as failure:
        proxy.check_logs(text, ["huggingface"], frozenset(), _HF_UNCACHED)
    # The method is named; the path, which could name a repository, is not.
    assert "org/" not in str(failure.value)
    assert "BREW" not in str(failure.value)


def test_a_write_on_another_backend_is_not_a_hub_failure() -> None:
    text = "\n".join((_cloud_live_run(), _line(_S3, "BYPASS", request="PUT /o HTTP/1.1")))
    proxy.check_logs(text, _ALL, frozenset({"gcs"}), _HF_UNCACHED)


def test_hub_writes_are_not_judged_when_the_hub_is_not_required() -> None:
    text = "\n".join(
        (
            _line(_S3, "HIT"),
            _line(_S3, "BYPASS", request="HEAD /o HTTP/1.1"),
            _line(_HF, "BYPASS", request="POST /api/models/org/repo/commit/main HTTP/1.1"),
        )
    )
    assert proxy.check_logs(text, ["s3"]) == {"s3": 2}


def test_check_container_logs_reads_the_write_target_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_only = "\n".join((_line(_HF, "BYPASS", request=_HF_READ_TREE), _line(_HF_CDN, "BYPASS")))
    with_write = "\n".join((read_only, _line(_HF, "BYPASS", request=_HF_WRITE_TREE)))
    logs = {"text": read_only}

    def run(args, **_kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=logs["text"].encode("utf-8"), stderr=b"")

    monkeypatch.setattr(proxy.subprocess, "run", run)
    _name_the_read_repository(monkeypatch)
    monkeypatch.setenv(proxy.HUB_WRITE_REPO_ID_VAR, _HF_WRITE_REPO)
    monkeypatch.setenv(proxy.HUB_WRITE_REPO_TYPE_VAR, "dataset")
    selectors = "huggingface,huggingface-write"
    with pytest.raises(TaskError, match="huggingface-write: the cache never recorded a BYPASS"):
        proxy.check_container_logs(selectors, None, "huggingface")
    # The read label alone asks nothing about the write repository.
    proxy.check_container_logs("huggingface", None, "huggingface")
    logs["text"] = with_write
    proxy.check_container_logs(selectors, None, "huggingface")
    # Without the repository the question cannot be asked, and no log is read.
    monkeypatch.delenv(proxy.HUB_WRITE_REPO_ID_VAR)
    with pytest.raises(TaskError, match=proxy.HUB_WRITE_REPO_ID_VAR):
        proxy.check_container_logs(selectors, None, "huggingface")


# The bucket the bucket target writes to. It shares the write repository's
# id, as the two fixtures do, and its routes still differ.
_HF_BUCKET = _HF_WRITE_REPO
_HF_BUCKET_PREFIXES = ("/api/buckets/org/scratch/", "/buckets/org/scratch/resolve/")
_HF_BUCKET_TARGET = {proxy.HUB_BUCKET_LABEL: _HF_BUCKET_PREFIXES}
_HF_BUCKET_TREE = "GET /api/buckets/org/scratch/tree/ovstorage-it%2F HTTP/1.1"
_HF_BUCKET_INFO = "GET /api/buckets/org/scratch HTTP/1.1"
_HF_BUCKET_RESOLVE = "GET /buckets/org/scratch/resolve/ovstorage-it/run/obj.bin HTTP/1.1"


def test_the_bucket_target_prefixes_are_the_bucket_routes() -> None:
    assert proxy.hub_bucket_metadata_prefixes(_HF_BUCKET) == _HF_BUCKET_PREFIXES
    # A bucket and a dataset of one id share neither prefix.
    assert not set(_HF_BUCKET_PREFIXES) & set(_HF_WRITE_PREFIXES)


def test_the_bucket_target_is_asked_about_only_when_its_label_is_named() -> None:
    assert proxy.hub_bucket_target("azure,huggingface,huggingface-write", None) is None
    assert proxy.hub_bucket_target("huggingface-bucket:default", _HF_BUCKET) == _HF_BUCKET_PREFIXES


@pytest.mark.parametrize("bucket", [None, "", "  "])
def test_a_named_bucket_target_needs_its_bucket(bucket) -> None:
    with pytest.raises(TaskError, match=proxy.HUB_BUCKET_VAR):
        proxy.hub_bucket_target("huggingface-bucket", bucket)


@pytest.mark.parametrize("bucket", ["scratch", "org/scratch/extra", "../scratch", "org/"])
def test_a_malformed_bucket_is_refused(bucket: str) -> None:
    with pytest.raises(TaskError, match=proxy.HUB_BUCKET_VAR):
        proxy.hub_bucket_metadata_prefixes(bucket)


def test_the_hub_targets_are_read_per_label() -> None:
    env = {
        proxy.HUB_WRITE_REPO_ID_VAR: _HF_WRITE_REPO,
        proxy.HUB_WRITE_REPO_TYPE_VAR: "dataset",
        proxy.HUB_BUCKET_VAR: _HF_BUCKET,
    }
    assert proxy.hub_targets("azure,s3", env) == {}
    assert proxy.hub_targets("huggingface-write", env) == _HF_WRITE_TARGET
    assert proxy.hub_targets("huggingface-bucket", env) == _HF_BUCKET_TARGET
    assert proxy.hub_targets("huggingface-bucket,huggingface-write", env) == {
        **_HF_WRITE_TARGET,
        **_HF_BUCKET_TARGET,
    }
    with pytest.raises(TaskError, match=proxy.HUB_BUCKET_VAR):
        proxy.hub_targets("huggingface-bucket", {})


@pytest.mark.parametrize("request_line", [_HF_BUCKET_TREE, _HF_BUCKET_RESOLVE])
def test_a_metadata_bypass_for_the_bucket_satisfies_the_bucket_target(request_line: str) -> None:
    text = "\n".join(
        (_line(_HF, "BYPASS", request=_HF_METADATA), _line(_HF, "BYPASS", request=request_line))
    )
    assert proxy.check_logs(
        text, ["huggingface"], frozenset(), _HF_UNCACHED, _HF_BUCKET_TARGET
    ) == {"huggingface": 2}


@pytest.mark.parametrize(
    "lines",
    [
        # The read fixture's own traffic.
        (_line(_HF, "BYPASS", request=_HF_METADATA),),
        # The dataset of the same id, which the write target reads.
        (_line(_HF, "BYPASS", request=_HF_WRITE_TREE),),
        (_line(_HF, "BYPASS", request=_HF_WRITE_RESOLVE),),
        # A bucket whose id only starts the same.
        (_line(_HF, "BYPASS", request="GET /api/buckets/org/scratch-2/tree HTTP/1.1"),),
        # The bucket, but stored or served by the cache.
        (
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF, "HIT", request=_HF_BUCKET_TREE),
        ),
        # The bucket's path on a CDN host is a payload, not metadata.
        (
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF_CDN, "BYPASS", request=_HF_BUCKET_RESOLVE),
        ),
    ],
)
def test_other_hub_traffic_does_not_satisfy_the_bucket_target(lines) -> None:
    with pytest.raises(TaskError, match="huggingface-bucket: the cache never recorded a BYPASS"):
        proxy.check_logs(
            "\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED, _HF_BUCKET_TARGET
        )
    proxy.check_logs("\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED)


def test_the_two_hub_write_targets_do_not_stand_in_for_each_other() -> None:
    both = {**_HF_WRITE_TARGET, **_HF_BUCKET_TARGET}
    read = _line(_HF, "BYPASS", request=_HF_METADATA)
    dataset = _line(_HF, "BYPASS", request=_HF_WRITE_TREE)
    bucket = _line(_HF, "BYPASS", request=_HF_BUCKET_TREE)

    def check(*lines: str) -> None:
        proxy.check_logs("\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED, both)

    with pytest.raises(TaskError) as only_dataset:
        check(read, dataset)
    assert "huggingface-bucket: the cache never recorded" in str(only_dataset.value)
    assert "huggingface-write: the cache never recorded" not in str(only_dataset.value)
    with pytest.raises(TaskError) as only_bucket:
        check(read, bucket)
    assert "huggingface-write: the cache never recorded" in str(only_bucket.value)
    assert "huggingface-bucket: the cache never recorded" not in str(only_bucket.value)
    with pytest.raises(TaskError) as neither:
        check(read)
    assert "huggingface-write:" in str(neither.value)
    assert "huggingface-bucket:" in str(neither.value)
    check(read, dataset, bucket)


@pytest.mark.parametrize(
    "request_line",
    [
        "POST /api/buckets/org/scratch/batch HTTP/1.1",
        "POST /api/buckets/org/scratch/paths-info HTTP/1.1",
    ],
)
def test_a_bucket_write_or_lookup_at_the_proxy_fails_the_check(request_line: str) -> None:
    text = "\n".join(
        (
            _line(_HF, "BYPASS", request=_HF_BUCKET_INFO),
            _line(_HF, "BYPASS", request=request_line),
        )
    )
    with pytest.raises(TaskError, match="neither GET nor HEAD reached the proxy"):
        proxy.check_logs(text, ["huggingface"], frozenset(), _HF_UNCACHED, _HF_BUCKET_TARGET)


def test_check_container_logs_reads_the_bucket_target_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_only = "\n".join((_line(_HF, "BYPASS", request=_HF_READ_TREE), _line(_HF_CDN, "BYPASS")))
    with_bucket = "\n".join((read_only, _line(_HF, "BYPASS", request=_HF_BUCKET_TREE)))
    logs = {"text": read_only}

    def run(args, **_kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=logs["text"].encode("utf-8"), stderr=b"")

    monkeypatch.setattr(proxy.subprocess, "run", run)
    _name_the_read_repository(monkeypatch)
    monkeypatch.setenv(proxy.HUB_BUCKET_VAR, _HF_BUCKET)
    monkeypatch.delenv(proxy.HUB_WRITE_REPO_ID_VAR, raising=False)
    selectors = "huggingface,huggingface-bucket"
    with pytest.raises(TaskError, match="huggingface-bucket: the cache never recorded a BYPASS"):
        proxy.check_container_logs(selectors, None, "huggingface")
    # The read label alone asks nothing about the bucket.
    proxy.check_container_logs("huggingface", None, "huggingface")
    logs["text"] = with_bucket
    proxy.check_container_logs(selectors, None, "huggingface")
    # Without the bucket the question cannot be asked, and no log is read.
    monkeypatch.delenv(proxy.HUB_BUCKET_VAR)
    with pytest.raises(TaskError, match=proxy.HUB_BUCKET_VAR):
        proxy.check_container_logs(selectors, None, "huggingface")


# --- the two Hub read targets ------------------------------------------------

_HF_READ_PREFIXES = ("/api/models/org/repo/", "/org/repo/resolve/")
_HF_READ_TARGET = {proxy.HUB_READ_LABEL: _HF_READ_PREFIXES}
_HF_READ_RESOLVE = "GET /org/repo/resolve/main/config.json HTTP/1.1"
_HF_PUBLIC_BUCKET_PREFIXES = (
    "/api/buckets/org/scratch-public/",
    "/buckets/org/scratch-public/resolve/",
)
_HF_PUBLIC_BUCKET_TARGET = {proxy.HUB_PUBLIC_BUCKET_LABEL: _HF_PUBLIC_BUCKET_PREFIXES}
_HF_READ_ENV = {
    proxy.HUB_READ_REPO_ID_VAR: _HF_READ_REPO,
    proxy.HUB_PUBLIC_BUCKET_VAR: _HF_PUBLIC_BUCKET,
}


@pytest.mark.parametrize(
    ("repo_type", "prefixes"),
    [
        (None, _HF_READ_PREFIXES),
        ("model", _HF_READ_PREFIXES),
        ("dataset", ("/api/datasets/org/repo/", "/datasets/org/repo/resolve/")),
        ("space", ("/api/spaces/org/repo/", "/spaces/org/repo/resolve/")),
    ],
)
def test_the_read_target_prefixes_follow_the_repository_type(repo_type, prefixes) -> None:
    assert proxy.hub_read_metadata_prefixes(_HF_READ_REPO, repo_type) == prefixes
    env = {proxy.HUB_READ_REPO_ID_VAR: _HF_READ_REPO}
    if repo_type is not None:
        env[proxy.HUB_READ_REPO_TYPE_VAR] = repo_type
    assert proxy.hub_targets("huggingface:default", env) == {proxy.HUB_READ_LABEL: prefixes}


def test_the_public_bucket_target_prefixes_are_the_bucket_routes() -> None:
    assert proxy.hub_public_bucket_metadata_prefixes(_HF_PUBLIC_BUCKET) == (
        _HF_PUBLIC_BUCKET_PREFIXES
    )
    # The public bucket's id starts with the scratch bucket's, and the slash
    # that ends each id keeps their prefixes apart in both directions.
    for public in _HF_PUBLIC_BUCKET_PREFIXES:
        for scratch in _HF_BUCKET_PREFIXES:
            assert not public.startswith(scratch)
            assert not scratch.startswith(public)


def test_each_read_target_is_asked_about_only_when_its_label_is_named() -> None:
    assert proxy.hub_targets("huggingface", _HF_READ_ENV) == _HF_READ_TARGET
    assert proxy.hub_targets("huggingface-public-bucket:default", _HF_READ_ENV) == (
        _HF_PUBLIC_BUCKET_TARGET
    )
    assert proxy.hub_targets("huggingface-public-bucket , huggingface", _HF_READ_ENV) == {
        **_HF_READ_TARGET,
        **_HF_PUBLIC_BUCKET_TARGET,
    }
    # A write label names neither read target, and its variables are its own.
    env = {
        **_HF_READ_ENV,
        proxy.HUB_WRITE_REPO_ID_VAR: _HF_WRITE_REPO,
        proxy.HUB_WRITE_REPO_TYPE_VAR: "dataset",
        proxy.HUB_BUCKET_VAR: _HF_BUCKET,
    }
    assert proxy.hub_targets("huggingface-write,huggingface-bucket", env) == {
        **_HF_WRITE_TARGET,
        **_HF_BUCKET_TARGET,
    }
    assert proxy.hub_targets(
        "huggingface,huggingface-public-bucket,huggingface-write,huggingface-bucket", env
    ) == {
        **_HF_READ_TARGET,
        **_HF_PUBLIC_BUCKET_TARGET,
        **_HF_WRITE_TARGET,
        **_HF_BUCKET_TARGET,
    }


@pytest.mark.parametrize(
    ("selectors", "env", "variable"),
    [
        ("huggingface", {}, proxy.HUB_READ_REPO_ID_VAR),
        ("huggingface", {proxy.HUB_READ_REPO_ID_VAR: "  "}, proxy.HUB_READ_REPO_ID_VAR),
        # A namespace alone is no repository: its prefix would also match
        # every other repository of the namespace.
        ("huggingface", {proxy.HUB_READ_REPO_ID_VAR: "org"}, proxy.HUB_READ_REPO_ID_VAR),
        ("huggingface", {proxy.HUB_READ_REPO_ID_VAR: "../repo"}, proxy.HUB_READ_REPO_ID_VAR),
        ("huggingface", {proxy.HUB_READ_REPO_ID_VAR: "a/b/c"}, proxy.HUB_READ_REPO_ID_VAR),
        (
            "huggingface",
            {proxy.HUB_READ_REPO_ID_VAR: _HF_READ_REPO, proxy.HUB_READ_REPO_TYPE_VAR: "bucket"},
            proxy.HUB_READ_REPO_TYPE_VAR,
        ),
        # The read target does not take the write target's repository.
        (
            "huggingface",
            {proxy.HUB_WRITE_REPO_ID_VAR: _HF_WRITE_REPO},
            proxy.HUB_READ_REPO_ID_VAR,
        ),
        ("huggingface-public-bucket", {}, proxy.HUB_PUBLIC_BUCKET_VAR),
        (
            "huggingface-public-bucket",
            {proxy.HUB_PUBLIC_BUCKET_VAR: ""},
            proxy.HUB_PUBLIC_BUCKET_VAR,
        ),
        (
            "huggingface-public-bucket",
            {proxy.HUB_PUBLIC_BUCKET_VAR: "scratch-public"},
            proxy.HUB_PUBLIC_BUCKET_VAR,
        ),
        (
            "huggingface-public-bucket",
            {proxy.HUB_PUBLIC_BUCKET_VAR: "org/scratch-public/extra"},
            proxy.HUB_PUBLIC_BUCKET_VAR,
        ),
        # The public bucket target does not take the scratch bucket's name.
        (
            "huggingface-public-bucket",
            {proxy.HUB_BUCKET_VAR: _HF_BUCKET},
            proxy.HUB_PUBLIC_BUCKET_VAR,
        ),
    ],
)
def test_a_named_read_target_needs_a_well_formed_fixture(selectors, env, variable) -> None:
    with pytest.raises(TaskError, match=rf"{variable}\b") as failure:
        proxy.hub_targets(selectors, env)
    # The message names the variable of the target in hand and no other's.
    others = {
        proxy.HUB_READ_REPO_ID_VAR,
        proxy.HUB_WRITE_REPO_ID_VAR,
        proxy.HUB_BUCKET_VAR,
        proxy.HUB_PUBLIC_BUCKET_VAR,
    } - {variable}
    for other in others:
        assert re.search(rf"\b{other}\b", str(failure.value)) is None, other


@pytest.mark.parametrize("request_line", [_HF_READ_TREE, _HF_READ_RESOLVE])
def test_a_metadata_bypass_for_the_read_repository_satisfies_the_read_target(
    request_line: str,
) -> None:
    text = _line(_HF, "BYPASS", request=request_line)
    assert proxy.check_logs(
        text, ["huggingface"], frozenset(), _HF_UNCACHED, _HF_READ_TARGET
    ) == {"huggingface": 1}


@pytest.mark.parametrize("request_line", [_HF_PUBLIC_BUCKET_TREE, _HF_PUBLIC_BUCKET_RESOLVE])
def test_a_metadata_bypass_for_the_public_bucket_satisfies_its_target(request_line: str) -> None:
    text = _line(_HF, "BYPASS", request=request_line)
    assert proxy.check_logs(
        text, ["huggingface"], frozenset(), _HF_UNCACHED, _HF_PUBLIC_BUCKET_TARGET
    ) == {"huggingface": 1}


#: A dataset of the same name as the public bucket, as the project fixtures are.
_HF_PUBLIC_DATASET_TARGET = {
    proxy.HUB_READ_LABEL: proxy.hub_read_metadata_prefixes(_HF_PUBLIC_BUCKET, "dataset")
}
_HF_REVISION = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize(
    ("request_line", "target", "other"),
    [
        # Names with non-ASCII characters, as the plugin sends them: each
        # byte of one percent-encoded, an apostrophe as `%27` and a `?` of the
        # name as `%3F`. A one-level tree of a dataset carries no query; one
        # of a bucket keeps the slashes between directories, is anchored with
        # `%2F` and carries `recursive=false&sort=path`.
        (
            f"GET /datasets/org/scratch-public/resolve/{_HF_REVISION}/"
            "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l%27%C3%A9cole/c%C5%93ur.txt HTTP/1.1",
            _HF_PUBLIC_DATASET_TARGET,
            _HF_PUBLIC_BUCKET_TARGET,
        ),
        (
            f"GET /api/datasets/org/scratch-public/tree/{_HF_REVISION}/"
            "nfd/cafe%CC%81 HTTP/1.1",
            _HF_PUBLIC_DATASET_TARGET,
            _HF_PUBLIC_BUCKET_TARGET,
        ),
        (
            "GET /api/buckets/org/scratch-public/tree/espa%C3%B1ol/a%C3%B1o%20nuevo%2F"
            "?recursive=false&sort=path HTTP/1.1",
            _HF_PUBLIC_BUCKET_TARGET,
            _HF_PUBLIC_DATASET_TARGET,
        ),
        (
            "GET /buckets/org/scratch-public/resolve/"
            "espa%C3%B1ol/a%C3%B1o%20nuevo/%C2%BFqu%C3%A9%20tal%3F.txt HTTP/1.1",
            _HF_PUBLIC_BUCKET_TARGET,
            _HF_PUBLIC_DATASET_TARGET,
        ),
        (
            "GET /buckets/org/scratch-public/resolve/"
            "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%B4%D0%B0%D0%BD%D0%BD%D1%8B%D0%B5/"
            "%D0%B1%D0%BE%D0%BB%D1%8C%D1%88%D0%BE%D0%B9%20%D1%84%D0%B0%D0%B9%D0%BB.bin HTTP/1.1",
            _HF_PUBLIC_BUCKET_TARGET,
            _HF_PUBLIC_DATASET_TARGET,
        ),
    ],
)
def test_a_percent_encoded_utf8_path_is_a_metadata_read_of_its_own_target(
    request_line: str, target, other
) -> None:
    text = _line(_HF, "BYPASS", request=request_line)
    (entry,) = proxy.parse_access_log(text)
    # The logged path is the request target's, escape for escape: the check
    # classifies on it by prefix and decodes nothing.
    assert proxy._request_path(entry) == request_line.split(" ")[1].partition("?")[0]
    assert proxy._request_kind(entry) == "metadata"
    assert proxy.check_logs(text, ["huggingface"], frozenset(), _HF_UNCACHED, target) == {
        "huggingface": 1
    }
    with pytest.raises(TaskError, match="never recorded a BYPASS for a metadata read"):
        proxy.check_logs(text, ["huggingface"], frozenset(), _HF_UNCACHED, other)


@pytest.mark.parametrize(
    "lines",
    [
        # The scratch bucket of the bucket target, whose id starts the same.
        (_line(_HF, "BYPASS", request=_HF_BUCKET_TREE),),
        (_line(_HF, "BYPASS", request=_HF_BUCKET_RESOLVE),),
        (_line(_HF, "BYPASS", request=_HF_BUCKET_INFO),),
        # A dataset of the public bucket's id.
        (_line(_HF, "BYPASS", request="GET /api/datasets/org/scratch-public/tree/main HTTP/1.1"),),
        (
            _line(
                _HF, "BYPASS", request="GET /datasets/org/scratch-public/resolve/main/o HTTP/1.1"
            ),
        ),
        # A bucket whose id only starts like the public bucket's.
        (_line(_HF, "BYPASS", request="GET /api/buckets/org/scratch-public-2/tree/ HTTP/1.1"),),
        # The read target's repository.
        (_line(_HF, "BYPASS", request=_HF_READ_TREE),),
        # The public bucket, but stored or served by the cache.
        (
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF, "HIT", request=_HF_PUBLIC_BUCKET_TREE),
        ),
        # The public bucket's path on a CDN host is a payload, not metadata.
        (
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF_CDN, "BYPASS", request=_HF_PUBLIC_BUCKET_RESOLVE),
        ),
    ],
)
def test_other_hub_traffic_does_not_satisfy_the_public_bucket_target(lines) -> None:
    with pytest.raises(
        TaskError, match="huggingface-public-bucket: the cache never recorded a BYPASS"
    ) as failure:
        proxy.check_logs(
            "\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED, _HF_PUBLIC_BUCKET_TARGET
        )
    assert "the bucket that target reads" in str(failure.value)
    proxy.check_logs("\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED)


@pytest.mark.parametrize(
    "lines",
    [
        # The repository's info route, which the slash after the id leaves out.
        (_line(_HF, "BYPASS", request=_HF_METADATA),),
        # The same id under another type, and an id that only starts the same.
        (_line(_HF, "BYPASS", request="GET /api/datasets/org/repo/tree/main HTTP/1.1"),),
        (_line(_HF, "BYPASS", request="GET /api/models/org/repo-2/tree/main HTTP/1.1"),),
        # The write targets' and the public bucket's own traffic.
        (_line(_HF, "BYPASS", request=_HF_WRITE_TREE),),
        (_line(_HF, "BYPASS", request=_HF_BUCKET_TREE),),
        (_line(_HF, "BYPASS", request=_HF_PUBLIC_BUCKET_TREE),),
        # The repository, but stored or served by the cache.
        (
            _line(_HF, "BYPASS", request=_HF_METADATA),
            _line(_HF, "MISS", request=_HF_READ_TREE),
        ),
    ],
)
def test_other_hub_traffic_does_not_satisfy_the_read_target(lines) -> None:
    with pytest.raises(
        TaskError, match="huggingface: the cache never recorded a BYPASS for a metadata read"
    ) as failure:
        proxy.check_logs(
            "\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED, _HF_READ_TARGET
        )
    assert "the repository that target reads" in str(failure.value)
    proxy.check_logs("\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED)


def test_the_two_buckets_do_not_stand_in_for_each_other() -> None:
    both = {**_HF_BUCKET_TARGET, **_HF_PUBLIC_BUCKET_TARGET}
    scratch = _line(_HF, "BYPASS", request=_HF_BUCKET_TREE)
    public = _line(_HF, "BYPASS", request=_HF_PUBLIC_BUCKET_TREE)

    def check(*lines: str) -> None:
        proxy.check_logs("\n".join(lines), ["huggingface"], frozenset(), _HF_UNCACHED, both)

    with pytest.raises(TaskError) as only_scratch:
        check(scratch)
    assert "huggingface-public-bucket: the cache never recorded" in str(only_scratch.value)
    assert "huggingface-bucket: the cache never recorded" not in str(only_scratch.value)
    with pytest.raises(TaskError) as only_public:
        check(public)
    assert "huggingface-bucket: the cache never recorded" in str(only_public.value)
    assert "huggingface-public-bucket: the cache never recorded" not in str(only_public.value)
    check(scratch, public)


def test_check_container_logs_reads_the_read_targets_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dataset_only = "\n".join(
        (_line(_HF, "BYPASS", request=_HF_READ_TREE), _line(_HF_CDN, "BYPASS"))
    )
    with_bucket = "\n".join((dataset_only, _line(_HF, "BYPASS", request=_HF_PUBLIC_BUCKET_TREE)))
    logs = {"text": dataset_only}

    def run(args, **_kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=logs["text"].encode("utf-8"), stderr=b"")

    monkeypatch.setattr(proxy.subprocess, "run", run)
    _name_the_read_repository(monkeypatch)
    monkeypatch.setenv(proxy.HUB_PUBLIC_BUCKET_VAR, _HF_PUBLIC_BUCKET)
    selectors = "huggingface,huggingface-public-bucket"
    with pytest.raises(
        TaskError, match="huggingface-public-bucket: the cache never recorded a BYPASS"
    ):
        proxy.check_container_logs(selectors, None, "huggingface")
    # The repository label alone asks nothing about the bucket.
    proxy.check_container_logs("huggingface", None, "huggingface")
    logs["text"] = with_bucket
    proxy.check_container_logs(selectors, None, "huggingface")
    # The bucket label alone asks nothing about the repository.
    monkeypatch.delenv(proxy.HUB_READ_REPO_ID_VAR)
    proxy.check_container_logs("huggingface-public-bucket", None, "huggingface")
    # Without a fixture the question cannot be asked, and no log is read.
    with pytest.raises(TaskError, match=proxy.HUB_READ_REPO_ID_VAR):
        proxy.check_container_logs(selectors, None, "huggingface")
    _name_the_read_repository(monkeypatch)
    monkeypatch.delenv(proxy.HUB_PUBLIC_BUCKET_VAR)
    with pytest.raises(TaskError, match=proxy.HUB_PUBLIC_BUCKET_VAR):
        proxy.check_container_logs(selectors, None, "huggingface")


def test_check_container_logs_prints_the_log_before_asserting(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    text = "\n".join((*_NOISE, _line(_AZURE, "MISS"))) + "\n"

    def run(args, **_kwargs):
        assert args[:2] == ["docker", "logs"]
        return subprocess.CompletedProcess(args, 0, stdout=text.encode("utf-8"), stderr=b"")

    monkeypatch.setattr(proxy.subprocess, "run", run)
    with pytest.raises(TaskError, match="never served a HIT"):
        proxy.check_container_logs("azure")
    captured = capsys.readouterr()
    assert _AZURE in captured.out
    assert _NOISE[0] not in captured.out
    assert "omitted 3 non-access log line(s)" in captured.out


def test_each_backend_must_have_its_own_payload_hit_and_metadata_bypass() -> None:
    text = "\n".join((_line(_AZURE, "HIT"), _line(_S3, "BYPASS", request="HEAD /o HTTP/1.1")))
    with pytest.raises(TaskError) as failure:
        proxy.check_logs(text, ["azure", "s3"])
    assert "azure: the cache never recorded a BYPASS" in str(failure.value)
    assert "s3: the cache never served a HIT" in str(failure.value)


@pytest.mark.parametrize("status", [302, 403, 404])
def test_cached_redirects_or_errors_do_not_prove_payload_reuse(status: int) -> None:
    text = "\n".join((
        _line(_AZURE, "HIT", status=status),
        _line(_AZURE, "BYPASS", request="HEAD /o HTTP/1.1"),
    ))
    with pytest.raises(TaskError, match="never served a HIT"):
        proxy.check_logs(text, ["azure"])


def test_a_write_bypass_does_not_prove_metadata_bypass() -> None:
    text = "\n".join((_line(_S3, "HIT"), _line(_S3, "BYPASS", request="PUT /o HTTP/1.1")))
    with pytest.raises(TaskError, match="BYPASS for metadata"):
        proxy.check_logs(text, ["s3"])


def test_diagnostics_and_failure_messages_exclude_raw_credentials(monkeypatch, capsys) -> None:
    text = "\n".join((
        _line(
            _AZURE, "HIT", request="GET /o?sig=synthetic-sas HTTP/1.1",
            user_agent="synthetic-agent-secret",
        ),
        _line(_AZURE, "BYPASS", request="HEAD /o?token=synthetic-token HTTP/1.1"),
        _line("-", "-", request="CONNECT host:443?secret=synthetic-connect HTTP/1.1", status=400),
        'nginx error: upstream="https://host/o?X-Amz-Signature=synthetic-error"',
    ))
    def run(args, **_kwargs):
        return subprocess.CompletedProcess(args, 0, stdout=text.encode(), stderr=b"")

    monkeypatch.setattr(proxy.subprocess, "run", run)
    with pytest.raises(TaskError) as failure:
        proxy.check_container_logs("azure")
    output = capsys.readouterr().out + str(failure.value)
    assert "synthetic-" not in output
    assert "method=GET status=200 cache=HIT kind=payload" in output
    assert "method=HEAD status=200 cache=BYPASS kind=metadata" in output
    assert "CONNECT request(s)" in output


def test_access_log_lines_carry_no_query_only_its_non_secret_fields() -> None:
    line = _line(
        _S3, "BYPASS", request="GET /?list-type=2&X-Amz-Signature=synthetic-signature HTTP/1.1"
    )
    assert "synthetic-" not in line
    (entry,) = proxy.parse_access_log(line)
    assert proxy._metadata_request(entry, "s3")


@pytest.mark.parametrize(
    "request_line",
    [
        "GET /api/buckets/org/name/tree?recursive=false HTTP/1.1",
        "GET /buckets/org/name/resolve/data/part.bin HTTP/1.1",
    ],
)
def test_bucket_tree_and_resolve_requests_are_hub_metadata(request_line: str) -> None:
    (entry,) = proxy.parse_access_log(_line(_HF, "BYPASS", request=request_line))
    assert proxy._metadata_request(entry, "huggingface")


# --- verify ------------------------------------------------------------------

#: Every file `verify` reads, so a test can copy the fixture and break one.
_VERIFIED_FILES = (
    proxy.CONTEXT / "compose.yaml",
    proxy.CONTEXT / proxy.CONTAINERFILE,
    proxy.CONTEXT / "nginx.conf",
    proxy.CONTEXT / "README.md",
    "Makefile",
    "ovstorage-integration-tests/src/lib.rs",
    "ovstorage-integration-tests/tests/python/conftest.py",
    "ovstorage-integration-tests/README.md",
)


def _copy_verified_files(destination) -> None:
    root = proxy.repo_root()
    for path in _VERIFIED_FILES:
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text((root / path).read_text(encoding="utf-8"), encoding="utf-8")


def test_repository_wires_the_content_cache_proxy_consistently() -> None:
    assert proxy.verify_repository() == len(_VERIFIED_FILES)


def test_verify_requires_the_makefile_to_export_the_port_override(tmp_path) -> None:
    _copy_verified_files(tmp_path)
    makefile = tmp_path / "Makefile"
    text = makefile.read_text(encoding="utf-8")
    assert proxy.MAKE_PORT_EXPORT in text
    makefile.write_text(text.replace(proxy.MAKE_PORT_EXPORT, "# export dropped"), encoding="utf-8")
    with pytest.raises(TaskError, match="Makefile must contain"):
        proxy.verify_repository(tmp_path)


def test_verify_requires_the_containerfile_health_check_to_name_both_listeners(tmp_path) -> None:
    _copy_verified_files(tmp_path)
    containerfile = tmp_path / proxy.CONTEXT / proxy.CONTAINERFILE
    text = containerfile.read_text(encoding="utf-8")
    assert proxy.CONTAINER_HEALTHCHECK in text
    # An HTTP check is forwarded to an origin, and `localhost` resolves to ::1
    # inside the image, where nothing listens: it marks a working proxy unhealthy.
    containerfile.write_text(
        text.replace(
            proxy.CONTAINER_HEALTHCHECK, "CMD wget -q -O /dev/null http://localhost:8080/"
        ),
        encoding="utf-8",
    )
    with pytest.raises(TaskError, match="Containerfile must contain"):
        proxy.verify_repository(tmp_path)


@pytest.mark.parametrize(
    ("anchor", "leak"),
    [
        # The query in any spelling, the Referer, a credential header, and
        # any query argument but `alt` and `comp`.
        ("'rt=$request_time '", "'req=\"$request\" rt=$request_time '"),
        ("'rt=$request_time '", "'uri=$request_uri rt=$request_time '"),
        ("'rt=$request_time '", "'args=$args rt=$request_time '"),
        ("'rt=$request_time '", "'q=$query_string rt=$request_time '"),
        ("'\"$http_user_agent\" '", "'\"$http_referer\" \"$http_user_agent\" '"),
        ("'rt=$request_time '", "'auth=$http_authorization rt=$request_time '"),
        ("arg_comp=$arg_comp ", "arg_comp=$arg_comp sig=$arg_sig "),
    ],
)
def test_verify_refuses_an_access_log_that_records_a_credential(tmp_path, anchor, leak) -> None:
    _copy_verified_files(tmp_path)
    conf = tmp_path / proxy.CONTEXT / "nginx.conf"
    text = conf.read_text(encoding="utf-8")
    assert text.count(anchor) == 1
    conf.write_text(text.replace(anchor, leak), encoding="utf-8")
    with pytest.raises(TaskError, match="nginx.conf must not log"):
        proxy.verify_repository(tmp_path)


@pytest.mark.parametrize("directive", proxy.ORIGIN_TLS_VERIFY_DIRECTIVES)
def test_verify_requires_nginx_to_verify_the_origin_certificate(tmp_path, directive) -> None:
    _copy_verified_files(tmp_path)
    conf = tmp_path / proxy.CONTEXT / "nginx.conf"
    text = conf.read_text(encoding="utf-8")
    assert directive in text
    # Each one is part of what production usd-content-cache does; a stand-in
    # without it forwards signed URLs to an origin it has not authenticated.
    conf.write_text(text.replace(directive, "# dropped"), encoding="utf-8")
    with pytest.raises(TaskError, match="nginx.conf must contain"):
        proxy.verify_repository(tmp_path)


def test_verify_requires_the_makefile_url_to_derive_from_the_tls_port(tmp_path) -> None:
    _copy_verified_files(tmp_path)
    makefile = tmp_path / "Makefile"
    text = makefile.read_text(encoding="utf-8")
    assert proxy.MAKE_URL_DEFAULT in text
    # The pre-override spelling, a port restated as a literal, is exactly the
    # drift the check exists to refuse.
    makefile.write_text(
        text.replace(proxy.MAKE_URL_DEFAULT, "CONTENT_CACHE_PROXY_URL ?= https://127.0.0.1:8443"),
        encoding="utf-8",
    )
    with pytest.raises(TaskError, match="Makefile must contain"):
        proxy.verify_repository(tmp_path)
