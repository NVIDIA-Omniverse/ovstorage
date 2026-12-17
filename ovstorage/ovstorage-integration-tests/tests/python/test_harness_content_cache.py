# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Hermetic self-test of the harness's content-cache wiring.

No network and no Stack build: this pins the env -> config mapping on its own,
because a slip in it would not fail a run -- it would silently turn a
content-cache run into a direct one and report a verdict about a route it never
took. The Rust harness pins the same mapping in ``src/lib.rs``'s unit tests;
the two must keep agreeing on what the variables mean.
"""

from __future__ import annotations

import pytest

import conftest as harness


def test_content_cache_env_is_inert_without_a_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(harness.CONTENT_CACHE_URL, raising=False)
    monkeypatch.setenv(harness.CONTENT_CACHE_TLS_VERIFY, "false")
    assert harness.content_cache_config() == {}


def test_content_cache_env_configures_the_host_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(harness.CONTENT_CACHE_URL, "https://cache.example:8443")
    monkeypatch.delenv(harness.CONTENT_CACHE_TLS_VERIFY, raising=False)
    config = harness.content_cache_config()
    assert config == {
        harness.CONTENT_CACHE_URL_KEY: "https://cache.example:8443",
        harness.CONTENT_CACHE_TLS_VERIFY_KEY: True,
    }
    text = harness._stack_config_toml("s3", "fixture", {"bucket": "test"}, {}, config)
    assert "[ovstorage.content_cache]" in text
    assert 'url = "https://cache.example:8443"' in text
    assert "tls_verify = true" in text
    assert "content_cache_url" not in text
    assert "content_cache_tls_verify" not in text
    harness.ovstorage.Stack.from_config(toml=text)


def test_content_cache_env_accepts_disabled_proxy_tls_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(harness.CONTENT_CACHE_URL, "http://cache.example:8080")
    monkeypatch.setenv(harness.CONTENT_CACHE_TLS_VERIFY, "false")
    assert harness.content_cache_config()[harness.CONTENT_CACHE_TLS_VERIFY_KEY] is False


@pytest.mark.parametrize("raw", ["yes", "0", "TRUE", "False"])
def test_content_cache_env_rejects_a_non_boolean_toggle(
    monkeypatch: pytest.MonkeyPatch, raw: str
) -> None:
    # The same spelling rule as Rust's `str::parse::<bool>`: exactly `true` or
    # `false`. Accepting more here would let the two legs disagree about a run.
    monkeypatch.setenv(harness.CONTENT_CACHE_URL, "http://cache.example:8080")
    monkeypatch.setenv(harness.CONTENT_CACHE_TLS_VERIFY, raw)
    with pytest.raises(pytest.fail.Exception, match=harness.CONTENT_CACHE_TLS_VERIFY):
        harness.content_cache_config()


@pytest.mark.parametrize("raw", ["cache.example:8443", "ftp://cache.example", "https://"])
def test_content_cache_env_rejects_a_url_that_names_no_http_host(
    monkeypatch: pytest.MonkeyPatch, raw: str
) -> None:
    monkeypatch.setenv(harness.CONTENT_CACHE_URL, raw)
    monkeypatch.delenv(harness.CONTENT_CACHE_TLS_VERIFY, raising=False)
    with pytest.raises(pytest.fail.Exception, match=harness.CONTENT_CACHE_URL):
        harness.content_cache_config()


def test_stack_config_preserves_connection_values_and_escapes_secrets() -> None:
    text = harness._stack_config_toml(
        "gcs", "gcs:live", {"bucket": "fixture", "anonymous": False},
        {"service_account_json": '{"private_key":"line1\\nline2"}'}, {},
    )
    assert "[ovstorage.content_cache]" not in text
    assert '"anonymous" = false' in text
    harness.ovstorage.Stack.from_config(toml=text)
