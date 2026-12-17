# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Python binding runner for the shared scenario contract.

One test per scenario, parametrized over every backend — the same
`(backend, scenario)` matrix `tests/live.rs` expands from `app_suite!`, with the
same names, so the two legs' coverage lines up row for row. Everything runs on
every invocation: the credential-free ``file`` backend is the hermetic gate, and
a cloud backend whose env is unset skips visibly (see `conftest.skip`).

## Where the Python leg is narrower than the Rust leg, and why

- **One streamed read.** `test_read_stream_and_materialize` covers the
  materialize half plus a buffered `max_bytes` read, so the chunked read of
  an object the suite wrote is Rust-only coverage. `LayerBase.read_stream`
  is driven by `test_read_only_range_read`, which compares a streamed read
  of the largest discovered object with its buffered read, as the Rust and
  C++ legs do.
- **Coarser capability gating.** The scenarios here gate on twelve of the
  flags Python's `Capabilities` publishes, not on `supports_delete`,
  `supports_write_stream`, `supports_create_directory` or
  `supports_native_metadata_patch`. Scenarios that the Rust leg gates with
  `require_cap!` on those instead catch `UnsupportedError` here and turn it
  into the same visible skip.
- **No attributing host.** The binding composes no attribution layer over the
  routed Stack, so `test_attribution_round_trip` pins the backend half of that
  scenario — the reserved key stored and read back under its exact spelling —
  and the host's stamp/harvest/hide behaviour is Rust-only coverage.

None of these narrowings retires a scenario: all twenty-five execute — the write
family, the three `read_only_*` scenarios that run only where a target
lists but cannot write, and the commit-message scenario that runs only on a
Hugging Face repository — so all twenty-five are under
`conftest.COVERAGE_BASELINE`, which
fails a REQUIRED backend that skipped one. That guard matters more here than on
the Rust leg, because the coarser gating means several scenarios take the
backend's own `UnsupportedError` as their gate — without a baseline, a backend
that answered `Unsupported` to everything would skip its way to a clean report.
"""

from __future__ import annotations

import math
import os
import pathlib
import re
import unicodedata
import urllib.parse
from collections.abc import AsyncIterator
from typing import NoReturn

import pytest

import ovstorage
from conftest import (
    AZURITE_ACCOUNT_KEY,
    BACKEND_KINDS,
    BACKENDS,
    COMMIT_HISTORY_SCENARIOS,
    COMMIT_HISTORY_UNREADABLE,
    CORE_OBJECT_SCENARIOS,
    COVERAGE_BASELINE,
    FILE_KIND,
    HUGGINGFACE_BUCKET,
    HUGGINGFACE_BUCKET_RUN_NAME_MAX,
    HUGGINGFACE_BUCKET_RUN_NAMESPACE,
    HUGGINGFACE_BUCKET_RUN_PREFIX,
    HUGGINGFACE_BUCKET_TOKEN_VARS,
    HUGGINGFACE_PUBLIC_BUCKET,
    HUGGINGFACE_PUBLIC_BUCKET_FIXTURE,
    HUGGINGFACE_WRITE,
    HUGGINGFACE_WRITE_BRANCH_PREFIX,
    HUGGINGFACE_WRITE_COMMIT_HISTORY,
    SCENARIO_CONTRACT,
    UNIQUE_PAYLOAD_SUFFIX_LEN,
    App,
    Target,
    ResolvedRequest,
    _INTEGRATION_ROOT,
    _commit_history_exclusion_from,
    _forbid_resolved,
    _huggingface_bucket_request_from,
    _huggingface_public_bucket_request,
    _huggingface_write_request_from,
    _is_huggingface_bucket_run_prefix,
    _key_prefix_for,
    _preferred_origin_from,
    _resolve_requests,
    _root_for,
    _rust_str_pairs,
    _stack_config_toml,
    kind_of,
    note,
    require_cap,
    seeded_bytes,
    skip,
    target_or_skip,
    unique_payload,
    unique_prefix,
    unique_token,
)

#: `ObjectKind::as_str` renders snake_case; these are the directory shapes.
DIRECTORY_KINDS = ("directory", "directory_marker", "directory_inferred")

#: Upper bound on the versions one reclaim will collect.
#:
#: The stream normally ends when the backend's own continuation is exhausted;
#: this only bites if a backend keeps yielding, and an unbounded collection in
#: a teardown would hang the session rather than fail a test. Far above
#: anything this suite can mint — the busiest scenario writes a handful of
#: versions to one key — so reaching it means the streaming contract is
#: broken, and it says so instead of exiting quietly.
MAX_VERSION_ENTRIES = 100_000


# === reclaim (the Python mirror of `reclaim*` in src/lib.rs) ===
#
# Cleanup here is not hygiene, it is the difference between a bounded fixture
# and an unbounded one. On a version-enabled Azure container an unpinned delete
# removes the CURRENT blob and RETAINS every version of it, while each write,
# server-side copy and metadata patch mints another — and the live workflow
# points the default Azure target at the same version-enabled container as the
# versioned one. A leg that only deletes the current blob therefore leaves
# permanent residue on every run, and this leg now runs live on every push to
# main.
#
# It stays best-effort: it never raises, because a cleanup that can fail a run
# converts fixture flakiness into red builds. But a silent net that stopped
# working is exactly how a fixture starts growing without bound, so anything it
# could not reclaim goes to the session ledger `note` prints unconditionally.


#: Delete the address; correct on a root that keeps no history.
RECLAIM_CURRENT = "current"
#: Delete every version the root lists for the address, then the address.
RECLAIM_ALL_VERSIONS = "all_versions"
#: Delete nothing: the branch the target writes to is deleted after the run.
RECLAIM_WITH_BRANCH = "with_branch"
#: Delete nothing: the root has no directory object. Only a directory mode.
RECLAIM_NO_MARKER = "no_marker"


def _reclaim_mode(target: Target) -> str:
    """How an object on ``target`` is reclaimed. The Python mirror of
    ``Reclaim::for_backend`` in ``src/lib.rs``.

    A root that can enumerate versions is purged by version whether or not the
    scenario was about versioning: the retention is a property of the
    container, not of the test.

    The Hugging Face write target is the exception, and it is named by backend
    because no capability says it. Its versions are the commits of the whole
    run branch, so a purge by version would walk the branch history for every
    key and be refused a pinned delete per commit, and an unpinned delete is
    itself a commit. The branch is created for the run and deleted after it,
    which reclaims everything at once.
    """
    if target.backend == HUGGINGFACE_WRITE:
        return RECLAIM_WITH_BRANCH
    if target.caps.supports_version_listing:
        return RECLAIM_ALL_VERSIONS
    return RECLAIM_CURRENT


def _marker_reclaim_mode(target: Target) -> str:
    """How a directory on ``target`` is reclaimed. The Python mirror of
    ``marker_reclaim_for`` in ``src/lib.rs``.

    A real-directory root is reclaimed by ``delete_directory`` alone. A flat
    root that does not advertise ``supports_delete_directory`` has no
    directory object, so a prefix there is gone when its objects are: a
    Storage Bucket is such a root, behind either bucket target. Any other
    flat root has a marker object, reclaimed in the object mode of
    :func:`_reclaim_mode`.
    """
    mode = _reclaim_mode(target)
    if mode == RECLAIM_WITH_BRANCH:
        return RECLAIM_WITH_BRANCH
    if target.caps.has_real_directories:
        return RECLAIM_CURRENT
    if not target.caps.supports_delete_directory:
        return RECLAIM_NO_MARKER
    return mode


def _report_cleanup_failure(verb: str, address: str, message: str) -> None:
    note(f"⚠ CLEANUP-FAILED {verb} {address}: {message}")


async def best_effort_delete(target: Target, address: str) -> None:
    """One unpinned delete. Correct on a root that keeps no history."""
    try:
        await target.layer.delete(address)
    except ovstorage.NotFoundError:
        pass  # Already gone is the goal state, not a failure.
    except ovstorage.UnsupportedError as exc:
        # On a read-only target nothing was created (the write gates run before
        # anything is written), so there is nothing to reclaim. On a
        # write-capable target an Unsupported delete is a regression that
        # strands objects, and belongs in the ledger.
        if target.caps.supports_write:
            _report_cleanup_failure("delete", address, str(exc))
    except ovstorage.Error as exc:
        _report_cleanup_failure("delete", address, str(exc))


async def _delete_pinned(target: Target, address: str) -> str | None:
    """Delete one version-pinned address; return the failure message, if any.

    Returned rather than reported, because the caller knows which failures are
    expected — see :func:`_sweep_versions`.
    """
    try:
        await target.layer.delete(address)
    except ovstorage.NotFoundError:
        return None
    except ovstorage.UnsupportedError as exc:
        # See best_effort_delete: only a read-only target has nothing to reclaim.
        return str(exc) if target.caps.supports_write else None
    except ovstorage.Error as exc:
        return str(exc)
    return None


async def _sweep_versions(target: Target, address: str) -> tuple[int, list[tuple[str, str]]]:
    """Delete every version-pinned address the root lists for ``address``.

    Returns ``(listed, failures)``. Failures are returned rather than reported:
    the first pass is EXPECTED to fail on Azure's current version, and reporting
    that would train readers to ignore the line that matters.

    Drains the WHOLE stream. The backend follows its own continuation inside
    ``list_versions``, so stopping early silently leaves the tail of a
    long-lived key's versions in the fixture, which is the same unbounded
    growth this whole section exists to prevent, just further out.
    """
    listed = 0
    failures: list[tuple[str, str]] = []
    try:
        listing = await target.layer.list_versions(
            address, max_results=MAX_VERSION_ENTRIES
        )
    except ovstorage.NotFoundError:
        return listed, failures
    except ovstorage.Error as exc:
        _report_cleanup_failure("list_versions", address, str(exc))
        return listed, failures
    for item in listing.items:
        if not item.version:
            continue
        listed += 1
        message = await _delete_pinned(target, item.address)
        if message is not None:
            failures.append((item.address, message))
    if listing.truncated:
        _report_cleanup_failure(
            "list_versions",
            address,
            f"stopped after {MAX_VERSION_ENTRIES} versions with the stream still "
            "open; retained versions were left behind",
        )
    return listed, failures


async def _reclaim(target: Target, address: str, all_versions: bool) -> None:
    if not all_versions:
        await best_effort_delete(target, address)
        return

    # Pass 1: delete every version the service will name. On S3 and GCS this is
    # the whole job — any version, including the live one, can be deleted by id,
    # and going through the unpinned address instead would only add a delete
    # marker (S3) to the history we are trying to remove.
    listed, failures = await _sweep_versions(target, address)
    if listed > 0 and not failures:
        return

    # Two ways to arrive here, both needing the unpinned delete:
    #
    # - Nothing was listed: the root advertises version listing but this fixture
    #   does not retain versions (all three cloud plugins advertise the flag
    #   unconditionally, so an unversioned S3 bucket lands here), or the object
    #   never existed. A plain delete is the right and only reclaim.
    # - A pinned delete was refused: Azure answers 403
    #   `OperationNotAllowedOnRootBlob` for the CURRENT version, which cannot be
    #   deleted by id at all. Removing the root blob demotes it to an ordinary
    #   version, which pass 2 then deletes. Verified against the live fixture.
    await best_effort_delete(target, address)
    if listed > 0:
        _, failures = await _sweep_versions(target, address)
        for pinned_address, message in failures:
            _report_cleanup_failure("delete", pinned_address, message)


async def reclaim_object(target: Target, address: str) -> None:
    """Best-effort reclaim of one address, including versions a version-enabled
    root retained.

    The mode is the target's, see :func:`_reclaim_mode`.
    """
    mode = _reclaim_mode(target)
    if mode == RECLAIM_WITH_BRANCH:
        return
    await _reclaim(target, address, mode == RECLAIM_ALL_VERSIONS)


async def reclaim_directory(target: Target, directory: str) -> None:
    """The directory counterpart: ``delete_directory``, plus the marker object's
    version history where the root keeps one.

    A real-directory root (file, ADLS Gen2 HNS) backs a directory with an inode:
    ``delete_directory`` is the whole reclaim and there is no version history. A
    flat store backs it with an empty marker BLOB that versions like any other
    object, so on a version-enabled container ``delete_directory`` alone leaves
    one retained version behind per run.

    A target whose reclaim is left to its branch is not asked at all: a Hugging
    Face repository has real directories and no directory verbs, so the call
    would only report a failure for something the branch deletion reclaims.
    A root with no directory object is not asked either: see
    :func:`_marker_reclaim_mode`.
    """
    if _marker_reclaim_mode(target) in (RECLAIM_WITH_BRANCH, RECLAIM_NO_MARKER):
        return
    try:
        await target.layer.delete_directory(directory)
    except ovstorage.NotFoundError:
        pass
    except ovstorage.UnsupportedError as exc:
        # See best_effort_delete: only a read-only target has nothing to reclaim.
        if target.caps.supports_write:
            _report_cleanup_failure("delete_directory", directory, str(exc))
    except ovstorage.Error as exc:
        _report_cleanup_failure("delete_directory", directory, str(exc))
    if target.caps.has_real_directories or not target.caps.supports_version_listing:
        return
    # `delete_directory` removed the marker object itself; this reclaims the
    # versions it left. The trailing `/` is load-bearing: version listing is
    # per-object and matches the key exactly, so asking for versions of
    # `…/adir` finds nothing — the marker is named `…/adir/`.
    marker = directory if directory.endswith("/") else directory + "/"
    await _reclaim(target, marker, True)


async def reclaim_versions(
    target: Target,
    base_address: str,
    pinned_addresses: list[str] | None = None,
) -> None:
    """Reclaim for the version scenarios: the pins they read, then every version
    behind the base key.

    Pins first, because a pinned address may belong to a base this call never
    sees; :func:`_reclaim` then finishes the base, which on Azure is the only
    way to remove the current version at all. Their failures are discarded
    rather than reported: a pin naming Azure's current version cannot be deleted
    by id, and the reclaim below is what removes it.

    Nothing is deleted on a target whose reclaim is left to its branch.
    """
    if _reclaim_mode(target) == RECLAIM_WITH_BRANCH:
        return
    for address in pinned_addresses or []:
        await _delete_pinned(target, address)
    await _reclaim(target, base_address, True)


# === Hugging Face repository facts shared by the scenarios ===

#: A file the repository's `.gitattributes` tracks: the etag is the sha256 of
#: the content, 64 hex characters.
HUB_STORAGE_LFS = "lfs"
#: A file committed inline: the etag is its git blob id, 40 hex characters.
HUB_STORAGE_INLINE = "inline"


def hub_storage_class(etag: str | None) -> str | None:
    """The storage class an etag of a Hub repository file names, or ``None``
    for a value that is neither shape."""
    if not etag or any(ch not in "0123456789abcdefABCDEF" for ch in etag):
        return None
    return {64: HUB_STORAGE_LFS, 40: HUB_STORAGE_INLINE}.get(len(etag))


def is_xet_hash(etag: str | None) -> bool:
    """Whether ``etag`` is a Xet content hash as the Hugging Face plugin
    reports one: 64 lowercase hexadecimal characters."""
    return bool(etag) and re.fullmatch(r"[0-9a-f]{64}", etag) is not None


def assert_bucket_etag_is_a_xet_hash(info: ovstorage.Info, context: str) -> None:
    """Assert that a Storage Bucket object's etag is its Xet content hash. The
    Python mirror of ``assert_bucket_etag_is_a_xet_hash`` in
    ``src/scenarios.rs``.

    A bucket stores every object through Xet, so any other shape means the
    identity came from somewhere else.
    """
    assert is_xet_hash(info.etag), (
        f"{context}: a Storage Bucket object's etag is its Xet hash, 64 lowercase hex "
        f"characters, not {info.etag!r} ({info.address})"
    )


def assert_hub_storage_class(info: ovstorage.Info, expected: str, context: str) -> None:
    """Assert that the Hub stored the file behind ``info`` the way the suite
    counts on. The Python mirror of ``assert_hub_storage_class`` in
    ``src/scenarios.rs``.

    Which class a path gets is decided by the ``.gitattributes`` on the branch,
    not by the suite: a tracked path is an LFS file at any size, an untracked
    small one is committed inline. The scenarios rely on that split. ``copy``
    only works natively on an LFS source, and the inline commit path is reached
    only through the untracked keys. A branch that does not carry the fixture's
    ``.gitattributes`` would flip both without any other scenario noticing, so
    the class is asserted where it is cheap to read.
    """
    found = hub_storage_class(info.etag)
    assert found == expected, (
        f"{context}: the Hub stored {info.address} as {found!r}, not {expected!r} "
        f"(etag {info.etag!r}). The run branch does not carry the fixture's "
        "`.gitattributes`: it must be cut from `main`, where `*.bin` is tracked and "
        "`*.txt` is not."
    )


def streamed_chunk_count(backend: str, fast: bool) -> int:
    """How many 1 MiB chunks the streaming-write scenario uploads to ``backend``.

    Eight crosses every object store's multipart or block threshold. A Hugging
    Face repository reads ahead ten mebibytes of a streamed body and writes a
    stream that ends inside that window as plain bytes; only a longer one takes
    the streamed upload path, so that target gets twelve.
    ``OVSTORAGE_LIVE_FAST`` shrinks every target to one.
    """
    if fast:
        return 1
    return 12 if backend == HUGGINGFACE_WRITE else 8


# === universal core ===


@pytest.mark.parametrize("backend", BACKENDS)
async def test_write_stat_read(app: App, backend: str) -> None:
    """Write -> stat (size) -> read (byte-for-byte).

    The load-bearing cloud-read validator: the redirect-followed read path runs
    here on every backend.
    """
    target = target_or_skip(app, backend, "default", "write_stat_read")
    require_cap(target, "supports_write", "write_stat_read")
    key = unique_prefix("write_stat_read") + "obj.bin"
    payload = unique_payload(b"hello-live-world")

    try:
        await target.put(key, payload)
        info = await target.stat(key)
        assert info.size == len(payload), "stat reports size"
        if target.backend == HUGGINGFACE_WRITE:
            # Almost every key of the suite ends in `.bin`, so this one pin
            # says how the run branch stores them all.
            assert_hub_storage_class(info, HUB_STORAGE_LFS, "stat after write")
        if target.backend == HUGGINGFACE_BUCKET:
            assert_bucket_etag_is_a_xet_hash(info, "stat after write")
        assert await target.get(key) == payload, "round-trip bytes match"
        assert await target.get(key) == payload, "repeat read bytes match"
        # A read pinned to the stat's etag, twice. S3 and Azure send the pin as
        # `If-Match`, the one payload read a usd-content-cache stores by default,
        # so through a cache the repeat is served from it: the content-cache
        # leg's log check requires that HIT of those two backends. The Rust leg
        # does the same.
        if info.etag:
            for read in ("pinned read", "repeat pinned read"):
                assert (
                    await target.get_pinned(key, info.etag) == payload
                ), f"{read} bytes match"
    finally:
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_write_creates_missing_ancestors(app: App, backend: str) -> None:
    """Writes create missing ancestors and reuse them for a sibling object."""
    target = target_or_skip(app, backend, "default", "write_creates_missing_ancestors")
    require_cap(target, "supports_write", "write_creates_missing_ancestors")
    prefix = unique_prefix("write_creates_missing_ancestors")
    leaf = prefix + "fresh/nested/leaf.bin"
    sibling = prefix + "fresh/nested/sibling.bin"
    payload = unique_payload(b"fresh nested leaf")
    sibling_payload = unique_payload(b"sibling in the same folder")

    try:
        with pytest.raises(ovstorage.NotFoundError):
            await target.stat(leaf)
        await target.put(leaf, payload)
        assert (await target.stat(leaf)).size == len(payload), "stat reports leaf size"
        assert await target.get(leaf) == payload, "leaf round-trip"
        await target.put(sibling, sibling_payload)
        assert await target.get(sibling) == sibling_payload, "sibling round-trip"

        if target.caps.supports_list:
            entries = (await target.layer.list(target.addr(prefix))).items
            assert any(
                e.kind != FILE_KIND for e in entries
            ), f"list folds fresh/ into a directory entry; got {entries}"
            assert not any(
                e.kind == FILE_KIND for e in entries
            ), f"non-recursive list must not return nested files; got {entries}"
            recursive = (
                await target.layer.list(target.addr(prefix + "fresh/"), recursive=True)
            ).items
            assert any(
                e.address.endswith("fresh/nested/leaf.bin") for e in recursive
            ), f"recursive list returns the nested leaf; got {recursive}"
    finally:
        await reclaim_object(target, target.addr(leaf))
        await reclaim_object(target, target.addr(sibling))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_delete(app: App, backend: str) -> None:
    """Delete removes the object; a follow-up stat is NotFound."""
    target = target_or_skip(app, backend, "default", "delete")
    require_cap(target, "supports_write", "delete")
    key = unique_prefix("delete") + "gone.bin"

    try:
        await target.put(key, unique_payload(b"x"))
        await target.rm(key)
        with pytest.raises(ovstorage.NotFoundError):
            await target.stat(key)
    finally:
        # The scenario's own delete is unpinned, which on a version-enabled
        # container removes the current blob and RETAINS the version behind it.
        # Reclaiming after a successful delete is not belt-and-braces; it is the
        # only thing that removes what the delete kept.
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_list_prefix_delimiter(app: App, backend: str) -> None:
    """Non-recursive list folds a child prefix into a directory entry."""
    target = target_or_skip(app, backend, "default", "list_prefix_delimiter")
    require_cap(target, "supports_write", "list_prefix_delimiter")
    require_cap(target, "supports_list", "list_prefix_delimiter")
    prefix = unique_prefix("list_prefix_delimiter")
    keys = [prefix + name for name in ("a.txt", "b.txt", "sub/c.txt")]

    try:
        for key in keys:
            await target.put(key, unique_payload(b"data"))
        entries = (await target.layer.list(target.addr(prefix))).items
        files = [e.address for e in entries if e.kind == FILE_KIND]
        assert any(a.endswith("a.txt") for a in files) and any(
            a.endswith("b.txt") for a in files
        ), f"list returns the direct file children a.txt + b.txt; got {entries}"
        assert not any(
            a.endswith("sub/c.txt") for a in files
        ), f"non-recursive list must not return nested files; got {entries}"
        assert any(
            e.kind != FILE_KIND for e in entries
        ), f"list folds sub/ into a directory entry; got {entries}"
    finally:
        for key in keys:
            await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_list_recursive_and_streaming(app: App, backend: str) -> None:
    """Recursive listing returns nested files, and the streamed listing is
    complete: a bounded collection reports that it stopped early instead of
    presenting its prefix as the whole directory, and the unbounded collection
    carries every child exactly once.

    The backend follows its own continuation inside ``list_stream``, so on a
    paginating cloud target this exercises REAL backend pagination without any
    caller-visible token.
    """
    target = target_or_skip(app, backend, "default", "list_recursive_and_streaming")
    require_cap(target, "supports_write", "list_recursive_and_streaming")
    require_cap(target, "supports_list", "list_recursive_and_streaming")
    prefix = unique_prefix("list_recursive_and_streaming")
    keys = [prefix + name for name in ("a.txt", "b.txt", "sub/c.txt")]

    try:
        for key in keys:
            await target.put(key, unique_payload(b"data"))
        bounded = await target.layer.list(
            target.addr(prefix), fields=ovstorage.INFO_FIELD_SIZE, max_results=1
        )
        assert len(bounded.items) == 1, "bounded collection size"
        assert bounded.truncated, (
            "a bound below the child count must be reported as truncated"
        )
        assert (
            bounded.items[0].size is not None or bounded.items[0].kind != FILE_KIND
        ), f"listing requesting size returns file sizes; got {bounded.items}"

        complete = await target.layer.list(target.addr(prefix))
        assert not complete.truncated, "an unbounded collection drains the stream"
        # Three children under a unique prefix (two files and one folded
        # directory): the stream carries each exactly once. A backend whose
        # internal continuation restarted the listing would repeat entries.
        addresses = [item.address for item in complete.items]
        assert len(set(addresses)) == len(addresses), (
            f"the streamed listing must not repeat entries; got {addresses}"
        )
        assert len(addresses) == 3, (
            f"the streamed listing carries a.txt, b.txt and sub/; got {addresses}"
        )
        assert bounded.items[0].address in addresses, (
            "the bounded prefix is a prefix of the complete listing"
        )

        streamed = [
            item.address
            async for item in await target.layer.list_stream(target.addr(prefix))
        ]
        assert sorted(streamed) == sorted(addresses), (
            f"list_stream delivers the same entries; got {streamed}"
        )

        recursive = await target.layer.list(target.addr(prefix), recursive=True)
        assert any(
            item.address.endswith("sub/c.txt") for item in recursive.items
        ), f"recursive list includes nested file; got {recursive.items}"
    finally:
        for key in keys:
            await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_copy(app: App, backend: str) -> None:
    """Copy duplicates the object (server-side when supported, else buffered)."""
    target = target_or_skip(app, backend, "default", "copy")
    require_cap(target, "supports_write", "copy")
    prefix = unique_prefix("copy")
    source, destination = prefix + "src.bin", prefix + "dst.bin"
    payload = unique_payload(b"copy-me")

    try:
        await target.put(source, payload)
        await target.layer.copy(target.addr(source), target.addr(destination))
        assert await target.get(destination) == payload, "copy preserved bytes"
        # Re-read the source. Asserting only on the destination cannot tell a
        # copy from a rename: a server-side copy that consumed, truncated or
        # rewrote the source would satisfy the assertion above unchanged.
        assert await target.get(source) == payload, "copy left the source intact"
    finally:
        await reclaim_object(target, target.addr(source))
        await reclaim_object(target, target.addr(destination))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_rename(app: App, backend: str) -> None:
    """Rename moves the object (server-side or copy+delete fallback)."""
    target = target_or_skip(app, backend, "default", "rename")
    require_cap(target, "supports_write", "rename")
    prefix = unique_prefix("rename")
    source, destination = prefix + "from.bin", prefix + "to.bin"
    payload = unique_payload(b"move-me")

    try:
        await target.put(source, payload)
        await target.layer.rename(target.addr(source), target.addr(destination))
        assert await target.get(destination) == payload, "rename preserved bytes"
        with pytest.raises(ovstorage.NotFoundError):
            await target.stat(source)
    finally:
        await reclaim_object(target, target.addr(source))
        await reclaim_object(target, target.addr(destination))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_update_metadata(app: App, backend: str) -> None:
    """Set a user-metadata key (a C# identifier, for Azure portability) and read
    it back, then remove one and confirm it is gone."""
    target = target_or_skip(app, backend, "default", "update_metadata")
    require_cap(target, "supports_write", "update_metadata")
    key = unique_prefix("update_metadata") + "meta.bin"
    payload = unique_payload(b"with-metadata")

    try:
        await target.put(key, payload)
        await target.layer.update_metadata(
            target.addr(key),
            allow_rewrite_emulation=True,
            user_metadata_set={"ov_test_key": "ov_test_value", "ov_remove_key": "remove_me"},
        )
        await target.layer.update_metadata(
            target.addr(key),
            allow_rewrite_emulation=True,
            user_metadata_remove=["ov_remove_key"],
        )
        info = await target.layer.stat(
            target.addr(key), fields=ovstorage.INFO_FIELD_USER_METADATA
        )
        assert (
            info.user_metadata.get("ov_test_key") == "ov_test_value"
        ), "metadata key echoed back"
        assert (
            "ov_remove_key" not in info.user_metadata
        ), f"metadata removal should drop ov_remove_key; got {info.user_metadata}"
        assert info.size == len(payload), f"metadata update preserved size; got {info.size}"
        # `allow_rewrite_emulation=True` lets a backend with no native metadata
        # patch re-upload the object to carry the new headers. That path can
        # silently lose or truncate the body, and every assertion above would
        # still pass, so the payload itself is checked.
        assert await target.get(key) == payload, "metadata update preserved the payload"
    except ovstorage.UnsupportedError:
        # This leg does not read supports_native_metadata_patch /
        # supports_metadata_rewrite_emulation, so the backend's own answer
        # is the gate.
        skip(backend, target.access, "update_metadata", "no metadata-patch capability")
    finally:
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_attribution_round_trip(app: App, backend: str) -> None:
    """The reserved attribution key round-trips under its exact spelling.

    The Rust leg drives this scenario through an attributing host. The binding
    composes no attribution layer, so this leg pins the backend half: a write
    carrying ``ovstorage_modified_by`` beside caller metadata reads back with
    both keys spelled exactly as written, and the hyphenated spelling is
    ordinary metadata that round-trips untouched. Azure is not asked to store
    the hyphenated key: its own metadata-name rule refuses a hyphen, which is
    the backend's rule, not the host's.
    """
    target = target_or_skip(app, backend, "default", "attribution_round_trip")
    require_cap(target, "supports_write", "attribution_round_trip")
    prefix = unique_prefix("attribution_round_trip")
    attributed = prefix + "attributed.bin"
    planted = prefix + "planted.bin"

    try:
        await target.layer.write(
            target.addr(attributed),
            unique_payload(b"attributed"),
            user_metadata={"ovstorage_modified_by": "alice@example.com", "author": "caller"},
        )
        info = await target.layer.stat(
            target.addr(attributed), fields=ovstorage.INFO_FIELD_USER_METADATA
        )
        assert (
            info.user_metadata.get("ovstorage_modified_by") == "alice@example.com"
        ), f"the reserved key is stored under its exact spelling; got {info.user_metadata}"
        assert (
            info.user_metadata.get("author") == "caller"
        ), f"caller metadata is stored beside the reserved key; got {info.user_metadata}"

        if backend != "azure":
            await target.layer.write(
                target.addr(planted),
                unique_payload(b"planted"),
                user_metadata={"ovstorage-modified-by": "planted"},
            )
            info = await target.layer.stat(
                target.addr(planted), fields=ovstorage.INFO_FIELD_USER_METADATA
            )
            assert (
                info.user_metadata.get("ovstorage-modified-by") == "planted"
            ), f"the hyphenated key is ordinary metadata; got {info.user_metadata}"
    except ovstorage.UnsupportedError:
        # Python's Capabilities publishes no user-metadata flag, so a backend
        # that keeps no user metadata answers the write itself.
        skip(backend, target.access, "attribution_round_trip", "backend keeps no user metadata")
    finally:
        await reclaim_object(target, target.addr(attributed))
        await reclaim_object(target, target.addr(planted))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_message_annotation(app: App, backend: str) -> None:
    """A caller ``message`` lands in user metadata under the literal key
    ``x_ov_message``, beside the caller's own keys, on a write, on a copy, and
    on a patch.

    The key is spelled inside the portable subset because every backend that
    stashes the annotation has to be able to store it, and Azure refuses a
    metadata name that is not a C# identifier. It is spelled outside the
    reserved ``ovstorage_`` namespace so an attributing host neither strips nor
    hides it. The literal is the wire-spelling pin. Every backend that stores
    user metadata records the annotation on a write and on a patch, and keeps
    the source's own keys on a copy that carries a message; the file backend
    stores none, and its baseline row excludes the scenario.
    """
    target = target_or_skip(app, backend, "default", "message_annotation")
    require_cap(target, "supports_write", "message_annotation")
    prefix = unique_prefix("message_annotation")
    key = prefix + "annotated.bin"
    copied = prefix + "copied.bin"

    try:
        await target.layer.write(
            target.addr(key),
            unique_payload(b"annotated"),
            user_metadata={"author": "caller"},
            message="suite annotation",
        )
        info = await target.layer.stat(
            target.addr(key), fields=ovstorage.INFO_FIELD_USER_METADATA
        )
        assert info.user_metadata.get("x_ov_message") == "suite annotation", (
            "a write carrying a message stores it under the literal portable key; "
            f"got {info.user_metadata}"
        )
        assert (
            info.user_metadata.get("author") == "caller"
        ), f"caller metadata is stored beside the annotation; got {info.user_metadata}"

        # A copy carrying a message keeps the source's own keys on every
        # backend; whether it also records the annotation is per backend (GCS
        # does, S3 and Azure copy the source's metadata verbatim, annotation
        # included).
        await target.layer.copy(target.addr(key), target.addr(copied), message="copy note")
        source_info = await target.layer.stat(target.addr(key), fields=ovstorage.INFO_FIELDS_ALL)
        info = await target.layer.stat(target.addr(copied), fields=ovstorage.INFO_FIELDS_ALL)
        assert (
            info.user_metadata.get("author") == "caller"
        ), f"a copy carrying a message keeps the source's own keys; got {info.user_metadata}"
        # The annotation must not cost the copy its system metadata: a backend
        # that reports the source's content type reports the same one on the
        # annotated copy.
        source_type = source_info.system_metadata.get("content-type")
        if source_type is not None:
            assert info.system_metadata.get("content-type") == source_type, (
                "an annotated copy keeps the source's content type; "
                f"source {source_info.system_metadata}, copy {info.system_metadata}"
            )
        expected_annotation = "copy note" if backend == "gcs" else "suite annotation"
        assert info.user_metadata.get("x_ov_message") == expected_annotation, (
            f"the copy carries the annotation its backend records; got {info.user_metadata}"
        )

        try:
            await target.layer.update_metadata(
                target.addr(key),
                allow_rewrite_emulation=True,
                message="patched annotation",
            )
        except ovstorage.UnsupportedError:
            # This leg does not read supports_native_metadata_patch /
            # supports_metadata_rewrite_emulation, so the backend's own
            # answer gates the patch half; the write half above is already
            # pinned.
            skip(backend, target.access, "message_annotation", "no metadata-patch capability")
        info = await target.layer.stat(
            target.addr(key), fields=ovstorage.INFO_FIELD_USER_METADATA
        )
        assert info.user_metadata.get("x_ov_message") == "patched annotation", (
            "a patch carrying a message stores the annotation under the literal portable "
            f"key; got {info.user_metadata}"
        )
        assert (
            info.user_metadata.get("author") == "caller"
        ), f"caller metadata survives an annotated patch; got {info.user_metadata}"
    finally:
        await reclaim_object(target, target.addr(copied))
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_check_access(app: App, backend: str) -> None:
    """``check_access`` on a configured target's own root must ALLOW read.

    The verdict is asserted, not merely well-formedness: every credential this
    suite configures is one the fixture grants read on, so a deny here is a real
    regression (a broken principal, a mis-scoped SAS) rather than a legitimate
    policy answer.
    """
    target = target_or_skip(app, backend, "default", "check_access")
    require_cap(target, "supports_access_check", "check_access")

    decision = await target.layer.check_access(target.root, read=True)
    assert (
        decision.allowed and not decision.denied_read
    ), f"configured default target should allow read access, got {decision.reason}"


@pytest.mark.parametrize("backend", BACKENDS)
async def test_error_path_not_found(app: App, backend: str) -> None:
    """stat/read of a missing key both surface NotFound."""
    target = target_or_skip(app, backend, "default", "error_path_not_found")
    key = unique_prefix("error_path_not_found") + "missing.bin"

    with pytest.raises(ovstorage.NotFoundError):
        await target.stat(key)
    with pytest.raises(ovstorage.NotFoundError):
        await target.get(key)


# === extended coverage ===


@pytest.mark.parametrize("backend", BACKENDS)
async def test_range_read(app: App, backend: str) -> None:
    """Byte-range read returns exactly the requested sub-range."""
    target = target_or_skip(app, backend, "default", "range_read")
    require_cap(target, "supports_write", "range_read")
    key = unique_prefix("range_read") + "ranged.bin"
    payload = unique_payload(bytes(range(32)))

    try:
        await target.put(key, payload)
        data, _info = await target.layer.read(
            target.addr(key), range_start=4, range_end_inclusive=11
        )
        assert data == payload[4:12], "range slice matches"
    except ovstorage.UnsupportedError:
        skip(backend, target.access, "range_read", "backend does not support range reads")
    finally:
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_read_stream_and_materialize(app: App, backend: str) -> None:
    """Buffered read and materialization return the same bytes.

    On cloud targets ``materialize`` is served by the redirect follower's
    staged-temp-file fallback, with no byte cache composed. The Rust leg also
    drives a chunked ``read_stream`` here; this leg reads buffered under
    ``max_bytes``, and streams in `test_read_only_range_read`.
    """
    target = target_or_skip(app, backend, "default", "read_stream_and_materialize")
    require_cap(target, "supports_write", "read_stream_and_materialize")
    key = unique_prefix("read_stream_and_materialize") + "stream-read.bin"
    payload = seeded_bytes(4096)

    try:
        await target.put(key, payload)
        buffered, info = await target.layer.read_bytes(
            target.addr(key), max_bytes=len(payload)
        )
        assert info.size == len(payload), "read info size"
        assert buffered == payload, "buffered bytes match"

        delegate = await target.layer.materialize(target.addr(key))
        try:
            assert (
                pathlib.Path(delegate.path).read_bytes() == payload
            ), "materialized bytes match"
        finally:
            delegate.close()
    finally:
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_key_encoding(app: App, backend: str) -> None:
    """Address composition preserves keys containing URL-reserved characters."""
    target = target_or_skip(app, backend, "default", "key_encoding")
    require_cap(target, "supports_write", "key_encoding")
    key = unique_prefix("key_encoding") + "dir/a b%literal?query#fragment.txt"
    payload = unique_payload(b"reserved-address-chars")

    try:
        await target.put(key, payload)
        assert await target.get(key) == payload, "encoded key round-trips"
    finally:
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_conditional_write(app: App, backend: str) -> None:
    """Conditional writes: create-only (no-overwrite) and etag compare-and-set."""
    target = target_or_skip(app, backend, "default", "conditional_write")
    require_cap(target, "supports_write", "conditional_write")
    if not (target.caps.supports_no_overwrite_write or target.caps.supports_if_match_write):
        skip(backend, target.access, "conditional_write", "no conditional-write capability")
    key = unique_prefix("conditional_write") + "cas.bin"
    original = unique_payload(b"v1")

    try:
        await target.put(key, original)
        if target.caps.supports_no_overwrite_write:
            # Create-only on an existing key: the file backend returns
            # AlreadyExists, while the cloud backends implement no-overwrite as
            # If-None-Match:* and surface the 412 as PreconditionFailed.
            with pytest.raises(
                (ovstorage.AlreadyExistsError, ovstorage.PreconditionFailedError)
            ):
                await target.layer.write(
                    target.addr(key), unique_payload(b"v2"), if_dest_exists="fail"
                )
            # The error code is only half the contract. A backend that writes
            # the object and THEN reports the precondition failure raises the
            # same error while having destroyed the caller's data, so the
            # surviving bytes are asserted too.
            assert (
                await target.get(key) == original
            ), "a rejected create-only write must leave the original bytes"

        if target.caps.supports_if_match_write:
            etag = (await target.stat(key)).etag
            if not etag:
                skip(backend, target.access, "conditional_write", "backend exposes no etag")
            # Matching etag -> success. The new content is a *different size* so
            # the etag definitively advances on every backend — including the
            # file backend, whose etag is `size:N,mtime:T` and could otherwise
            # collide for two same-size writes in the same mtime tick.
            rewritten = unique_payload(b"v3-rewritten-content")
            written = await target.layer.write(
                target.addr(key),
                rewritten,
                if_dest_exists="match_etag",
                if_dest_etag=etag,
            )
            # Read-your-writes goes through the validator the write handed back
            # (a fresh stat when the backend reports none), so the assertion is
            # that the accepted write stored the new bytes under that validator,
            # not merely that some read returned them; the Rust leg does the same.
            new_etag = written.etag or (await target.stat(key)).etag
            assert new_etag and new_etag != etag, "the accepted write advanced the etag"
            assert (
                await target.get_pinned(key, new_etag) == rewritten
            ), "a matching-etag write must actually replace the body"
            # A stale caller etag rejects the read before returning bytes with
            # PreconditionFailed on every backend.
            with pytest.raises(ovstorage.PreconditionFailedError):
                await target.get_pinned(key, etag)
            # The matching write advanced the etag, so the *prior* etag is now
            # stale and must be rejected. Reusing a real prior etag (rather than
            # a synthetic string) keeps the value a valid shape for every
            # backend: GCS maps match_etag to a numeric `ifGenerationMatch` and
            # 400s a non-numeric value before it can evaluate the precondition.
            #
            # A stale caller etag precondition rejects the write with
            # PreconditionFailed on every backend.
            with pytest.raises(ovstorage.PreconditionFailedError):
                await target.layer.write(
                    target.addr(key),
                    unique_payload(b"v4"),
                    if_dest_exists="match_etag",
                    if_dest_etag=etag,
                )
            # Same reasoning as the create-only branch: the compare-and-set is
            # only honored if the losing write left no trace.
            assert (
                await target.get_pinned(key, new_etag) == rewritten
            ), "a rejected stale-etag write must leave the winning bytes"
    finally:
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_write_stream(app: App, backend: str) -> None:
    """Streaming upload that crosses the multipart/block threshold, with a
    byte-integrity read-back. Size is shrinkable via ``OVSTORAGE_LIVE_FAST``.

    ``write_stream`` with ``size_hint=None`` routes through the block-staging /
    multipart streaming path rather than a single presigned PUT. A presigned PUT
    cannot accept a streamed body — the follower would send
    ``Transfer-Encoding: chunked``, which Azure (400 UnsupportedHeader) and S3
    (501) reject.
    """
    target = target_or_skip(app, backend, "default", "write_stream")
    # `supports_write` is the visible half of the Rust leg's
    # `supports_write_stream` gate; the flag itself is not read here, so
    # the backend's own UnsupportedError below remains the second half.
    require_cap(target, "supports_write", "write_stream")
    key = unique_prefix("write_stream") + "stream.bin"

    chunk_size = 1 << 20  # 1 MiB
    chunk_count = streamed_chunk_count(
        target.backend, bool(os.environ.get("OVSTORAGE_LIVE_FAST"))
    )
    total = chunk_size * chunk_count
    # The whole stream is seeded for this call, so as a whole it is one no
    # other writer stores.
    payload = seeded_bytes(total)

    async def chunks() -> AsyncIterator[bytes]:
        for index in range(chunk_count):
            yield payload[index * chunk_size : (index + 1) * chunk_size]

    try:
        await target.layer.write_stream(target.addr(key), chunks(), size_hint=None)
        got = await target.get(key)
        assert len(got) == total, "streamed object size"
        assert got == payload, "streamed object byte-integrity"
    except ovstorage.UnsupportedError:
        # This leg does not read supports_write_stream, so the backend's own
        # answer is the gate.
        skip(backend, target.access, "write_stream", "missing capability supports_write_stream")
    finally:
        await reclaim_object(target, target.addr(key))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_directory_ops(app: App, backend: str) -> None:
    """Directory create -> stat-classify -> delete, on a backend with real
    directories (file = native, Azure = ADLS Gen2 HNS)."""
    # `supports_write` stands in for the create/delete-directory flags,
    # which this leg does not read, mirroring the Rust selector's demands — a
    # read-only backend with real directories must not be selected.
    target = app.target_where(
        backend, lambda caps: caps.has_real_directories and caps.supports_write
    )
    if target is None:
        skip(backend, "default", "directory_ops", "no real-directory target")
    directory = unique_prefix("directory_ops") + "adir"

    try:
        try:
            await target.layer.create_directory(target.addr(directory))
        except ovstorage.UnsupportedError:
            skip(
                backend,
                target.access,
                "directory_ops",
                "missing capability supports_create_directory",
            )
        info = await target.layer.stat(target.addr(directory + "/"))
        assert (
            info.kind in DIRECTORY_KINDS
        ), f"directory must classify as a directory kind, got {info.kind!r}"
        await target.layer.delete_directory(target.addr(directory))
    finally:
        await reclaim_directory(target, target.addr(directory))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_directory_marker_ops(app: App, backend: str) -> None:
    """Flat object stores expose directory creation through marker objects rather
    than real directory inodes. Exercise that advertised surface separately from
    HNS/file real-directory semantics."""
    target = target_or_skip(app, backend, "default", "directory_marker_ops")
    if target.caps.has_real_directories:
        skip(backend, "default", "directory_marker_ops", "no flat directory-marker target")
    # As in `test_directory_ops`, `supports_write` stands in for the
    # create/delete-directory flags, which this leg does not read: a read-only
    # flat target is sent neither verb, nor the reclaim that follows them.
    require_cap(target, "supports_write", "directory_marker_ops")
    directory = unique_prefix("directory_marker_ops") + "marker"

    try:
        try:
            await target.layer.create_directory(target.addr(directory))
        except ovstorage.UnsupportedError:
            skip(
                backend,
                target.access,
                "directory_marker_ops",
                "missing capability supports_create_directory",
            )
        info = await target.layer.stat(target.addr(directory + "/"))
        assert (
            info.kind in DIRECTORY_KINDS
        ), f"flat directory create should classify as directory-like, got {info.kind!r}"
        await target.layer.delete_directory(target.addr(directory))
    finally:
        await reclaim_directory(target, target.addr(directory))


# === versioning ===


@pytest.mark.parametrize("backend", BACKENDS)
async def test_list_versions(app: App, backend: str) -> None:
    """Two writes to a versioning-enabled target expose >=2 distinct versions."""
    target = target_or_skip(app, backend, "versioned", "list_versions")
    require_cap(target, "supports_version_listing", "list_versions")
    key = unique_prefix("list_versions") + "versioned.bin"
    pinned: list[str] = []
    v1, v2 = unique_payload(b"v1"), unique_payload(b"v2")

    try:
        await target.put(key, v1)
        await target.put(key, v2)
        versions = (await target.layer.list_versions(target.addr(key))).items
        distinct = {item.version for item in versions if item.version}
        assert (
            len(distinct) >= 2
        ), f"a versioned target must retain >=2 distinct versions, got {distinct}"
        bodies = set()
        history = [item for item in versions if item.version]
        pinned.extend(item.address for item in history)
        if target.backend == HUGGINGFACE_WRITE:
            # The listing is the history of the run branch, newest commit
            # first, so it also names commits older than this file, and a pin
            # older than the file answers NotFoundError. This leg runs one
            # test at a time, so the two newest entries are exactly the two
            # writes: every pin down to the one that reads `v1` must be
            # readable, and the entry after it predates the file.
            older = None
            for index, item in enumerate(history):
                data, _info = await target.layer.read_bytes(item.address)
                bodies.add(data)
                if data == v1:
                    older = history[index + 1] if index + 1 < len(history) else None
                    break
            assert older is not None, (
                "the history of a run branch cut from `main` holds a commit older than "
                f"the first write; got {[item.address for item in history]}"
            )
            with pytest.raises(ovstorage.NotFoundError):
                await target.layer.read_bytes(older.address)
        else:
            for item in history:
                data, _info = await target.layer.read_bytes(item.address)
                bodies.add(data)
        assert {v1, v2}.issubset(
            bodies
        ), f"version list should expose readable v1 and v2 pins; got {bodies}"
    finally:
        await reclaim_versions(target, target.addr(key), pinned)


@pytest.mark.parametrize("backend", BACKENDS)
async def test_get_latest_version(app: App, backend: str) -> None:
    """get_latest_version returns a concrete version id on a versioned target."""
    target = target_or_skip(app, backend, "versioned", "get_latest_version")
    require_cap(target, "supports_version_listing", "get_latest_version")
    prefix = unique_prefix("get_latest_version")
    key = prefix + "latest.bin"
    deleted_key = prefix + "deleted.bin"
    pinned: list[str] = []
    v1, v2 = unique_payload(b"v1"), unique_payload(b"v2")

    try:
        first = await target.put(key, v1)
        second = await target.put(key, v2)
        # The first write's pin names the bytes that write committed, and
        # still does after the second write has replaced the head.
        if backend in ("s3", "azure", "gcs"):
            assert (
                first.versioned_address
            ), "the first write's result carries a pin on a versioned target"
        if first.versioned_address:
            assert (
                first.versioned_address != second.versioned_address
            ), "each write's pin names the version that write created"
            pinned.append(first.versioned_address)
            data, _info = await target.layer.read_bytes(first.versioned_address)
            assert (
                data == v1
            ), "the first write's pin reads the bytes the first write committed"
        info = await target.layer.get_latest_version(target.addr(key))
        assert (
            info.version
        ), f"get_latest_version must return a concrete version id, got {info.address}"
        assert (
            "?" in info.address
        ), f"get_latest_version should return a version-pinned address, got {info.address}"
        pinned.append(info.address)
        data, _info = await target.layer.read_bytes(info.address)
        assert data == v2, "latest pinned version reads the newest body"
        if backend == "azure":
            await target.put(deleted_key, unique_payload(b"deleted"))
            await target.layer.delete(target.addr(deleted_key))
            listing = await target.layer.list(
                target.addr(prefix), recursive=True, versioned_address=True
            )
            assert not listing.truncated
            assert len(listing.items) == 1, "only the live head is listed"
            assert listing.items[0].address == target.addr(key)
            assert listing.items[0].versioned_address == info.address
    finally:
        await reclaim_versions(target, target.addr(key), pinned)
        if backend == "azure":
            await reclaim_versions(target, target.addr(deleted_key), [])


@pytest.mark.parametrize("backend", BACKENDS)
async def test_hf_commit_message_lands(app: App, backend: str) -> None:
    """A write's ``message`` becomes the commit the write creates, on a Hugging
    Face repository: the first line is the commit title.

    This is the repository counterpart of ``message_annotation``, which that
    target cannot run because it stores no user metadata. The title is read
    back two ways: from the version entry of the commit the write reported, and
    from a full-metadata stat of the file. The author is not asserted, since it
    depends on whose token committed.

    The key ends in ``.txt`` on purpose. It is the suite's check that an
    untracked path is committed inline.
    """
    scenario = "hf_commit_message_lands"
    if backend != HUGGINGFACE_WRITE:
        skip(backend, "default", scenario, "a commit message is a Hugging Face repository write")
    target = target_or_skip(app, backend, "default", scenario)
    require_cap(target, "supports_write", scenario)
    require_cap(target, "supports_version_listing", scenario)
    key = unique_prefix(scenario) + "note.txt"
    title = "suite commit title"

    try:
        written = await target.layer.write(
            target.addr(key),
            unique_payload(b"a note committed with a message\n"),
            message=f"{title}\n\nsuite commit body",
        )
        commit = written.version
        assert commit, f"a repository write reports the commit it created; got {written}"
        assert_hub_storage_class(written, HUB_STORAGE_INLINE, "write result")

        versions = (await target.layer.list_versions(target.addr(key))).items
        # Matched by commit id and not by position, so the check does not
        # depend on this write still being the newest commit of the branch.
        entry = next((item for item in versions if item.version == commit), None)
        assert entry is not None, (
            f"the history misses the write's commit {commit}; "
            f"got {[item.version for item in versions]}"
        )
        assert entry.system_metadata.get("hf.commit.title") == title, (
            "the commit's title is the first line of the write's message; "
            f"got {entry.system_metadata}"
        )

        stat = await target.layer.stat(target.addr(key), fields=ovstorage.INFO_FIELDS_ALL)
        assert_hub_storage_class(stat, HUB_STORAGE_INLINE, "full-metadata stat")
        assert stat.system_metadata.get("hf.last-commit.title") == title, (
            f"the file's last commit carries the title; got {stat.system_metadata}"
        )
    finally:
        await reclaim_object(target, target.addr(key))


# === read-only live fixtures ===
#
# The read family mirrors the same-named scenarios in scenarios.rs: gate on
# supports_list / not supports_write, discover an object from the fixture
# itself, pin follow-up operations to the version the listing reported where
# the backend supplies one, and assert self-consistency only — never names,
# counts, or hashes of the fixture. Write-capable targets skip
# them visibly: the write family already covers this surface with fixtures it
# mints itself.
#
# What the family needs of a fixture, each within the first
# MAX_DISCOVERY_ENTRIES listed entries: a file below a directory of the root, a
# file whose key needs percent-encoding in an address, a file of 3 bytes to
# MAX_READ_OBJECT_BYTES, and a file of at most MAX_READ_OBJECT_BYTES with a
# non-ASCII character in its name and in the name of a directory above it. A
# fixture without one of them FAILS the scenario that looks for it, with a text
# that names the fixture variable and the property. The one exception to
# "never names" is the project's own two fixtures, which also owe their five
# non-ASCII names; see PROJECT_FIXTURE_NON_ASCII_KEYS.

#: Read-family transfer bound (mirrors MAX_READ_OBJECT_BYTES in scenarios.rs);
#: discovery selects under it and buffered reads carry it as ``max_bytes``.
MAX_READ_OBJECT_BYTES = 4 * 1024 * 1024
#: Upper bound on the entries the discovery listing walk examines.
MAX_DISCOVERY_ENTRIES = 20_000
#: Upper bound on the listed files with a non-ASCII key that
#: ``read_only_list_stat_read`` stats and reads (mirrors scenarios.rs).
MAX_NON_ASCII_FILES = 8
#: Upper bound on the one-level directory listings that scenario makes for
#: those files (mirrors scenarios.rs). The listing of the root is not one of
#: them: the scenario has it already.
MAX_NON_ASCII_DIRECTORY_LISTS = 16
#: The address roots of the project's two public fixtures, the dataset and the
#: bucket ``nvidia/ovstorage-cicd-public``.
PROJECT_FIXTURE_ROOTS = (
    "hf://datasets/nvidia/ovstorage-cicd-public/",
    "hf://buckets/nvidia/ovstorage-cicd-public/",
)
#: The keys of the five files with a non-ASCII name that each project fixture
#: holds, as a listing spells them, in listing order. On those two fixtures
#: ``read_only_list_stat_read`` owes each of them by name (mirrors
#: scenarios.rs).
PROJECT_FIXTURE_NON_ASCII_KEYS = (
    "espa%C3%B1ol/a%C3%B1o%20nuevo/%C2%BFqu%C3%A9%20tal%3F.txt",
    "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/c%C5%93ur.txt",
    "nfd/cafe%CC%81/man%CC%83ana.txt",
    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%B4%D0%B0%D0%BD%D0%BD%D1%8B%D0%B5/"
    "%D0%B1%D0%BE%D0%BB%D1%8C%D1%88%D0%BE%D0%B9%20%D1%84%D0%B0%D0%B9%D0%BB.bin",
    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0/"
    "%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82%20%D0%BC%D0%B8%D1%80.txt",
)
#: A syntactically valid version id no repository resolves (the all-zeros git
#: object id), used to prove a revision pin is honored rather than ignored.
ABSENT_REVISION = "0" * 40


def _revision_pinned(address: str, version: str) -> str:
    """Pin ``address`` to ``version`` with the ``revision`` query key — the pin
    grammar of the ``hf://`` scheme, the suite's one read-only address family.

    Appended to the address STRING, never through :meth:`Target.addr`, which
    percent-encodes ``?`` into the path. Only ever applied to a listed or read
    address, which carries no query of its own; if that invariant breaks, the
    malformed address fails the read loudly rather than pinning the wrong
    revision.
    """
    return f"{address}?revision={version}"


def _listed_snapshot(address: str, version: str | None) -> str:
    """``address`` pinned at the listing's version when the backend supplied
    one: list, stat, and read then observe one snapshot, so a fixture push
    between the calls cannot skew their agreement."""
    return _revision_pinned(address, version) if version else address


def _middle_third(length: int) -> tuple[int, int]:
    """``(start, end_inclusive)`` of the middle third of a body of ``length``
    bytes, ``length >= 3``: a range that excludes byte 0 and the last byte."""
    third = length // 3
    return third, length - 1 - third


def _fixture_variable(backend: str) -> str:
    """The variable that names the read fixture of the target labelled
    ``backend``, for a failure that tells the reader which one to change."""
    if backend == HUGGINGFACE_PUBLIC_BUCKET:
        return HUGGINGFACE_PUBLIC_BUCKET_FIXTURE
    return "OVSTORAGE_HUGGINGFACE_REPO_ID"


async def _fixture_listing(target: Target) -> tuple[list[ovstorage.Info], bool]:
    """List size, version and storage metadata for fixture discovery, up to
    ``MAX_DISCOVERY_ENTRIES``.

    Every pick of a scenario reads this one listing, so they describe one
    observation of the fixture. A truncated walk is accepted on a larger
    fixture: the picks then choose among the entries that listed early.
    """
    # The collection drops the stream once the bound is reached;
    # MAX_READ_OBJECT_BYTES bounds the transfer that matters.
    listing = await target.layer.list(
        target.root,
        recursive=True,
        fields=(
            ovstorage.INFO_FIELD_SIZE
            | ovstorage.INFO_FIELD_VERSION
            | ovstorage.INFO_FIELD_SYSTEM_METADATA
        ),
        max_results=MAX_DISCOVERY_ENTRIES,
    )
    return list(listing.items), bool(listing.truncated)


def _readable_files(items: list[ovstorage.Info], min_size: int) -> list[ovstorage.Info]:
    """The listed files of ``min_size`` to ``MAX_READ_OBJECT_BYTES`` bytes, in
    listing order: the ones a scenario may read whole."""
    return [
        item
        for item in items
        if item.kind == FILE_KIND
        and item.size is not None
        and min_size <= item.size <= MAX_READ_OBJECT_BYTES
    ]


def _relative_key(root: str, address: str) -> str:
    """The part of a listed ``address`` below ``root``, still percent-encoded
    as the listing gave it."""
    assert address.startswith(root), (
        f"a listed address sits under the root it was listed from; got {address} "
        f"under {root}"
    )
    return address[len(root) :]


def _parent_directory(address: str) -> str:
    """The address of the directory that holds the file at ``address``: the
    address up to and including its last ``/``."""
    return address[: address.rindex("/") + 1]


def _fail_missing_property(
    target: Target, scenario: str, truncated: bool, missing: str, wanted: str
) -> NoReturn:
    """Fail ``scenario`` because the fixture lists ``missing``; the text names
    the fixture variable, and says when a later, unexamined entry might have
    served."""
    fixture_variable = _fixture_variable(target.backend)
    if truncated:
        pytest.fail(
            f"{scenario}: the fixture's first {MAX_DISCOVERY_ENTRIES} listed "
            f"entries hold {missing} under {target.root}; a later entry may — "
            f"point the fixture ({fixture_variable}) at one where {wanted} lists early"
        )
    pytest.fail(
        f"{scenario}: the fixture lists {missing} under {target.root}; point the "
        f"fixture ({fixture_variable}) at one with {wanted}"
    )


def _smallest_listed_object(
    target: Target,
    items: list[ovstorage.Info],
    truncated: bool,
    min_size: int,
    scenario: str,
) -> tuple[str, int, str | None]:
    """``(address, size, version)`` of the smallest listed file in
    ``[min_size, MAX_READ_OBJECT_BYTES]``, with the listing's version id when
    the backend supplies one.

    Cache-enabled Hugging Face runs select an LFS file for the CDN payload route.
    A file whose key carries no percent-escape is preferred, so that this pick
    and :func:`_first_encoded_key` are two files wherever the fixture has both
    and a plain key is stat-ed and read as well.

    An unusable fixture FAILS (the target connected and listed): a repo with no
    small file is a broken fixture contract, not a missing capability.
    """
    require_lfs = target.backend == "huggingface" and bool(
        os.environ.get("OVSTORAGE_CONTENT_CACHE_URL")
    )
    best: ovstorage.Info | None = None
    best_plain = False
    for item in _readable_files(items, min_size):
        if require_lfs and "hf.lfs.pointer-size" not in item.system_metadata:
            continue
        plain = not _PERCENT_ESCAPE.search(_relative_key(target.root, item.address))
        if (
            best is None
            or (plain and not best_plain)
            or (plain == best_plain and item.size < best.size)
        ):
            best, best_plain = item, plain
    assert not require_lfs or best is not None, (
        f"{scenario}: the cache-enabled Hugging Face fixture must list an LFS file "
        f"between {min_size} and {MAX_READ_OBJECT_BYTES} bytes within "
        f"{MAX_DISCOVERY_ENTRIES} entries"
    )
    if best is None:
        _fail_missing_property(
            target,
            scenario,
            truncated,
            f"no file between {min_size} and {MAX_READ_OBJECT_BYTES} bytes",
            "at least one small file",
        )
    return best.address, best.size, best.version


def _largest_listed_object(
    target: Target,
    items: list[ovstorage.Info],
    truncated: bool,
    min_size: int,
    scenario: str,
) -> tuple[str, int, str | None]:
    """``(address, size, version)`` of the largest listed file in
    ``[min_size, MAX_READ_OBJECT_BYTES]``: the body that puts the most bytes
    through a ranged or a streamed read without leaving the transfer bound. The
    first such file wins a tie, so the pick is stable across runs."""
    best: ovstorage.Info | None = None
    for item in _readable_files(items, min_size):
        if best is None or item.size > best.size:
            best = item
    if best is None:
        _fail_missing_property(
            target,
            scenario,
            truncated,
            f"no file between {min_size} and {MAX_READ_OBJECT_BYTES} bytes",
            "at least one such file",
        )
    return best.address, best.size, best.version


#: A percent-escape in a listed address: the mark of a key the address grammar
#: cannot carry verbatim (a space, ``%`` itself, a non-ASCII character).
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")


def _first_encoded_key(
    target: Target, items: list[ovstorage.Info], truncated: bool, scenario: str
) -> tuple[str, int, str | None]:
    """``(address, size, version)`` of the first listed file, of at least
    one byte and at most ``MAX_READ_OBJECT_BYTES``, whose address below the
    root carries a percent-escape. Reading it back proves the listing's encoding and the
    backend's decoding of an address agree on a key that needs both."""
    for item in _readable_files(items, 1):
        if _PERCENT_ESCAPE.search(_relative_key(target.root, item.address)):
            return item.address, item.size, item.version
    _fail_missing_property(
        target,
        scenario,
        truncated,
        "no file whose key needs percent-encoding (a space or a literal % in "
        f"its name, say) of at most {MAX_READ_OBJECT_BYTES} bytes",
        "at least one such key",
    )


#: The escape of a byte at or above 0x80 in a listed address: one byte of a
#: non-ASCII character. A listing writes a literal ``%`` as ``%25``, so a key
#: of ASCII characters never matches. The hex digits are matched in either
#: case, because an address is a string here and not a parsed value.
_NON_ASCII_ESCAPE = re.compile(r"%[89A-Fa-f][0-9A-Fa-f]")


def _has_non_ascii_escape(escaped: str) -> bool:
    """Whether ``escaped``, a key or a segment of one as a listing wrote it,
    holds a non-ASCII character."""
    return _NON_ASCII_ESCAPE.search(escaped) is not None


def _is_non_ascii_name_below_non_ascii_directory(key: str) -> bool:
    """Whether the file name of ``key``, a listed key below the root, and at
    least one directory segment above it each hold a non-ASCII character."""
    *directories, name = key.split("/")
    return _has_non_ascii_escape(name) and any(
        _has_non_ascii_escape(directory) for directory in directories
    )


def _project_fixture_key_not_walked(root: str, walked: list[str]) -> str | None:
    """The first of ``PROJECT_FIXTURE_NON_ASCII_KEYS`` that is not among
    ``walked``, the keys the non-ASCII walk covers, when ``root`` is one of
    ``PROJECT_FIXTURE_ROOTS``; ``None`` for any other root, where the fixture
    owes the property and no name. On the project's own fixtures a listing
    that dropped one seeded name would otherwise pass on the other four."""
    if root not in PROJECT_FIXTURE_ROOTS:
        return None
    return next(
        (key for key in PROJECT_FIXTURE_NON_ASCII_KEYS if key not in walked), None
    )


def _non_ascii_files(
    target: Target, items: list[ovstorage.Info], truncated: bool, scenario: str
) -> list[ovstorage.Info]:
    """The listed files, of one byte to ``MAX_READ_OBJECT_BYTES``, whose key
    below the root holds a non-ASCII character, at most ``MAX_NON_ASCII_FILES``
    of them, in the order the scenario walks them.

    The first listed one with a non-ASCII file name below a non-ASCII
    directory comes first, so the listings of such a directory are made before
    any bound is reached; the others follow in listing order. A fixture
    without such a file FAILS: the walk would otherwise pass with nothing
    checked if the names went missing from a listing. On a project fixture
    each of its five non-ASCII names must be among the files; see
    ``_project_fixture_key_not_walked``.
    """
    found = [
        item
        for item in _readable_files(items, 1)
        if _has_non_ascii_escape(_relative_key(target.root, item.address))
    ]
    required = next(
        (
            item
            for item in found
            if _is_non_ascii_name_below_non_ascii_directory(
                _relative_key(target.root, item.address)
            )
        ),
        None,
    )
    if required is None:
        _fail_missing_property(
            target,
            scenario,
            truncated,
            f"no file of at most {MAX_READ_OBJECT_BYTES} bytes with a non-ASCII "
            "character in its name and in the name of a directory above it",
            "at least one such file",
        )
    others = [item for item in found if item is not required]
    walk = [required, *others[: MAX_NON_ASCII_FILES - 1]]
    missing = _project_fixture_key_not_walked(
        target.root, [_relative_key(target.root, item.address) for item in walk]
    )
    if missing is not None:
        pytest.fail(
            f"{scenario}: the project fixture {target.root} holds {missing}, which "
            "is not among the non-ASCII names the scenario walks: the recursive "
            f"list did not return it as a file of at most {MAX_READ_OBJECT_BYTES} "
            "bytes"
        )
    return walk


def _directories_above(root: str, address: str) -> list[tuple[str, str]]:
    """``(address, key)`` of every directory above the listed file at
    ``address``, from the one that holds it up to the one in the root. The
    address ends in ``/`` and is a list prefix; the key is the directory's
    path below ``root`` as the listing escaped it, with no trailing ``/``."""
    segments = _relative_key(root, address).split("/")[:-1]
    keys = ["/".join(segments[:depth]) for depth in range(len(segments), 0, -1)]
    return [(f"{root}{key}/", key) for key in keys]


def _file_entry_gap(
    directory: str,
    entries: list[ovstorage.Info],
    complete: bool,
    address: str,
    size: int,
) -> str | None:
    """What ``entries``, a one-level list of ``directory``, gets wrong about
    the file at ``address``, which a recursive listing reported at ``size``
    bytes directly below it; ``None`` when nothing.

    An entry the list returns is checked whatever the list's length; only a
    list that stopped at its bound (not ``complete``) may lack the file.
    """
    listed = [item for item in entries if item.address == address]
    for item in listed:
        if item.kind != FILE_KIND or item.size != size:
            return (
                f"a one-level list of {directory} returns {address} as a file at "
                f"its listed size {size}; got kind {item.kind}, size {item.size}"
            )
    if complete and not listed:
        return (
            f"a one-level list of {directory} returns the file listed below it, "
            f"{address}; got {[item.address for item in entries]}"
        )
    return None


def _directory_entry_gap(
    root: str,
    holder: str,
    entries: list[ovstorage.Info],
    complete: bool,
    key: str,
    below: str,
) -> str | None:
    """What ``entries``, a one-level list of ``holder``, lacks of the
    directory at ``key`` below ``root``, which holds the listed file ``below``;
    ``None`` when nothing.

    The directory is owed as an entry that is not a file. Its address is
    compared without a trailing ``/``, which a listing may or may not write. A
    list that stopped at its bound (not ``complete``) proves nothing about an
    entry it lacks.
    """
    if not complete or any(
        item.kind != FILE_KIND
        and _relative_key(root, item.address).removesuffix("/") == key
        for item in entries
    ):
        return None
    return (
        f"a one-level list of {holder} returns the directory {key}, which holds "
        f"{below}, as an entry that is not a file; got "
        f"{[(item.address, item.kind) for item in entries]}"
    )


async def _walk_non_ascii_files(
    target: Target,
    picked: list[ovstorage.Info],
    top: list[ovstorage.Info],
    top_complete: bool,
) -> int:
    """Read every file of ``picked`` back through its listed address and find
    it, and each directory above it, in a one-level list of what holds it.

    Per file: stat and a full read at the listed address and version, with the
    three sizes agreeing; then a one-level list of its directory holds it as a
    file of the listed size; then, for every directory above it, a one-level
    list of that directory's parent holds the directory as an entry that is
    not a file. ``top`` is the one-level list of the root the scenario already
    made, and ``top_complete`` whether it ended before its bound.

    Each directory is listed once, and at most
    ``MAX_NON_ASCII_DIRECTORY_LISTS`` are listed in all. Past that bound a
    file keeps its stat and read, and the directories left unlisted are
    counted: the count is returned.
    """
    listings: dict[str, tuple[list[ovstorage.Info], bool]] = {
        target.root: (top, top_complete)
    }
    listed = 0
    unlisted: set[str] = set()

    async def one_level(directory: str) -> tuple[list[ovstorage.Info], bool] | None:
        nonlocal listed
        if directory not in listings:
            if listed == MAX_NON_ASCII_DIRECTORY_LISTS:
                unlisted.add(directory)
                return None
            listed += 1
            listing = await target.layer.list(
                directory, max_results=MAX_DISCOVERY_ENTRIES
            )
            listings[directory] = (list(listing.items), not listing.truncated)
        return listings[directory]

    for item in picked:
        # The listed address is used as given, as for the encoded key.
        address = item.address
        snapshot = _listed_snapshot(address, item.version)
        info = await target.layer.stat(snapshot)
        assert info.size == item.size, (
            f"stat size of the non-ASCII key {address} agrees with the listing; "
            f"got {info.size}, listed {item.size}"
        )
        data, _info = await target.layer.read_bytes(
            snapshot, max_bytes=MAX_READ_OBJECT_BYTES
        )
        assert len(data) == item.size, (
            f"read length of the non-ASCII key {address} agrees with the listing; "
            f"got {len(data)}, listed {item.size}"
        )

        parent = _parent_directory(address)
        held = await one_level(parent)
        if held is not None:
            entries, complete = held
            gap = _file_entry_gap(parent, entries, complete, address, item.size)
            assert gap is None, gap
        for directory, key in _directories_above(target.root, address):
            holder = _parent_directory(directory.removesuffix("/"))
            held = await one_level(holder)
            if held is not None:
                entries, complete = held
                gap = _directory_entry_gap(
                    target.root, holder, entries, complete, key, address
                )
                assert gap is None, gap
    return len(unlisted)


def _root_level_gaps(
    target: Target,
    items: list[ovstorage.Info],
    nested: str,
    top: list[ovstorage.Info],
    top_complete: bool,
    recursive_complete: bool,
) -> list[str]:
    """What ``top``, a one-level list of the root, lacks. A listing that
    stopped at its bound proves nothing about an entry it lacks, so:

    - when ``top_complete``, the directory of the root that holds ``nested``,
      as an entry that is not a file. Its address is compared without a
      trailing ``/``, which a listing may or may not write;
    - when ``top_complete`` and ``recursive_complete``, every file of
      ``items``, the recursive listing, that sits directly in the root.
    """
    gaps: list[str] = []
    directory = _relative_key(target.root, nested).split("/", 1)[0]
    if top_complete and not any(
        item.kind != FILE_KIND
        and _relative_key(target.root, item.address).removesuffix("/") == directory
        for item in top
    ):
        gaps.append(f"no directory entry {directory}, which holds {nested}")
    if top_complete and recursive_complete:
        top_files = {item.address for item in top if item.kind == FILE_KIND}
        gaps.extend(
            f"no file entry {item.address}"
            for item in items
            if item.kind == FILE_KIND
            and "/" not in _relative_key(target.root, item.address)
            and item.address not in top_files
        )
    return gaps


def _first_nested_file(
    target: Target, items: list[ovstorage.Info], truncated: bool, scenario: str
) -> str:
    """The address of the first listed file that sits in a directory below the
    root, so a one-level list has a level to stop at."""
    for item in items:
        if item.kind == FILE_KIND and "/" in _relative_key(target.root, item.address):
            return item.address
    _fail_missing_property(
        target,
        scenario,
        truncated,
        "no file below a directory of the root",
        "at least one nested file",
    )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_read_only_list_stat_read(app: App, backend: str) -> None:
    """Recursive list from the fixture root, then stat + full read of the
    smallest listed object: list size == stat size == read length. A one-level
    list of the root returns only direct children, each of them an entry of the
    recursive listing, and, unless it stopped at its bound, holds the
    top-level directory of a nested file and, when neither listing stopped at
    its bound, every file the recursive listing found in the root; a one-level
    list of a nested file's directory returns that file unless it stopped at
    its bound; a file whose key needs percent-encoding stats and reads at
    its listed address with the same three-way size agreement; and so does
    every listed file whose key holds a non-ASCII character, up to
    ``MAX_NON_ASCII_FILES`` of them, each of which is also found in a
    one-level list of its directory, as is each directory above it in a
    one-level list of the directory that holds it. The fixture owes one such
    file with a non-ASCII file name below a non-ASCII directory."""
    scenario = "read_only_list_stat_read"
    target = target_or_skip(app, backend, "default", scenario)
    require_cap(target, "supports_list", scenario)
    if target.caps.supports_write:
        skip(
            backend,
            target.access,
            scenario,
            "write-capable target; the write family covers it",
        )

    items, truncated = await _fixture_listing(target)
    address, listed_size, version = _smallest_listed_object(
        target, items, truncated, 1, scenario
    )
    snapshot = _listed_snapshot(address, version)
    info = await target.layer.stat(snapshot)
    assert info.size == listed_size, "stat size agrees with the listing"
    data, _info = await target.layer.read_bytes(snapshot, max_bytes=MAX_READ_OBJECT_BYTES)
    assert len(data) == listed_size, "read length agrees with the listing"
    again, _info = await target.layer.read_bytes(snapshot, max_bytes=MAX_READ_OBJECT_BYTES)
    assert again == data, "repeat read bytes match"

    # One level of the root. A list that ignored the level would return the
    # nested file found below, which is not a direct child.
    nested = _first_nested_file(target, items, truncated, scenario)
    recursive_sizes = {item.address: item.size for item in items if item.kind == FILE_KIND}
    # Bounded as the recursive walk is, so a fixture with a very large root
    # is not collected whole.
    top_listing = await target.layer.list(target.root, max_results=MAX_DISCOVERY_ENTRIES)
    top = list(top_listing.items)
    root_files = {item.address: item.size for item in top if item.kind == FILE_KIND}
    deeper = [a for a in root_files if "/" in _relative_key(target.root, a)]
    assert not deeper, (
        f"a one-level list of the root returns only its direct children; got {deeper}"
    )
    if not truncated:
        # A truncated walk may have stopped before a direct child, so only a
        # complete recursive listing is a superset to hold the level against.
        unlisted = [a for a in root_files if a not in recursive_sizes]
        assert not unlisted, (
            "every file a one-level list of the root returns is an entry of the "
            f"recursive listing; missing {unlisted}"
        )
        resized = [a for a, size in root_files.items() if size != recursive_sizes[a]]
        assert not resized, (
            f"the one-level and the recursive list agree on every size; differ on {resized}"
        )
    # The files above are checked against the recursive listing; this is the
    # other direction, which an answer that dropped entries would fail.
    gaps = _root_level_gaps(
        target, items, nested, top, not top_listing.truncated, not truncated
    )
    assert not gaps, (
        "a one-level list of the root holds the directory of the nested file and "
        f"every file the recursive list found in the root; it has {gaps}; "
        f"got {[item.address for item in top]}"
    )

    parent = _parent_directory(nested)
    parent_listing = await target.layer.list(parent, max_results=MAX_DISCOVERY_ENTRIES)
    gap = _file_entry_gap(
        parent,
        list(parent_listing.items),
        not parent_listing.truncated,
        nested,
        recursive_sizes[nested],
    )
    assert gap is None, gap

    # The listed address is used as given: the escapes the listing wrote are
    # the ones stat and read have to resolve to the same object.
    encoded, encoded_size, encoded_version = _first_encoded_key(
        target, items, truncated, scenario
    )
    encoded_snapshot = _listed_snapshot(encoded, encoded_version)
    encoded_info = await target.layer.stat(encoded_snapshot)
    assert encoded_info.size == encoded_size, (
        f"stat size of the encoded key {encoded} agrees with the listing"
    )
    encoded_data, _info = await target.layer.read_bytes(
        encoded_snapshot, max_bytes=MAX_READ_OBJECT_BYTES
    )
    assert len(encoded_data) == encoded_size, (
        f"read length of the encoded key {encoded} agrees with the listing"
    )

    # Names with non-ASCII characters, in the file name and in the directories
    # above it: each is read back through the escapes the listing wrote, and
    # each directory is used as a list prefix.
    non_ascii = _non_ascii_files(target, items, truncated, scenario)
    unlisted = await _walk_non_ascii_files(
        target, non_ascii, top, not top_listing.truncated
    )
    if unlisted:
        note(
            f"{scenario}: {backend}: {unlisted} directories of non-ASCII names were "
            f"not listed, beyond the bound of {MAX_NON_ASCII_DIRECTORY_LISTS} "
            "one-level listings; their files were still stat-ed and read"
        )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_read_only_range_read(app: App, backend: str) -> None:
    """Byte-range read of a discovered object equals the strict-interior slice
    of its full read. Both reads observe the listing's snapshot, and the range
    excludes both endpoints, so a backend that ignored the range and returned
    the whole body cannot pass. The largest discovered object then answers a
    range from its middle with the slice of its full read, and a streamed read
    of it reports the listed size and yields the bytes of the buffered read.
    """
    scenario = "read_only_range_read"
    target = target_or_skip(app, backend, "default", scenario)
    require_cap(target, "supports_list", scenario)
    if target.caps.supports_write:
        skip(
            backend,
            target.access,
            scenario,
            "write-capable target; the write family covers it",
        )

    items, truncated = await _fixture_listing(target)
    address, _size, version = _smallest_listed_object(target, items, truncated, 3, scenario)
    snapshot = _listed_snapshot(address, version)
    full, _info = await target.layer.read_bytes(snapshot, max_bytes=MAX_READ_OBJECT_BYTES)
    assert len(full) >= 3, "discovery guarantees at least three bytes"

    # Strict interior for every len >= 3: excludes byte 0 and the last byte,
    # so the expected slice is provably shorter than the full body.
    start = 1
    end_inclusive = len(full) - 2
    try:
        ranged, _info = await target.layer.read(
            snapshot, range_start=start, range_end_inclusive=end_inclusive
        )
    except ovstorage.UnsupportedError:
        skip(
            backend,
            target.access,
            "read_only_range_read",
            "backend does not support range reads",
        )
    assert len(ranged) < len(full), "a honored range returns strictly fewer bytes than the full body"
    assert ranged == full[start : end_inclusive + 1], "range equals the slice of the full read"

    large, large_size, large_version = _largest_listed_object(
        target, items, truncated, 3, scenario
    )
    large_snapshot = _listed_snapshot(large, large_version)
    large_full, _info = await target.layer.read_bytes(
        large_snapshot, max_bytes=MAX_READ_OBJECT_BYTES
    )
    assert len(large_full) == large_size, (
        f"read length of the largest object {large} agrees with the listing"
    )

    # The middle third: for every len >= 3 it starts after byte 0 and ends
    # before the last byte, and on a large body neither edge of the range is
    # an edge of the object.
    middle_start, middle_end_inclusive = _middle_third(large_size)
    middle, _info = await target.layer.read(
        large_snapshot,
        range_start=middle_start,
        range_end_inclusive=middle_end_inclusive,
    )
    assert middle == large_full[middle_start : middle_end_inclusive + 1], (
        f"bytes {middle_start}..={middle_end_inclusive} of {large} equal the "
        "slice of its full read"
    )

    # Bounded as the buffered read is: a bucket object has no version to pin,
    # so one replaced by a larger body after the listing fails the stream at
    # the cap.
    stream, stream_info = await target.layer.read_stream(
        large_snapshot, max_bytes=MAX_READ_OBJECT_BYTES
    )
    try:
        assert stream_info.size == large_size, (
            f"the streamed read of {large} reports the listed size"
        )
        streamed = bytearray()
        async for chunk in stream:
            streamed += chunk
    finally:
        await stream.aclose()
    assert streamed == large_full, (
        f"the streamed read of {large} yields the bytes of its buffered read; "
        f"got {len(streamed)} bytes against {len(large_full)}"
    )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_read_only_version_pinning(app: App, backend: str) -> None:
    """Version pinning is honored, not merely tolerated: a pinned re-read at
    the serving version returns the same bytes, a pin no repository resolves is
    NotFound (an ignored pin would answer the current body instead), and
    get_latest_version returns the discovered address pinned at exactly the
    version it reports. The listing asserts shape only — mutable refs can be
    rewritten between calls, so ids observed earlier are not required to remain
    members; a run whose connection pins OVSTORAGE_HUGGINGFACE_REVISION roots
    every observation in one immutable commit."""
    target = target_or_skip(app, backend, "default", "read_only_version_pinning")
    require_cap(target, "supports_list", "read_only_version_pinning")
    require_cap(target, "supports_version_listing", "read_only_version_pinning")
    if target.caps.supports_write:
        skip(
            backend,
            target.access,
            "read_only_version_pinning",
            "write-capable target; the write family covers it",
        )

    items, truncated = await _fixture_listing(target)
    address, _size, _version = _smallest_listed_object(
        target, items, truncated, 1, "read_only_version_pinning"
    )
    unpinned, info = await target.layer.read_bytes(address, max_bytes=MAX_READ_OBJECT_BYTES)
    assert info.version, f"an unpinned read reports its serving version, got {info.version!r}"
    serving = info.version

    pinned, _info = await target.layer.read_bytes(
        _revision_pinned(address, serving), max_bytes=MAX_READ_OBJECT_BYTES
    )
    assert pinned == unpinned, "the pinned re-read returns the same bytes"

    # The pin must steer the read, not decorate it: a version id no repository
    # resolves has to answer NotFound, where an ignored pin would answer the
    # current body.
    with pytest.raises(ovstorage.NotFoundError):
        await target.layer.read_bytes(
            _revision_pinned(address, ABSENT_REVISION), max_bytes=MAX_READ_OBJECT_BYTES
        )

    latest = await target.layer.get_latest_version(address)
    assert latest.version, "get_latest_version returns a concrete version id"
    assert latest.address == _revision_pinned(address, latest.version), (
        "get_latest_version pins the discovered address at exactly the version it "
        f"reports, got {latest.address}"
    )

    versions = (await target.layer.list_versions(address)).items
    assert versions, "a readable object lists at least one version"
    assert all(item.version for item in versions), "every listed version carries an id"


# === harness self-checks ===


def _backend_parametrized_scenarios() -> set[str]:
    """The scenarios this module actually runs, read off the module itself."""
    scenarios = set()
    for name, value in globals().items():
        if not name.startswith("test_"):
            continue
        marks = getattr(value, "pytestmark", ())
        if any(
            mark.name == "parametrize" and mark.args and mark.args[0] == "backend"
            for mark in marks
        ):
            scenarios.add(name[len("test_") :])
    return scenarios


def test_payload_helpers_never_repeat_a_body() -> None:
    """Every body the helpers hand out differs from every other one.

    The scenarios write only what these helpers return, so two writers never
    store the same bytes, whichever targets they run against.
    """
    tokens = [unique_token() for _ in range(1000)]
    assert len(set(tokens)) == len(tokens), "tokens are pairwise distinct"
    assert all(
        re.fullmatch(r"[0-9a-f]{32}", token) for token in tokens
    ), "a token is 32 lowercase hex digits"

    literal = "abc".encode("ascii")
    bodies = [unique_payload(literal) for _ in range(1000)]
    assert len(set(bodies)) == len(bodies), "small bodies are pairwise distinct"
    for body in bodies:
        assert body.startswith(literal), "the literal leads the body"
        assert len(body) == len(literal) + UNIQUE_PAYLOAD_SUFFIX_LEN, "the suffix length is fixed"
        assert re.fullmatch(
            r" #[0-9a-f]{32}", body[len(literal) :].decode("ascii")
        ), "the suffix is the marker and a token"
    assert unique_payload(bytes()) != unique_payload(bytes()), "an empty literal is unique too"

    window = 64 << 10
    first, second = seeded_bytes(1 << 20), seeded_bytes(1 << 20)
    assert len(first) == len(second) == 1 << 20, "seeded bodies have the length asked for"
    for start in range(0, 1 << 20, window):
        assert (
            first[start : start + window] != second[start : start + window]
        ), "two seeded bodies differ in every window"
    assert seeded_bytes(0) == bytes(), "a zero-length body is empty"
    assert len(seeded_bytes(1)) == 1


def test_coverage_baseline_matches_the_contract() -> None:
    """The baseline can only catch a scenario that vanished if the Rust runner
    actually invokes it and Python exposes the same parametrized test.

    ``SCENARIO_CONTRACT`` is derived from the actual ``app_suite!`` invocation
    in ``tests/live.rs`` and ``CORE_OBJECT_SCENARIOS`` from the Rust baseline
    declaration. A rename/deletion on either language side, a Rust invocation
    deletion, or a drift in the shared core floor therefore shows up here with
    no credentials and no network.
    """
    running = _backend_parametrized_scenarios()
    assert running == set(SCENARIO_CONTRACT), (
        "the scenarios this module runs must be exactly the contract "
        f"tests/live.rs expands, same names; only here: {sorted(running - set(SCENARIO_CONTRACT))}, "
        f"only in the contract: {sorted(set(SCENARIO_CONTRACT) - running)}"
    )

    for name in CORE_OBJECT_SCENARIOS:
        assert name in SCENARIO_CONTRACT, f"unknown core scenario {name!r}"

    for row in COVERAGE_BASELINE:
        assert not set(row.scenarios) & set(row.excluded_scenarios), (
            f"{row.backend}:{row.access}:{row.origin} both requires and excludes "
            "the same scenario"
        )
        for name in row.excluded_scenarios:
            assert name in SCENARIO_CONTRACT, (
                f"{row.backend}:{row.access}:{row.origin} excludes unknown "
                f"scenario {name!r}"
            )
        for name in row.scenarios:
            assert (
                name in SCENARIO_CONTRACT
            ), f"{row.backend}:{row.access} baselines unknown scenario {name!r}"
            if row.write_family:
                # A row outside the write family must repeat the core scenario
                # it still owes (error_path_not_found): the repetition is its
                # only membership mechanism. A write-family row repeating one
                # is redundancy.
                assert (
                    name not in CORE_OBJECT_SCENARIOS
                ), f"{row.backend}:{row.access} repeats core scenario {name!r}"
        for capability in row.capabilities:
            # A misspelled flag would make `getattr` raise inside the session
            # fixture instead of reporting a lost capability — and a flag the
            # binding does not publish cannot be part of this leg's floor.
            assert hasattr(ovstorage.Capabilities, capability), (
                f"{row.backend}:{row.access} baselines {capability!r}, which "
                "ovstorage.Capabilities does not publish"
            )

    # A version row must not drag in the core object scenarios: the versioned
    # fixtures are addressed only by the two version scenarios.
    for row in COVERAGE_BASELINE:
        if row.access != "versioned":
            continue
        assert not row.write_family
        assert row.requires("list_versions") and row.requires("get_latest_version")
        assert not row.requires("write_stat_read")
    for row in COVERAGE_BASELINE:
        if not row.write_family:
            continue
        assert row.requires("write_stat_read") == (
            "write_stat_read" not in row.excluded_scenarios
        )
        # Inapplicable, not missing: a flat store has no real directories.
        assert row.requires("directory_ops") == (row.backend == "file")
        assert not row.requires("list_versions")
        # The read family belongs only to rows that own it explicitly.
        assert not row.requires("read_only_list_stat_read")

    # A row outside the write family owes nothing from the core list except
    # what it names itself.
    for row in COVERAGE_BASELINE:
        if row.write_family:
            continue
        for name in CORE_OBJECT_SCENARIOS:
            assert row.requires(name) == (name in row.scenarios)

    hf_rows = [row for row in COVERAGE_BASELINE if row.backend == "huggingface"]
    assert hf_rows, "the read-only huggingface row exists"
    for row in hf_rows:
        assert not row.write_family
        for name in (
            "error_path_not_found",
            "read_only_list_stat_read",
            "read_only_range_read",
            "read_only_version_pinning",
        ):
            assert row.requires(name), name
        assert not row.requires("write_stat_read")
        assert not row.requires("list_versions")
        assert not row.requires("hf_commit_message_lands")

    # The public bucket row owes the same read floor without the version
    # scenario: a bucket keeps no history.
    public_bucket_rows = [
        row for row in COVERAGE_BASELINE if row.backend == HUGGINGFACE_PUBLIC_BUCKET
    ]
    assert public_bucket_rows, "the read-only huggingface-public-bucket row exists"
    for row in public_bucket_rows:
        assert not row.write_family
        for name in (
            "error_path_not_found",
            "read_only_list_stat_read",
            "read_only_range_read",
        ):
            assert row.requires(name), name
        assert not row.requires("read_only_version_pinning")
        assert not row.requires("write_stat_read")
        assert not row.requires("list_versions")
        assert not row.requires("hf_commit_message_lands")

    # The commit-message scenario belongs to the Hugging Face write target
    # alone: on every other backend it skips, and a baselined skip fails.
    for row in COVERAGE_BASELINE:
        assert row.requires("hf_commit_message_lands") == (
            row.backend == HUGGINGFACE_WRITE and row.access == "default"
        ), f"{row.backend}:{row.access}:{row.origin}"


# === the Hugging Face write target ===

#: A write-target environment that resolves, with every variable the request
#: reads set or cleared, so the ambient shell cannot change a pin's answer.
_WRITE_TARGET_ENV = {
    "OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID": "acme/scratch",
    "OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE": "dataset",
    "OVSTORAGE_HUGGINGFACE_WRITE_BRANCH": HUGGINGFACE_WRITE_BRANCH_PREFIX + "run-1",
    "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN": "hf_synthetic",
}


def _set_write_target_env(monkeypatch: pytest.MonkeyPatch, **overrides: str | None) -> None:
    monkeypatch.delenv("HF_TOKEN", raising=False)
    for name, value in {**_WRITE_TARGET_ENV, **overrides}.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


def _write_requests(tmp_path: pathlib.Path) -> list[ResolvedRequest]:
    return [
        request
        for request in _resolve_requests(tmp_path)
        if request.backend == HUGGINGFACE_WRITE
    ]


def test_the_write_branch_prefix_is_a_namespace() -> None:
    """The prefix is read from the Rust source; this pins only that what was
    read is a usable namespace, so a branch name under it has a parent."""
    assert HUGGINGFACE_WRITE_BRANCH_PREFIX
    assert HUGGINGFACE_WRITE_BRANCH_PREFIX.endswith("/")


def test_backend_kinds_cover_every_label() -> None:
    """Every label has a kind: the one ``ALIASED_KINDS`` in ``src/lib.rs``
    gives it, or the label itself. Every Hub label but ``huggingface`` itself
    is in that table."""
    assert set(BACKEND_KINDS) == set(BACKENDS)
    aliased = dict(_rust_str_pairs(_INTEGRATION_ROOT / "src" / "lib.rs", "ALIASED_KINDS"))
    assert aliased.get(HUGGINGFACE_WRITE) == "huggingface"
    assert aliased.get(HUGGINGFACE_BUCKET) == "huggingface"
    assert aliased.get(HUGGINGFACE_PUBLIC_BUCKET) == "huggingface"
    for label in BACKENDS:
        assert kind_of(label) == aliased.get(label, label), label


@pytest.mark.parametrize(
    "missing",
    [
        "OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID",
        "OVSTORAGE_HUGGINGFACE_WRITE_BRANCH",
        "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN",
    ],
)
def test_the_write_request_needs_repo_branch_and_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, missing: str
) -> None:
    """Each missing input leaves the target unconfigured, so a shell that
    exports only the repository never resolves a target that could write."""
    _set_write_target_env(monkeypatch, **{missing: None})
    assert _write_requests(tmp_path) == []


@pytest.mark.parametrize(
    "branch", ["main", "refs/heads/x", HUGGINGFACE_WRITE_BRANCH_PREFIX, "scratch"]
)
def test_the_write_request_refuses_a_branch_outside_the_scratch_namespace(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, branch: str
) -> None:
    _set_write_target_env(monkeypatch, OVSTORAGE_HUGGINGFACE_WRITE_BRANCH=branch)
    with pytest.raises(pytest.fail.Exception, match="OVSTORAGE_HUGGINGFACE_WRITE_BRANCH"):
        _resolve_requests(tmp_path)


def test_the_write_request_names_the_branch_and_never_pins_read_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    _set_write_target_env(monkeypatch)
    default, versioned = sorted(_write_requests(tmp_path), key=lambda request: request.access)
    assert (default.access, default.origin) == ("default", "live")
    assert default.config == {
        "repo_id": "acme/scratch",
        "repo_type": "dataset",
        "revision": HUGGINGFACE_WRITE_BRANCH_PREFIX + "run-1",
    }
    assert default.credentials == {"token": "hf_synthetic"}

    # The versioned access is the same repository and branch, so it shares the
    # default root and is connected once.
    assert (versioned.access, versioned.origin) == ("versioned", "live")
    assert versioned.config == default.config
    assert (
        _root_for(HUGGINGFACE_WRITE, versioned.config)
        == _root_for(HUGGINGFACE_WRITE, default.config)
        == "hf://datasets/acme/scratch/"
    )

    # The connection is declared under the plugin's kind, not the label.
    text = _stack_config_toml(
        kind_of(HUGGINGFACE_WRITE),
        "huggingface-write:default:live",
        default.config,
        default.credentials,
        {},
    )
    assert 'backend_kind = "huggingface"' in text
    assert "read_only" not in text


def test_the_write_request_takes_hf_token_only_as_a_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    _set_write_target_env(monkeypatch, OVSTORAGE_HUGGINGFACE_WRITE_TOKEN=None)
    monkeypatch.setenv("HF_TOKEN", "hf_fallback")
    assert {request.credentials["token"] for request in _write_requests(tmp_path)} == {
        "hf_fallback"
    }
    monkeypatch.setenv("OVSTORAGE_HUGGINGFACE_WRITE_TOKEN", "hf_synthetic")
    assert {request.credentials["token"] for request in _write_requests(tmp_path)} == {
        "hf_synthetic"
    }


def test_the_write_request_has_no_hns_access() -> None:
    assert (
        _huggingface_write_request_from(
            "hns", "acme/scratch", None, HUGGINGFACE_WRITE_BRANCH_PREFIX + "run-1", "hf_synthetic"
        )
        is None
    )


def test_forbid_trips_on_a_resolved_write_target_and_not_on_the_read_label(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    _set_write_target_env(monkeypatch)
    requests = _write_requests(tmp_path)

    monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", "huggingface")
    _forbid_resolved(requests)

    monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", HUGGINGFACE_WRITE)
    with pytest.raises(pytest.fail.Exception, match="huggingface-write:default:live"):
        _forbid_resolved(requests)


class _Caps:
    """The capability flags the reclaim helpers read."""

    def __init__(self, *, supports_version_listing: bool) -> None:
        self.supports_version_listing = supports_version_listing
        self.supports_write = True
        self.has_real_directories = True


class _RefusingLayer:
    """A layer on which any call is a test failure."""

    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"reclaim left to the branch must not call layer.{name}")


async def test_huggingface_write_targets_leave_reclaim_to_their_branch() -> None:
    """No reclaim helper sends anything to the write target, whatever its
    capabilities say; other targets keep the capability rule."""
    caps = _Caps(supports_version_listing=True)
    write_target = Target(
        HUGGINGFACE_WRITE, "default", "live", "hf://datasets/acme/scratch/", caps, _RefusingLayer()
    )
    assert _reclaim_mode(write_target) == RECLAIM_WITH_BRANCH
    assert _reclaim_mode(write_target.alias("versioned")) == RECLAIM_WITH_BRANCH
    await reclaim_object(write_target, write_target.addr("a.bin"))
    await reclaim_directory(write_target, write_target.addr("adir"))
    await reclaim_versions(
        write_target, write_target.addr("a.bin"), [write_target.addr("a.bin") + "?revision=1"]
    )

    for backend in BACKENDS:
        if backend == HUGGINGFACE_WRITE:
            continue
        for listing, expected in ((True, RECLAIM_ALL_VERSIONS), (False, RECLAIM_CURRENT)):
            other = Target(
                backend,
                "default",
                "live",
                "x://root/",
                _Caps(supports_version_listing=listing),
                _RefusingLayer(),
            )
            assert _reclaim_mode(other) == expected, backend


# === the Hugging Face bucket target ===

_BUCKET_RUN_PREFIX = HUGGINGFACE_BUCKET_RUN_NAMESPACE + "1700000000-local.1-0a1b2c3d/"

#: A bucket-target environment that resolves, with every variable the request
#: reads set or cleared, so the ambient shell cannot change a pin's answer.
_BUCKET_TARGET_ENV = {
    "OVSTORAGE_HUGGINGFACE_BUCKET": "acme/scratch",
    HUGGINGFACE_BUCKET_RUN_PREFIX: _BUCKET_RUN_PREFIX,
    "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN": "hf_synthetic",
    "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN": None,
    "HF_TOKEN": None,
}


def _set_bucket_target_env(monkeypatch: pytest.MonkeyPatch, **overrides: str | None) -> None:
    for name, value in {**_BUCKET_TARGET_ENV, **overrides}.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


def _bucket_requests(tmp_path: pathlib.Path) -> list[ResolvedRequest]:
    return [
        request
        for request in _resolve_requests(tmp_path)
        if request.backend == HUGGINGFACE_BUCKET
    ]


def test_the_bucket_run_namespace_is_a_namespace() -> None:
    """The namespace is read from the Rust source; this pins only that what
    was read is a usable namespace, so a run prefix under it has a parent."""
    assert HUGGINGFACE_BUCKET_RUN_NAMESPACE
    assert HUGGINGFACE_BUCKET_RUN_NAMESPACE.endswith("/")


@pytest.mark.parametrize(
    "missing",
    [
        "OVSTORAGE_HUGGINGFACE_BUCKET",
        HUGGINGFACE_BUCKET_RUN_PREFIX,
        "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN",
    ],
)
def test_the_bucket_request_needs_bucket_run_prefix_and_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, missing: str
) -> None:
    _set_bucket_target_env(monkeypatch)
    assert len(_bucket_requests(tmp_path)) == 1
    _set_bucket_target_env(monkeypatch, **{missing: None})
    assert _bucket_requests(tmp_path) == []


def test_a_bucket_name_and_an_ambient_token_do_not_resolve_the_bucket_target(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """A shell may export the bucket name permanently and carry a token for
    other work. Only a run prefix, which the live entry points mint, makes the
    target live, so a hermetic run in that shell does not trip the forbid
    guard."""
    _set_bucket_target_env(
        monkeypatch, **{HUGGINGFACE_BUCKET_RUN_PREFIX: None, "HF_TOKEN": "hf_ambient"}
    )
    requests = _bucket_requests(tmp_path)
    assert requests == []
    monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", HUGGINGFACE_BUCKET)
    _forbid_resolved(requests)


@pytest.mark.parametrize(
    "prefix",
    [
        "main/",
        "data/",
        HUGGINGFACE_BUCKET_RUN_NAMESPACE,
        "ovstorage-it",
        "ovstorage-it//",
        "ovstorage-it/run/extra/",
        "ovstorage-it/run",
        "ovstorage-it/./",
        "ovstorage-it/../",
        "ovstorage-it/Run/",
        "ovstorage-it/a b/",
        " ovstorage-it/run/",
        "ovstorage-it/run/ ",
        "ovstorage-it/run_1/",
        "ovstorage-it/run\n/",
        "ovstorage-itx/run/",
        "x/ovstorage-it/run/",
        "ovstorage-it/" + "a" * (HUGGINGFACE_BUCKET_RUN_NAME_MAX + 1) + "/",
    ],
)
def test_the_bucket_request_refuses_a_run_prefix_outside_the_scratch_namespace(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, prefix: str
) -> None:
    assert not _is_huggingface_bucket_run_prefix(prefix)
    _set_bucket_target_env(monkeypatch, **{HUGGINGFACE_BUCKET_RUN_PREFIX: prefix})
    with pytest.raises(pytest.fail.Exception, match=HUGGINGFACE_BUCKET_RUN_PREFIX):
        _resolve_requests(tmp_path)


def test_the_bucket_request_is_a_bucket_root_with_no_revision_and_no_read_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    assert _is_huggingface_bucket_run_prefix(_BUCKET_RUN_PREFIX)
    assert _is_huggingface_bucket_run_prefix(
        "ovstorage-it/" + "a" * HUGGINGFACE_BUCKET_RUN_NAME_MAX + "/"
    )
    _set_bucket_target_env(monkeypatch)
    (request,) = _bucket_requests(tmp_path)
    assert (request.access, request.origin) == ("default", "live")
    assert request.config == {"repo_id": "acme/scratch", "repo_type": "bucket"}
    assert request.credentials == {"token": "hf_synthetic"}
    assert _root_for(HUGGINGFACE_BUCKET, request.config) == "hf://buckets/acme/scratch/"

    # The connection is declared under the plugin's kind, not the label.
    text = _stack_config_toml(
        kind_of(HUGGINGFACE_BUCKET),
        "huggingface-bucket:default:live",
        request.config,
        request.credentials,
        {},
    )
    assert 'backend_kind = "huggingface"' in text
    assert "read_only" not in text
    assert "revision" not in text
    assert _BUCKET_RUN_PREFIX not in text


@pytest.mark.parametrize("access", ["versioned", "hns"])
def test_the_bucket_request_has_no_versioned_or_hns_access(access: str) -> None:
    for prefix in (_BUCKET_RUN_PREFIX, "main/"):
        assert (
            _huggingface_bucket_request_from(access, "acme/scratch", prefix, "hf_synthetic")
            is None
        )
    assert not [
        row
        for row in COVERAGE_BASELINE
        if row.backend == HUGGINGFACE_BUCKET and row.access == access
    ]


def test_the_bucket_token_order_is_bucket_then_write_then_hf_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """The tuple is read from the Rust constant; the request follows it."""
    assert HUGGINGFACE_BUCKET_TOKEN_VARS == (
        "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN",
        "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN",
        "HF_TOKEN",
    )
    present = {name: f"hf_{index}" for index, name in enumerate(HUGGINGFACE_BUCKET_TOKEN_VARS)}
    for index, name in enumerate(HUGGINGFACE_BUCKET_TOKEN_VARS):
        earlier = {gone: None for gone in HUGGINGFACE_BUCKET_TOKEN_VARS[:index]}
        _set_bucket_target_env(monkeypatch, **{**present, **earlier})
        (request,) = _bucket_requests(tmp_path)
        assert request.credentials == {"token": present[name]}, name


def test_forbid_trips_on_a_resolved_bucket_target_and_not_on_the_other_hub_labels(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    _set_bucket_target_env(monkeypatch)
    requests = _bucket_requests(tmp_path)

    for label in ("huggingface", HUGGINGFACE_WRITE, HUGGINGFACE_PUBLIC_BUCKET):
        monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", label)
        _forbid_resolved(requests)

    monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", HUGGINGFACE_BUCKET)
    with pytest.raises(pytest.fail.Exception, match="huggingface-bucket:default:live"):
        _forbid_resolved(requests)


def test_a_run_key_prefix_sits_between_the_root_and_the_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The key is encoded the same with and without a run prefix."""
    key = "ovstorage-it-py/key_encoding/1-2-3/dir/a b%literal?query#fragment.txt"
    root = "hf://buckets/acme/scratch/"
    caps = _Caps(supports_version_listing=False)
    plain = Target(HUGGINGFACE_BUCKET, "default", "live", root, caps, _RefusingLayer())
    prefixed = Target(
        HUGGINGFACE_BUCKET, "default", "live", root, caps, _RefusingLayer(), _BUCKET_RUN_PREFIX
    )
    assert plain.key_prefix == ""
    assert prefixed.addr(key) == root + _BUCKET_RUN_PREFIX + plain.addr(key)[len(root) :]
    assert prefixed.addr("obj.bin") == root + _BUCKET_RUN_PREFIX + "obj.bin"
    assert prefixed.alias("default").addr(key) == prefixed.addr(key)

    _set_bucket_target_env(monkeypatch)
    assert _key_prefix_for(HUGGINGFACE_BUCKET) == _BUCKET_RUN_PREFIX
    for backend in BACKENDS:
        if backend != HUGGINGFACE_BUCKET:
            assert _key_prefix_for(backend) == ""
    monkeypatch.delenv(HUGGINGFACE_BUCKET_RUN_PREFIX)
    with pytest.raises(RuntimeError, match=HUGGINGFACE_BUCKET_RUN_PREFIX):
        _key_prefix_for(HUGGINGFACE_BUCKET)


def test_the_huggingface_bucket_row_excludes_only_what_a_bucket_cannot_do() -> None:
    (row,) = [row for row in COVERAGE_BASELINE if row.backend == HUGGINGFACE_BUCKET]
    assert (row.access, row.origin) == ("default", "live") and row.write_family
    assert row.scenarios == ()
    assert row.excluded_scenarios == (
        "update_metadata",
        "attribution_round_trip",
        "message_annotation",
        "conditional_write",
    )
    assert [name for name in CORE_OBJECT_SCENARIOS if row.requires(name)] == [
        "write_stat_read",
        "write_creates_missing_ancestors",
        "delete",
        "list_prefix_delimiter",
        "list_recursive_and_streaming",
        "copy",
        "rename",
        "error_path_not_found",
        "range_read",
        "read_stream_and_materialize",
        "key_encoding",
        "write_stream",
    ]
    for name in (
        "check_access",
        "directory_ops",
        "directory_marker_ops",
        "list_versions",
        "get_latest_version",
        "hf_commit_message_lands",
        "read_only_list_stat_read",
    ):
        assert not row.requires(name), name


def test_the_bucket_row_names_the_capabilities_the_rust_row_pins() -> None:
    """The row pins the nine flags the Rust row pins. A name the binding does
    not publish would raise inside the session fixture before any scenario
    ran on any backend."""
    (row,) = [row for row in COVERAGE_BASELINE if row.backend == HUGGINGFACE_BUCKET]
    assert row.capabilities == (
        "supports_write",
        "supports_write_stream",
        "supports_delete",
        "supports_list",
        "supports_recursive_list",
        "supports_copy",
        "supports_server_side_copy",
        "supports_rename",
        "supports_watch_directory",
    )
    for name in row.capabilities:
        assert hasattr(ovstorage.Capabilities, name), name


class _FlatCaps:
    """The capability flags the reclaim helpers read, on a flat root that
    keeps no history and has a directory marker object."""

    supports_version_listing = False
    supports_write = True
    has_real_directories = False
    supports_delete_directory = True


class _BucketCaps(_FlatCaps):
    """A flat root with no directory object: it advertises no
    ``delete_directory``."""

    supports_delete_directory = False


class _RecordingLayer:
    """A layer that records the directories it was asked to delete."""

    def __init__(self) -> None:
        self.deleted: list[str] = []

    async def delete_directory(self, address: str) -> None:
        self.deleted.append(address)


async def test_a_bucket_directory_has_no_marker_to_reclaim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bucket has no directory object, so its directory reclaim sends
    nothing and reports nothing. A flat cloud target is still asked."""
    notes: list[str] = []
    monkeypatch.setattr("test_cloud_app.note", notes.append)

    bucket = Target(
        HUGGINGFACE_BUCKET,
        "default",
        "live",
        "hf://buckets/acme/scratch/",
        _BucketCaps(),
        _RefusingLayer(),
        _BUCKET_RUN_PREFIX,
    )
    assert _reclaim_mode(bucket) == RECLAIM_CURRENT
    assert _marker_reclaim_mode(bucket) == RECLAIM_NO_MARKER
    await reclaim_directory(bucket, bucket.addr("adir"))

    layer = _RecordingLayer()
    flat = Target("s3", "default", "live", "s3://bucket/", _FlatCaps(), layer)
    assert _marker_reclaim_mode(flat) == RECLAIM_CURRENT
    await reclaim_directory(flat, flat.addr("adir"))
    assert layer.deleted == ["s3://bucket/adir"]

    # The flag decides, not the target's name: the same target with the flag
    # off is not asked either.
    unasked = _RecordingLayer()
    markerless = Target("s3", "default", "live", "s3://bucket/", _BucketCaps(), unasked)
    assert _marker_reclaim_mode(markerless) == RECLAIM_NO_MARKER
    await reclaim_directory(markerless, markerless.addr("adir"))
    assert unasked.deleted == []

    write_target = Target(
        HUGGINGFACE_WRITE,
        "default",
        "live",
        "hf://datasets/acme/scratch/",
        _Caps(supports_version_listing=True),
        _RefusingLayer(),
    )
    assert _marker_reclaim_mode(write_target) == RECLAIM_WITH_BRANCH
    assert notes == []


class _ReadOnlyFlatCaps:
    """The capability flags a read-only flat root shows the directory
    scenarios and the reclaim helpers."""

    supports_version_listing = False
    supports_write = False
    has_real_directories = False
    supports_delete_directory = False


def _public_bucket_target() -> Target:
    """The public bucket target on a layer that fails the test when called."""
    return Target(
        HUGGINGFACE_PUBLIC_BUCKET,
        "default",
        "live",
        "hf://buckets/acme/open/",
        _ReadOnlyFlatCaps(),
        _RefusingLayer(),
    )


async def test_the_public_bucket_directory_has_no_marker_to_reclaim() -> None:
    """The public bucket is a bucket: its directory reclaim sends nothing."""
    public = _public_bucket_target()
    assert _marker_reclaim_mode(public) == RECLAIM_NO_MARKER
    await reclaim_directory(public, public.addr("adir"))


async def test_the_marker_scenario_sends_nothing_to_a_read_only_flat_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``test_directory_marker_ops`` skips on a target that refuses writes
    before it calls ``create_directory``, so neither that call nor the
    reclaim of its ``finally`` block reaches the layer."""
    # No require list: the skip is judged as a skip, whatever the shell names.
    monkeypatch.delenv("OVSTORAGE_REQUIRE_LIVE_BACKENDS", raising=False)
    monkeypatch.delenv("OVSTORAGE_REQUIRE_HERMETIC_BACKENDS", raising=False)
    app = App([_public_bucket_target()], [])
    with pytest.raises(pytest.skip.Exception, match="missing capability supports_write"):
        await test_directory_marker_ops(app, HUGGINGFACE_PUBLIC_BUCKET)


# === the Hugging Face public bucket target ===

#: Every variable a Hugging Face target of this suite, or the Hub's own
#: client, takes a token from. The read targets read none of them.
_HUB_TOKEN_VARS = (
    "OVSTORAGE_HUGGINGFACE_TOKEN",
    "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN",
    "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
)


def _set_public_bucket_target_env(
    monkeypatch: pytest.MonkeyPatch, *, tokens: tuple[str, ...] = ()
) -> None:
    """A public-bucket environment that resolves, with every token variable
    set or cleared, so the ambient shell cannot change a pin's answer."""
    monkeypatch.setenv(HUGGINGFACE_PUBLIC_BUCKET_FIXTURE, "acme/open")
    for name in _HUB_TOKEN_VARS:
        if name in tokens:
            monkeypatch.setenv(name, "hf_ambient")
        else:
            monkeypatch.delenv(name, raising=False)


def _public_bucket_requests(tmp_path: pathlib.Path) -> list[ResolvedRequest]:
    return [
        request
        for request in _resolve_requests(tmp_path)
        if request.backend == HUGGINGFACE_PUBLIC_BUCKET
    ]


def test_the_public_bucket_request_is_a_read_only_bucket_root_with_no_credential(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    _set_public_bucket_target_env(monkeypatch)
    (request,) = _public_bucket_requests(tmp_path)
    assert (request.access, request.origin) == ("default", "live")
    assert request.config == {"repo_id": "acme/open", "repo_type": "bucket", "read_only": True}
    assert request.credentials == {}
    assert _root_for(HUGGINGFACE_PUBLIC_BUCKET, request.config) == "hf://buckets/acme/open/"
    # A read target writes nothing, so it has no run prefix to keep keys under.
    assert _key_prefix_for(HUGGINGFACE_PUBLIC_BUCKET) == ""

    # The connection is declared under the plugin's kind, not the label, and
    # its credentials table is empty: the connection is anonymous.
    text = _stack_config_toml(
        kind_of(HUGGINGFACE_PUBLIC_BUCKET),
        "huggingface-public-bucket:default:live",
        request.config,
        request.credentials,
        {},
    )
    assert 'backend_kind = "huggingface"' in text
    assert '"repo_type" = "bucket"' in text
    assert '"read_only" = true' in text
    assert "revision" not in text
    assert text.endswith("[ovstorage.connections.credentials]\n")


def test_the_public_bucket_request_needs_only_its_fixture_variable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """The fixture variable alone resolves the target, and nothing else does:
    a token, or the tokened bucket target's own variables, name no public
    bucket."""
    _set_public_bucket_target_env(monkeypatch)
    assert len(_public_bucket_requests(tmp_path)) == 1

    _set_public_bucket_target_env(monkeypatch, tokens=_HUB_TOKEN_VARS)
    monkeypatch.delenv(HUGGINGFACE_PUBLIC_BUCKET_FIXTURE)
    monkeypatch.setenv("OVSTORAGE_HUGGINGFACE_BUCKET", "acme/scratch")
    monkeypatch.setenv(HUGGINGFACE_BUCKET_RUN_PREFIX, _BUCKET_RUN_PREFIX)
    assert _public_bucket_requests(tmp_path) == []


@pytest.mark.parametrize("access", ["versioned", "hns"])
def test_the_public_bucket_request_has_no_versioned_or_hns_access(
    monkeypatch: pytest.MonkeyPatch, access: str
) -> None:
    _set_public_bucket_target_env(monkeypatch)
    assert _huggingface_public_bucket_request("default") is not None
    assert _huggingface_public_bucket_request(access) is None
    assert not [
        row
        for row in COVERAGE_BASELINE
        if row.backend == HUGGINGFACE_PUBLIC_BUCKET and row.access == access
    ]


def test_ambient_tokens_never_reach_the_public_bucket_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """A shell that holds every Hub token still resolves an anonymous request,
    and the request reads no token variable to get there."""
    _set_public_bucket_target_env(monkeypatch, tokens=_HUB_TOKEN_VARS)
    (request,) = _public_bucket_requests(tmp_path)
    assert request.credentials == {}
    text = _stack_config_toml(
        kind_of(HUGGINGFACE_PUBLIC_BUCKET),
        "huggingface-public-bucket:default:live",
        request.config,
        request.credentials,
        {},
    )
    assert "hf_ambient" not in text
    assert text.endswith("[ovstorage.connections.credentials]\n")

    asked: list[str] = []

    def recording_env(key: str) -> str | None:
        asked.append(key)
        return os.environ.get(key) or None

    monkeypatch.setattr("conftest._env", recording_env)
    assert _huggingface_public_bucket_request("default") == (request.config, {})
    assert asked == [HUGGINGFACE_PUBLIC_BUCKET_FIXTURE]


def test_forbid_trips_on_the_public_bucket_variable_alone_and_not_on_the_other_hub_labels(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """The target needs no credential, so naming its fixture is enough to make
    it live, and a run that forbids it fails before any connection."""
    _set_public_bucket_target_env(monkeypatch)
    requests = _public_bucket_requests(tmp_path)

    for label in ("huggingface", HUGGINGFACE_WRITE, HUGGINGFACE_BUCKET):
        monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", label)
        _forbid_resolved(requests)

    monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", HUGGINGFACE_PUBLIC_BUCKET)
    with pytest.raises(pytest.fail.Exception, match="huggingface-public-bucket:default:live"):
        _forbid_resolved(requests)


def test_the_public_bucket_row_is_the_read_floor_of_a_bucket() -> None:
    (row,) = [row for row in COVERAGE_BASELINE if row.backend == HUGGINGFACE_PUBLIC_BUCKET]
    assert (row.access, row.origin) == ("default", "live") and not row.write_family
    assert row.capabilities == ("supports_list", "supports_recursive_list")
    for name in row.capabilities:
        assert hasattr(ovstorage.Capabilities, name), name
    assert row.scenarios == (
        "error_path_not_found",
        "read_only_list_stat_read",
        "read_only_range_read",
    )
    assert row.excluded_scenarios == ()


def test_a_read_failure_names_the_fixture_variable_of_its_own_target() -> None:
    assert _fixture_variable(HUGGINGFACE_PUBLIC_BUCKET) == HUGGINGFACE_PUBLIC_BUCKET_FIXTURE
    assert _fixture_variable("huggingface") == "OVSTORAGE_HUGGINGFACE_REPO_ID"


_DISCOVERY_ROOT = "hf://buckets/acme/demo/"


class _Listed:
    """A listed entry as the discovery picks read one."""

    def __init__(
        self, key: str, size: int | None, kind: str = FILE_KIND, version: str | None = None
    ) -> None:
        self.address = _DISCOVERY_ROOT + key
        self.size = size
        self.kind = kind
        self.version = version
        self.system_metadata: dict[str, str] = {}


class _UnusedLayer:
    """A layer the discovery picks must not call: they read a listing that
    was already made."""

    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"a discovery pick must not call layer.{name}")


def _discovery_target(backend: str = HUGGINGFACE_PUBLIC_BUCKET) -> Target:
    return Target(backend, "default", "live", _DISCOVERY_ROOT, _FlatCaps(), _UnusedLayer())


def _discovery_items() -> list[_Listed]:
    return [
        _Listed("nested/", None, kind="directory"),
        _Listed("a.txt", 2),
        _Listed("big.bin", 3 * 1024 * 1024),
        _Listed("too-big.bin", MAX_READ_OBJECT_BYTES + 1),
        _Listed("b.txt", 7, version="v7"),
        _Listed("nested/deeper/c.txt", 300),
        _Listed("encoded/a%20b+(1)%20%25literal.txt", 200),
        _Listed("same-size.bin", 3 * 1024 * 1024),
    ]


def test_the_discovery_picks_read_one_listing_by_size_key_and_depth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("OVSTORAGE_CONTENT_CACHE_URL", raising=False)
    target = _discovery_target()
    items = _discovery_items()
    root = _DISCOVERY_ROOT

    assert _smallest_listed_object(target, items, False, 1, "s") == (root + "a.txt", 2, None)
    assert _smallest_listed_object(target, items, False, 3, "s") == (root + "b.txt", 7, "v7")
    # The largest file inside the transfer bound; the first of two equals.
    assert _largest_listed_object(target, items, False, 3, "s") == (
        root + "big.bin",
        3 * 1024 * 1024,
        None,
    )
    assert _first_nested_file(target, items, False, "s") == root + "nested/deeper/c.txt"
    assert _first_encoded_key(target, items, False, "s") == (
        root + "encoded/a%20b+(1)%20%25literal.txt",
        200,
        None,
    )
    assert _parent_directory(root + "nested/deeper/c.txt") == root + "nested/deeper/"
    assert _parent_directory(root + "a.txt") == root

    # A complete one-level list of the root owes the top-level directory of
    # the nested file, under either spelling of a directory address, and, when
    # the recursive listing is complete too, every file that listing found
    # there. A truncated one owes neither.
    nested = root + "nested/deeper/c.txt"
    root_files = [
        item
        for item in items
        if item.kind == FILE_KIND and "/" not in _relative_key(root, item.address)
    ]
    for spelling in ("nested", "nested/"):
        whole = [_Listed(spelling, None, kind="directory"), *root_files]
        assert _root_level_gaps(target, items, nested, whole, True, True) == []
    stand_ins = [_Listed("encoded", None, kind="directory"), _Listed("nested", 1)]
    assert _root_level_gaps(target, items, nested, stand_ins, True, False) == [
        f"no directory entry nested, which holds {nested}"
    ]
    assert _root_level_gaps(target, items, nested, stand_ins, False, True) == []
    dropped = [_Listed("nested", None, kind="directory"), *root_files[1:]]
    assert _root_level_gaps(target, items, nested, dropped, True, True) == [
        f"no file entry {root}a.txt"
    ]
    assert _root_level_gaps(target, items, nested, dropped, True, False) == []
    assert _root_level_gaps(target, items, nested, dropped, False, True) == []
    assert len(_root_level_gaps(target, items, nested, [], True, True)) == 1 + len(
        root_files
    )
    assert _root_level_gaps(target, items, nested, [], False, False) == []

    # A key without an escape wins the smallest pick over a smaller one with
    # an escape, which is taken only when nothing else is readable; an empty
    # file is never the encoded key.
    mixed = [_Listed("a%20b.txt", 100), _Listed("plain.txt", 200), _Listed("c%20d", 0)]
    assert _smallest_listed_object(target, mixed, False, 1, "s") == (
        root + "plain.txt",
        200,
        None,
    )
    assert _smallest_listed_object(target, mixed[:1], False, 1, "s") == (
        root + "a%20b.txt",
        100,
        None,
    )
    assert _first_encoded_key(target, mixed[1:] + mixed[:1], False, "s") == (
        root + "a%20b.txt",
        100,
        None,
    )


def test_a_percent_sign_that_starts_no_escape_is_not_an_encoded_key() -> None:
    target = _discovery_target()
    items = [_Listed("100%.txt", 4), _Listed("a+b.txt", 4)]
    with pytest.raises(pytest.fail.Exception, match="needs percent-encoding"):
        _first_encoded_key(target, items, False, "s")


@pytest.mark.parametrize(
    ("backend", "variable"),
    [
        (HUGGINGFACE_PUBLIC_BUCKET, HUGGINGFACE_PUBLIC_BUCKET_FIXTURE),
        ("huggingface", "OVSTORAGE_HUGGINGFACE_REPO_ID"),
    ],
)
def test_a_fixture_without_a_needed_property_fails_naming_the_variable_and_the_property(
    backend: str, variable: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OVSTORAGE_CONTENT_CACHE_URL", raising=False)
    target = _discovery_target(backend)
    flat = [_Listed("a.txt", 2), _Listed("huge.bin", MAX_READ_OBJECT_BYTES + 1)]

    with pytest.raises(pytest.fail.Exception) as nested:
        _first_nested_file(target, flat, False, "read_only_list_stat_read")
    assert variable in str(nested.value) and "nested file" in str(nested.value)
    assert "read_only_list_stat_read" in str(nested.value)

    with pytest.raises(pytest.fail.Exception) as encoded:
        _first_encoded_key(target, flat, False, "read_only_list_stat_read")
    assert variable in str(encoded.value) and "percent-encoding" in str(encoded.value)

    with pytest.raises(pytest.fail.Exception) as large:
        _largest_listed_object(target, flat, False, 3, "read_only_range_read")
    assert variable in str(large.value) and "no file between 3 and" in str(large.value)

    with pytest.raises(pytest.fail.Exception) as small:
        _smallest_listed_object(target, flat, False, 3, "read_only_range_read")
    assert variable in str(small.value) and "small file" in str(small.value)

    # Neither a non-ASCII file name below ASCII directories nor an ASCII file
    # name below a non-ASCII directory is the name the walk needs, nor are the
    # two together.
    halves = [*flat, _Listed("dir/%C3%A9.txt", 4), _Listed("%C3%A9/a.txt", 4)]
    for listed in (flat, halves):
        with pytest.raises(pytest.fail.Exception) as non_ascii:
            _non_ascii_files(target, listed, False, "read_only_list_stat_read")
        assert variable in str(non_ascii.value)
        assert "read_only_list_stat_read" in str(non_ascii.value)
        assert (
            f"file of at most {MAX_READ_OBJECT_BYTES} bytes with a non-ASCII "
            "character in its name and in the name of a directory above it"
        ) in str(non_ascii.value)

    # A walk that stopped at the bound says a later entry might have served.
    with pytest.raises(pytest.fail.Exception) as early:
        _first_nested_file(target, flat, True, "read_only_list_stat_read")
    assert variable in str(early.value) and "a later entry may" in str(early.value)
    with pytest.raises(pytest.fail.Exception) as early_non_ascii:
        _non_ascii_files(target, halves, True, "read_only_list_stat_read")
    assert "a later entry may" in str(early_non_ascii.value)


#: Names with non-ASCII characters in the file name and in the directories
#: above it, each with the key a listing gives it below the root and a size:
#: accents, a ligature and an apostrophe; a tilde, inverted punctuation and a
#: ``?``; Cyrillic in every segment; and a name in decomposed form (NFD), an
#: ``e`` and an ``n`` each followed by a combining mark. The names are written
#: with escapes so that no editor recomposes the last one.
_NON_ASCII_NAMES = [
    (
        "fran\u00e7ais/\u00e9l\u00e8ve \u00e0 l'\u00e9cole/c\u0153ur.txt",
        "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/c%C5%93ur.txt",
        210,
    ),
    (
        "espa\u00f1ol/a\u00f1o nuevo/\u00bfqu\u00e9 tal?.txt",
        "espa%C3%B1ol/a%C3%B1o%20nuevo/%C2%BFqu%C3%A9%20tal%3F.txt",
        220,
    ),
    (
        "\u0440\u0443\u0441\u0441\u043a\u0438\u0439/\u043f\u0430\u043f\u043a\u0430/"
        "\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440.txt",
        "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0/"
        "%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82%20%D0%BC%D0%B8%D1%80.txt",
        230,
    ),
    (
        "nfd/cafe\u0301/man\u0303ana.txt",
        "nfd/cafe%CC%81/man%CC%83ana.txt",
        240,
    ),
]


def _non_ascii_items() -> list[_Listed]:
    """The non-ASCII names among keys that hold none, in byte order of the
    names, as a listing returns them."""
    by_name = {name: _Listed(key, size) for name, key, size in _NON_ASCII_NAMES}
    by_name["README.txt"] = _Listed("README.txt", 12)
    by_name["encoded/a b+(1) %literal.txt"] = _Listed(
        "encoded/a%20b+(1)%20%25literal.txt", 200
    )
    by_name["nested/deeper/c.txt"] = _Listed("nested/deeper/c.txt", 300)
    return [by_name[name] for name in sorted(by_name, key=lambda name: name.encode())]


def test_the_non_ascii_names_are_spelt_as_a_listing_escapes_them() -> None:
    """The keys the tests below list are the escaped spellings of the names:
    every non-ASCII byte, the space and ``?`` are escaped, an apostrophe is
    not, and no name is brought to another normalization form on the way."""
    for name, key, _size in _NON_ASCII_NAMES:
        assert urllib.parse.quote(name, safe="/'") == key
        assert urllib.parse.unquote(key) == name
    *composed, decomposed = (name for name, _key, _size in _NON_ASCII_NAMES)
    for name in composed:
        assert unicodedata.is_normalized("NFC", name)
        assert not unicodedata.is_normalized("NFD", name)
    assert unicodedata.is_normalized("NFD", decomposed)
    # The composed spelling of the decomposed name is another key.
    recomposed = urllib.parse.quote(unicodedata.normalize("NFC", decomposed), safe="/'")
    assert recomposed == "nfd/caf%C3%A9/ma%C3%B1ana.txt"
    assert recomposed != _NON_ASCII_NAMES[-1][1]


def test_the_non_ascii_pick_is_every_listed_file_with_a_non_ascii_escape() -> None:
    target = _discovery_target()
    root = _DISCOVERY_ROOT
    items = _non_ascii_items()

    picked = _non_ascii_files(target, items, False, "s")
    # Listing order, which is byte order: the decomposed name sits among the
    # ASCII keys and the Cyrillic one after them all.
    assert [_relative_key(root, item.address) for item in picked] == [
        _NON_ASCII_NAMES[1][1],
        _NON_ASCII_NAMES[0][1],
        _NON_ASCII_NAMES[3][1],
        _NON_ASCII_NAMES[2][1],
    ]
    assert [item.size for item in picked] == [220, 210, 240, 230]

    # An escape of an ASCII byte is not one of a non-ASCII character, and a
    # percent sign that starts no escape is none at all.
    for key in (
        "a%20b.txt",
        "a%25b.txt",
        "a%3Fb.txt",
        "a%7Fb.txt",
        "100%.txt",
        "a%C.txt",
        "a%G9.txt",
        "a+b.txt",
    ):
        assert not _has_non_ascii_escape(key), key
    # Every byte from 0x80 up is, in either case of its hex digits.
    for key in ("%80", "%9f", "a%C3%A9.txt", "a%c3%a9.txt", "a%Ff", "%e2%82%ac/x"):
        assert _has_non_ascii_escape(key), key
    lower = [_Listed("%c3%a9t%c3%a9/%d0%b9.txt", 5)]
    assert _non_ascii_files(target, lower, False, "s") == lower

    # A file the scenario cannot read whole, an empty one and an entry that is
    # not a file are never picked.
    named = _Listed("%C3%A9/%C3%A9.txt", 4)
    unreadable = [
        _Listed("%C3%A9/empty-%C3%A9.txt", 0),
        _Listed("%C3%A9/huge-%C3%A9.bin", MAX_READ_OBJECT_BYTES + 1),
        _Listed("%C3%A9/unsized-%C3%A9.bin", None),
        _Listed("%C3%A9/", None, kind="directory"),
        named,
    ]
    assert _non_ascii_files(target, unreadable, False, "s") == [named]


def test_the_non_ascii_pick_stops_at_its_bound_and_walks_the_needed_name_first() -> None:
    target = _discovery_target()
    # Non-ASCII file names in an ASCII directory, then the one name with a
    # non-ASCII directory above it, listed after the bound.
    plain_directory = [_Listed(f"dir/%C3%A9{index}.txt", 4) for index in range(10)]
    needed = _Listed("%C3%A9/%C3%A9.txt", 4)

    picked = _non_ascii_files(target, [*plain_directory, needed], False, "s")
    assert len(picked) == MAX_NON_ASCII_FILES
    assert picked == [needed, *plain_directory[: MAX_NON_ASCII_FILES - 1]]

    # Listed early, it is still walked first and counted once.
    picked = _non_ascii_files(
        target, [plain_directory[0], needed, *plain_directory[1:]], False, "s"
    )
    assert picked == [needed, *plain_directory[: MAX_NON_ASCII_FILES - 1]]


def test_a_project_fixture_owes_each_of_its_non_ascii_names() -> None:
    """A listing that leaves out only the decomposed name fails on a project
    fixture by that key, and meets the property rule of any other fixture."""
    nfd = _NON_ASCII_NAMES[-1][1]
    assert nfd in PROJECT_FIXTURE_NON_ASCII_KEYS
    assert {key for _name, key, _size in _NON_ASCII_NAMES} < set(
        PROJECT_FIXTURE_NON_ASCII_KEYS
    )

    def listed_under(root: str, keys: list[str]) -> tuple[Target, list[_Listed]]:
        items = [_Listed(key, 4) for key in keys]
        for item, key in zip(items, keys, strict=True):
            item.address = root + key
        target = Target(
            "huggingface", "default", "live", root, _FlatCaps(), _UnusedLayer()
        )
        return target, items

    seeded = list(PROJECT_FIXTURE_NON_ASCII_KEYS)
    without_nfd = [key for key in seeded if key != nfd]
    for root in PROJECT_FIXTURE_ROOTS:
        target, items = listed_under(root, seeded)
        assert _non_ascii_files(target, items, False, "s") == items

        target, items = listed_under(root, without_nfd)
        with pytest.raises(pytest.fail.Exception) as dropped:
            _non_ascii_files(target, items, False, "read_only_list_stat_read")
        assert nfd in str(dropped.value)
        assert root in str(dropped.value)
        assert "read_only_list_stat_read" in str(dropped.value)

    # Another fixture owes the property, not the names: another id, or the
    # same id as another kind of repository.
    for root in (
        _DISCOVERY_ROOT,
        "hf://datasets/acme/ovstorage-cicd-public/",
        "hf://models/nvidia/ovstorage-cicd-public/",
    ):
        target, items = listed_under(root, without_nfd)
        assert _non_ascii_files(target, items, False, "s") == items
        assert _project_fixture_key_not_walked(root, without_nfd) is None


@pytest.mark.parametrize(
    ("key", "needed"),
    [
        ("%C3%A9/%C3%A9.txt", True),
        ("a/%C3%A9/b/%C3%A9.txt", True),
        ("%C3%A9/a/%c3%a9.txt", True),
        ("dir/%C3%A9.txt", False),
        ("%C3%A9/a.txt", False),
        ("%C3%A9.txt", False),
        ("a%20b/c%25d.txt", False),
    ],
)
def test_a_fixture_needs_a_non_ascii_name_below_a_non_ascii_directory(
    key: str, needed: bool
) -> None:
    assert _is_non_ascii_name_below_non_ascii_directory(key) == needed


def test_directories_above_walks_from_the_parent_to_the_top() -> None:
    root = _DISCOVERY_ROOT
    french = _NON_ASCII_NAMES[0][1]
    assert _directories_above(root, root + french) == [
        (
            root + "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/",
            "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole",
        ),
        (root + "fran%C3%A7ais/", "fran%C3%A7ais"),
    ]
    assert _directories_above(root, root + "a.txt") == []
    # The directory that holds each of them is the next one up, then the root.
    assert [
        _parent_directory(directory.removesuffix("/"))
        for directory, _key in _directories_above(root, root + french)
    ] == [root + "fran%C3%A7ais/", root]


def test_a_one_level_list_owes_the_file_and_the_directory_it_holds() -> None:
    root = _DISCOVERY_ROOT
    directory = root + "%C3%A9/"
    address = directory + "%C3%A9.txt"
    file = _Listed("%C3%A9/%C3%A9.txt", 4)
    other = _Listed("%C3%A9/other.txt", 4)

    assert _file_entry_gap(directory, [other, file], True, address, 4) is None
    # A complete list owes the file; one that stopped at its bound does not.
    assert "returns the file listed below it" in _file_entry_gap(
        directory, [other], True, address, 4
    )
    assert _file_entry_gap(directory, [other], False, address, 4) is None
    # An entry that is returned is checked either way.
    for wrong in (
        _Listed("%C3%A9/%C3%A9.txt", 5),
        _Listed("%C3%A9/%C3%A9.txt", None, kind="directory"),
    ):
        for complete in (True, False):
            assert "as a file at its listed size 4" in _file_entry_gap(
                directory, [wrong], complete, address, 4
            )
    # The other spelling of the name is another entry.
    assert _file_entry_gap(
        directory, [_Listed("%C3%A9/e%CC%81.txt", 4)], True, address, 4
    ) is not None

    # The directory is owed as an entry that is not a file, under either
    # spelling of a directory address.
    for spelling in ("%C3%A9", "%C3%A9/"):
        top = [_Listed(spelling, None, kind="directory"), _Listed("a.txt", 2)]
        assert _directory_entry_gap(root, root, top, True, "%C3%A9", address) is None
    for lacking in ([_Listed("a.txt", 2)], [_Listed("%C3%A9", 4)], []):
        gap = _directory_entry_gap(root, root, lacking, True, "%C3%A9", address)
        assert gap is not None and "returns the directory %C3%A9" in gap
        assert address in gap
        assert _directory_entry_gap(root, root, lacking, False, "%C3%A9", address) is None
    # A lower directory is compared by its whole key below the root.
    lower = [_Listed("a/%C3%A9", None, kind="directory")]
    assert _directory_entry_gap(root, root + "a/", lower, True, "a/%C3%A9", address) is None
    assert _directory_entry_gap(root, root + "a/", lower, True, "%C3%A9", address) is not None


class _Listing:
    """The answer of a one-level list."""

    def __init__(self, items: list[_Listed], truncated: bool = False) -> None:
        self.items = items
        self.truncated = truncated


class _TreeLayer:
    """A layer over a fixed set of files: one-level lists, stat and read,
    each recorded. A directory is listed without a trailing ``/``."""

    def __init__(self, files: list[_Listed]) -> None:
        self.files = {file.address: file for file in files}
        #: Addresses a one-level list leaves out.
        self.omitted: set[str] = set()
        #: Addresses whose stat reports another size than the listing.
        self.resized: set[str] = set()
        #: Directories whose list stops at its bound, with nothing returned.
        self.cut_short: set[str] = set()
        self.listed: list[str] = []
        self.statted: list[str] = []
        self.read: list[str] = []

    async def list(self, directory: str, max_results: int) -> _Listing:
        assert max_results == MAX_DISCOVERY_ENTRIES
        self.listed.append(directory)
        if directory in self.cut_short:
            return _Listing([], truncated=True)
        entries: dict[str, _Listed] = {}
        for address, file in self.files.items():
            if not address.startswith(directory):
                continue
            name, below, _rest = address[len(directory) :].partition("/")
            child = directory + name
            if child in self.omitted:
                continue
            entries[child] = (
                _Listed(child[len(_DISCOVERY_ROOT) :], None, kind="directory")
                if below
                else file
            )
        return _Listing(list(entries.values()))

    def _file(self, address: str) -> _Listed:
        listed, _query, pin = address.partition("?")
        file = self.files[listed]
        assert pin == (f"revision={file.version}" if file.version else ""), (
            f"{address} is pinned at the version the listing gave"
        )
        return file

    async def stat(self, address: str) -> _Listed:
        self.statted.append(address)
        file = self._file(address)
        if file.address in self.resized:
            return _Listed(file.address[len(_DISCOVERY_ROOT) :], file.size + 1)
        return file

    async def read_bytes(self, address: str, max_bytes: int) -> tuple[bytes, _Listed]:
        assert max_bytes == MAX_READ_OBJECT_BYTES
        self.read.append(address)
        file = self._file(address)
        return bytes(file.size), file


def _tree_target(layer: _TreeLayer) -> Target:
    return Target(
        HUGGINGFACE_PUBLIC_BUCKET, "default", "live", _DISCOVERY_ROOT, _FlatCaps(), layer
    )


async def _walk_tree(layer: _TreeLayer, items: list[_Listed]) -> int:
    """Pick and walk ``items`` as the scenario does, with a list of the root
    made first."""
    target = _tree_target(layer)
    top = await layer.list(_DISCOVERY_ROOT, max_results=MAX_DISCOVERY_ENTRIES)
    layer.listed.clear()
    picked = _non_ascii_files(target, items, False, "s")
    return await _walk_non_ascii_files(target, picked, top.items, not top.truncated)


async def test_the_non_ascii_walk_reads_each_name_and_lists_each_directory_once() -> None:
    root = _DISCOVERY_ROOT
    items = _non_ascii_items()
    # One name is listed at a version, as a repository lists every file.
    russian = next(item for item in items if item.size == 230)
    russian.version = "c0ffee"
    layer = _TreeLayer(items)

    assert await _walk_tree(layer, items) == 0

    keys = [key for _name, key, _size in _NON_ASCII_NAMES]
    walked = [root + keys[1], root + keys[0], root + keys[3], root + keys[2]]
    pinned = [*walked[:3], walked[3] + "?revision=c0ffee"]
    assert layer.statted == pinned
    assert layer.read == pinned
    # The two directories above each name, the lower one first; the root is
    # not listed again.
    assert layer.listed == [
        root + "espa%C3%B1ol/a%C3%B1o%20nuevo/",
        root + "espa%C3%B1ol/",
        root + "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/",
        root + "fran%C3%A7ais/",
        root + "nfd/cafe%CC%81/",
        root + "nfd/",
        root + "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0/",
        root + "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/",
    ]

    # Two names in one directory list it once.
    sibling = _Listed("espa%C3%B1ol/a%C3%B1o%20nuevo/ma%C3%B1ana.txt", 7)
    both = [*items, sibling]
    layer = _TreeLayer(both)
    assert await _walk_tree(layer, both) == 0
    assert len(layer.read) == 5
    assert len(layer.listed) == 8


async def test_the_non_ascii_walk_fails_on_a_name_a_layer_mishandles() -> None:
    root = _DISCOVERY_ROOT
    items = _non_ascii_items()
    french = root + _NON_ASCII_NAMES[0][1]
    decomposed_directory = root + "nfd/cafe%CC%81"

    layer = _TreeLayer(items)
    layer.resized.add(french)
    with pytest.raises(AssertionError, match="stat size of the non-ASCII key"):
        await _walk_tree(layer, items)

    # The file missing from the list of its own directory.
    layer = _TreeLayer(items)
    layer.omitted.add(french)
    with pytest.raises(AssertionError, match="returns the file listed below it") as lost:
        await _walk_tree(layer, items)
    assert french in str(lost.value)

    # A directory missing from the list of the directory that holds it, and
    # one missing from the root.
    for omitted, holder in ((decomposed_directory, root + "nfd/"), (root + "nfd", root)):
        layer = _TreeLayer(items)
        top = await layer.list(root, max_results=MAX_DISCOVERY_ENTRIES)
        layer.omitted.add(omitted)
        target = _tree_target(layer)
        picked = _non_ascii_files(target, items, False, "s")
        with pytest.raises(AssertionError, match="returns the directory") as gone:
            await _walk_non_ascii_files(
                target,
                picked,
                [item for item in top.items if item.address != omitted],
                True,
            )
        assert f"a one-level list of {holder} " in str(gone.value)

    # A list that stopped at its bound owes neither.
    layer = _TreeLayer(items)
    layer.cut_short.update({root + "nfd/", decomposed_directory + "/"})
    assert await _walk_tree(layer, items) == 0
    assert len(layer.read) == 4


async def test_the_non_ascii_walk_stops_listing_at_its_bound_and_still_reads() -> None:
    # Eight names, each below three directories of its own: twenty-four
    # directories to list, beside the root.
    items = [
        _Listed(f"%C3%A9{index}/d/e/%C3%A9.txt", 4) for index in range(MAX_NON_ASCII_FILES)
    ]
    layer = _TreeLayer(items)

    unlisted = await _walk_tree(layer, items)

    assert len(layer.listed) == MAX_NON_ASCII_DIRECTORY_LISTS
    assert len(set(layer.listed)) == MAX_NON_ASCII_DIRECTORY_LISTS
    assert unlisted == 3 * MAX_NON_ASCII_FILES - MAX_NON_ASCII_DIRECTORY_LISTS
    # The first name's directories were all listed, and every name was read.
    assert layer.listed[:3] == [
        _DISCOVERY_ROOT + "%C3%A90/d/e/",
        _DISCOVERY_ROOT + "%C3%A90/d/",
        _DISCOVERY_ROOT + "%C3%A90/",
    ]
    assert layer.statted == [item.address for item in items]
    assert layer.read == [item.address for item in items]


@pytest.mark.parametrize("length", [3, 4, 5, 6, 200, 524288, 3 * 1024 * 1024])
def test_the_middle_third_excludes_both_ends_of_the_body(length: int) -> None:
    start, end_inclusive = _middle_third(length)
    assert 0 < start <= end_inclusive < length - 1


def test_a_xet_hash_is_sixty_four_lowercase_hex_characters() -> None:
    assert is_xet_hash("a1" * 32)
    assert not is_xet_hash("A1" * 32)
    assert not is_xet_hash("a" * 63)
    assert not is_xet_hash("a" * 65)
    assert not is_xet_hash("g" * 64)
    assert not is_xet_hash("0f" * 20)
    assert not is_xet_hash("a" * 64 + "\n")
    assert not is_xet_hash("")
    assert not is_xet_hash(None)


def test_the_huggingface_write_row_excludes_only_the_metadata_scenarios() -> None:
    (row,) = [
        row
        for row in COVERAGE_BASELINE
        if row.backend == HUGGINGFACE_WRITE and row.access == "default"
    ]
    assert row.origin == "live" and row.write_family
    assert row.scenarios == ("hf_commit_message_lands",)
    assert set(row.excluded_scenarios) == {
        "update_metadata",
        "attribution_round_trip",
        "message_annotation",
    }
    for name in CORE_OBJECT_SCENARIOS:
        assert row.requires(name) == (name not in row.excluded_scenarios), name
    assert row.requires("write_stream")

    (versioned,) = [
        row
        for row in COVERAGE_BASELINE
        if row.backend == HUGGINGFACE_WRITE and row.access == "versioned"
    ]
    assert versioned.origin == "live" and not versioned.write_family
    assert versioned.scenarios == ("list_versions", "get_latest_version")
    assert versioned.excluded_scenarios == ()


def test_an_unreadable_commit_history_excludes_only_the_scenarios_that_read_it() -> None:
    assert COMMIT_HISTORY_SCENARIOS == ("list_versions", "hf_commit_message_lands")
    declared = COMMIT_HISTORY_UNREADABLE
    owed = {
        scenario
        for row in COVERAGE_BASELINE
        if row.backend == HUGGINGFACE_WRITE
        for scenario in (*CORE_OBJECT_SCENARIOS, *row.scenarios)
        if row.requires(scenario)
    }
    for scenario in COMMIT_HISTORY_SCENARIOS:
        why = _commit_history_exclusion_from(HUGGINGFACE_WRITE, scenario, declared)
        # The skip line has to say which variable took the scenario away.
        assert why is not None and HUGGINGFACE_WRITE_COMMIT_HISTORY in why
        assert _commit_history_exclusion_from(HUGGINGFACE_WRITE, scenario, None) is None
        for backend in BACKENDS:
            if backend != HUGGINGFACE_WRITE:
                assert _commit_history_exclusion_from(backend, scenario, declared) is None
        assert scenario in owed
    still_owed = owed.difference(COMMIT_HISTORY_SCENARIOS)
    assert "get_latest_version" in still_owed and len(still_owed) > 10
    for scenario in still_owed:
        assert _commit_history_exclusion_from(HUGGINGFACE_WRITE, scenario, declared) is None


@pytest.mark.parametrize("value", ["readable", "Unreadable", "1", "true", " unreadable"])
def test_a_misspelt_commit_history_declaration_is_refused(value: str) -> None:
    for backend in ("file", HUGGINGFACE_WRITE):
        with pytest.raises(RuntimeError, match=HUGGINGFACE_WRITE_COMMIT_HISTORY):
            _commit_history_exclusion_from(backend, "list_versions", value)


def test_a_declared_exclusion_is_a_skip_the_baseline_allows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Under a bare selector both rows are enforced: a history-reading scenario
    fails when it skips, unless the run declared the history unreadable."""
    monkeypatch.setenv("OVSTORAGE_REQUIRE_LIVE_BACKENDS", HUGGINGFACE_WRITE)
    monkeypatch.delenv("OVSTORAGE_REQUIRE_HERMETIC_BACKENDS", raising=False)
    monkeypatch.delenv(HUGGINGFACE_WRITE_COMMIT_HISTORY, raising=False)
    for access, scenario in (("versioned", "list_versions"), ("default", "hf_commit_message_lands")):
        with pytest.raises(pytest.fail.Exception, match="coverage baseline"):
            skip(HUGGINGFACE_WRITE, access, scenario, "why")
    monkeypatch.setenv(HUGGINGFACE_WRITE_COMMIT_HISTORY, COMMIT_HISTORY_UNREADABLE)
    for access, scenario in (("versioned", "list_versions"), ("default", "hf_commit_message_lands")):
        with pytest.raises(pytest.skip.Exception, match="SKIPPED"):
            skip(HUGGINGFACE_WRITE, access, scenario, "why")
    # The declaration lifts nothing else.
    with pytest.raises(pytest.fail.Exception, match="coverage baseline"):
        skip(HUGGINGFACE_WRITE, "versioned", "get_latest_version", "why")
    with pytest.raises(pytest.fail.Exception, match="coverage baseline"):
        skip(HUGGINGFACE_WRITE, "default", "write_stat_read", "why")


def test_hub_storage_class_reads_the_two_etag_shapes() -> None:
    assert hub_storage_class("a" * 64) == HUB_STORAGE_LFS
    assert hub_storage_class("0123456789abcdefABCD" * 2) == HUB_STORAGE_INLINE
    for other in (None, "", "a" * 39, "a" * 41, "g" * 40, '"' + "a" * 38 + '"'):
        assert hub_storage_class(other) is None, other


def _repository_stream_prefix_bytes() -> int:
    """The Hugging Face plugin's read-ahead for a streamed repository write.

    Read from the plugin's own declaration, so a change of the read-ahead
    reaches the pin below instead of leaving it comparing two copies.
    """
    source = (
        pathlib.Path(__file__).resolve().parents[3]
        / "ovstorage-cloud/ovstorage-plugin-huggingface/src/backend/repo_stream.rs"
    ).read_text(encoding="utf-8")
    found = re.findall(
        r"^pub const REPOSITORY_STREAM_PREFIX_BYTES: usize = ([0-9_ *]+);", source, re.MULTILINE
    )
    assert len(found) == 1, found
    return math.prod(int(factor.replace("_", "")) for factor in found[0].split("*"))


def test_the_streamed_payload_outgrows_the_repository_read_ahead() -> None:
    """More than the plugin's read-ahead on the write target, eight mebibytes
    elsewhere, one when fast."""
    read_ahead = _repository_stream_prefix_bytes()
    assert read_ahead == 10 * (1 << 20), "the value the scenario docs quote"
    assert streamed_chunk_count(HUGGINGFACE_WRITE, False) * (1 << 20) > read_ahead, (
        "write_stream no longer outgrows the plugin's read-ahead on the Hugging Face write "
        "target: the stream would be written as plain bytes and the streamed upload path "
        "would go untested"
    )
    for backend in BACKENDS:
        assert streamed_chunk_count(backend, True) == 1
        if backend != HUGGINGFACE_WRITE:
            assert streamed_chunk_count(backend, False) == 8


def test_emulator_requests_are_isolated_from_ambient_live_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    """Dedicated endpoints add emulator requests without replacing live ones."""
    monkeypatch.setenv("OVSTORAGE_AZURITE_ENDPOINT", "http://127.0.0.1:10000")
    monkeypatch.setenv("OVSTORAGE_AZURE_ACCOUNT", "live-account")
    monkeypatch.setenv("OVSTORAGE_AZURE_CONTAINER", "live-container")
    monkeypatch.setenv("OVSTORAGE_AZURE_ACCOUNT_KEY", "live-secret")
    monkeypatch.setenv("OVSTORAGE_FAKE_GCS_ENDPOINT", "http://127.0.0.1:4443")
    monkeypatch.setenv("OVSTORAGE_GCS_BUCKET", "live-bucket")
    monkeypatch.setenv("OVSTORAGE_GCS_SERVICE_ACCOUNT_KEY", "live-secret")

    requests = _resolve_requests(tmp_path)
    azure_emulator = next(
        request
        for request in requests
        if request.backend == "azure" and request.origin == "emulator"
    )
    gcs_emulator = next(
        request
        for request in requests
        if request.backend == "gcs" and request.origin == "emulator"
    )

    assert azure_emulator.credentials == {"account_key": AZURITE_ACCOUNT_KEY}
    assert gcs_emulator.credentials == {}
    assert any(request.backend == "azure" and request.origin == "live" for request in requests)
    assert any(request.backend == "gcs" and request.origin == "live" for request in requests)


@pytest.mark.parametrize("token_var", [None, "HF_TOKEN", "OVSTORAGE_HUGGINGFACE_TOKEN"])
def test_the_huggingface_read_target_carries_no_credential(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, token_var: str | None
) -> None:
    """The live Hugging Face target is an anonymous read fixture whatever the
    shell holds.

    Its baseline row owns the read-only scenarios, which self-skip on a
    write-capable target, and a baselined skip fails the run; so the resolved
    request pins ``read_only`` as a bool the TOML renders as ``true``. It
    reads no token variable, and the host fills no absent credential from a
    plugin's descriptor default, so the empty credentials table the TOML ends
    with is an anonymous connection.
    """
    monkeypatch.setenv("OVSTORAGE_HUGGINGFACE_REPO_ID", "acme/demo")
    monkeypatch.setenv("OVSTORAGE_HUGGINGFACE_REPO_TYPE", "dataset")
    monkeypatch.delenv("OVSTORAGE_HUGGINGFACE_REVISION", raising=False)
    for name in ("HF_TOKEN", "OVSTORAGE_HUGGINGFACE_TOKEN"):
        if name == token_var:
            monkeypatch.setenv(name, "hf_synthetic")
        else:
            monkeypatch.delenv(name, raising=False)

    (request,) = [
        request for request in _resolve_requests(tmp_path) if request.backend == "huggingface"
    ]
    assert (request.access, request.origin) == ("default", "live")
    assert request.config == {"repo_id": "acme/demo", "repo_type": "dataset", "read_only": True}
    assert request.credentials == {}

    text = _stack_config_toml(
        "huggingface", "huggingface:live", request.config, request.credentials, {}
    )
    assert '"read_only" = true' in text
    assert "hf_synthetic" not in text
    assert text.endswith("[ovstorage.connections.credentials]\n")


def test_live_and_hermetic_requirements_select_different_origins() -> None:
    required = [("azure", None)]
    assert _preferred_origin_from("azure", "default", required, []) == "live"
    assert _preferred_origin_from("azure", "default", [], required) == "emulator"
    assert _preferred_origin_from("file", "default", [], [("file", None)]) == "local"


def test_forbid_rejects_live_request_beside_emulator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", "azure")
    requests = [
        ResolvedRequest("azure", "default", "emulator", {}, {}),
        ResolvedRequest("azure", "default", "live", {}, {"account_key": "secret"}),
    ]
    with pytest.raises(pytest.fail.Exception, match="azure:default:live"):
        _forbid_resolved(requests)


def test_forbid_failure_shows_no_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    # The guard fires in a shell that holds live credentials, so what it
    # prints must not carry them: neither the failure nor a request's repr,
    # which is what pytest shows for the arguments of a failing frame.
    monkeypatch.setenv("OVSTORAGE_FORBID_LIVE_BACKENDS", "s3,huggingface-write")
    requests = [
        ResolvedRequest(
            "s3",
            "default",
            "live",
            {"bucket": "a-bucket"},
            {"aws_access_key_id": "made-up-key-id", "aws_secret_access_key": "made-up-secret"},
        ),
        ResolvedRequest(
            "huggingface-write", "default", "live", {}, {"token": "made-up-hub-token"}
        ),
    ]
    with pytest.raises(pytest.fail.Exception) as failure:
        _forbid_resolved(requests)
    assert failure.value.pytrace is False
    shown = f"{failure.value.msg} {requests!r}"
    assert "s3:default:live" in shown
    assert "a-bucket" in shown
    for secret in ("made-up-key-id", "made-up-secret", "made-up-hub-token"):
        assert secret not in shown
    assert requests[0].credentials["aws_secret_access_key"] == "made-up-secret"
