# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fetch, verify and install a Packman archive identified by name, version and SHA-256.

The library holds no package pins: callers name the archive, its content hash,
the layout it must have and the provenance marker it gets. Installation
verifies the archive hash before extraction, restores Windows symlink reparse
records that a Windows-packed archive leaves as placeholder files on POSIX
hosts, checks the caller's layout, writes the caller's marker and publishes
the tree with one rename, so an output directory is either complete or absent.

The SHA-256 is the only trust check. Extraction runs ``cmake -E tar``, which
refuses absolute and ``..`` member paths but follows a symlink member that an
earlier member created, so a pinned archive must be one the caller trusts as
much as code it would run.

Marker names starting with ``.ovs-`` belong to this repository's pinned
acquisition tools; CMake treats ``.ovs-openusd-sdk.json`` as the release
acquisition receipt. The command line refuses that prefix.

Library use:

    identity = ArchiveIdentity(name, version, sha256, base_url)
    install(output, identity, marker=Marker(".my-sdk.json", identity.provenance),
            validate=lambda root: require_files(root, ["lib/libexample.so"]))

Command-line use:

    python3 tools/dependencies/packman_archive.py --name NAME --version VERSION \\
        --sha256 HEX --base-url URL --output DIR [--archive-cache PATH] \\
        [--marker FILE] [--require RELPATH ...]
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request


DEFAULT_USER_AGENT = "ovstorage-usd-resolver-source-build"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RESERVED_MARKER_PREFIX = ".ovs-"
# A portable plain file name: no separators, no ":" (Windows streams) and no
# trailing "." or " ", which Windows strips, so no spelling aliases another
# name on any supported filesystem other than by letter case.
_MARKER_NAME_RE = re.compile(r"^\.?[A-Za-z0-9][A-Za-z0-9._-]*$")
_SYMLINK_REPARSE_TAG = 0xA000000C
_REPARSE_HEADER = struct.Struct("<IHHHHHHI")
# Symlink reparse records are well under this size; larger files are content.
_REPARSE_PLACEHOLDER_LIMIT = 4096


class ArchiveError(RuntimeError):
    """The archive could not be fetched, verified, extracted or validated."""


@dataclass(frozen=True)
class ArchiveIdentity:
    """The exact archive to install: Packman name, version and content hash."""

    name: str
    version: str
    sha256: str
    base_url: str

    @property
    def archive_name(self) -> str:
        return f"{self.name}@{self.version}.7z"

    @property
    def url(self) -> str:
        return f"{self.base_url.rstrip('/')}/{self.archive_name}"

    @property
    def provenance(self) -> dict[str, str]:
        return {"package": self.name, "version": self.version,
                "url": self.url, "sha256": self.sha256}


@dataclass(frozen=True)
class Marker:
    """A provenance file written at the install root with fixed JSON contents."""

    filename: str
    contents: Mapping[str, object]


@dataclass(frozen=True)
class InstallResult:
    output: Path
    repaired_links: int
    reused: bool


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(archive: Path, identity: ArchiveIdentity, *,
             user_agent: str = DEFAULT_USER_AGENT, attempts: int = 3) -> None:
    """Download to ``archive`` and publish it only when its SHA-256 matches."""
    archive.parent.mkdir(parents=True, exist_ok=True)
    partial = archive.with_name(archive.name + ".partial")
    request = urllib.request.Request(identity.url, headers={"User-Agent": user_agent})
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        partial.unlink(missing_ok=True)
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                with partial.open("wb") as output:
                    shutil.copyfileobj(response, output, length=1024 * 1024)
            break
        except Exception as exc:
            last_error = exc
            partial.unlink(missing_ok=True)
            if attempt < attempts:
                time.sleep(2 * attempt)
    else:
        raise ArchiveError(f"download failed after {attempts} attempts: {last_error}")

    actual = sha256_file(partial)
    if actual != identity.sha256:
        partial.unlink(missing_ok=True)
        raise ArchiveError(
            f"downloaded archive SHA-256 is {actual}, expected {identity.sha256}"
        )
    os.replace(partial, archive)


def fetch(archive: Path, identity: ArchiveIdentity, *,
          user_agent: str = DEFAULT_USER_AGENT) -> None:
    """Ensure ``archive`` holds the identified bytes.

    An existing file is verified and never replaced, so a corrupt cache or
    transferred artifact fails instead of being silently re-downloaded.
    """
    if not archive.is_file():
        download(archive, identity, user_agent=user_agent)
        return
    actual = sha256_file(archive)
    if actual != identity.sha256:
        raise ArchiveError(
            f"cached archive SHA-256 is {actual}, expected {identity.sha256}: {archive}"
        )


def extract(archive: Path, destination: Path) -> None:
    """Extract ``archive`` into the existing ``destination`` with ``cmake -E tar``."""
    cmake = shutil.which("cmake")
    if cmake is None:
        raise ArchiveError("cmake is required to extract the archive")
    completed = subprocess.run(
        [cmake, "-E", "tar", "xf", str(archive)],
        cwd=destination,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise ArchiveError(f"archive extraction failed: {detail}")


def reparse_symlink_target(data: bytes) -> str | None:
    """Return the sibling target of a Windows symlink reparse record.

    Returns None when ``data`` is not a symlink reparse record. Rejects absolute
    targets, ``..`` components and multi-component targets, so a restored link
    can only name a file in its own directory.
    """
    if len(data) < _REPARSE_HEADER.size:
        return None
    (
        tag,
        data_length,
        _reserved,
        substitute_offset,
        substitute_length,
        print_offset,
        print_length,
        _flags,
    ) = _REPARSE_HEADER.unpack_from(data)
    if tag != _SYMLINK_REPARSE_TAG:
        return None
    if data_length + 8 > len(data):
        raise ArchiveError("truncated Windows symlink reparse record")

    path_buffer = data[_REPARSE_HEADER.size : data_length + 8]
    offset = print_offset if print_length else substitute_offset
    length = print_length if print_length else substitute_length
    if offset + length > len(path_buffer) or length % 2:
        raise ArchiveError("invalid Windows symlink reparse record")
    try:
        target = path_buffer[offset : offset + length].decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise ArchiveError("invalid Windows symlink target encoding") from exc

    target_path = PurePosixPath(target.replace("\\", "/"))
    if target_path.is_absolute() or ".." in target_path.parts:
        raise ArchiveError(f"unsafe archive symlink target: {target}")
    if len(target_path.parts) != 1 or not target_path.name:
        raise ArchiveError(f"unsupported archive symlink target: {target}")
    return target_path.name


def restore_reparse_symlinks(root: Path) -> int:
    """Replace symlink reparse placeholder files under ``root`` with symlinks.

    Every target must already exist beside its link. Returns the number of
    links restored.
    """
    repaired = 0
    for path in sorted(root.rglob("*")):
        if (path.is_symlink() or not path.is_file()
                or path.stat().st_size > _REPARSE_PLACEHOLDER_LIMIT):
            continue
        target = reparse_symlink_target(path.read_bytes())
        if target is None:
            continue
        if not (path.parent / target).exists():
            raise ArchiveError(f"archive symlink target does not exist: {path} -> {target}")
        path.unlink()
        path.symlink_to(target)
        repaired += 1
    return repaired


def require_files(root: Path, relative_paths: Iterable[str | Path]) -> None:
    """Fail unless every relative path names a file under ``root``."""
    missing = [str(Path(name)) for name in relative_paths if not (root / name).is_file()]
    if missing:
        raise ArchiveError("missing required files: " + ", ".join(missing))


def write_marker(root: Path, marker: Marker) -> None:
    (root / marker.filename).write_text(
        json.dumps(dict(marker.contents), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def verify_marker(root: Path, marker: Marker) -> None:
    """Fail unless ``root`` holds ``marker`` with exactly the expected contents."""
    path = root / marker.filename
    try:
        recorded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ArchiveError(f"provenance is missing or invalid: {path}") from exc
    if recorded != dict(marker.contents):
        raise ArchiveError(f"provenance does not match the requested package: {path}")


def install(output: Path, identity: ArchiveIdentity, *,
            archive_cache: Path | None = None,
            marker: Marker | None = None,
            validate: Callable[[Path], None] | None = None,
            user_agent: str = DEFAULT_USER_AGENT) -> InstallResult:
    """Install the identified archive at ``output``.

    An existing ``output`` is validated and, when a marker is given, must
    already carry it; it is never modified. Otherwise the archive is fetched
    (or verified at ``archive_cache``), extracted next to ``output``, has its
    reparse symlinks restored, is validated, receives the marker and is
    renamed into place.
    """
    output = output.expanduser().resolve()
    if output.exists() and not output.is_dir():
        raise ArchiveError(f"output exists and is not a directory: {output}")
    if output.exists():
        if validate is not None:
            validate(output)
        if marker is not None:
            verify_marker(output, marker)
        return InstallResult(output, 0, True)

    output.parent.mkdir(parents=True, exist_ok=True)
    if shutil.which("cmake") is None:
        raise ArchiveError("cmake is required to extract the archive")

    with tempfile.TemporaryDirectory(prefix=f".{output.name}-", dir=output.parent) as temp:
        temp_root = Path(temp)
        archive = (
            archive_cache.expanduser().resolve()
            if archive_cache is not None
            else temp_root / identity.archive_name
        )
        fetch(archive, identity, user_agent=user_agent)

        staging = temp_root / "content"
        staging.mkdir()
        extract(archive, staging)
        repaired = restore_reparse_symlinks(staging)
        if validate is not None:
            validate(staging)
        if marker is not None:
            write_marker(staging, marker)
        os.replace(staging, output)
    return InstallResult(output, repaired, False)


def _sha256_argument(value: str) -> str:
    if not _SHA256_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("expected 64 lowercase hexadecimal digits")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fetch, verify and install a Packman archive by name, version and SHA-256."
    )
    parser.add_argument("--name", required=True, help="Packman package name")
    parser.add_argument("--version", required=True, help="Packman package version")
    parser.add_argument("--sha256", required=True, type=_sha256_argument,
                        help="expected SHA-256 of the archive")
    parser.add_argument("--base-url", required=True,
                        help="remote holding <name>@<version>.7z")
    parser.add_argument("--output", required=True, type=Path, help="install destination")
    parser.add_argument("--archive-cache", type=Path,
                        help="optional persistent path for the verified archive")
    parser.add_argument("--marker", metavar="FILE",
                        help="write the package identity as JSON to FILE at the "
                             "install root, and require it when reusing the output; "
                             f"names starting with {RESERVED_MARKER_PREFIX} are reserved")
    parser.add_argument("--require", action="append", default=[], metavar="RELPATH",
                        help="file that must exist after extraction (repeatable)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.marker is not None:
        if not _MARKER_NAME_RE.fullmatch(args.marker) or args.marker.endswith("."):
            print("--marker must be a plain file name of letters, digits, '.', '_' and '-'",
                  file=sys.stderr)
            return 2
        # Case-insensitive filesystems treat any casing as the reserved name.
        if args.marker.casefold().startswith(RESERVED_MARKER_PREFIX):
            print(f"--marker names starting with {RESERVED_MARKER_PREFIX} are reserved for "
                  "this repository's pinned acquisition tools", file=sys.stderr)
            return 2
    identity = ArchiveIdentity(args.name, args.version, args.sha256, args.base_url)
    marker = Marker(args.marker, identity.provenance) if args.marker else None
    try:
        result = install(
            args.output, identity, archive_cache=args.archive_cache, marker=marker,
            validate=lambda root: require_files(root, args.require),
        )
    except ArchiveError as exc:
        print(f"archive installation failed: {exc}", file=sys.stderr)
        return 1
    if result.reused:
        print(f"Archive already present: {result.output}")
    else:
        print(f"Installed:   {result.output}")
        print(f"Package:     {identity.name}@{identity.version}")
        print(f"Links fixed: {result.repaired_links}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
