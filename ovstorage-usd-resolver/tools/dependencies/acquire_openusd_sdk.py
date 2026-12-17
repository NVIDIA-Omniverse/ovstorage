# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Acquire the exact OpenUSD SDK used to validate the 0.1 source release."""

# This tool owns the pinned package identities and the .ovs-openusd-sdk.json
# provenance marker. packman_archive performs the fetch, hash check,
# extraction, reparse-symlink restoration and marker writing.

from __future__ import annotations

import argparse
import platform
import sys
from pathlib import Path
from dataclasses import dataclass

if __package__:
    from . import packman_archive
else:
    import packman_archive


PACKAGE_VERSION = "0.25.11.kit.4-gl.21081"


@dataclass(frozen=True)
class Package:
    platform: str
    sha256: str
    version: str = PACKAGE_VERSION
    base_url: str = "https://d4i3qtqj3r0z5.cloudfront.net"
    flavor: str = "nopy"
    config: str = "release"
    abi: str = ""
    # Split-library SDKs specify None and list their libraries in extra_required.
    monolithic: str | None = "ov_25.11usd_ms"
    extra_required: tuple[str, ...] = ()
    name: str = ""

    def __post_init__(self) -> None:
        if not self.abi:
            object.__setattr__(self, "abi", self.platform)
        if not self.name:
            object.__setattr__(self, "name",
                               f"usd.nopy.{self.abi}.ov-full-monolithic.{self.config}")
        if not self.extra_required and self.flavor == "nopy" and self.platform.startswith("windows-"):
            object.__setattr__(self, "extra_required", ("lib/tbb.lib", "bin/tbb12.dll"))

    @property
    def identity(self) -> packman_archive.ArchiveIdentity:
        return packman_archive.ArchiveIdentity(self.name, self.version, self.sha256, self.base_url)

    @property
    def archive_name(self) -> str:
        return self.identity.archive_name

    @property
    def url(self) -> str:
        return self.identity.url

    @property
    def provenance(self) -> dict[str, str]:
        result = self.identity.provenance
        # Keep existing nopy receipts/evidence valid without rewriting SDKs.
        if self.flavor != "nopy":
            result.update(flavor=self.flavor, config=self.config, abi=self.abi)
        return result

    @property
    def marker(self) -> packman_archive.Marker:
        return packman_archive.Marker(PROVENANCE_FILE, self.provenance)


PACKAGES = {
    "linux-x86_64": Package("manylinux_2_35_x86_64",
        "e89a24d8c7f9c315115204c40dbe0925e9689c8e3f330df12d44a05f6ee7745d"),
    "linux-aarch64": Package("manylinux_2_35_aarch64",
        "b808bca4f7202dd0dc38ead625c170d8da4ed3f0addb3f65f84c1e9ce0d36f58"),
    "windows-x86_64": Package("windows-x86_64",
        "4413994b5324eb3f830f8735a909aac2441ac1c4f8f84d87d5fb8f5e010d3bdb"),
}
PROVENANCE_FILE = ".ovs-openusd-sdk.json"

AcquisitionError = packman_archive.ArchiveError


def host_target() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    target = f"{system}-{machine}"
    if target not in PACKAGES:
        raise AcquisitionError(
            f"no qualified Kit OpenUSD package for {target}; supported SDK targets: "
            + ", ".join(PACKAGES))
    return target


def _validate_sdk(root: Path, package: Package, *, require_provenance: bool) -> None:
    windows = package.platform.startswith("windows-")
    required = (
        "pxrConfig.cmake",
        "cmake/pxrTargets.cmake",
        "include/pxr/usd/ar/resolver.h",
    )
    if package.monolithic is not None:
        library = f"{package.monolithic}.dll" if windows else f"lib{package.monolithic}.so"
        required += (f"lib/{library}",)
        if windows:
            required += (f"lib/{package.monolithic}.lib",)
    required += package.extra_required
    packman_archive.require_files(root, required)
    if not windows and not (root / "lib" / "libtbb.so").is_symlink():
        raise AcquisitionError("SDK shared-library links were not restored")
    if require_provenance:
        packman_archive.verify_marker(root, package.marker)


def acquire(output: Path, archive_cache: Path | None = None,
            target: str | None = None, package: Package | None = None) -> None:
    if package is None:
        package = PACKAGES[target or host_target()]

    result = packman_archive.install(
        output, package.identity, archive_cache=archive_cache, marker=package.marker,
        validate=lambda root: _validate_sdk(root, package, require_provenance=False),
    )
    if result.reused:
        print(f"OpenUSD SDK already present: {result.output}")
        return
    print(f"OpenUSD SDK: {result.output}")
    print(f"Package:     {package.name}@{package.version}")
    print(f"Links fixed: {result.repaired_links}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(".deps/openusd") / PACKAGE_VERSION,
        help="SDK destination (default: .deps/openusd/<package-version>)",
    )
    parser.add_argument(
        "--archive-cache",
        type=Path,
        help="optional persistent path for the verified downloaded archive",
    )
    parser.add_argument(
        "--target", choices=tuple(PACKAGES),
        help="SDK target (default: native host); explicit selection acquires only, "
             "it does not configure a cross compiler",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        acquire(args.output, args.archive_cache, args.target)
    except AcquisitionError as exc:
        print(f"OpenUSD SDK acquisition failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
