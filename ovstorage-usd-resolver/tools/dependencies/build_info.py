# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Verify the build-info.json and runtime files in a resolver distribution."""
from collections import Counter
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import sysconfig
import zipfile

from . import build_identity


def _field(obj, name, kind, prefix=""):
    value = obj.get(name) if isinstance(obj, dict) else None
    if type(value) is not kind:
        raise ValueError(f"expected {prefix}{name} to be {kind.__name__}")
    return value


def _safe_path(name):
    return (not PureWindowsPath(name).drive and "\\" not in name and "\0" not in name
            and all(part not in ("", ".", "..") for part in name.split("/")))


def _check(data, digest, wheel, platform):
    try:
        info = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid build-info.json: {exc}") from exc
    if _field(info, "schema", int) != 1:
        raise ValueError("expected build-info.json schema 1")
    _field(info, "api_version", int)
    for name in ("resolver_version", "flavour"):
        _field(info, name, str)
    usd = _field(info, "openusd", dict)
    for name in ("package", "version", "library_name", "build_id"):
        _field(usd, name, str, "openusd.")
    if not build_identity.is_identity(usd["build_id"]) or usd["build_id"].startswith("sha256:"):
        raise ValueError("expected openusd.build_id to be a recorded OpenUSD identity")
    layout = usd.get("layout", "split" if info["flavour"] == "kit-stock" else "monolithic")
    if layout == "split":
        if "layout" not in usd:
            raise ValueError("expected openusd.layout for a split OpenUSD package")
        ar = _field(usd, "ar", dict, "openusd.")
        ar_name = _field(ar, "library_name", str, "openusd.ar.")
        ar_id = _field(ar, "build_id", str, "openusd.ar.")
        if not ar_name or ar_name == usd["library_name"]:
            raise ValueError("expected a distinct openusd.ar.library_name")
        if not build_identity.is_identity(ar_id) or ar_id.startswith("sha256:"):
            raise ValueError("expected openusd.ar.build_id to be a recorded OpenUSD identity")
    elif layout != "monolithic" or "ar" in usd:
        raise ValueError("invalid openusd.layout or unexpected openusd.ar")
    storage = _field(info, "ovstorage", dict)
    _field(storage, "version", str, "ovstorage.")
    _field(storage, "plugin_abi", int, "ovstorage.")
    if wheel is None:
        wheel = "python_native_abi" in info
    # The target platform, never the receipt, chooses which libraries are digest-checked.
    target = (platform or sysconfig.get_platform()).replace("-", "_")
    if target == "win_amd64":
        library, identity_prefix = "lib/{}.dll", "pe-"
    elif target in ("linux_x86_64", "linux_aarch64"):
        library, identity_prefix = "lib/lib{}.so", "gnu-build-id:"
    elif target.startswith("macosx_") and not wheel:
        library, identity_prefix = "lib/lib{}.dylib", "macho-uuid:"
    else:
        raise ValueError(f"unsupported {'wheel ' if wheel else ''}platform: {target}")
    if not usd["build_id"].startswith(identity_prefix):
        raise ValueError(f"openusd.build_id does not match {'wheel ' if wheel else ''}platform {target}: "
                         f"{usd['build_id']}")
    required = {library.format("ovstorage_usd_resolver_core"), library.format("ovstorage_usd_resolver"),
                "plugin/plugInfo.json"}
    if wheel:
        required.add(library.format("ovstorage_usd_resolver_python"))
    recorded = {}
    for index, entry in enumerate(_field(info, "runtime_files", list)):
        prefix = f"runtime_files[{index}]."
        name = _field(entry, "path", str, prefix)
        if not _safe_path(name):
            raise ValueError(f"unsafe {prefix}path: {name!r}")
        expected = _field(entry, "sha256", str, prefix)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
            raise ValueError(f"invalid SHA-256 digest for {name}")
        if name in recorded:
            raise ValueError(f"duplicate runtime_files path: {name}")
        recorded[name] = expected.lower()
    if required != recorded.keys():
        missing = sorted(required - recorded.keys())
        extra = sorted(recorded.keys() - required)
        raise ValueError(f"invalid runtime_files inventory: missing {missing}, unexpected {extra}")
    for name, expected in recorded.items():
        if digest(name) != expected:
            raise ValueError(f"SHA-256 digest mismatch for {name}")
    return info


def check(runtime_dir, *, wheel=None, platform=None):
    """Verify files relative to the manifest, including symlink containment."""
    def regular_file(name):
        path = (root / name).resolve()
        if not path.is_relative_to(root):
            raise ValueError(f"{name} escapes the runtime directory")
        if not path.is_file():
            raise ValueError(f"{name} is missing or not a regular file")
        return path

    def digest(name):
        checksum = hashlib.sha256()
        with regular_file(name).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                checksum.update(chunk)
        return checksum.hexdigest()

    try:
        root = Path(runtime_dir).resolve()
        _check(regular_file("build-info.json").read_bytes(), digest, wheel, platform)
    except (OSError, RuntimeError) as exc:
        raise ValueError(str(exc)) from exc


def check_archive(names, read, manifest, *, wheel=None, platform=None):
    """Verify a zip member view (e.g. ZipFile.namelist() and ZipFile.read) and return the receipt.

    manifest is the exact member path of the package's build-info.json. Other members with that
    file name, such as an example's, are not the receipt.
    """
    members = Counter(names)
    if not _safe_path(manifest) or manifest.split("/")[-1] != "build-info.json":
        raise ValueError(f"unsafe manifest path: {manifest!r}")
    prefix = manifest.removesuffix("build-info.json")

    def member(name):
        if not members[name]:
            raise ValueError(f"missing archive member {name}")
        if members[name] != 1:
            raise ValueError(f"duplicate archive member {name}")
        try:
            return read(name)
        except (OSError, KeyError, RuntimeError, zipfile.BadZipFile) as exc:
            raise ValueError(f"cannot read {name}: {exc}") from exc

    return _check(member(manifest), lambda name: hashlib.sha256(member(prefix + name)).hexdigest(), wheel, platform)
