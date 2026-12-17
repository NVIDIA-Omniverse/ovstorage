# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Read configured cloud addresses with one stack (pip install ovstorage)."""

import asyncio
import json
import os
import sys
from pathlib import Path, PureWindowsPath
from urllib.parse import quote, urlsplit, urlunsplit

import ovstorage
from ovstorage.plugin import PluginBackend
from ovstorage.redirect_follower import RedirectFollower
from ovstorage.retry import Retry
from ovstorage.router import Router


async def build_storage(config_path):
    """Non-secret config is JSON; credential values come from named env vars."""
    declarations = json.loads(Path(config_path).read_text())
    names = [f"provider_{i}" for i in range(len(declarations))]
    stack = (
        ovstorage.Stack(root="redirects")
        .with_registry(ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()]))
        .wrapper(RedirectFollower("redirects", "retry"))
        .wrapper(Retry("retry", "routes"))
        .router(Router("routes", names))
    )
    for name, declaration in zip(names, declarations):
        kind = declaration["kind"]
        request = ovstorage.ConnectionRequest(kind)
        for key, value in declaration["config"].items():
            request.add_config(key, ovstorage.ConfigValue.string(value))
        for key, variable in declaration.get("credential_env", {}).items():
            request.add_credential(key, ovstorage.SecretValue.bytes(os.environ[variable].encode()))
        stack = stack.backend(PluginBackend(kind, name)).connection(name, request)
    return await stack.build()


def destination(root, relative):
    """Accept a manifest path, never a URL, drive path, or parent traversal."""
    if (not relative or urlsplit(relative).scheme or urlsplit(relative).query
            or urlsplit(relative).fragment or "\\" in relative
            or PureWindowsPath(relative).drive or relative.startswith("/")
            or ".." in relative.split("/")):
        raise ValueError(f"not a safe relative asset path: {relative!r}")
    root = Path(root).resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or path == root:
        raise ValueError(f"asset escapes local root: {relative!r}")
    return path


def asset_address(base, relative):
    """Append a literal asset path, preserving e.g. an HF revision query."""
    parts = urlsplit(base)
    if not parts.scheme or not parts.netloc or parts.fragment:
        raise ValueError("base must be a remote directory URI")
    return urlunsplit(parts._replace(path=parts.path.rstrip("/") + "/" + quote(relative, safe="/")))


async def fetch_tree(storage, base, paths, root):
    """Copy leased files in chunks into a caller-owned relative tree."""
    import shutil

    # Validate the whole manifest before any writes or remote reads.
    targets = [(relative, destination(root, relative)) for relative in paths]
    for relative, target in targets:
        target.parent.mkdir(parents=True, exist_ok=True)
        async with await storage.materialize(asset_address(base, relative)) as local:
            with Path(local).open("rb") as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)


async def main():
    storage = await build_storage(sys.argv[1])
    for address in sys.argv[2:]:
        data, info = await storage.read_bytes(address, max_bytes=1024 * 1024)
        print(address, info.size, data[:80])


if __name__ == "__main__":
    asyncio.run(main())
