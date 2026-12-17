# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fetch an explicit USD dependency manifest, then open with usd-core."""

import asyncio
import sys
import tempfile
from pathlib import Path

from pxr import Usd
from read_cloud_objects import build_storage, destination, fetch_tree


async def main():
    config, base, manifest, stage_path = sys.argv[1:]
    paths = Path(manifest).read_text().splitlines()
    if stage_path not in paths:
        raise ValueError("root stage must be included in the manifest")
    storage = await build_storage(config)
    with tempfile.TemporaryDirectory(prefix="ovstorage-usd-") as directory:
        await fetch_tree(storage, base, paths, directory)
        stage = Usd.Stage.Open(str(destination(directory, stage_path)))
        if stage is None:
            raise RuntimeError("USD could not open the fetched stage")
        print(f"default prim: {stage.GetDefaultPrim().GetPath()}")
        for prim in stage.Traverse():
            print(f"prim: {prim.GetPath()}")
        # Keep the tree alive for all subsequent stage/asset reads.


if __name__ == "__main__":
    asyncio.run(main())
