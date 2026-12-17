# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fetch a known MDL module and texture tree for a renderer's search path."""

import asyncio
import sys
from pathlib import Path

from read_cloud_objects import build_storage, fetch_tree


async def main():
    config, base, manifest, output = sys.argv[1:]
    storage = await build_storage(config)
    await fetch_tree(storage, base, Path(manifest).read_text().splitlines(), output)
    print(f"MDL search root: {Path(output).resolve()}")


if __name__ == "__main__":
    asyncio.run(main())
