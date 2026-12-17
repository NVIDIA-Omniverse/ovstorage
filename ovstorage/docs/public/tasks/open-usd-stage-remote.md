<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Open a USD stage from remote storage

Use this page when a USD scene or asset lives in remote storage and you want
to open it with `pxr` (`usd-core`) in Python.

There are two paths today:

- **Resolver path.** The preview [ovstorage USD resolver](https://github.com/NVIDIA-Omniverse/ovstorage)
  is source-only: resolver 0.1 targets ovstorage 0.4.x (minimum 0.4.0) and
  NVIDIA Kit OpenUSD 25.11 monolithic. Other USD SDKs and split-library builds
  require build-system work. A host supplies `OvStorageBridgeOptions` with
  either `layerHandle` (an `ovstorage_cxx17::Stack`) or `configPath` and a
  trusted `pluginDirectory`. The standalone resolver CLI accepts
  `--stack-config <ovstorage.toml>`. The default build advertises `s3`, `http`,
  `https`, and `hf`; remote identifiers also need a route in that stack.
  OpenUSD selects the chained primary resolver automatically unless the host
  selects another with `ArSetPreferredResolver`; local paths pass through to
  the default filesystem resolver. Follow the resolver repository's source
  build guide and `examples/embed_resolver` for bridge installation, plugin
  discovery, context binding, and `UsdStage::Open`. This is not a `usd-core`
  wheel integration.
- **Interim Python path.** Fetch the stage and its relative dependencies with
  the released `ovstorage` package, preserve their relative layout locally,
  then open that local root with `usd-core`. The example below is this path.

## Example

```sh
pip install ovstorage usd-core
```

```python
import asyncio
import functools
import http.server
import tempfile
import threading
from pathlib import Path

import ovstorage
from ovstorage.plugin import PluginBackend
from ovstorage.redirect_follower import RedirectFollower
from ovstorage.router import Router
from pxr import Usd

SCENE = """#usda 1.0
(
    defaultPrim = "World"
)

def Xform "World"
{
    def Sphere "Ball"
    {
        double radius = 2
    }
}
"""


async def main() -> None:
    # Serve a small scene from a temporary directory on 127.0.0.1.
    with tempfile.TemporaryDirectory(prefix="ovstorage-usd-") as directory:
        Path(directory, "scene.usda").write_text(SCENE)
        handler = functools.partial(
            http.server.SimpleHTTPRequestHandler, directory=directory
        )
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}/"

        try:
            registry = ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()])
            request = ovstorage.ConnectionRequest("http")
            request.add_config("root_url", ovstorage.ConfigValue.string(base))
            storage = await (
                ovstorage.Stack(root="redirects")
                .with_registry(registry)
                .wrapper(RedirectFollower("redirects", "routes"))
                .router(Router("routes", ["backend"]))
                .backend(PluginBackend("http", "backend"))
                .connection("backend", request)
                .build()
            )

            # Fetch the scene bytes and write them to a local file for usd-core.
            data, _info = await storage.read_bytes(base + "scene.usda")
            local = Path(directory, "local-scene.usda")
            local.write_bytes(data)

            stage = Usd.Stage.Open(str(local))
            print(f"default prim: {stage.GetDefaultPrim().GetPath()}")
            for prim in stage.Traverse():
                print(f"prim: {prim.GetPath()}")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    asyncio.run(main())
```

Expected output:

```text
default prim: /World
prim: /World
prim: /World/Ball
```

## Use an S3 or Hugging Face source

Download [open_usd_stage.py](examples/open_usd_stage.py) and
[read_cloud_objects.py](examples/read_cloud_objects.py) into the same directory.
Use `cloud.json` from [Read remote objects](read-remote-objects.md#read-s3-azure-gcs-and-hugging-face-in-one-program),
keeping only the connections you need. Install `ovstorage usd-core`.

Create a manifest `assets.txt` listing the root and **all** known dependencies
relative to the remote directory (including nested layer, texture and MDL
assets, where applicable):

```text
scene.usda
geometry/mesh.usdc
textures/albedo.png
```

For objects already uploaded with that layout, either command fetches the tree
and opens its local root stage:

```sh
python open_usd_stage.py cloud.json s3://my-bucket/scenes/demo/ assets.txt scene.usda
python open_usd_stage.py cloud.json 'hf://datasets/my-org/my-assets/scenes/demo/?revision=main' assets.txt scene.usda
```

The helper preserves the HF revision query on every fetch, copies materialized
files in chunks while their leases are open, and keeps the temporary tree alive
while the stage is consumed. It rejects full URLs, absolute paths, Windows drive
paths and parent traversal in the manifest, and checks resolved destinations
against the local root before any fetch. Use only a trusted local output tree.
It does not crawl USD dependencies or rewrite asset identifiers. Every authored
reference must be relative within the fetched tree; remote or root-absolute
references require the resolver integration, not this workaround. Pin an
immutable HF revision for reproducible multi-file reads.

## Limitations

- The offline example fetches one self-contained HTTP file. The cloud recipe
  requires your own assets and an explicit complete dependency manifest; it
  does not prove live S3 or Hugging Face service access.
- The resolver path requires a compatible C++ OpenUSD host and resolver build;
  it is not installed by `pip install usd-core`.
- Python builds of the USD resolver for `usd-core` are deferred while the
  resolver supports its required USD-flavor and operating-system build matrix.
