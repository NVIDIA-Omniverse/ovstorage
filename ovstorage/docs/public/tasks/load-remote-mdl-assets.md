<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Materialize remote MDL assets

An MDL material and its textures are files that an MDL-capable renderer opens
by local path. Use ovstorage to materialize each remote asset into a local
layout, then pass the material's local path to that renderer. The same pattern
works for S3, Azure, GCS, Hugging Face, Nucleus, and HTTP routes.

## Example

```sh
pip install ovstorage
```

This runnable example uses a local source directory and a minimal MDL file. In
an application, replace the `file://` source address with the configured
remote address and materialize every relative texture or module dependency
under the same local root.

```python
import asyncio
import tempfile
from pathlib import Path

import ovstorage
from ovstorage.file import FileBackend


async def main() -> None:
    with tempfile.TemporaryDirectory(prefix="ovstorage-mdl-") as directory:
        root = Path(directory)
        remote = root / "remote"
        remote.mkdir()
        material = remote / "wood.mdl"
        material.write_text("mdl 1.7; export material wood() = material();\n")

        request = ovstorage.ConnectionRequest("file")
        request.add_config("root", ovstorage.ConfigValue.string(str(remote)))
        storage = await (
            ovstorage.Stack(root="files")
            .backend(FileBackend("files"))
            .connection("files", request)
            .build()
        )
        async with await storage.materialize(material.as_uri()) as local:
            local_material = Path(local)
            print(local_material.name)
            print(local_material.read_text().splitlines()[0])
            # renderer.load_mdl(str(local_material))


asyncio.run(main())
```

Expected output:

```text
wood.mdl
mdl 1.7; export material wood() = material();
```

ovstorage does not parse MDL or select a renderer. Keep each material's
relative dependencies together, and configure the renderer's MDL search path
for the materialized root when the renderer needs one.

## Fetch a remote module and its textures

Download [fetch_mdl_assets.py](examples/fetch_mdl_assets.py) and
[read_cloud_objects.py](examples/read_cloud_objects.py) into the same directory,
and use the provider configuration in
[Read remote objects](read-remote-objects.md#read-s3-azure-gcs-and-hugging-face-in-one-program).
For an existing remote material tree, save its complete module and texture
manifest as `mdl-assets.txt`, for example:

```text
wood.mdl
textures/wood_albedo.png
textures/wood_normal.png
```

```sh
python fetch_mdl_assets.py cloud.json s3://my-bucket/materials/ mdl-assets.txt "$HOME/.cache/ovstorage-examples/materials"
```

The helper copies each leased asset to that caller-owned directory in chunks,
retaining its name and relative path. Set your MDL-capable application's module
search path to the printed root and load module `wood`; texture references
must match the fetched layout. A Hugging Face directory URI works the same way.
The manifest is explicit: ovstorage does not discover module imports or parse
texture references. Absolute remote texture references need application-specific
rewriting/resolution. The offline sample tests storage only, not MDL compilation,
texture decoding or rendering; those require the consuming application.
