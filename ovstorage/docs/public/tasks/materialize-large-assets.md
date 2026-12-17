<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Materialize and cache large assets

Use `materialize` when a consumer needs a local file path rather than a whole
remote object in memory. Put the `byte_cache` wrapper above the routed
backends to retain a cache-owned local copy; the returned delegate keeps that
path leased while it is in use.

## Example

Install the released package:

```sh
pip install ovstorage
```

The following program uses a local HTTP origin so it is runnable without
credentials or network access. It verifies that materialization returns a file
inside the configured cache root.

```python
import asyncio
import functools
import http.server
import tempfile
import threading
from importlib.metadata import version
from pathlib import Path

import ovstorage
from ovstorage.byte_cache import ByteCache
from ovstorage.plugin import PluginBackend
from ovstorage.redirect_follower import RedirectFollower
from ovstorage.router import Router


async def main() -> None:
    with tempfile.TemporaryDirectory(prefix="ovstorage-cache-") as directory:
        root = Path(directory)
        Path(root, "source.bin").write_bytes(b"large asset bytes\n")

        class Handler(http.server.SimpleHTTPRequestHandler):
            def end_headers(self) -> None:
                self.send_header("ETag", '"example-v1"')
                super().end_headers()

        handler = functools.partial(Handler, directory=root)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        address = f"http://127.0.0.1:{server.server_address[1]}/source.bin"
        cache_root = root / "cache"
        cache_config = {
            "cache_root": ovstorage.ConfigValue.string(str(cache_root)),
            "max_bytes": ovstorage.ConfigValue.int_(1024 * 1024),
            "warm_delegates": ovstorage.ConfigValue.bool_(True),
        }
        if tuple(int(part) for part in version("ovstorage").split(".")[:2]) < (0, 5):
            # Before 0.5.0 the cache index needs its own `state_root`; from
            # 0.5.0 it lives in `<cache_root>/ovcache-1/state` and the key is refused.
            cache_config["state_root"] = ovstorage.ConfigValue.string(str(root / "state"))

        try:
            request = ovstorage.ConnectionRequest("http")
            request.add_config("root_url", ovstorage.ConfigValue.string(address.rsplit("/", 1)[0] + "/"))
            storage = await (
                ovstorage.Stack(root="cache")
                .with_registry(ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()]))
                .wrapper(ByteCache("cache", "redirects", cache_config))
                .wrapper(RedirectFollower("redirects", "routes"))
                .router(Router("routes", ["http"]))
                .backend(PluginBackend("http"))
                .connection("http", request)
                .build()
            )
            async with await storage.materialize(address) as local:
                path = Path(local)
                assert path.is_relative_to(cache_root)
                print(path.read_bytes().decode().rstrip())
            del storage
        finally:
            server.shutdown()
            server.server_close()


asyncio.run(main())
```

Expected output:

```text
large asset bytes
```

The same wrapper can sit above S3, Azure, GCS, Hugging Face, HTTP, or Nucleus
routes. Keep the delegate open until the consumer has finished reading: closing
it releases the lease and permits cache eviction. Set cache size and object
limits appropriate to the application; materialization avoids Python-memory
buffering but still consumes local disk.

For a durable cache, put the cache in an application-owned cache directory rather than the example's temporary directory. The released 0.3.0 package keeps the cache's index in a separate `state_root`; from 0.5.0 the index lives under `<cache_root>/ovcache-1/state` and a `state_root` key is refused, which is why the example sets that key only for older packages. Cache freshness uses backend metadata; not every read is a cache hit. The sample verifies a cache-owned delegate, not cross-process reuse or throughput on large files.

## Stream in chunks

The released `ovstorage` 0.3.0 package on PyPI has no streaming read verb: its
`read` and `read_bytes` return the whole body. With that package, use
`materialize` as above and read the leased file in chunks.

`read_stream` is added in `ovstorage` 0.5.0. It is not in any published
artifact yet: PyPI has 0.3.0, and the public v0.4.0 source tag still builds the
0.3.0 Python package, so a wheel built from that tag lacks it too. Use it only
with a 0.5.0 or later package. It yields `bytes` chunks without buffering the
whole object in memory. It avoids a local copy only when the stack has no
`byte_cache` wrapper: with one, as in the example above, a cacheable response
(for example HTTP with a strong `ETag`) is written to a cache staging file as
its chunks pass through. To stream without disk writes, use a stack without
`byte_cache`, such as `build_storage` in
[`examples/read_cloud_objects.py`](examples/read_cloud_objects.py):

```python
async def stream_object(storage, address):
    """Requires ovstorage 0.5.0 or later; 0.3.0 raises AttributeError."""
    stream, info = await storage.read_stream(address, max_bytes=1024**3)
    total = 0
    async for chunk in stream:
        # Feed each chunk to the consumer here.
        total += len(chunk)
    return total
```

See the [Python reference](../library-python/README.md) for read caps and errors.
