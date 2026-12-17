# ovstorage

Read, write and list files and objects on local disk (`file://`), web servers
(`http://`, `https://`), Amazon S3 and S3-compatible stores (`s3://`), Azure
Blob Storage (`azure://`), Google Cloud Storage (`gs://`), the Hugging Face Hub
(`hf://`) and NVIDIA Omniverse storage (`omniverse://`) through one
async Python API. Local files are built in, and every other backend is a plugin
that ships in the wheel, so the same `read_bytes` call fetches a USD stage from
S3 or a model config from the Hub.

The package is pre-1.0. The API is usable, but compatibility guarantees are
still settling.

## Install

```sh
pip install ovstorage
```

## Read from S3

No credentials are needed for a public bucket; a private one uses the usual
AWS environment variables or `~/.aws/credentials`.

```python
import asyncio

import ovstorage


async def main() -> None:
    request = ovstorage.ConnectionRequest("s3")
    request.add_config("bucket", ovstorage.ConfigValue.string("omniverse-content-production"))
    request.add_config("region", ovstorage.ConfigValue.string("us-west-2"))
    storage = await (
        ovstorage.Stack(root="follow")
        .with_registry(ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()]))
        .wrapper(ovstorage.redirect_follower.RedirectFollower("follow", inner="s3"))
        .backend(ovstorage.plugin.PluginBackend("s3"))
        .connection("s3", request)
        .build()
    )
    data, info = await storage.read_bytes(
        "s3://omniverse-content-production/Assets/Scenes/Templates/Basic/white_void.usd",
        max_bytes=1 << 20,
    )
    print(info.size, data[:8])  # 4872 b'PXR-USDC'


asyncio.run(main())
```

## Read from the Hugging Face Hub

Public repositories need no token; pass one with
`request.add_credential("token", ...)` for gated or private ones. A
write-scoped token also lets `write` and `delete` on a repository branch
land as Hub commits of regular files; Storage Buckets stay read-only.

```python
import asyncio
import json

import ovstorage


async def main() -> None:
    request = ovstorage.ConnectionRequest("huggingface")
    request.add_config("repo_id", ovstorage.ConfigValue.string("openai-community/gpt2"))
    storage = await (
        ovstorage.Stack(root="huggingface")
        .with_registry(ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()]))
        .backend(ovstorage.plugin.PluginBackend("huggingface"))
        .connection("huggingface", request)
        .build()
    )
    data, info = await storage.read_bytes(
        "hf://models/openai-community/gpt2/config.json", max_bytes=1 << 20
    )
    print(json.loads(data)["model_type"])  # gpt2


asyncio.run(main())
```

## Companion tools

- OpenUSD resolver: an `ArResolver` plugin that opens USD stages at any
  ovstorage address, including `s3://`, `hf://` and `omniverse://`, and saves
  them on backends that accept writes (on the Hugging Face Hub, a tokened
  repository connection on a branch).
  <https://nvidia-omniverse.github.io/ovstorage/ovstorage-usd-resolver/docs/README.html>
- `ovstorage-mcp`: an MCP stdio server that gives AI agents the same storage
  access as tools.
  <https://nvidia-omniverse.github.io/ovstorage/ovstorage/docs/public/agent/mcp-tools.html>

## What the wheel contains

The wheel includes the Python extension package, `py.typed`, package plus
per-layer type stubs for Python 3.10 and newer, and the first-party plugin
libraries: S3, GCS, Azure, Hugging Face, Nucleus, HTTP, OpenDAL, broker, the
Omniverse storage service client, and the core and cache Layer families.
`pip install ovstorage` is enough to use any of them.

The libraries ship in the wheel, but nothing loads implicitly. Reach them with
`ovstorage.bundled_plugins_dir()` and hand that to a `PluginRegistry`, as the
examples above do.

## Write and read local files

```python
import asyncio
import tempfile
from pathlib import Path

import ovstorage


async def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        request = ovstorage.ConnectionRequest("file")
        request.add_config("root", ovstorage.ConfigValue.string(str(root)))
        storage = await (
            ovstorage.Stack(root="files")
            .backend(ovstorage.file.FileBackend("files"))
            .connection("files", request)
            .build()
        )

        address = (root / "hello.txt").as_uri()
        await storage.write(address, b"hello from ovstorage")

        data, info = await storage.read_bytes(address, max_bytes=1024)
        print(data.decode("utf-8"))
        print(info.size)


asyncio.run(main())
```

## Notes

- The Python API is async-first. Long-running layer methods return coroutines compatible with `asyncio.create_task`, `gather`, and `wait_for`. Note that `asyncio.wait` requires explicit tasks — wrap with `asyncio.create_task(stack.method(...))` first.
- `read_bytes(address)` returns `(bytes, Info)`.
- `await read_stream(address, max_bytes=...)` returns `(AsyncReadStream, Info)`
  for chunked reads with `async for`. Use `await stream.aclose()` when stopping
  early; garbage collection also cancels the read. A closed stream ends
  iteration cleanly with `StopAsyncIteration`, so callers must treat bytes
  collected before an early close as a partial body. A streaming `max_bytes`
  overflow raises `ReadCapExceededError` during iteration, possibly after
  earlier chunks; an oversized buffered backend result fails the awaited call.
- Use `read_bytes(..., max_bytes=...)` for bounded reads or `materialize` for
  a stable local path.
- Errors are exposed as `ovstorage.Error` subclasses such as
  `NotFoundError`, `NoRouteError`, and `PermissionDeniedError`.
- `file` is the one built-in Layer kind. Other standard Layers load factories
  from an explicit `PluginRegistry` during `Stack.build()`. Applications may
  also declare native Python Layers by subclassing `LayerBase`.
- A stack with Python layer bodies captures the asyncio loop it is built on and
  dispatches those bodies there. By default that is the loop `Stack.build()` was
  awaited on. Pass `Stack.build(loop=owned.loop)` with an `ovstorage.OwnedLoop`
  to run those bodies on a producer-owned loop instead, so the stack can be
  driven from threads that are not running an asyncio loop. That loop must stay
  alive for the life of the stack (and of any handle exported from it); once it
  stops, operations fail with a typed `NotConfiguredError` rather than hanging:

  ```python
  with ovstorage.OwnedLoop() as owned:
      stack = await ovstorage.Stack(root="leaf").backend(leaf).build(
          loop=owned.loop
      )
      data, info = await stack.read(address)
  ```

## More Information

- Python guide:
  <https://github.com/NVIDIA-Omniverse/ovstorage/tree/main/ovstorage/docs/public/library-python>
- Source:
  <https://github.com/NVIDIA-Omniverse/ovstorage>
