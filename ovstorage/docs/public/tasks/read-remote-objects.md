<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Read remote objects through one API

Use ovstorage when a program reads objects from more than one kind of storage
and should not change its code for each one. You declare each backend as a
connection, and one stack routes every address to the right backend.

The released package includes first-party plugins for S3 (`s3://`), Azure Blob
Storage (`azure://`), Google Cloud Storage (`gs://`), and the Hugging Face Hub
(`hf://`, read-only), as well as HTTP(S). `fsspec` offers filesystem adapters (and caching), `smart_open` offers
file-like streaming, and `cloudpathlib` offers pathlib-style cloud paths.
These libraries also support multiple providers; ovstorage is not unique in
that respect. Choose ovstorage when you need layered routing, redirect
following, caching, and retries in a native stack shared by Rust, C, C++,
Python, and the OpenUSD resolver rather than a Python-only abstraction.
Wrappers are explicit stack choices, not automatically enabled by every API.
Provider credentials and endpoints remain provider-specific.

## Example

Install the released package, then run the script. The script starts a local
HTTP server so that it runs without network access.

```sh
pip install ovstorage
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


async def main() -> None:
    # Serve one file from a temporary directory on 127.0.0.1.
    with tempfile.TemporaryDirectory(prefix="ovstorage-read-") as directory:
        Path(directory, "notes.txt").write_text("hello from remote storage\n")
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

            data, info = await storage.read_bytes(base + "notes.txt")
            print(data.decode().rstrip())
            print(f"size: {info.size}")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    asyncio.run(main())
```

Expected output:

```text
hello from remote storage
size: 26
```

## What the stack does

- `PluginRegistry` loads the first-party plugin libraries that ship with the
  package. `bundled_plugins_dir()` finds them; no environment variable is needed.
- `ConnectionRequest` declares one backend scope. Its `root_url` limits
  this connection to one origin.
- `Router` sends each address to the connection that matches it.
- `RedirectFollower` resolves reads that a backend answers with a redirect.
- `read_bytes` returns the bytes and object metadata (`Info`) such as size and etag.

## Configure a cloud route

The runnable HTTP example keeps its endpoint local. Replace the `http`
connection with the provider kind and configuration for the address being
read—for example, S3 requires `bucket` and `region`; the Hugging Face plugin
requires a repository configuration and accepts a token for gated or private
content. Add all declared backends under the same `Router`; then the caller
continues to use `await storage.read_bytes(address, max_bytes=...)` for every
scheme. See the [S3](../plugin-storage/plugin-s3.md),
[Azure](../plugin-storage/plugin-azure.md),
[GCS](../plugin-storage/plugin-gcs.md), and
[Hugging Face](../plugin-storage/plugin-huggingface.md) plugin references for
the exact connection keys and credentials.

## Read S3, Azure, GCS and Hugging Face in one program

Download [read_cloud_objects.py](examples/read_cloud_objects.py), install
`ovstorage`, and save this non-secret configuration as `cloud.json`:

```json
[
  {"kind": "s3", "config": {"bucket": "my-bucket", "region": "us-west-2"},
   "credential_env": {"aws_access_key_id": "AWS_ACCESS_KEY_ID", "aws_secret_access_key": "AWS_SECRET_ACCESS_KEY"}},
  {"kind": "azure", "config": {"account": "myaccount", "container": "assets"},
   "credential_env": {"account_key": "AZURE_STORAGE_KEY"}},
  {"kind": "gcs", "config": {"bucket": "my-gcs-bucket"},
   "credential_env": {"service_account_key": "GCS_SERVICE_ACCOUNT_JSON"}},
  {"kind": "huggingface", "config": {"repo_id": "my-org/my-assets", "repo_type": "dataset"},
   "credential_env": {"token": "HF_TOKEN"}}
]
```

Replace the account/repository names and supply credentials via the named
process environment variables. Omit the HF `credential_env` entry for a public
repository; add `aws_session_token` for temporary AWS credentials. Do not put
secrets into the JSON file. Then read existing objects with the same bounded
call for every scheme:

```sh
python read_cloud_objects.py cloud.json s3://my-bucket/notes.txt azure://myaccount/assets/notes.txt gs://my-gcs-bucket/notes.txt hf://datasets/my-org/my-assets/notes.txt
```

The script builds four backend connections under one router with redirect and
retry wrappers. It prints each address, object size, and first 80 bytes; the
1 MiB limit rejects larger reads. These cloud calls require your own authorized
objects and credentials; the local HTTP example above is the offline smoke test.

## Limitations

- The example reads a whole object into memory. For large files, use
  `materialize` to get a local path; see
  [Materialize and cache large assets](materialize-large-assets.md).
- This local test proves the released package's HTTP route and shared stack
  composition, not access to a cloud account. Cloud routes need their own
  configured endpoint and credentials.
