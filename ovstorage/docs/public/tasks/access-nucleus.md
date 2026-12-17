<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Access an Omniverse Nucleus server without Omniverse Client Library

The released `ovstorage` package includes the first-party `nucleus` plugin.
It speaks Nucleus's native protocol directly; an application does not link the
Omniverse Client Library. Configure a server and appropriate Nucleus
credential method, then read an `omniverse://` address through the same Python
API used for other backends.

## Example

```sh
pip install ovstorage
export NUCLEUS_SERVER=nucleus.example.com
export NUCLEUS_TOKEN=replace-with-a-nucleus-api-token
```

```python
import asyncio
import os

import ovstorage
from ovstorage.plugin import PluginBackend
from ovstorage.redirect_follower import RedirectFollower


async def main() -> None:
    request = ovstorage.ConnectionRequest("nucleus")
    request.add_config("server", ovstorage.ConfigValue.string(os.environ["NUCLEUS_SERVER"]))
    request.add_credential("api_token", ovstorage.SecretValue.bytes(os.environ["NUCLEUS_TOKEN"].encode()))
    storage = await (
        ovstorage.Stack(root="redirects")
        .with_registry(ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()]))
        .wrapper(RedirectFollower("redirects", "nucleus"))
        .backend(PluginBackend("nucleus"))
        .connection("nucleus", request)
        .build()
    )
    address = f"omniverse://{os.environ['NUCLEUS_SERVER']}/Projects/scene.usda"
    data, info = await storage.read_bytes(address, max_bytes=1024 * 1024)
    print(info.size, data[:8])


asyncio.run(main())
```

This is runnable with a server, an address authorized for the supplied API token,
and the released package. It has not been run against a live Nucleus server by
this documentation check. For SSO, username/password, already-issued access tokens (newer plugin versions),
prefixes, and server configuration, use the
[Nucleus plugin reference](../plugin-storage/plugin-nucleus.md). Do not place
real tokens in source code or a shared configuration file.

## Access a deployed Omniverse Storage Service

The `omniverse-storage-service` plugin is a separate path: it speaks the Storage
API over gRPC with OIDC, not the native Nucleus protocol. It also requires no
Omniverse Client Library. It operates on addresses exposed by that deployment;
installing the library does not create a service or bridge Nucleus to one.
For an existing service with machine-to-machine auth, save this config as
`service.json` and use [read_cloud_objects.py](examples/read_cloud_objects.py):

```json
[
  {"kind": "omniverse-storage-service",
   "config": {"address": "https://storage.example.com"},
   "credential_env": {"client_id": "STORAGE_CLIENT_ID", "client_secret": "STORAGE_CLIENT_SECRET"}}
]
```

```sh
python read_cloud_objects.py service.json 'ADDRESS_EXPOSED_BY_YOUR_SERVICE'
```

Use an authorized object address and the OIDC client credentials supplied by
that service's administrator. This is an environment-dependent recipe, not a
live-service test. See the [Storage Service plugin reference](../plugin-storage/plugin-services-client.md)
for discovery, direct gRPC endpoints and interactive authentication.
