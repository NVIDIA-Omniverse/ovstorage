<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# ovstorage: tasks

Start from the task you have. Library examples run against the released
`ovstorage` Python package. The MCP executable ships in the platform release
archives from 0.5.0 on; for an earlier release the MCP page builds it from the
public source tag.

| Task | Page |
|---|---|
| Read from S3, Azure, Google Cloud Storage, or Hugging Face with one API | [Read remote objects](read-remote-objects.md) |
| Open a USD stage from S3 or Hugging Face | [Open a USD stage from remote storage](open-usd-stage-remote.md) |
| Use `omniverse://` without Omniverse Client Library | [Access an Omniverse Nucleus server](access-nucleus.md) |
| Move Client Library settings (S3, sign-in, proxy, retries) to ovstorage | [Coming from the Client Library](coming-from-client-library.md) |
| Load an MDL material or texture from remote storage | [Materialize remote MDL assets](load-remote-mdl-assets.md) |
| Stream and cache a large remote asset | [Materialize and cache large assets](materialize-large-assets.md) |
| Give an AI agent storage tools | [Run the MCP server](use-mcp-server.md) |

The examples use the released `ovstorage` package. Examples that need an
account, a Nucleus server, or an application that consumes MDL identify those
external prerequisites rather than embedding credentials or treating a local
success as service coverage. Backend configuration details are in the
[plugin storage reference](../plugin-storage/README.md), and MCP tool shapes
are in the [agent reference](../agent/README.md).
