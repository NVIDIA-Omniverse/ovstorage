<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Run the MCP server

Use the `ovstorage-mcp` executable to give an AI agent the same configured
storage stack through MCP over standard input and output. The server reads an
`ovstorage.toml` stack configuration, so providers, credentials, routing, and
policy stay outside the agent prompt.

## Example

### Get the executable

The platform release archives ship `ovstorage-mcp` from 0.5.0 on. It sits at
the archive root beside the `plugins/` directory it loads provider plugins
from, so it needs no `OVSTORAGE_PLUGIN_DIR`. Unpack the archive for your
platform and put its root on `PATH`:

```sh
# Set this to the release you downloaded.
VERSION=0.5.0
tar -xzf "ovstorage-v${VERSION}-linux-x86_64.tar.gz"
export PATH="$PWD/ovstorage-v${VERSION}-linux-x86_64:$PATH"
```

On Windows, unpack `ovstorage-v${VERSION}-windows-x86_64.zip`; the executable
is `ovstorage-mcp.exe`. The `ovstorage` Python wheel does not install it.

Release archives before 0.5.0 do not contain it: the v0.3.0 platform archives
ship `ovstorage`, `ovstorage-broker`, and `ovstorage-rest` only, and the v0.4.0
release has no attached archives. For those releases, build the executable and
the core plugin from the public source tag. This needs a C toolchain and
`rustup`, which installs the Rust version pinned in `rust-toolchain.toml`:

```sh
git clone --depth 1 --branch v0.4.0 https://github.com/NVIDIA-Omniverse/ovstorage
cd ovstorage/ovstorage
cargo build --release --locked -p ovstorage-mcp -p ovstorage-plugin-core-abi
mkdir -p "$HOME/.local/ovstorage-mcp/plugins"
cp target/release/ovstorage-mcp "$HOME/.local/ovstorage-mcp/"
cp target/release/libovstorage_plugin_core.so "$HOME/.local/ovstorage-mcp/plugins/"
export PATH="$HOME/.local/ovstorage-mcp:$PATH"
export OVSTORAGE_PLUGIN_DIR="$HOME/.local/ovstorage-mcp/plugins"
```

On macOS the plugin is `libovstorage_plugin_core.dylib`. Build other provider
plugins (for example `-p ovstorage-plugin-s3`) from the same tag and copy them
into the same `plugins` directory; do not mix plugins from a different release.

### Start the server

Create a temporary configuration and start the stdio server:

```sh
work=$(mktemp -d)
mkdir "$work/data"
export OVSTORAGE_AUTH_DIR="$work/auth"
cat >"$work/ovstorage.toml" <<TOML
[ovstorage]
root = "router"

[ovstorage.layers.router]
children = ["file"]

[ovstorage.layers.file]

[[ovstorage.connections]]
backend_kind = "file"
config = { root = "$work/data", confine_to_root = true }
TOML
(
  cd "$work/data"
  OVSTORAGE_CONFIG="$work/ovstorage.toml" ovstorage-mcp
)
```

Point an MCP client at the `ovstorage-mcp` command and let it communicate over
that process's stdin/stdout; logs are written to stderr. The initial config
makes only the fresh `data` directory available. The server's own
`ovstorage.toml` and `OVSTORAGE_AUTH_DIR` sit outside that root on purpose: MCP
exposes write and delete tools, so a file root that contains them would let
the agent read stored credentials or rewrite its own configuration (for
example, widen the root) for the next start. Keep them outside every
agent-reachable root when you replace the `file` connection with configured S3,
Azure, GCS, Hugging Face, Nucleus, or HTTP routes.

The executable is a native program, not a Python wheel entry point. The
example has been run against the executable and plugins of a platform archive
build and against an executable and core plugin built from the v0.4.0 tag as
shown above; it does not contact a cloud service.
Available tools and result envelopes are documented in the
[agent reference](../agent/README.md).

For an MCP client configuration, use the executable's absolute path and pass
`OVSTORAGE_CONFIG` as an absolute path in its environment. The archive's
executable loads the `plugins` directory beside it; for an executable built
from source, or plugins kept anywhere else, also set `OVSTORAGE_PLUGIN_DIR` to
that `plugins` directory.
First call `ovstorage_doctor` with `{}` to check the visible routes, then use
`ovstorage_read` with an address and explicit `max_bytes`. MCP results use the
v=0.1 envelope; check `ok` before consuming a payload. The server does not
implement the USD resolver or an MDL renderer.
