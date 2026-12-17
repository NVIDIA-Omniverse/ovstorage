# Python examples

The numbered examples build one idea at a time. They use only the Python
standard library and the `ovstorage` wheel.

## Prerequisites

From the component root of a checkout, the directory that contains the
ovstorage `README.md`:

```sh
make dist-wheel
export OVSTORAGE_PLUGIN_DIR="$PWD/dist/plugins"
pip install dist/wheels/ovstorage-*.whl
cd ovstorage-core/examples/python
```

When ovstorage is nested inside a larger checkout,
`git rev-parse --show-toplevel` names the outer repository; set
`OVSTORAGE_PLUGIN_DIR` to `<component-root>/dist/plugins` instead.

In an unpacked release archive, the plugins are already present under
`plugins/`, but the wheel is not: it is published on PyPI, not inside the
archive. Install it from PyPI at the archive's version, running from this
directory (`examples/python/`), which is what the relative path below assumes:

```sh
pip install "ovstorage==$(cat ../../VERSION)"
python 01_file.py
```

The wheel bundles the first-party plugins these examples use, so that is
enough on its own — `OVSTORAGE_PLUGIN_DIR` is optional, and the examples fall
back to `ovstorage.bundled_plugins_dir()` when it is unset. Set it to run
against a different set of libraries instead, such as the archive's:

```sh
export OVSTORAGE_PLUGIN_DIR="$(cd ../.. && pwd)/plugins"
```

The archive's `plugins/` and the wheel carry the same production set. The
`test_only` conformance fixture, which hosts refuse unless a caller opts in,
ships separately under the archive's `test-plugins/`.

`file` is the only Layer kind built into the Python host. Every other kind in
these examples is resolved from a plugin in `OVSTORAGE_PLUGIN_DIR`. This is
intentional: the same plugin libraries can be loaded by the Rust, Python, and
C/C++ hosts.

## Tutorial

Run the examples in order:

1. [`01_file.py`](01_file.py) builds the smallest useful Stack, writes one
   local object, and reads it back. It needs no plugin.
2. [`02_object_operations.py`](02_object_operations.py) adds `stat`, `list`,
   bounded reads, and deletion while keeping the same one-backend Stack.
3. [`03_load_a_plugin.py`](03_load_a_plugin.py) explicitly loads the core
   plugin and puts its `router` over the built-in file backend.
4. [`04_file_and_http.py`](04_file_and_http.py) routes both `file://` and
   HTTP(S) addresses. It demonstrates a capability difference directly:
   files can be listed, while the HTTP backend returns `Unsupported`.
5. [`05_cache.py`](05_cache.py) loads the cache plugin and composes both `metadata_cache` and `byte_cache` above the file/HTTP router. It supplies the cache root, which holds the cache index under `ovcache-1/state/`, through Layer configuration.
6. [`06_native_layers.py`](06_native_layers.py) adds native Python Layers to
   the same Stack: a GitHub repository backend and a wrapper that logs reads
   and lists. The GitHub backend browses the public
   `NVIDIA-Omniverse/ovstorage` repository through the GitHub Contents API.

For example:

```sh
python 01_file.py
python 02_object_operations.py
python 03_load_a_plugin.py
python 04_file_and_http.py
python 05_cache.py
python 06_native_layers.py
```

Examples 4 and 5 accept an optional anonymous HTTP(S) object URL. Example 6
uses the public GitHub API and may be subject to GitHub's anonymous rate
limits. Logging Layers must redact userinfo, query strings, and fragments
because storage addresses can contain presigned credentials; example 6
demonstrates that rule.

## Additional examples

- [`hello_storage.py`](hello_storage.py) is a longer local-file walkthrough.
- [`local_file_browser.py`](local_file_browser.py) and
  [`local_file_browser_web.py`](local_file_browser_web.py) build a small local
  content browser.
- [`https_preview.py`](https_preview.py) previews one anonymous HTTPS object.
- [`services_config_probe.py`](services_config_probe.py) and
  [`services_client_smoke.py`](services_client_smoke.py) exercise an
  Omniverse Storage Service connection supplied by the user. The probe loads
  the plugin file kind `services_client`. It accepts the same standard
  `[ovstorage]` config file that the CLI reads and `ovstorage write-config`
  emits. The graph needs a redirect follower because service reads can return
  redirects for the HTTP plugin to follow:

  ```toml
  [ovstorage]
  root = "redirects"

  [ovstorage.layers.redirects]
  kind = "redirect_follower"
  inner = "routes"

  [ovstorage.layers.routes]
  kind = "router"
  children = ["service"]

  [ovstorage.layers.service]
  kind = "omniverse-storage-service"

  [[ovstorage.connections]]
  backend_kind = "omniverse-storage-service"
  target = "service"
  display_name = "example-service"

  [ovstorage.connections.config]
  address = "https://storage.example.com"

  [ovstorage.connections.credentials]
  oauth = "${OVS_STORAGE_TOKEN}"
  ```

  Credential references such as `${OVS_STORAGE_TOKEN}` resolve from the
  environment when `Stack.build()` runs. Omit the credentials table for an
  anonymous endpoint or an interactive-auth connection.
