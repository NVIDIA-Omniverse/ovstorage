# Embed the resolver

This example is the native source-embedding consumer path for 0.1. It shows the host-owned
integration boundary:

1. load provider plugins from a trusted directory into an ovstorage registry;
2. build an `ovstorage_cxx17::Stack` from `ovstorage.toml`;
3. call `Stack::share()` and check the result, then release the exported
   `OvStoragePlugin_LayerHandle` to the plugin's `createStorageForSharedStack`;
4. register the resolver plugin, select `OvStorageUsdPrimaryResolver` with
   `ArSetPreferredResolver`, and check the selection with `verifyResolverDispatch()`;
5. bind the returned resolver storage to the OpenUSD context and call
   `UsdStage::Open`.

If `createStorageForSharedStack` returns `InvalidArgument`, the host takes
ownership back with `SharedStack::from_raw` so the wrapper drops the handle.
Every other result consumes the export.

The program is provider-agnostic. The included [`ovstorage.toml`](ovstorage.toml)
selects an identity route for NVIDIA's public S3-backed HTTPS sample origin, so
it is runnable without credentials. Once selected, the chained primary serves
any scheme the bound storage's stack routes. To use another provider, load its
plugin and configure the matching route in `ovstorage.toml`.

Provider-agnostic wiring does not imply that every provider has the same
release evidence: resolver 0.1 qualifies native-S3 read/composition against
AWS S3, as recorded in the
[compatibility matrix](../../docs/compatibility-matrix.md).

## Build

Use the release-target OpenUSD SDK and the ovstorage library specified in the
[compatibility matrix](../../docs/compatibility-matrix.md): floor 0.4.0, and
this revision is built and qualified against the 0.5 line. Each resolver
candidate records the exact ovstorage revision used for verification. The
ovstorage SDK path must contain its C source or C API library; its provider
plugins may be supplied from a separate directory at run time.

```bash
python3 tools/dependencies/acquire_openusd_sdk.py \
  --output .deps/openusd/25.11.kit.4-gl.21081

CXX=g++-13 CC=gcc-13 cmake -S . -B build-embed \
  -DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=ON \
  -DOVS_USD_RESOLVER_BUILD_EXAMPLES=ON \
  -DOVS_OVSTORAGE_REQUIRED=ON \
  -DOVS_OVSTORAGE_SDK_ROOT=/path/to/ovstorage \
  -DOVS_USD_SDK_ROOT=.deps/openusd/25.11.kit.4-gl.21081
cmake --build build-embed --target ovstorage_usd_resolver_embed
```

## Run

Open the public stage covered by the sample configuration:

```bash
export LD_LIBRARY_PATH="$(pwd)/.deps/openusd/25.11.kit.4-gl.21081/lib:$(pwd)/.deps/openusd/25.11.kit.4-gl.21081/plugin/usd${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

./build-embed/examples/embed_resolver/ovstorage-usd-resolver-embed \
  https://omniverse-content-production.s3.us-west-2.amazonaws.com/Samples/Astronaut/Astronaut.usd \
  examples/embed_resolver/ovstorage.toml \
  /path/to/ovstorage/plugins \
  build-embed/resources
```

The output is deliberately machine-readable enough for a smoke check:

```text
root_identifier=https://omniverse-content-production.s3.us-west-2.amazonaws.com/Samples/Astronaut/Astronaut.usd
prim_count=...
used_layer_count=...
ovstorage_asset_opens=...
```

`ovstorage_asset_opens` must be nonzero. This guards against a stage opening
through some other resolver path while the example appears to succeed.

Loading a shared library executes code. Point the provider-plugin argument only
at a directory whose contents the host trusts. Applications requiring an exact
allowlist can replace the directory scan with explicit plugin loads.
