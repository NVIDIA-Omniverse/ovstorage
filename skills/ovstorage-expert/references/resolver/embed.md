Up: [ovstorage-expert](../../SKILL.md)

# Embed or install the resolver

All paths below require the host's OpenUSD to be the **exact** SDK the resolver was built for. A matching `PXR_VERSION` alone is not enough ([openusd-version.md](openusd-version.md)).

## C++ host from source

Follow [examples/embed_resolver](../../../../ovstorage-usd-resolver/examples/embed_resolver/README.md), the runnable reference:

1. Load provider plugins from a trusted directory into an ovstorage registry and build the stack from `ovstorage.toml`.
2. Call `Stack::share()` and release the exported handle from the resulting `SharedStack`. Pass it and the resolver options to `createStorageForSharedStack`. Reclaim the exported reference only if adoption returns `InvalidArgument`.
3. Register the resolver plugin, bind the returned storage with `ScopedDefaultContext`, and open the stage within that scope. Bind a context on each thread that resolves or opens assets directly.

Configure the `ResolverStorage` before OpenUSD first calls `ArGetResolver()`; it cannot be swapped afterward. Rules and ownership: the "Embedded Usage" section of [configuration.md](../../../../ovstorage-usd-resolver/docs/configuration.md).

## Native CMake package

Install with `-DOVS_USD_RESOLVER_INSTALL_NATIVE=ON`, then in the consumer:

```cmake
find_package(OvStorageUsdResolver 0.2.0 EXACT REQUIRED CONFIG)
target_link_libraries(app PRIVATE ovstorage::usd_resolver_openusd)
```

The only other exported target is `ovstorage::usd_resolver_core`. The package ships no ovstorage runtime: a consumer that builds an ovstorage stack compiles ovstorage's C sources with hidden visibility into its own binary and passes the stack to `createStorageForSharedStack` (see the embed example). At configure time the package checks the consumer's USD library hash against the one it was built with and refuses a mismatch. Details: [native-package.md](../../../../ovstorage-usd-resolver/docs/native-package.md).

## Optional locally built Python package

No native resolver wheels are published; only the pure-Python front wheel is on
PyPI. Build the optional package
locally using the linked guide; its SDK receipt requirements are stricter than
the plugin source build. Installing `ovstorage` alone does not provide it.

The distribution name encodes the USD flavour (`ovstorage-usd-resolver-kit-25-11`); it imports as `ovstorage_usd_resolver_kit_25_11` and depends on `ovstorage` for providers, within the range the root README's [system requirements](../../../../README.md#4-system-requirements) state. It bundles no `pxr` bindings: the host supplies the matching Kit SDK.

After `register_plugin()`, the nopy SDK requires the host's C++ integration
to call `PXR_NS::ArSetPreferredResolver("OvStorageUsdPrimaryResolver")`
before the first resolver use, including `storage.bind()`.

```python
import ovstorage, ovstorage_usd_resolver_kit_25_11 as resolver

resolver.register_plugin(usd_sdk_root="/path/to/matching/kit-sdk")
# The host's C++ integration selects the primary here.
with resolver.Storage("ovstorage.toml",
                      plugin_directory=ovstorage.bundled_plugins_dir()) as storage:
    with storage.bind():          # per OS thread; don't suspend async tasks inside
        ...                       # OpenUSD work
```

`usd_sdk_root` verifies the SDK against the wheel's receipt; a different SDK needs a new process. Reference: [python-wheels.md](../../../../ovstorage-usd-resolver/docs/python-wheels.md).

Verify any of these with [validate.md](validate.md).
