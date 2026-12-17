Up: [ovstorage-expert](../../SKILL.md)

# Link against a different OpenUSD SDK

The resolver binary is bound to one exact SDK build. Today that is NVIDIA Kit OpenUSD nopy monolithic `0.25.11.kit.4-gl.21081`. `PXR_VERSION 2511` alone does not identify it, and another 25.11 build (including `usd-core`) is not ABI interchangeable. Any other SDK is **unqualified** until it passes the full validation below ([compatibility matrix](../../../../ovstorage-usd-resolver/docs/compatibility-matrix.md)).

## First, classify the target

| Target | Effort |
| --- | --- |
| Another 25.11 build, monolithic (`usd_m`) or split (`usd`, `sdf`, ...), that bundles its TBB/OpenSubdiv/Imath libraries | Point `OVS_USD_SDK_ROOT` at it; `cmake/DetectUsdSdk.cmake` derives the library names, namespace and version. For a pinned acquisition, re-pin the helper and receipts (steps 1, 4–6) |
| A monolithic or split build of **another USD release** | Configure with `-DOVS_USD_ALLOW_UNQUALIFIED_SDK=ON` to try it, then all steps below before calling it qualified |
| An SDK that finds TBB, OpenSubdiv or Imath through separately installed CMake packages (your own build, `usd-core`) | A new CMake integration: `cmake/NvidiaKitUsd.cmake` imports those from the SDK's own `lib/`. Treat it as resolver development ([modify.md](modify.md)) and revisit the USD-flavour decision |

Configuration rejects a static, unknown or self-inconsistent SDK, and an unqualified layout/version pair, with a message naming the flavour it found. Passing the configure step is not qualification. Without
`.ovs-openusd-sdk.json`, a plugin build warns that provenance is not recorded;
the optional local wheel build refuses outright. No native resolver wheels are
published; only the pure-Python front wheel is on PyPI.

## Every place the version is pinned

1. **Acquisition** — `tools/dependencies/acquire_openusd_sdk.py`: `PACKAGE_VERSION`, the per-platform `PACKAGES` SHA-256 values and base URL, and `_validate_sdk()`'s expected files. The `<name>@<version>.7z` URL pattern is in `tools/dependencies/packman_archive.py`, which holds no pins.
2. **Library name** — CMake reads it from the SDK's exports. `ov_25.11usd_ms` still appears in `python/ovstorage_usd_resolver_kit_25_11/__init__.py`, `tests/python/test_installed.py`, and `tools/dependencies/tests/test_acquire_openusd_sdk.py`.
3. **Qualified pairs** — `OVS_USD_QUALIFIED_SDKS` in `cmake/DetectUsdSdk.cmake` lists the layout/`PXR_VERSION` pairs with release evidence. Add a pair only with that evidence.
4. **Wheel receipt** — `cmake/InstallWheel.cmake`: the accepted receipt `version` and package-name pattern.
5. **Wheel identity** — `pyproject.toml`: distribution name `ovstorage-usd-resolver-kit-25-11` and description. Rename it for a new flavour, since different flavours must not co-install.
6. **Defaults and docs** — the `OVS_USD_SDK_ROOT` description in `CMakeLists.txt`; `.deps/openusd/<version>` paths in [local-verification.md](../../../../ovstorage-usd-resolver/docs/local-verification.md), [python-wheels.md](../../../../ovstorage-usd-resolver/docs/python-wheels.md), the embedding example README, the resolver README, `CHANGELOG.md`, and the compatibility matrix tables.

The native package records the built USD library hash automatically, but its
exported SDK discovery and consumer checks must also work with the new layout.
Do not assume it needs no changes for another SDK family.

Search for leftovers before testing:

```sh
cd ovstorage-usd-resolver && rg -n '25\.11|25-11|2511|kit\.4-gl' .
```

## Prove it

1. Acquire the new SDK, then configure the OpenUSD build level ([build.md](build.md)) and run `ctest --output-on-failure`. Every OpenUSD smoke must run and pass, not skip.
2. Run the embedding example and `trace` against a real remote stage ([validate.md](validate.md)).
3. If exercising the optional local Python package, build and install it into a clean environment and run `tests/python/test_installed.py` against the new SDK.
4. Repeat on each platform you claim, and update the compatibility matrix with the evidence. Without that evidence, describe the result as unqualified.

Mismatches show up as configure errors from `NvidiaKitUsd.cmake`, undefined `pxr` or TBB symbols at load time, or crashes inside OpenUSD. All of them mean the host and build SDKs differ.
