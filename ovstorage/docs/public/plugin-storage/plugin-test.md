# Test plugin (`ovstorage-plugin-test`)

`ovstorage-plugin-test` is a *test* plugin (`test_only = true`),
not a template for vendor backends. See
[`../plugin-development/README.md` § Conformance harness](../plugin-development/README.md#conformance-harness)
for what the host exercises against you and the registry entry
shape that pins each scenario.

## Bundled with the release archive

The cdylib ships in `<archive>/test-plugins/`, beside rather than
inside the production `plugins/` directory. It is built from the sibling
`ovstorage-plugin-test-abi` crate (artifact
`libovstorage_plugin_test_abi.so` / `.dylib` /
`ovstorage_plugin_test_abi.dll`; manifest
`name = "ovstorage-plugin-test-abi"`), which wraps the rlib-only
`ovstorage-plugin-test` harness crate — the ABI export was split out
so the harness can be linked into other plugins' test binaries
without entry-point symbol collisions. The manifest carries
`test_only = true` and the loader gates it behind
the host's `allow_test_plugins` setting (default `false`).

Two host code paths interact differently with that gate:

- Directory discovery — the broker and
  REST gateway use this at startup. When `allow_test_plugins` is
  off, any test plugin found is **skipped** at debug-log level and
  the scan continues with the remaining plugins.
- Direct, by-path loading — when
  `allow_test_plugins` is off, the call returns
  `ErrorCode::PluginRejected`. A caller that explicitly asks for the
  test plugin gets a clear refusal rather than silent inaction.

The C API has only by-path `ovstorage_load_plugin(path, allow_test_plugins, …)`
and no skip-capable directory scan, which is why the fixture is kept out
of the production `plugins/` directory.

Consumers who want to drive their host through the conformance edge
cases enable `allow_test_plugins` in the host configuration and point
loading at the cdylib in `test-plugins/` (or copy it into a directory
of their own for plugin discovery).
