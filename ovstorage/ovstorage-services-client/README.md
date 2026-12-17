# ovstorage-services-client

Omniverse Storage Service support for `ovstorage`: a cdylib
backend plugin that speaks gRPC + OIDC, plus the tonic-generated proto
crate it compiles against.

> Canonical user-facing reference lives in
> [`docs/public/plugin-storage/plugin-services-client.md`](../docs/public/plugin-storage/plugin-services-client.md).

## Crates

- [`ovstorage-plugin-services-client`](ovstorage-plugin-services-client/README.md)
  — the plugin (cdylib).
- [`ovstorage-services-protos`](ovstorage-services-protos/README.md)
  — tonic-generated stubs compiled from the vendored contracts in
  [`ovstorage-services-protos/proto/`](ovstorage-services-protos/proto/README.md).

The Storage Service itself, its full API contracts, and its deployment
guidance are documented in the
[Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html).

## Build outputs

`cargo build --release` inside this workspace produces
`libovstorage_plugin_services_client.{so,dylib,dll}`. Drop the file
into the host's plugin directory (`OVSTORAGE_PLUGIN_DIR` or
`<exe>/plugins/`) or register programmatically — see the user
reference in `docs/public/plugin-storage/` for the current
`ovstorage::host::build_stack(...)` flow.
