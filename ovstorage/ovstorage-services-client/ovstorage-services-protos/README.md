# ovstorage-services-protos

Tonic-generated bindings for the Omniverse Storage Service
contracts. The crate has no user-facing API: it exists so the plugin
crate
([`ovstorage-plugin-services-client`](../ovstorage-plugin-services-client/README.md))
can `use ovstorage_services_protos::nvidia::omniverse::storage::…`.

## Where the protos come from

`build.rs` compiles from **two** vendored roots under
[`proto/`](proto/README.md), which names their upstream release and
version:

- `proto/storage-api/` — v1alpha protos for capabilities, fileobject,
  filefolder, metadata, versioning.
- `proto/notifications-consumer/` — v1beta consumer proto
  (`event_consumer.proto`) for `watch_directory`.

The protos are vendored unmodified. Do not edit them in place; a contract
change goes to the upstream API first and arrives here as a refresh. The full
API contracts are documented in the
[Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html).

Only the contracts `build.rs` compiles are vendored. The plugin targets the
Storage API v1alpha services; adding v1beta support means vendoring those
protos from the upstream release and adding their entries to `build.rs`.

## Why two `tonic::include_proto!` subtrees

Each service compiles into its own `OUT_DIR` subdirectory so prost
emits separate `google.protobuf` stanzas per service. Without that
split, `Timestamp` / `Value` collide across services. The
`src/lib.rs` `mod google { mod protobuf { include_proto!(...) ; ... } }`
shape is one-protobuf-stanza-per-service by design.
