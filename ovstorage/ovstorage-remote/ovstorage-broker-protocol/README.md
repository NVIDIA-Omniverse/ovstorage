# ovstorage-broker-protocol

> Wire-contract crate for the library <-> broker gRPC protocol. The
> object-IO wire shape (RPCs, redirect envelopes, streaming framing,
> error mapping) appears in the public docs as part of the
> [broker storage plugin reference](../../docs/public/plugin-storage/plugin-broker.md)
> and the [broker-operator persona](../../docs/public/broker-operator/README.md).

This crate ships the `.proto` IDL plus the `tonic-build`-generated
Rust stubs. Both sides of the brokered topology
([`ovstorage-broker`](../ovstorage-broker/README.md) and
[`ovstorage-plugin-broker`](../ovstorage-plugin-broker/README.md))
link this crate, and nothing else in the workspace does.

**Do not modify the generated code.** The `OUT_DIR` Rust output is
regenerated from `proto/` on every build via `build.rs`; any manual
edit to a generated `*.pb.rs` will be overwritten.

## Module map

- `proto/ovstorage/v2/broker.proto` — the v2 wire contract. The
  20 RPCs (`ListAddressRoots`, `WatchAddressRoots`, `Stat`,
  `Read`, `Write`, `WriteRedirect`, `ContinueWrite`, `Delete`,
  `List`, `ListVersions`, `GetLatestVersion`, `WatchDirectory`,
  `CreateDirectory`, `DeleteDirectory`, `Copy`, `Rename`,
  `UpdateMetadata`, `CheckAccess`, `Auth`, `RegisterCredential`).
- `proto/grpc/health/v1/health.proto` — vendored upstream
  `grpc.health.v1` service.
- `build.rs` — `tonic-build` invocation with vendored `protoc`
  binary; pinned `compile_well_known_types(false)` so an upstream
  default flip can't silently pull in `prost-types`.
- `src/lib.rs` — re-exports of generated `ovstorage.v2` and
  `grpc.health.v1` stubs; conversion helpers between proto
  messages and core domain types
  (`address_root_from_proto`,
  `address_roots_change_from_proto`, `object_address_to_proto`,
  `object_info_from_proto`, `stat_options_to_proto`,
  `read_options_to_proto`, `error_to_status`,
  `error_to_status_with_context`, `status_to_error`, etc.).
  `PROTOCOL_V2` constant.
  `BrokerClientTransport` async trait (the high-level
  method-level surface the broker-client plugin and the broker
  daemon both implement against, sitting on top of the generated
  tonic stubs); `BrokerClientWatchDirectoryStream` iterator alias.

## Test layout

- `src/lib.rs::tests` — round-trip / round-table conversion tests
  (`object_identity_round_trips_empty_as_none`,
  `checksum_algorithms_round_trip_as_strings`,
  `error_status_preserves_core_code_class`,
  `error_status_preserves_core_code_details`,
  `read_redirect_round_trips_non_default_response_parsing`,
  `write_redirect_round_trips_non_default_result_capture`,
  `error_context_identity_round_trips`,
  `error_context_auth_round_trips`,
  `error_code_to_status_code_table`,
  `unknown_address_visibility_falls_closed_to_suppressed`,
  `unknown_change_kind_is_invalid_argument`,
  `body_bytes_chunks_at_local_file_chunk_size`,
  `body_bytes_empty_yields_no_chunks`,
  `body_bytes_at_chunk_boundary_yields_one_chunk`).
- `tests/wire_shape.rs` — the wire-shape golden (see "How it is enforced" below).

## Schema evolution discipline

Additive-only within a major version: new fields take new tag
numbers, never reuse retired ones; new `oneof` arms append; new
RPCs are additions. Field renumbering or removal is a 2.0-class
change. Deleted fields are marked `reserved <tag>;` and never
reissued.

Every enum's zero value is `<ENUM>_UNSPECIFIED`. Proto3 cannot tell an
omitted field from its zero value, so a real value at zero would read
as whatever a peer that never set the field appears to have sent. A
decoder refuses an unspecified `ObjectKind`, `IfDestExistsKind`,
`VersionListOrder`, `MtimeFormat` or `ChangeKind` with
`InvalidArgument`, and reads an unspecified `AddressVisibility` as
`SUPPRESSED` (a root nobody declared visible is not offered).
`EtagStrength` and `RedirectCredential` decode to a fail-safe
unspecified reading, and the three partial-completion enums are
rejected with the context they arrive in. Two absences keep their
meaning: an absent `IfDestExists` message is `OVERWRITE`, and an absent
`version_list_order` declares no order. The test
`every_enum_in_the_broker_proto_has_an_unspecified_zero` fails when an
enum declares a real value at zero.

### What counts as a breaking change

A change is breaking when a peer built from the previous `.proto` (a broker-client pinned by a host, or a broker an operator has not upgraded) would misread or reject what the new side sends, or when code generated from the previous file no longer compiles against the new one. In `ovstorage.v2` that includes:

- changing a field's type, number, label (`optional`, `repeated`, map) or `oneof` membership, including reusing a number with a different type;
- deleting or renaming a field, enum value, message, enum, service or RPC, even when its number and name are reserved;
- renumbering an enum value, or changing which value is zero;
- changing an RPC's request or response type, or its streaming direction;
- moving a type to another file or package.

Additive changes are not breaking: a new field on a new number, a new enum value on a new number, a new `oneof` arm, a new message or a new RPC.

**A breaking change needs a new package version** (`ovstorage.v3`; the procedure is below), or, while it still applies, the deliberate-break exception below. Deleting a field or enum value is such a change: code generated from the previous file stops compiling, and buf's `FILE` rules (`FIELD_NO_DELETE`, `ENUM_VALUE_NO_DELETE`) refuse the deletion whether or not it is reserved. A reservation prevents reuse rather than making a deletion compatible: whenever a number or name is retired, reserve both, in the same pull request, so neither is ever reissued with a different meaning:

```proto
message Example {
  reserved 9, 10;
  reserved "old_field", "other_old_field";
}

enum ExampleKind {
  EXAMPLE_KIND_UNSPECIFIED = 0;
  reserved 2;
  reserved "EXAMPLE_KIND_RETIRED";
}
```

### How it is enforced

- **`buf breaking`** (`make lint-broker-proto-breaking`, and the `broker-proto-breaking` job in `.github/workflows/verify.yml`): every pull request's `proto/` tree is compared with its base branch's, under buf's `FILE` rules (`proto/buf.yaml`). `FILE` is buf's strictest category: it refuses wire breaks and source breaks such as renames. Locally, install buf (CI pins the version in the workflow) and run the target; it compares with the merge base of `origin/main`, or with `BROKER_PROTO_AGAINST=<rev>`.
- **Wire-shape golden** (`tests/wire_shape.rs`, golden in `tests/golden/wire-shape.txt`): every field (number, label, type, `oneof`), enum value, reserved range and RPC signature, rendered from the descriptor set `protoc` emits at build time. Any change to the wire shape, additive or not, fails the test until the golden is regenerated, so the change appears as a reviewable diff of the golden even where a `buf` rule is lenient. Regenerate it with `OVSTORAGE_BLESS_WIRE_SHAPE=1 cargo test -p ovstorage-broker-protocol --test wire_shape`.

A deliberate break inside `ovstorage.v2` is allowed only while no released package pins the wire (the v2.0 rebase below was one). It needs the `wire-break-accepted` label on its pull request, which turns the `buf breaking` job's failure into a logged notice, and an entry in the version history below. The golden is regenerated in the same pull request, so the break is visible in its diff.

For the major-version bump procedure: copy `ovstorage/vN/*.proto`
to `ovstorage/v(N+1)/*.proto`, register the new service in the
broker, run both side-by-side for one release before retiring the
prior major.

### Version history

- **Enum zero values — 2026-11-06**: every enum's zero value became `<ENUM>_UNSPECIFIED`. Six enums had a real value at zero: `ObjectKind.FILE`, `IfDestExistsKind.OVERWRITE`, `VersionListOrder.NEWEST`, `AddressVisibility.VISIBLE`, `MtimeFormat.RFC1123` and `ChangeKind.CREATED` moved to the next free tag (4, 3, 3, 3, 3 and 4); no other tag changed. A peer built before the change sends zero, or leaves the field out, for the old zero value. A decoder refuses that instead of reading it as that value, except for `AddressVisibility`: a root an older peer marked visible reads as `SUPPRESSED`, so it is hidden rather than refused. Accepted inside `ovstorage.v2` because no broker was deployed, so no installed client was stranded, and no released package pinned the wire.
- **`List` streaming — 2026-09-18** (commit 980a84b7, "Make listing a stream and drop public cursors (Layer ABI 20)"): `List` and `ListVersions` became server-streaming; `ListResponse` field 1 changed from `ListPage page` to `repeated ObjectInfo items` on the same number and `ListPage` was removed; the paging and cursor fields were deleted and reserved (`ListOptions` 2–3, `ListVersionsOptions` 1–2, `Capabilities` 26, `ObjectChange` 8, `LapsedChange` 2, `WatchDirectoryRequest` 4). A v0.3.0 broker-client cannot decode a `List` response from a broker built after this change. Accepted inside `ovstorage.v2` because no broker was deployed, so no installed client was stranded, and no released package pinned the wire.
- **v2.0 — 2026-05-20**: clean-slate tag rebase under the if-match
  redesign. The `IfDestExists` precondition replaces the old
  `if_match` + `no_overwrite` shape on `WriteOptions` /
  `CopyOptions` / `RenameOptions`, and `ObjectIdentity` collapses
  to a flat `etag` on `ObjectInfo`. Tag numbers reset to start at
  1 on every reshaped message; `mtime_unix_millis` standardises
  on `int64` across the wire so pre-epoch values (file plugin
  clock skew) survive a round trip. `ObjectInfo.version` becomes
  `optional` to match the SPI's `Option<String>` semantics.
## Conformance test gaps

Forward-compat round-trip tests (an unknown field or `oneof` arm surviving a decode and re-encode) are not written yet; a renumbered or retyped field is caught by the wire-shape golden and `buf breaking` above. Mid-stream / out-of-order wire framing tests and the WatchDirectory fan-out / Lapsed conformance live with the broker daemon, not this crate.
