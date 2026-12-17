# Plugin development — shared foundation

> "I'm writing an ovstorage plugin and want to know how the ABI works
> and how to test my plugin."

This directory is the entry point for writing an ovstorage plugin that adds
a storage backend or a Layer. The active overlay is `plugin-storage`. This
README is the canonical reference for
the foreign interface every plugin crosses, the Layer contract every plugin
implements, the type vocabulary every plugin speaks in, the conformance
harness every plugin is tested against, the build-and-load loop every
plugin runs through, and the ABI-stability rules every plugin commits
to at 1.0.

**Where to read first.** The single most useful starting point for a
new storage-backend author is
[`../plugin-storage/CONFORMANCE.md`](../plugin-storage/CONFORMANCE.md) —
the cross-cutting behavioral contract for every storage Layer method
(what each method must do on success, the edge cases the type signature
doesn't capture, and the capability-driven branch points). Read it,
then come back here for the C-ABI / type-vocabulary / build-and-load
machinery.

## Foreign interface — the C ABI

The C ABI is the canonical foreign interface every plugin crosses.
Even a Rust-authored plugin loaded by a Rust-authored host crosses it,
because the Rust ABI is unstable and a `cdylib` is the only shape that
survives independent compilation. The application headers `ovstorage.h` and
`ovstorage.hpp`, the `ovstorage_*_t` type names, asynchronous callbacks,
the `ovstorage_bytes_t` / `ovstorage_error_t`
ownership rules, and the `catch_unwind` panic-discipline contract
live in [library-cpp](../library-cpp/README.md).
(`catch_unwind` is the Rust standard-library guard wrapping every FFI
entry point; it converts a panic into a typed `Result`
(`Status::Internal`) before it can unwind across the C ABI. The
workspace keeps the default `panic = "unwind"` so those walls can
catch — together they keep a panicking plugin from corrupting the
host's runtime state.)

The C ABI is the ABI stability layer, not a hand-authoring target.
Authors write plugins in Rust (or C++ / Python wrappers as those
mature). Hand-written-C plugin authoring is out of scope; the C
surface is designed for stability and correctness, not C-only
ergonomics.

For C ABI implementors, the typed `AUTH_CREDENTIAL` decoder is plugin support
code, not a host callback or a process-global host export. A C auth wrapper
compiles `auth_credential.c`, `plugin_values.c`, `plat.c`, and `utf8.c` from the
shipped source distribution into its own cdylib, so
`ovstorage_plugin_auth_credential_decode` and `_free` bind within the plugin.
Rust plugins receive the same helper implementation by linking the
`ovstorage-plugin` crate. Exact Layer ABI matching keeps the helper's wire and
value layouts aligned with the loading host.

## Layer shape — vtables, manifest, init

Plugin loading is a two-symbol handshake. The host opens the cdylib,
validates the `ovstorage_plugin_manifest_v1` static, then calls
`ovstorage_plugin_init_v1(host_callbacks)`. The `_v1` in those symbol
names is frozen and does not track the Layer ABI version; the manifest
carries that version. Init
returns `PluginInitResultV1`, which owns plugin-scoped state, a
`PluginVTableV1`, and the descriptors for every Layer kind in the
binary. Stack construction calls the matching `create_backend`,
`create_wrapper`, or `create_router` slot and receives a `LayerHandle`.
Every handle uses the uniform `LayerVTableV1` operational surface.

The full Layer shape — Rust `Layer` and factory traits, request envelopes,
the `Capabilities` bitset, `ReadResult` / `WriteStep`, the manifest,
and C-ABI ownership rules — is reproduced below.

## Surface boundary — host APIs vs plugin Layer

The plugin Layer ABI is not the public `Stack` convenience API. It pins the
contract between a host process and a loaded Layer plugin.

- **Application-facing APIs** live in [library-rust](../library-rust/README.md),
  [library-cpp](../library-cpp/README.md), and the broker / REST
  protocol surface. They expose address-routed helpers such as
  `capabilities_for`, `read_bytes`, `read_stream`, `materialize`, and
  `check_access`, plus local management surfaces for connections,
  aliases, visibility, and authentication. The Rust type vocabulary
  they speak in is documented under § Type vocabulary below.
- **Host responsibilities** live in the library or broker, and a
  backend plugin does not implement them: route resolution, alias
  expansion, cache lookup and herd collapse, cache commit / eviction,
  local materialization of a remote object, redirect execution,
  retry and backoff policy, `copy` / `rename` fallback composed from
  read plus write plus delete, secret persistence, broker
  authorization, observability, and conversion between plugin-facing
  values and public API shapes. Each of those is a row in
  [plugin-storage § Layer ownership registry](../plugin-storage/OWNERSHIP.md),
  which names the owning wrapper Layer and the slots a backend leaves
  at the `Layer` trait default.
- **`Layer` methods** are what plugins implement. The Rust trait is
  `#[async_trait]`; object and connection operations receive a typed
  `Request<T>` plus `cancel: Option<CancellationToken>`. Synchronous
  introspection covers `root_info_for`, `list_kinds`,
  `list_address_roots`, and `list_connections`. Capabilities flow in
  `RootInfo`, not through a separate backend-instance object.

**A directory-facing Layer method receives the address the caller wrote,
and must derive its own directory key.** `Layer::create_directory`,
`Layer::delete_directory`, `Layer::list_stream` and `Layer::watch_directory` do
*not* get a trailing slash added for them. `docs` and `docs/` name one
node and every host-side comparison knows that, but on a flat namespace
they may be two distinct objects — so choosing a spelling for you would
be choosing which object a `delete_directory` destroys. Use
`address::directory_key` on the decoded key; a backend that lists on the
key verbatim returns the contents of `docsx` for a listing of `docs`,
which is a disclosure and cannot be undone.

Public `stat` is input-guided. For an exact object at an unpinned address,
the host may answer from a cached one-level parent `Layer::list_stream`
entry only when the listing and the stat have the same `versioned_address`
value and the row covers every field the stat names. An empty field set requests
a plain stat. The backend declares the fields every file entry in a one-level
listing carries in `Capabilities::list_entry_fields` and those every direct stat
carries in `Capabilities::stat_fields`. A cached file entry covers the declared
listing fields and requested fields whose values the entry supplies. For
example, if a listing requested user metadata, an entry with a user map can
answer a stat for that map. If the map is absent, only a declaration of
`USER_METADATA` makes that absence authoritative. A `content-type` entry
can supply `CONTENT_TYPE` even when the backend lists only part of the
system metadata. Only a declaration of `SYSTEM_METADATA` guarantees the
complete map. Likewise, a file can carry an individual digest even when
its listing does not resolve the whole checksum set. A checksum stat can
reuse that entry only if the root declares `CHECKSUMS` in `list_entry_fields`.
On a miss, a stat with `versioned_address` clear may fetch a
fresh parent listing if the declared listing fields cover the request and
the route supports one-level list and sets `wants_list_backed_stat`.

For a direct stat, the cache requests the caller's fields, the root's
`stat_fields`, and fields the matching row already holds. If the cached
row adds any fields and the backend returns `PermissionDenied` or
`Unsupported`, the cache retries once with the caller's fields and the root's
`stat_fields`. A successful direct stat resolves every field in its request.
The backend returns an error if it cannot determine a requested value.

If the list-backed path is unavailable,
`stat("foo")` dispatches `Layer::stat` for exact `foo`, and only
if that returns `NotFound` does the host issue `Layer::stat` for
`foo/`; `stat("foo/")` arrives only as `Layer::stat` for `foo/`.
Permission/auth errors from the attempted spelling are final.
Plugins should not implement a second trailing-slash policy of
their own.

**Factory traits** construct the three composition shapes.
`BackendFactory::create_backend` has no child,
`WrapperFactory::create_wrapper` receives one owned inner handle, and
`RouterFactory::create_router` receives owned children. Connection
lifecycle is part of `Layer`, so wrappers can participate uniformly.

This split is load-bearing for the "same plugin binary in library
and broker" rule: the plugin exposes one Layer contract; each host decides how
that contract maps onto its public surface.

## Type vocabulary

The Rust type vocabulary every host and every plugin uses lives in
`ovstorage_plugin`: `ObjectAddress`, `ObjectInfo`, `ObjectKind`,
`IfDestExists`, `ResolvedTarget`, the options structs, the error
taxonomy, the connection / alias / auth types, `LocalDelegate`, and
`SecretBytes`. The dispatcher re-exports these so application code
does not need to depend on the plugin crate directly; this section
is the source of truth for their shape.

### Core types

Caller-facing addresses are `url::Url` — there is no separate
`ObjectAddress` newtype. The `ovstorage_plugin::address` module
exposes free helpers (`parse`, `key`, `is_directory`, `to_directory`,
`parent_and_name`, `replace_prefix`, `is_prefix_of`,
`join_relative`) that operate directly on `Url`. Version pins are part
of the address itself; the dispatcher does not expose a separate
version-selection value. `address::parse` and the `Stack` boundary
canonicalize every address (see `## URL canonicalization` below); the
per-address invariants below still apply.

```text
pub struct ObjectInfo {
    pub address:               Url,
    pub kind:                  ObjectKind,
    pub etag:                  Option<String>,
    pub etag_strength:         EtagStrength,
    pub version:               Option<String>,
    pub versioned_address:     Option<Url>,                // this version's pin; None when unversioned, not asked or not known
    pub size:                  Option<u64>,                // None for directories
    pub mtime:                 Option<SystemTime>,         // None for DirectoryInferred
    pub checksums:             ChecksumSet,
    pub effective_permissions: Option<EffectivePermissions>,
    pub system_metadata:       Option<SystemMetadata>,
    pub user_metadata:         Option<UserMetadata>,
    pub modified_by:           Option<String>,
}

pub enum EtagStrength {
    Unspecified,         // undeclared zero value; consumers treat as Weak
    Strong,              // equal tokens promise byte-identical content
    Weak,                // valid precondition, not proof of byte identity
}

pub enum ObjectKind {
    File,
    Directory,           // backend with native directory inodes (POSIX, ADLS Gen2 HNS, Nucleus)
    DirectoryMarker,     // zero-byte marker object on a flat key namespace
    DirectoryInferred,   // directory inferred by the dispatcher from common prefixes; no backing object
}

impl ObjectKind {
    pub fn is_file(&self) -> bool { matches!(self, Self::File) }
    pub fn is_directory(&self) -> bool { !self.is_file() }
}

pub enum IfDestExists {
    Overwrite,           // default; replace any existing destination
    Fail,                // refuse if the destination exists (AlreadyExists)
    MatchEtag(String),   // refuse unless the destination's current etag matches
}

pub struct ResolvedTarget {
    pub backend_id:       BackendId,
    pub resolved_address: Url,
}

pub struct ChecksumSet { /* zero or more (ChecksumAlgorithm, bytes) entries */ }

pub struct ChecksumAlgorithm(String); // normalized ASCII token, e.g. "sha256", "crc32c", "md5"

// Hand-rolled u32 newtype — kept off the `bitflags` crate so the C ABI
// shadow type and the Rust type stay in lock-step. `READ | WRITE |
// DELETE | UPDATE_METADATA` constants plus `BitOr` / `BitAnd` operator
// impls.
pub struct EffectivePermissions(u32);

impl EffectivePermissions {
    pub const READ: Self            = Self(1 << 0);
    pub const WRITE: Self           = Self(1 << 1);
    pub const DELETE: Self          = Self(1 << 2);
    pub const UPDATE_METADATA: Self = Self(1 << 3);
}

pub type SystemMetadata = HashMap<String, String>;     // backend-owned, opaque vendor pass-through
pub type UserMetadata   = HashMap<String, String>;     // caller-owned, set on write, edited via update_metadata

// `Body` is not `Clone`/`PartialEq`/`Eq` because `Stream`'s iterator is
// stateful. Plugins that haven't implemented chunked uploads return
// `ErrorCode::Unsupported` for `Stream` rather than draining it.
pub enum Body {
    Bytes(Vec<u8>),
    LocalFile(PathBuf),
    Stream(BodyStream),
}

pub struct BodyStream { /* boxed Iterator<Item = Result<Vec<u8>>> + Send */ }

pub struct WriteResult {
    pub info: ObjectInfo,
}

pub type Result<T> = std::result::Result<T, Error>;
pub type ReadStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = Result<bytes::Bytes>> + Send>>;

pub struct BackendId(pub String);
pub struct ByteRange { pub start: u64, pub end_inclusive: Option<u64> }
pub struct AccessOps { pub read: bool, pub write: bool, pub delete: bool, pub update_metadata: bool }
pub struct AccessDecision { pub allowed: bool, pub denied_ops: AccessOps, pub reason: Option<String> }
```

`SystemMetadata` and `UserMetadata` are separate types so ownership
is enforced at the type level — backends own `SystemMetadata`,
callers own `UserMetadata`.

Ownership and invariants:

- Caller-facing `Url`s are always the URL the application passed, or
  a caller-facing URL projected by the dispatcher from a backend
  result address. Plugins never return rewritten physical URLs to
  application code.
- `ResolvedTarget` is internal to routing, plugin dispatch, tracing,
  and errors. It is the full URL handed to the plugin after any
  `rewrite_to` prefix swap, paired with the selected `BackendId`.
- `ObjectInfo.etag` / `version` / `size` / `mtime` contain only
  facts the backend returned or the plugin could verify from the
  backend response. The library never invents an ETag, version,
  size, or mtime to make preconditions easier.
- `ObjectInfo.address` is canonical for the object being described.
  Public callers see it in the same address namespace they used;
  plugins return it in the resolved backend namespace they were
  handed. For `list`, `watch_directory`, `list_versions`, and
  `get_latest_version`, the dispatcher projects each returned address
  from the requested resolved prefix back into the caller-facing
  prefix. A backend result outside the requested scope is an
  `Internal` backend contract violation, not a child the dispatcher
  should silently hide or rewrite. `ObjectInfo.etag` (together with
  `version` / `size` / `mtime`) is the latest response metadata known
  for that address.
  `ObjectInfo.system_metadata` is backend-owned and read-only;
  `ObjectInfo.user_metadata` is caller-owned and mutable only
  through `write` and `update_metadata`. Every backend that stores
  user metadata accepts a key matching `[a-z_][a-z0-9_]*`, wider
  names are backend-specific,
  and the `ovstorage_` prefix inside that subset is reserved for
  host-attested keys — see
  [User-metadata keys](../plugin-storage/CONFORMANCE.md#user-metadata-keys).
- `ObjectInfo.kind` discriminates files from directories. The three
  directory variants encode persistence and post-delete behavior:
  `Directory` is a native directory inode (persists independently of
  contained objects; `delete_directory` removes it cleanly when
  empty); `DirectoryMarker` is a zero-byte marker object on a flat
  backend (after `delete_directory` removes the marker, the
  directory falls to `DirectoryInferred` if children remain, or
  vanishes entirely if not); `DirectoryInferred` exists only because
  at least one child key shares the prefix (no backing storage
  object; vanishes once the last child is deleted). Callers asking
  "is this a directory?" use `kind.is_directory()`.
- The `address` module exposes parser-level helpers used by
  dispatchers and bindings: `is_directory`, `to_directory`, and
  `parent_and_name`. `parent_and_name` intentionally returns `None`
  for directory-form URLs and any URL with a fragment. The dispatcher
  does not try to identify which query key is a provider's version
  pin; the whole query-bearing address is non-cacheable for
  list-backed stat.

### Options structs

Etag-sensitive read / delete / metadata operations use a single
`if_match: Option<String>` precondition — an opaque etag string the
plugin compares against the current backend etag. Writes and
copy / rename use the richer `IfDestExists` enum on the destination
side. Copy and rename additionally accept `if_source: Option<String>`
to constrain the source. Listing, routing introspection, connection
management, alias management, and auth streams do not take etag
preconditions because they are not conditional object mutations.
The full vocabulary:

```text
pub struct StatOptions {
    pub fields:            InfoFields,
    pub versioned_address: bool,                            // cost knob: return the pinned address even if it costs a lookup
}

pub struct ReadOptions {
    pub if_match: Option<String>,         // etag
    pub range:    Option<ByteRange>,
}

pub struct WriteOptions {
    pub if_dest:         IfDestExists,                 // Overwrite (default) / Fail / MatchEtag(etag)
    pub size_hint:       Option<u64>,
    pub user_metadata:   Option<UserMetadata>,
    pub message:         Option<String>,               // human-readable per-operation annotation
    /* other fields... */
}

pub struct DeleteOptions          { pub if_match: Option<String> }
pub struct UpdateMetadataOptions  {
    pub if_match:                  Option<String>,
    pub allow_rewrite_emulation:   bool,
    pub user_metadata_set:         HashMap<String, String>,
    pub user_metadata_remove:      Vec<String>,
    pub message:                   Option<String>,
}
pub struct CopyOptions   {
    pub if_source: Option<String>,        // etag constraining the source
    pub if_dest:   IfDestExists,          // destination-side precondition
    pub message:   Option<String>,
}
pub struct RenameOptions {
    pub if_source: Option<String>,
    pub if_dest:   IfDestExists,
    pub message:   Option<String>,
}

pub struct ListOptions {
    pub recursive:     bool,                            // false: one level; true: full subtree
    pub fields:        InfoFields,
    pub versioned_address: bool,                        // cost knob: return the pinned address even if it costs a lookup
}                                                       // no page window: the listing is a stream

pub struct ListVersionsOptions {}                       // the version stream follows native markers internally

pub struct CreateDirectoryOptions {}

pub struct DeleteDirectoryOptions;                      // unit struct; the Layer's directory-delete
                                                       //   removes only the directory representation.

pub struct WatchDirectoryOptions {
    pub recursive:                bool,                 // default false
    pub include_metadata_changes: bool,                 // default true
    pub poll_interval:            Duration,             // default 1s
}                                                       // a subscription starts from "now"; reconnection is the backend's
```

#### Enforcement contract

Plugins MUST enforce the options they receive. Most options pass through
verbatim. Watch options are the exception when a competing-consumer backend
self-coalesces via the SDK `WatchCoalescer`: it opens one recursive,
metadata-inclusive physical watch and post-filters that superset for each
logical subscriber. Therefore a recursive watch MUST include every event
that the same backend would emit for the corresponding non-recursive watch, and
a metadata-inclusive watch MUST include every event that it would emit with
metadata changes excluded. A backend must not replace direct-child events with
different directory-rollup events when recursion is enabled.

| Field | Op | Plugin contract |
|---|---|---|
| `if_match` | read / delete / update_metadata | If `Some(etag)`, only operate on bytes that match the caller's opaque etag token for that same address. The token is opaque to the Layer; `ObjectInfo.etag_strength` separately declares whether equality proves byte identity. The `file` plugin synthesizes `"size:N,mtime:T"` and declares it `Weak`; cloud plugins use the backend-supplied ETag or equivalent validator; the Omniverse Storage Service uses `ResourceIdentity.encoded_identity`. Producers of HTTP-derived etags use `normalize_wire_etag` to remove quotes and `W/` from the token. An explicit `W/` declares `Weak`; only a nonempty, syntactically valid quoted entity-tag declares `Strong`; and a bare or malformed unmarked value declares `Unspecified`. Version IDs/generations stay in `ObjectInfo.version` and version-pinned addresses, not in precondition fields. For reads, prefer a server-side precondition when the wire can enforce that validator; otherwise fetch metadata and compare normalized tokens client-side. For whole objects without a pin, the byte cache accepts nonempty `Strong` or `Weak` etags. Only an absent etag permits fallback to size plus mtime rounded down to whole Unix seconds when both are present. A present `Unspecified` etag bypasses the cache. Ranges and pins require `Strong`. |
| `if_source` | copy / rename | If `Some(etag)`, only copy or rename source bytes matching the caller's opaque etag token for that same source address. Maps to backend source-side conditional headers or identity slots (S3 `x-amz-copy-source-if-match`, Azure `x-ms-source-if-match`, GCS `ifSourceGenerationMatch`, Storage API `source_resource_identity`). |
| `if_dest` | write / copy / rename | `IfDestExists::Overwrite` replaces any existing destination. `IfDestExists::Fail` refuses when the destination exists; plugins that advertise `Capabilities.supports_no_overwrite_write = true` MUST honor this with `AlreadyExists`, others MUST return `Unsupported`. `IfDestExists::MatchEtag(etag)` refuses unless the destination's current etag matches; plugins that advertise `Capabilities.supports_if_match_write = true` MUST honor this, others MUST return `Unsupported`. The host does not pre-check. |
| `range` (read) | read | Plugin MUST apply the range. For `ReadResult::Stream` and `ReadResult::Bytes`, slice the bytes the plugin is producing. For `ReadResult::Redirect`, the host injects `Range:` headers on the redirect request before following — plugins return the redirect unchanged. For `ReadResult::LocalDelegate`, the host handles the slice. |
| `max_bytes` (read) | read | Host-side cap on buffered read size. Plugins MAY ignore it; the host applies it to the returned stream/bytes. An over-cap read surfaces `ReadCapExceeded`. |
| `size_hint` (write) | write | Hint for routing decisions (e.g., inline vs. multipart). Not a contract: it comes from the caller unchecked, so a backend that buffers a streamed body for an inline upload must stop at its own limit rather than trust the hint. |
| `user_metadata` (write / update_metadata) | mutating | Plugin MUST persist if its backend supports user metadata, and MUST reject a non-empty map with `Unsupported` when its backend cannot store one — never report success having dropped it, or a caller's `--metadata foo=bar` disappears without notice. Where support is a per-connection property (the OpenDAL adapter's driver capability), decide per call rather than per plugin. If your backend records metadata out of band, after the object commits, that is a second durability stage and CONFORMANCE's *Publish-before-durable* → *Multi-stage durability* governs it: surface a failure of that stage even though the bytes have landed, so the caller knows to re-issue the patch. The Omniverse storage service client is the in-tree backend with such a second stage: it commits the object, then stashes the caller's keys through its metadata service, and surfaces a caller key that does not land as `PartialCompletion` — while discarding a failure confined to the host's reserved keys, a deviation its page records. The built-in `file` backend is an example of the other branch: it stores no user metadata and refuses a non-empty map with `Unsupported`. See CONFORMANCE, `write, write_stream, write_redirect, continue_write` → *Edge cases*, and *Publish-before-durable*. |
| `message` (write / copy / rename / update_metadata) | mutating | Plugin SHOULD attach as a per-operation annotation if the backend supports one (e.g., a version commit message); otherwise store it as user metadata under the shared `MESSAGE_METADATA_KEY` (`x_ov_message`), or discard it explicitly with a code comment — see CONFORMANCE, *What about `opts.message`?*. |

Silently ignoring any of the MUST fields is a bug — a caller's
`if_match` precondition that the plugin ignores will let stale reads
succeed and lose the optimistic-locking guarantee. If the wire
protocol can't carry a precondition, the plugin must emulate it
(read then compare, or refuse with `Unsupported`) rather than drop
the field on the floor.

For the common "I just did `stat`, now read with the same etag"
case, the caller sets `if_match: info.etag.clone()` directly on the
relevant options struct. There is no `if_matches(&info)` constructor
helper; every options field is constructed by struct-literal
expressions. For writes that should refuse to overwrite, the caller
sets `if_dest: IfDestExists::Fail`; to constrain a write against an
existing etag, `if_dest: IfDestExists::MatchEtag(etag)`.

Directory-facing operations accept either spelling for a directory
address. `create_directory("foo")` is equivalent to
`create_directory("foo/")`; the same rule applies to
`delete_directory` and `list`. The canonical directory form
appends the slash before any query or fragment
(`foo?x=1` becomes `foo/?x=1`), and returned directory `ObjectInfo`
/ list child addresses use the canonical slash form.

`stat` uses the caller's spelling to choose probe order because it
can describe either an object or a directory. `stat("foo")` first
stats the exact object address `foo`; only if that returns
`NotFound` does the library try the canonical directory form
`foo/`. `stat("foo/")` stats only the directory form and never
falls back to exact object `foo`. If object `foo` and
directory/prefix `foo/` coexist, `stat("foo")` returns the object
and `stat("foo/")` returns the directory. Permission/auth errors
from either probe are final.

`create_directory` is idempotent: it makes the requested directory
exist according to the backend's directory model and returns
success when the target directory representation already exists.

`Layer::delete_directory` removes only the backend's directory
representation: a real directory must be empty, and a
flat-object-store marker removal leaves children untouched. The Layer
contract does not expose a recursive subtree-delete.

### Version-pinned addresses

Version selection lives in the `Url`, not in a separate side value
type. A backend that supports historical reads uses its native address
syntax (`?versionId=...`, `?generation=...`, Nucleus checkpoint query
forms, and so on) as the pin. `ObjectInfo.versioned_address` carries
that pin for the version an `ObjectInfo` describes: `list_versions` and
`get_latest_version` return it equal to `ObjectInfo.address`, which is
already pinned; `stat` and `list` return it when the backend has the id
in hand or when the caller sets the `versioned_address` cost flag on
`StatOptions` / `ListOptions`; a `stat` of an address that already
carries an immutable pin echoes it; a `write` or `copy` result may
carry it when the backend's response to that operation names the version
it created; every directory kind, every non-versioning backend, and
every `update_metadata` / `create_directory` result returns `None`.
`None` on a `write` or `copy` result means that the result supplies no
known pin. It does not establish that the object is unversioned or that
versioning is off, and a later `stat` reports the version that is
current at that time, which does not establish which version the
operation created. The dispatcher projects the route prefix of `address`
and `versioned_address` between backend and caller namespaces and does
not interpret the pin. A pin is not an identity: it is refused as a
mutation target (`reject_pinned_for_mutation`), grants no capability,
and resolves only as long as the backend's retention and the stack's
alias rules keep it addressable.

### `ChangeKind`

```text
pub enum ChangeKind { Created, Modified, Deleted, MetadataChanged }
```

`ChangeKind` is shared between the Layer's `BackendChangeEvent`
and the public `ChangeEvent`.

### Connection-management types

```text
pub struct ConnectionId(pub String);

pub struct StorageBackendKindDescriptor {
    pub kind:                   String,
    pub display_name:           String,
    pub description:            Option<String>,
    pub config_schema:          Vec<ConfigField>,
    /// Fields for the per-field walk when `credential_methods` is empty.
    /// Default mode skips advanced fields; `--advanced` includes them.
    pub credential_schema:      Vec<CredentialField>,
    /// Named credential entry-points referencing `credential_schema` keys.
    /// Declared methods remain the host's interaction model; `--advanced`
    /// expands method visibility. Only an empty list selects the per-field
    /// walk, and no visible applicable method produces an empty bundle.
    pub credential_methods:     Vec<CredentialMethod>,
    pub icon:                   Option<Vec<u8>>,
    pub supports_runtime_add:   bool,
    pub supports_user_metadata: bool,
}

pub struct ConfigField {
    pub key:          String,
    pub display_name: String,
    pub kind:         ConfigFieldKind,
    pub required:     bool,
    pub default:      Option<ConfigValue>,
    pub help:         Option<String>,
    pub example:      Option<String>,
    pub group:        Option<String>,
    /// Hidden from interactive flows that only surface common fields; still
    /// parsed from TOML and honored at runtime.
    pub advanced:     bool,
}

pub enum ConfigFieldKind { Url, Text, Integer, Bool, Enum { source: EnumSource }, Path }
pub enum EnumSource     { Static(Vec<String>), Discovered }

pub struct CredentialField {
    pub key:          String,
    pub display_name: String,
    /// Suggested credential text. Not injected into connections automatically.
    /// Configured TOML/session `${NAME}` credentials are resolved when the host
    /// constructs a ConnectionRequest; see the storage guide's env rules.
    pub default:      Option<String>,
    pub help:         Option<String>,
    /// Hidden from flows that only surface common fields.
    pub advanced:     bool,
}

pub struct CredentialMethod {
    pub key:          String,
    pub display_name: String,
    pub fields:       Vec<String>,
    pub help:         Option<String>,
    pub advanced:     bool,
}

pub enum ConfigValue {
    String(String),
    Int(i64),
    Bool(bool),
    /// Reserialized TOML payload — a nested table or array of tables
    /// captured opaquely by the host. The plugin parses with
    /// `toml::from_str` on receipt.
    Toml(String),
}

pub struct ConnectionRequest {
    pub backend_kind:  String,
    pub config:        HashMap<String, ConfigValue>,
    pub credentials:   SecretBundle,
    pub persist:       bool,
    pub display_name:  Option<String>,
}

pub struct SecretBundle { pub fields: HashMap<String, SecretValue> }

pub enum SecretValue {
    Bytes(SecretBytes),
    OAuthToken { token: SecretBytes, refresh: Option<SecretBytes>, expires_at: Option<SystemTime> },
    File(SecretBytes),
    MtlsCertPair { cert_pem: SecretBytes, key_pem: SecretBytes },
    SystemIdentity,
}

pub struct Connection {
    pub id:                ConnectionId,
    pub backend_kind:      String,
    pub display_name:      String,
    pub source:            ConnectionSource,
    pub capabilities:      Capabilities,
    pub current_addresses: Vec<Url>,
    pub auth_state:        ConnectionAuthState,
    pub last_probed:       Option<SystemTime>,
    pub user_metadata:     UserMetadata,
    pub owning_target:     Option<String>,
    pub access_mode:       Option<String>,
    pub visible:           Option<bool>,
}

pub enum ConnectionSource {
    Static { layer: ConfigLayer },
    Runtime { persisted: bool },
    BrokerDelivered { broker_principal: String },
}

pub enum ConnectionChange {
    Added(Connection),
    Removed { id: ConnectionId },
    Updated(Connection),
    Snapshot(Vec<Connection>),
}
```

### Alias types

```text
pub struct AliasId(pub String);

pub struct AliasRequest {
    pub from:          Url,
    pub to:            Url,
    pub visibility:    AddressVisibility,
    pub persist:       bool,
    pub display_name:  Option<String>,
    pub user_metadata: UserMetadata,
}

pub struct Alias {
    pub id:            AliasId,
    pub from:          Url,
    pub to:            Url,
    pub visibility:    AddressVisibility,
    pub source:        AliasSource,
    pub state:         AliasState,
    pub display_name:  Option<String>,
    pub user_metadata: UserMetadata,
}

pub enum AliasState {
    Live,                                       // `to` resolves to a non-alias row
    Dangling,                                   // `to` does not resolve currently
    ChainTooLong { reason: String },            // `to` resolves to another alias
}

pub struct AddressVisibilityOverride {
    pub address:    Url,
    pub visibility: AddressVisibility,
    pub persisted:  bool,
}
```

### Connection authentication types

```text
pub enum ConnectionAuthState {
    Authenticated { last_authenticated_at: SystemTime, expires_at: Option<SystemTime> },
    AwaitingAuth  { reason: AuthReason, last_attempt: Option<AuthAttempt> },
    AuthFailed    { error: Error, attempts: u32 },
    Anonymous,
}

pub enum AuthReason {
    NeverAuthenticated,
    RefreshTokenExpired,
    RefreshTokenRevoked,
    CredentialsRotated,
    ManuallyRequested,
    BackendUnreachable,
    Unknown { details: String },
}

pub struct AuthAttempt {
    pub at:    SystemTime,
    pub error: Option<Error>,
}

pub enum AuthEvent {
    OpenBrowser  { url: String, expires_at: SystemTime },
    DeviceCode   { user_code: String, verification_url: String, expires_at: SystemTime, interval: Duration },
    Progress     { message: String },
    Succeeded    { connection: Box<Connection> },
    Failed       { error: Error },
    Cancelled,
}

/// Host-declared limit on what kind of interactive auth the plugin
/// may attempt. Set by the host; threaded into
/// `Layer::authenticate_connection` so the plugin picks the right OAuth subflow
/// (or fails fast). Default `Browser`.
pub enum InteractiveAuthCapability {
    /// CI / render workers / sandboxed services. Plugins emit
    /// `Err(AuthRequired)` immediately; **no `AuthEvent` ever lands
    /// on the wire**.
    None,
    /// SSH session / container shell. Host can show URLs and codes
    /// for the user to act on a different device but cannot bind a
    /// 127.0.0.1 redirect listener. OAuth-IDP plugins use device
    /// flow (RFC 8628). PKCE is forbidden in this mode.
    Headless,
    /// Desktop GUI / local terminal. Host can both launch a browser
    /// and bind a redirect listener. PKCE is preferred.
    Browser,
}
```

`Layer::authenticate_connection` carries the capability in its request:

```text
async fn authenticate_connection(
    &self,
    request: Request<AuthenticateRequest>,
    cancel: Option<CancellationToken>,
) -> Result<AuthEventStream>;
```

Plugin behavior matrix:

| Capability | OAuth-IDP plugins | Long-flow plugins | Anonymous / non-interactive |
|---|---|---|---|
| `None`     | `Err(AuthRequired)` immediately, no events | `Err(AuthRequired)` immediately | `Err(Unsupported)` immediately |
| `Headless` | Device flow (RFC 8628) | URL+nonce-poll (works since the user can open the URL on any device) | `Err(Unsupported)` immediately |
| `Browser`  | PKCE (or device fallback if the IDP advertises only device) | URL+nonce-poll | `Err(Unsupported)` immediately |

The last column is capability-independent because the capability describes what
the *host* can drive, and these backends have nothing to drive under any of
them: their credentials arrive with the connection. `Unsupported` is the code
`Layer::authenticate_connection` documents for it, and because the error is
raised before any event stream exists, the connection's state is untouched — a
connection parked by a refused credential stays parked rather than being
reported `Authenticated` on no grant and no probe. In-tree, `azure`, `gcs`,
`s3` and `opendal` answer it from their connection-auth drivers, as does the
broker client for its direct-endpoint addresses — anything that is not
`http(s)://`, so `grpc://`, `grpc+tcp://`, `grpc+tls://`, `unix:/…` and
`npipe:/…` —
which have no OAuth surface and take whatever credential bring-up resolved. A
layer with no connection-auth driver at all — `file`, `http` — answers it from
the `Layer` leaf default, which is the same code. `huggingface` sits between
the two: its driver's `interactive` answers `Unsupported`, but the layer keeps
the leaf default for `authenticate_connection` — the simpler honest spelling
of the same answer.

Answer this column **before** any capability check. Whether a backend has an
interactive flow is a property of the backend, not of what the host can drive,
and the two codes mean different things to a caller: `Unsupported` says no flow
was ever offered, so nothing ran and the registration stands, while
`AuthRequired` is an ordinary failure of a flow that does exist. What a host
does with that is its own policy — `ovstorage connect` keeps the connection and
reports its state, while `ovstorage reauth`, whose whole purpose was to run a
flow, reports the refusal.

The capability flows transparently across the broker via the
`x-ov-iauth: <browser|headless|none>` gRPC metadata header
(HPACK-indexed by Tonic's interceptor; ~1-2 bytes per call after the
first).

### `LocalDelegate`

```text
pub struct LocalDelegate {
    pub path: PathBuf,
    pub info: ObjectInfo,
    pub guard: Option<Arc<dyn Send + Sync>>,
}
```

`materialize` returns a path to an existing file on local disk —
either a cache entry the library already materialized, or, for the
`file` plugin, the source file itself. The caller opens the file
directly: `File::open(&local.path)`, hand the path to a child process.
No bytes flow through the `Stack` API.

`guard` is the delegate's optional lease, an RAII value its producer
releases when the last clone of the delegate drops. It crosses the
plugin ABI as `LeaseHandle`, so a plugin's lease reaches the host
intact. A delegate with a guard is **pinned**; one without is
**unpinned**:

- **Pinned.** For as long as the delegate, or any clone of it, is
  held, ovstorage never unlinks, renames over, truncates or writes the
  file at `path`, and the file's bytes match `info` (size, etag). The
  `info` describes the object the file copies, so its `mtime`, when
  present, is the object's, not the file's own. The
  caller may `mmap` the file read-only for that whole lifetime. The
  `byte_cache` and `hub_cache` layers hand back pinned delegates on a
  hit.
- **Unpinned.** `path` names the live source file (the `file`
  plugin's, or an inner delegate a cache passes through). It is valid
  when handed out, but other writers may replace or modify it.
  ovstorage's own writes replace it atomically by rename. A mapping of
  it risks `SIGBUS` if the file is truncated underneath it, and on
  Windows a live mapping makes ovstorage's own replace of the file fail
  until it is unmapped.

A plugin that sets `guard` takes on the pinned guarantee for the file
it names: until the guard drops, nothing it controls may remove,
replace or rewrite that file. A plugin that hands back a file nothing
else knows the path of (a temp file it staged) may own the file
through the guard and delete it when the guard drops. Set `guard:
None` for any file the plugin cannot keep in place. There is no typed
`expires_at`: a delegate is valid until it drops. The C API reports
pinning as `ovstorage_is_local_delegate_pinned`; see
[Configuration](../configuration.md#pinned-cache-delegates) for what
the cache layers promise and the one case where a `hub_cache` lease can
lapse.

### `SecretBytes`

```text
pub struct SecretBytes(/* heap-allocated, zeroized on drop */);
```

A newtype around a heap-allocated buffer that:

- Zeros its memory on drop (`zeroize` + `Drop`).
- Implements `Debug` as the literal string
  `SecretBytes(<redacted>)`. There is no `Display` impl — values do
  not silently format into log lines.
- Derives `Clone` so credentials can be threaded through plugin
  callbacks; `into_inner` consumes the wrapper without zeroizing
  (the caller takes responsibility), and `as_bytes` borrows under
  the existing Drop guard.
- Serializes only over the broker's authenticated gRPC channel,
  never to disk in plaintext, never to logs. The channel's own transport
  authentication is the broker listener's `authn_mode`; this bullet makes
  no additional mTLS guarantee.
- Crosses the C ABI as `ffi::SecretBytes`. The two live on different
  heaps — an ABI buffer on the shared process heap (see
  [Allocator contract](#allocator-contract)), a `Vec` on the Rust
  global allocator — so a secret is copied across rather than adopted
  in place, in both directions. Each copy erases its own source:
  `ffi::SecretBytes` zeroizes on drop, and
  `marshal::descriptor::secret_bytes_to_ffi` zeroizes the `Vec` it
  consumed. Do not "optimize" either direction back into an in-place
  adoption (`Vec::from_raw_parts` over an ABI buffer, or leaking a
  `Vec` into one): that hands one allocator's block to the other and
  is the corruption the allocator contract exists to prevent.

The runtime properties on `SecretBytes` (zeroize-on-drop, redacted
`Debug`, no `Display` impl, no `serde::Serialize` impl) carry the
redaction guarantee through the type system: a hypothetical
audit-record `serde::Serialize` would fail to compile if it tried
to take a `SecretBytes` field, and the redacted `Debug` keeps trace
lines clean.

## Error model

The shared error taxonomy lives in [GLOSSARY.md](../GLOSSARY.md#error-model).
The categories: generic, retryability rules, brokered, cache/state,
preconditions, routing, credential, authentication, and content.
Plugins translate backend failures into the shared `ErrorCode` enum
and return promptly; retry, backoff, circuit breaking, cache
fallback, and user-visible policy are host responsibilities unless a
backend protocol has an indivisible internal retry required for a
single operation to complete safely.

**Policy retry** has one owner because backoff composes badly. Two layers each
retrying on independently-tuned schedules multiply their attempt counts rather
than adding them, and neither can report the true total — so the bound a caller
was promised and the numbers an operator reads both stop being true. Keeping it
in one place is what makes a total bound expressible at all, and it is why
policy retry is a composed Layer rather than something each plugin implements.

`RetryWrapper::list_stream` has two delivery-safe retry phases under that one
policy owner: opening the stream, then establishing its first item when the
consumer polls. Each phase receives the configured `max_attempts`; the stream
opened by the first phase counts as the first attempt of the second, so the
combined bound is `2 * max_attempts - 1` inner opens. No retry occurs after the
first item is delivered. Size `max_attempts` for that combined bound when a
backend defers its first page request until polling.

Two other kinds of re-attempt are not that, and are not forbidden by it. A
protocol may require an indivisible internal retry for one operation to complete
safely, as above. And the plugin SDK's `ConnectionSet::with_recovery` runs a
bounded **credential recovery**. That one is the plugin's to drive, not the
host's: you wrap a call in `connection_set.with_recovery(&id, || ...)`, and if
it fails with a driver-classified recoverable credential error the connection is
refreshed and the call replayed exactly once before the error surfaces — so a
`stat` or `read` can be attempted twice without any policy Layer being involved.
The replay is not guaranteed by routing alone: it happens only if the recovery
step decides to retry, and a driver whose credentials are static keeps `refresh`
at its `Unsupported` default, so that attempt normally surfaces the error
instead. Write the closure so that a second call is *safe*, not so that a second
call is certain.

It covers only what you route through it, and the criterion for routing
something through it is **replayability**, because the closure may run a second
time. The first-party Layers that own a `ConnectionSet` therefore keep `write`,
`write_stream` and `write_redirect` out of it: the body is consumed by the first
attempt, or the mutation spans rounds this call does not own. `continue_write`
is the judgement call — it carries no body of its own, so a Layer whose
finalization is keyed by a server-side identifier can route it through recovery,
and one does. A credential error from an op you left outside surfaces with no
refresh and no replay. Neither re-attempt is a tunable backoff schedule, which
is the thing that must not be duplicated.

## Connection lifecycle errors

Connection-management methods (`add_connection`, `replace_connection`, `remove_connection`,
`update_connection_credentials`, `authenticate_connection`) report errors as the same flat
`ErrorCode` shape used elsewhere; there is no separate
`ConnectionError` type. The mapping from lifecycle stage to typical
`ErrorCode` value:

| Lifecycle stage                           | Typical `ErrorCode` |
|-------------------------------------------|---------------------|
| Config schema mismatch / missing field    | `InvalidArgument`   |
| Config conflict / route already exists    | `RouteConflict` / `AlreadyExists` |
| IdP rejects supplied credentials          | `PermissionDenied`  |
| No credentials reached the plugin         | `CredentialUnavailable` |
| Plugin requires interactive auth          | `AuthRequired`      |
| Refresh token revoked / cancelled         | `AuthCancelled`     |
| Refresh token expired                     | `AuthExpired`       |
| Backend unreachable / 5xx / network blip  | `Transient`         |
| Plugin must be re-instantiated            | `IncompatibleType`  |
| Plugin's internal setup fails             | `Internal`          |

This list is informative, not exhaustive — every plugin is free to
return any `ErrorCode` value that preserves recovery semantics. The
host's lifecycle layer (auth refresh, re-instantiate-on-`IncompatibleType`,
retry on `Transient`) reads the code and reacts; the message field
carries human context.

## Addressing a connection: finding the layer that owns it

A `ConnectionKey` is `(target, id)`, where `target` is a **graph-unique layer
instance name**. A `Connection` reports both halves: `owning_target` is the
target a connection op must address to reach `id`. So a caller holding a
connection — a listing, a snapshot from `list_connections`, a route conflict —
can address it directly, without recovering the owner first.

**Who fills it.** The layer that owns the connection sets it, at the moment it
builds the row. That is the only party with the answer rather than an inference,
and stamping it at construction is what carries it through everything downstream:
a `ConnectionSet` clones the stored row, so the snapshot and every
`ConnectionChange` frame inherit it for free.

Two host-side tiers sit under that, and neither overwrites a value a layer
reported:

- **A loaded plugin's rows** are filled by the host from the plugin's sole
  `owned_targets` entry, where it declares exactly one.
- **A `Router`'s fan-out** fills from the child that produced the row, again
  only where that child owns a single target. The Router is the one place that
  both knows which child answered and holds the `target -> child` table the
  answer has to agree with.

**`None` means the row could not be attributed here — never that it has no
owner.** Stated as a rule rather than a list of shapes, because the list goes
stale every time a mechanism is added: **the host attributes a row only for a
layer declaring exactly one owned target, and the Router replaces or clears a
name it routes to a different child.** A row is `None` wherever neither the
layer nor those two tiers produced a name — which today covers a composite that
declined to attribute its own rows, a layer declaring *zero* owned targets, a
native leaf outside a Router that simply does not stamp, and a misreport the
Router could not correct.

**Attribute your own rows, and do not rely on the host fill to do it for you.**
The fill is keyed on `owned_targets()` reporting exactly one entry, and that is
a narrower question than "can this layer be addressed". If your `owned_targets`
is gated on anything else — the in-tree broker-client and services-client layers
return empty unless `supports_runtime_add` is set, while still answering
`remove_connection` and `authenticate_connection` keyed on their own name — then
the host has nothing to fill from and your rows arrive unattributed unless you
stamp them.

**What to put in it: the name a connection op must address to reach this row.**
That is the field's definition, and it is what your `replace_connection`, `remove_connection`,
`update_connection_credentials` and `authenticate_connection` slots gate on.
Usually it is one of your `owned_targets()` entries; where those two answer
different questions, as above, the addressable name is the correct one. A
composite sets the internal child's name, never its outer host name.

**A wrong answer is caught only where the graph can see it is wrong.** A name
this Router routes to a *different* child is replaced with the one that reaches
you — which it can do only where you declare **exactly one** owned target, since
that is the one case with a knowable substitute. Declare any other number,
several *or none*, and the row is cleared instead. Either way a `warn` goes to
`ovstorage.router` and the row shows a corrected target or an empty column
rather than reaching your slot.

A name this Router does not route at all is passed through untouched, because
`owned_targets` may legitimately be narrower than what you answer for. **Under a
Router that name is still unaddressable, and the refusal is the Router's rather
than yours:** every connection op routes by `route_target` first, and that table
is built only from `owned_targets`, so a key naming a target outside it is
answered `target layer not found` before your slot is called. The diagnosis is
graph-level, not local. Through a plain wrapper chain — no Router between the
caller and you — the lifecycle ops forward down the chain and your slot does see
the key, which is where a stamped name outside `owned_targets` earns its
keep.

**Do not recover a target from a proxy.** Each of the obvious ones is lossy in a
different direction, and each has produced a wrong answer in practice:

- **`display_name`** is free-form, may be absent, and a backend may default one
  the caller never supplied. Comparing against it fails for the ordinary
  unnamed case and matches synthesized names it should not.
- **`backend_kind`** is a kind, not an instance. A graph with two layers of one
  kind — a router over two HTTP tenants — has no answer, so any resolution
  built on it is not merely imprecise, it is unreachable on the graphs that
  matter most.

### Recovering a target for an unattributed row

Where `owning_target` is `None`, the two mechanisms below recover it, chosen by
what the caller actually holds. Both are the fallback for that one shape, and
the rules that make the second of them safe are scoped to it.

**1. Address in hand — derive it.** When the caller has the address the
operation is about (repairing a route conflict, acting on a prefix an operator
typed), ask the graph:

- [`Layer::root_info_for(url)`] gives the serving `RootInfo`, whose
  `connection_id` is the connection. **Guard the answer with node equality**
  (`address::same_node(&root.root, url)`): lookup is longest-prefix, so a
  broader root that merely *contains* the address comes back as a hit, and it
  belongs to a different connection. Acting on it would mutate a tenant that
  was working.
- **`RootInfo::owning_target` gives the target — the same answer, not a second
  one.** The id and the layer holding it are two facts about one route, so
  reading both from the `RootInfo` above is what keeps them consistent: a live
  route change cannot race two lookups into pairing one backend's id with
  another backend's target.
- **`RootInfo::case_insensitive` selects ASCII path folding for that root.**
  `false` means exact path matching. The Router's prefix lookup, the alias
  layer's physical-root coverage checks, the Rust and C file backends' scope
  selection, and metadata-cache keys and invalidation honour the bit.
  Comparisons fold the canonical path; returned addresses keep the caller's
  spelling, and `ResourceIdentity` is unchanged. Both file backends default
  to folding on Windows and accept a boolean `case_insensitive` override in
  static config and `add_connection`. Broker discovery preserves the bit
  through the client route. The built-in auth Layer resolves the selected
  root for any scheme and widens policy denies with ASCII path folding when
  the bit is set; it never folds an allow's path names based on the root. On
  Windows, drive designators compare without case for both effects, while other
  path components retain the policy's deny-folds/allow-does-not rule.
- **`RootInfo::reads_in_place` identifies local content read in place.** The
  producer sets it when whole-object reads return the stored source file, not a
  temporary file or cache copy. `byte_cache` forwards reads (including ranges
  and pins) and `materialize` without a stat, index lookup, fill or watch
  registration. File roots on both hosts set it. Wrappers preserve the selected
  root's property; a remote/broker route does not inherit server-side locality.
  Neither etag strength nor an absent delegate guard implies this property.
  `false` means not advertised and keeps normal caching rules — which include
  `Weak` etags and eligible `size+mtime` results, so any plugin serving local
  files in place (including custom C or external local-file plugins) must set
  the bit to avoid copying local files into `byte_cache` (Python plugins leave
  it `false` until the Python binding exposes `reads_in_place`). On the plugin
  ABI it is bit 0 of `RootInfo::flags` (`OvStoragePlugin_RootInfo_READS_IN_PLACE`);
  unknown bits are ignored. See [ABI version handshake](#abi-version-handshake).
- [`Layer::owning_target_for(url)`] is the **fallback**, for a backend that
  reports a connection but publishes no `owning_target` on its roots. Do not
  prefer it. It is not the same as `RootInfo::layer_kind`, and where it bottoms
  out in the `Layer` default it applies a leaf rule — `leaf_owning_target`: the
  sole `owned_targets` entry, else `name()` — so a loaded **composite** backend
  reporting several owned targets answers with its outer host-layer name, which
  no `route_target` can find. A key built on that fails `NotFound` against a
  graph that holds the connection. This is why connection attribution uses
  `sole_owning_target` instead, which declines rather than guessing: a
  `RootInfo` carries the address it is about and a caller has this fallback, and
  a connection parked in `AwaitingAuth` has neither.

This resolves for a connection in **any** auth state, but only where the layer
publishes roots unconditionally. Where it does not, use the second mechanism.

**2. Id in hand — discover it, by attempting the operation.** When the caller
has only the id — removing a connection, re-driving authentication — there may
be no address to derive from, because a parked or refused connection may publish
no root. Enumerate [`Layer::owned_targets()`], attempt the real operation against
each candidate `ConnectionKey`, and treat `ErrorCode::NotFound` as "not mine, try
the next".

**Prefer mechanism 1 wherever it applies, and treat this as the last resort it
is.** Every rule below exists because this probes for ownership by side effect
rather than reading it: the operation is what asks the question, so a layer that
starts work before checking whether it holds the key has already acted on
somebody else's connection, and no answer the scan gets afterwards can take that
back.

**The scan is sound only while the id names one connection in the graph, and
that is not guaranteed.** A connection id is unique only *within* its owning
target — that is the contract, and it is what makes `(target, id)` the identity
rather than `id` alone. Most backends mint ids through
`ovstorage_plugin::routing::fresh_id`, which stamps a process-global counter and
so collides with nothing; but a layer may take a caller-supplied id instead, and
the in-tree alias layer does exactly that, so two layers can genuinely both hold
`rule`. A scan across such a pair would act on whichever `owned_targets()`
yielded first, which is not the connection the caller resolved.

So a caller must check before scanning: **count how many connections in the
listing carry the id — every one of them, attributed or not — and scan only if
the answer is one.** Where it is not, the exact derivation above is the only
permissible answer, and where that is also unavailable the honest outcome is to
tell the operator the id cannot be told apart — not to remove or re-authenticate
a namesake.

**An attributed namesake does not drop out of that count**, and the reason is
that the scan enumerates *targets*, not rows. It walks
[`Layer::owned_targets()`] and attempts the operation against each, so the field
telling two rows apart does not take either one's target off that list.

The count is therefore **deliberately conservative**: it refuses on some graphs
where a scan would have been harmless, because deciding otherwise means knowing
which namesakes the scan will actually reach, and a caller holding a listing
does not know that. Excluding an attributed namesake would leave a graph holding
an attributed, live `http_b/rule` alongside an unattributed composite row also
answering to `rule` — the count comes back one, the scan runs, reaches `http_b`,
and drives an interactive sign-in against a tenant nobody addressed. The
opposite case exists too and is why the rule is stated as conservatism rather
than as a fact about targets: a layer that stamps its own rows while declaring
*no* owned targets is not on the scan's path at all, so counting it costs a
refusal that was not needed. Erring that way is the cheap direction.

Three rules keep the scan honest:

- **`NotFound` advances it.** That is the answer this contract asks for, and the
  one a scan can act on.
- **Only a `NotFound` raised *before* the operation began.** For a streaming
  operation like `authenticate_connection`, a `NotFound` from a flow already in
  progress means something else entirely; retrying that against a sibling would
  drive a second flow over a failure that had nothing to do with ownership.
- **`Unsupported` advances it too, but is remembered.** It is not evidence
  either way: the `Layer` default for an unimplemented slot answers it *without
  reading the key*, so a layer that has no interactive flow at all says the same
  thing for a connection it has never seen as for one it holds. A scan that took
  it as final would stop at whichever such layer came first and report "this
  backend has no interactive flow" about a backend it never asked. So keep it as
  the fallback answer, let a later candidate that genuinely owns the connection
  win, and return the remembered one only if none does.
- **Every other error ends the scan.** A layer that fails with some other code
  got far enough to fail meaningfully, and continuing past it would bury a real
  diagnosis under a final `NotFound`.

What this means for a plugin: **answer `NotFound` for a `ConnectionKey` you do
not hold, and answer it before doing anything else.** A layer that instead
starts work degrades every connection in the graph, not only its own — a scan
cannot undo a flow it should never have driven. Answering a *different* code is
survivable for `Unsupported`, because the host treats that as inconclusive for
the reason above, but nothing else is: the scan stops there.

**Nothing enforces that**, so the reach of the obligation is what limits the
damage. The host cannot check it — the whole point of the `Unsupported` rule is
that a layer may answer without reading the key, so "did you look first?" is not
observable from outside — and a layer that gets it wrong passes its own tests,
because in isolation there is no sibling to damage. **Reporting `owning_target`
is what keeps a scan from being aimed at you in the first place**, and it is the
better half of the answer for a plugin author: attribute your own rows, and a
caller addresses you directly instead of asking every layer in turn. Where you
cannot — and a composite that genuinely cannot attribute a row is the case —
implement `remove_connection`, `authenticate_connection` or any other keyed
connection verb with a test that asserts `NotFound` for an id you never
registered, on a fresh instance that has done no work. That is the only place
this obligation is checkable.

## URL canonicalization

**An address names a node, and the address a plugin receives has already
been normalized.** Addresses are hierarchical RFC 3986 URLs. Relative
references resolve per RFC 3986 §5.2 unchanged, with no pin-specific case
and no per-backend exception: under §5.2.2, a reference with a non-empty
path drops the base's query, a reference with an explicit query replaces it,
and a reference with no scheme, no authority, an empty path and no query
(including `""` and a fragment-only reference such as `"#mesh"`) keeps the
base's query. A network-path reference (`//other.example`) takes its own
query, not the base's. Pinning a set of reads is done in the stack rather
than by address resolution. Canonicalization runs at `address::parse` and
again at the `Stack` boundary, so callers and plugins do not canonicalize
addresses themselves, and callers compare addresses ovstorage returned
rather than ones they computed.

References resolve by the same rule: `%2F` in the base or reference path is a separator, unreserved escapes decode (`%2e` is a dot, `%43` is `C`), and dot segments are removed the way a browser does, so `%2e/../asset` against `s3://bucket/scenes/` resolves to `s3://bucket/asset`, the node the absolute address `s3://bucket/scenes/%2e/../asset` names. A reference is refused with `InvalidArgument` exactly where the absolute address it spells is: `../../c.usd` against `s3://bucket/a/b.usd` climbs above the root, as `/%43:/../asset` against `file:///C:/work/` climbs above the drive. Resolution never adds an authority: `%2Fevil/y` against `broker:/x` resolves to `broker:/evil/y`.

### What canonicalization does to the path

Canonicalization is RFC 3986 normalization plus a coarser equivalence, departing from RFC 3986 in one deliberate place: `%2F` in a path is a separator, so `a%2F..%2Fb` names `b` where RFC 3986 keeps one opaque segment. The path is percent-decoded to bytes, dot segments are resolved the way a browser resolves them, after `%2F` and `%2e` decode (an empty segment is a segment, so `a//../b` → `a/b`, `a%2F..%2Fb` → `b` and `s3://b/a/b/%2e%2e/c/%2e/d` → `s3://b/a/c/d`), runs of `/` are collapsed to one (`a//b`
→ `a/b`), `%2F` becomes a separator (`a%2Fb` → `a/b`), the fragment is
dropped, and the result is re-encoded so that no byte can be decoded a
second time.
An address whose dot segments climb above its root once `%2F` is decoded to a separator is refused with `InvalidArgument`, however it is spelled (`s3://b/a/../../x`, `s3://b/a%2F..%2F..%2Fx`, and on `file:` a `..` above a leading drive letter such as `file:///C:/../x`). So is an authority-less path whose dot-segment removal, read the way a URL parser reads it (`%2F` opaque), leaves a leading `//` that parser would take for a host (`file:/work/..//srv/x`). Every other dot segment normalizes rather than being refused. A named `file:` host must also survive parsing and RFC normalization: `file://srv/C:/x` and `file://srv/%43:/x` are refused rather than selecting a local drive.

For non-special hosts, userinfo and queries, escapes normalize per RFC 3986 §6.2.2: unreserved octets (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) decode and remaining escape hex digits uppercase. Userinfo and query letter case, query parameter order, reserved escapes and literal `+` are preserved; `%41lice@` becomes `Alice@`, and `?revision=%41` becomes `?revision=A`. Special-scheme hosts (such as `https:`) use WHATWG domain parsing; raw addresses whose reserved host escapes would be decoded, such as `https://a%2Bb.example/x`, are refused. Malformed percent-escapes in these components are refused with `InvalidArgument`, including `s3://%6%32ucket/key` and `s3://%6%31/key`, so another canonicalization cannot decode a newly manufactured host escape.

The shared test vectors for reference resolution, canonicalization and
refused inputs ship at `test-vectors/addresses.json` in the repository
and the release archive.

**The trailing slash is never touched, in either direction.** `x` and
`x/` name the same node, and every site that compares two addresses
knows that; but on a flat store they may be two distinct objects, so the
spelling a caller wrote survives to the backend.

Elsewhere in the URL: the scheme is lowercased, the host is lowercased (a
non-ASCII host is IDN-punycoded for `http`, `https`, `ws`, `wss`, `ftp` and
`file`, and percent-encoded for every other scheme), default ports are
stripped, and an empty-authority path gains its `/`.

### Keys that are not expressible as a URI path

A backend key containing a dot segment, a doubled separator, or a
literal `/` inside a segment cannot be named by an address: any address
built for it re-derives to a *different* key. Such an object is
**unaddressable**, and the host's emitter drops it from a listing with a
`warn!` rather than handing out an address that names something else.
Invisible is the deliberate choice — the alternative is a `delete` of
the address `list` just returned destroying the wrong object.

**Key segments are canonicalized rather than preserved byte-for-byte**
— escapes are decoded, normalized and re-encoded once. So
`s3://b/pub%20x` names the key `pub x`, and a key that literally
contains the three characters `%20` is named by escaping the escape:
`s3://b/pub%2520x`.

### The plugin emitter obligation

**A plugin that turns a backend key into an address must escape the key,
and must drop any key whose emitted address does not re-derive to it.**
The host cannot check this for you: the original key never crosses the
ABI, so there is nothing to compare against. `address::join_relative`
(and `join_relative_bytes`, for a key that is not valid UTF-8) does both
halves — it escapes `%` and refuses a key that is not addressable — so
call it rather than building the address by hand, and skip the entry
with a `warn!` when it refuses.

The conformance suite asserts this obligation. See `### Address
projection` and `## Conformance harness` below.

**The host refuses an address whose own spelling the URL parser
rewrites.** A returned address is the plugin's claim about which object
it named, so the host validates it instead of normalizing it — rewriting
a claim is retargeting. Two things can rewrite one, and both are
refused: the URL parser resolves `.` and `..` segments (including the
`%2e` spellings), removes ASCII TAB, LF and CR from anywhere in the
string, trims a leading or trailing space, and folds `\` to `/` on
`http`, `https`, `ws`, `wss`, `ftp` and `file`; and ovstorage's own path
canonicalization decodes escapes and collapses separator runs. So
`s3://bucket/public/../private/secret` is refused, because it names
`private/secret` while reading as a key under `public/`.

Nothing built with `join_relative` or serialized from a `Url` can hit
this: a `Url`'s serialization has its dot segments already resolved,
carries no raw TAB, LF or CR and no untrimmed edge, and carries no `\`
in the region where a special scheme would fold one. (A `\` in a query
or a fragment is untouched by the parser and is accepted, because it is
what the `Url` itself serializes to.) Only an address assembled by
string formatting can be refused, and such an address was about to name
a different object than the key it came from.

### Object keys are bytes

`address::key` returns the decoded path as bytes, because a key is an
arbitrary byte sequence and the `file:` backend resolves one byte for
byte. A backend whose wire API cannot carry those bytes calls
`address::key_utf8`, which **rejects** such a key with `InvalidArgument`
rather than converting it lossily — a lossy conversion would make the
backend fetch one object for two distinct addresses, which authorization
treats as two.

Mutating ops whose backend wire format cannot carry a version pin
must reject any caller-supplied version-pinned address with
`InvalidArgument` rather than silently dropping the pin and writing to
head. The shared helper
`ovstorage_plugin::url_helpers::reject_pinned_for_mutation` takes
the resolved URL and a list of version-pin keys (`versionId`,
`generation`, `versionid`, `version`, `checkpoint`, …) and returns
the typed error so each plugin's mutating-op surface stays
consistent.

## `ReadResult`: the read shapes

Every plugin's `read` Layer call returns one of four shapes. The
library's typed helpers (`read_bytes`, `read_stream`, `materialize`)
consume the enum and present the appropriate result to the caller;
applications never branch on the variant directly.

```text
pub enum ReadResult {
    Bytes { bytes: Vec<u8>, info: ObjectInfo },
    Stream { stream: ReadStream, info: ObjectInfo },
    LocalDelegate(LocalDelegate),
    Redirect(ReadRedirect),
}
```

- **`LocalDelegate`** — bytes are already on local disk under a
  leased path. Returned from cache hits and from the `file` plugin.
  The library hands it back unchanged; `read_stream` opens the file
  and emits 64 KiB chunks.
- **`Bytes`** — the plugin returns an in-memory byte buffer plus
  `ObjectInfo`. Used for small responses (under the per-plugin
  small-response threshold) and for ranged reads where the caller
  already bounded the slice. `read_stream` wraps it as a single
  iterator chunk.
- **`Stream { stream, info }`** — async chunk-stream for whole-object
  reads above the small-response threshold. Returned by every cloud
  plugin's whole-object path. Peak host memory is bounded by the
  stream's chunk size, never by object size — this is the substrate
  that prevents the "redirect a 10 GiB read and OOM the host"
  pattern.
- **`Redirect`** — the plugin returns a short-lived HTTP request
  envelope plus response-parsing hints. The host follows the request
  through the shared redirect follower.

The conformance harness asserts that streaming reads from a
multi-GiB fixture peak at chunk-size memory rather than object-size
memory; plugins that rebuild buffers internally fail this assertion
even if they advertise streaming.

## Plugin Layer contract

The checked-in Rust Layer trait is `ovstorage_plugin::Layer`. One operational
trait covers backends, wrappers, and routers. A wrapper returns its inner
handle from `inner_layer`; default method bodies then delegate, so it
implements only the operations it intercepts. Backend and router leaves
keep the default `Unsupported` behavior for unimplemented operations.

`Layer` is `#[async_trait]`. Every asynchronous operation receives a
typed `Request<T>` (or, for the introspection queries, an `&Extensions`
fact bag) plus `cancel: Option<CancellationToken>`. Introspection splits
by cost: the three **runtime-state** queries — `root_info_for`,
`list_address_roots`, and `list_connections` — are async and cancellable,
because a connection-owning backend resolves them against live connection
state and a router fans them out across its children. The one **structural**
introspection query, `list_kinds`, is synchronous: the reachable kind
set is fixed manifest/topology metadata.

For continuous connection watches composed by the Router, a child keeps its
update stream open while its subscription is live. A snapshot-only child
returns no update stream. Finite child streams are usable for snapshot listings.
The Router treats child stream EOF as a
`ResourceExhausted` resnapshot signal: EOF carries no authoritative final rows,
so silently retaining that child's rows while siblings continue is unsafe.
`list_connections` lists each child once and does not poll any child's update stream, so a caller that discards the returned stream starts no ABI bridge thread. A child may still register a subscription of its own while it builds its listing. Each child's rows are as of that child's own listing. A child stream that ends, lags or fails reaches watch callers through the returned update stream, and the listing itself still succeeds. The C host responds to the resnapshot signal by re-listing the Router and replacing the stream. A finite stream therefore triggers recovery whenever a watch reaches its end.

For every C connection watch, producer `TransientError` recovery (including
lag from non-Router Layers) and resyncs after ambiguous Removed events share
the same backoff policy. The first resync is immediate. Repeated resyncs use
per-watch, cancellable backoff from 100 ms up to one second between re-list
attempts, so transient-error recovery can wait up to one second before
re-listing. Only that watch's pump waits, and cancellation interrupts the wait.
Individual events do not reset the backoff; one second without a resync
attempt does. All resyncs share a limit of eight re-list attempts over the
lifetime of a C watch, including recovery from child EOF or lag and row
reconciliation after an ambiguous Removed. The next resync request terminates
the watch with `ResourceExhausted` instead of re-listing or delivering a
resync Snapshot. Neither elapsed time nor delivered events replenish this
budget.

A change a child makes after it was listed, including one while a later sibling is still being listed, is not folded into the snapshot. A watch receives it in the update stream instead. A child that subscribes and then lists in two steps can repeat a change its snapshot already reflects. An `Added` or `Updated` repeat overwrites the row, so a watch can briefly see an older value before the newer one arrives again. A `Removed` for a row the Router does not hold ends the frame sequence with a `ResourceExhausted` error that signals a re-list. A C watch re-lists while its retry budget lasts. A consumer that treats the error as terminal, as Python's `watch_connections` does, must open a new watch to resume.

The structural methods — `name`, `descriptor`, `inner_layer`,
`owned_targets`, and `list_kinds` — are synchronous and bound by a
**no-I/O contract**: they return bounded, in-memory data and must not
perform I/O, block, spawn or enter an async runtime, or (in bindings)
touch the Python GIL. They are safe to call from any thread with no
ambient executor. The C projection is one uniform `LayerVTableV1`:
synchronous methods write caller-owned out values; asynchronous methods
invoke `on_complete` exactly once. Plugins export the surface with
`ovstorage_layer_plugin!` (see § Plugin macros).

```text
#[async_trait::async_trait]
pub trait Layer: Send + Sync {
    // Structural (synchronous, no-I/O): bounded in-memory metadata only.
    fn name(&self) -> &str;
    fn descriptor(&self) -> LayerKindDescriptor;
    fn inner_layer(&self) -> Option<&LayerHandle> { None }
    fn owned_targets(&self) -> Vec<String> { ... }
    fn list_kinds(&self, cx: &Extensions) -> Result<Vec<LayerKindDescriptor>>;

    // Runtime-state introspection (async, cancellable).
    async fn root_info_for(&self, url: &Url, cx: &Extensions, cancel: Option<CancellationToken>)
        -> Result<RootInfo>;
    async fn list_address_roots(&self, cx: &Extensions, cancel: Option<CancellationToken>)
        -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)>;
    async fn list_connections(&self, cx: &Extensions, cancel: Option<CancellationToken>)
        -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)>;

    async fn stat(&self, request: Request<StatRequest>, cancel: Option<CancellationToken>) -> Result<ObjectInfo>;
    async fn read(&self, request: Request<ReadRequest>, cancel: Option<CancellationToken>) -> Result<ReadResult>;
    async fn write(&self, request: Request<WriteRequest>, cancel: Option<CancellationToken>) -> Result<WriteResult>;
    async fn list_stream(&self, request: Request<ListRequest>, cancel: Option<CancellationToken>) -> Result<ListStream>;
    // The remaining object and connection operations use the same envelope.
}
```

Plugin load and inspect are synchronous, local loader operations: opening a
cdylib, validating its manifest, and running its init entry point read only
in-process state and perform no backend network discovery. Discovering a
backend's live roots or connections happens later, through the async
`list_address_roots` / `list_connections` queries against a built Stack.

The complete trait in `ovstorage-layer/src/traits.rs` is authoritative.
Factories implement `descriptor()` plus exactly one creation method and
return `LayerHandle` (`Arc<dyn Layer>` in Rust). A `LayerKindDescriptor`
declares its `layer_type` and whether the kind accepts connections.

`BackendFactory::create_backend` receives the layer's declared settings plus,
when the host declared a product identity, the reserved keys
`ovstorage_product_name` and `ovstorage_product_version` (see
`docs/public/configuration.md`, *Product identity*). Every host stamps them
into every backend layer config, so a backend factory must not read "the
config is non-empty" as "there is a static connection to seed": call
`ovstorage_plugin::product_identity::ProductIdentity::take` on a copy of the
config first, which removes the keys, refuses a non-string value with
`InvalidArgument`, and returns the identity to retain for runtime
connections, probes and anonymous clients. Decide whether to seed from what
remains. A factory that emits no product token still takes the keys off the
table so that the empty-config path stays reachable. When a factory refuses a
config that held only the reserved keys with `InvalidArgument`, or with a
message naming one of them, the Rust and C hosts name the keys in the build
error so a plugin built against an SDK without this contract is recognizable
from the diagnostic. Any other factory failure is reported as the factory
stated it.

### `list` shape contract

Two shapes, picked by `ListOptions.recursive`:

- **`recursive: false`** — one-level listing. Plugins emit
  one `ObjectInfo` for every object directly under the prefix and one
  `ObjectInfo` for every immediate child container (native directory,
  marker, or inferred prefix); the plugin populates `kind` per
  `ObjectKind`
  (`Directory` / `DirectoryMarker` / `DirectoryInferred`).
- **`recursive: true`** — full subtree listing. Plugins emit every
  descendant object plus any directory facts the backend natively
  returns or stores: real directories as `Directory`, zero-byte flat
  markers as `DirectoryMarker`, and backend-reported prefixes as
  `DirectoryInferred`. Flat backends may also emit inferred ancestor
  directories implied by descendant objects. The host normalizes public
  recursive list results the same way after address projection, so
  `foo/bar/baz.txt` implies visible `foo/` and `foo/bar/`
  `DirectoryInferred` entries when no concrete directory fact exists.
  When the same address appears as both a concrete directory fact
  (`Directory` or `DirectoryMarker`) and an inferred prefix, emit only
  the concrete fact; it carries metadata the inferred prefix lacks.

Plugins that cannot honor a recursive list natively (anonymous HTTP,
single-resource backends) advertise
`Capabilities::supports_recursive_list = false` AND MUST return
`Unsupported` when called with `ListOptions { recursive: true, .. }`.
The host forwards `recursive = true` to the plugin verbatim rather than
filtering it out — silently dropping it would hand callers a one-level
enumeration in place of the full subtree they asked for. Implementing
recursive list, or refusing it, is therefore the plugin's obligation and
not something the host will paper over.

### `WriteStep` and redirect shape

```text
pub enum WriteStep {
    Done(WriteResult),
    Redirects(WriteRedirectBatch),
}
```

`ReadResult::Redirect` and per-batch write redirects share the
fields below. The host (library or broker) is a generic HTTP
follower over them: it executes `request`, slices the body per
`body_source`, parses response headers per `response_parsing`, and
(for writes) extracts only the headers listed in
`result_capture.headers` and at most `body_max_bytes` of the
response body. **Plugins are the only component that has to know
S3, GCS, Azure, etc. exist.**

```text
pub struct HttpRequest {
    pub method:  String,
    pub url:     String,
    pub headers: Vec<(String, String)>,
}

pub struct ResponseParsing {
    pub etag_header:               Option<String>,      // default "etag"
    pub etag_strength:             EtagStrength,        // validator declaration (see below); default Unspecified
    pub version_header:            Option<String>,      // e.g. "x-amz-version-id", "x-ms-version-id", "x-goog-generation"
    pub size_header:               Option<String>,      // default "content-length"
    pub mtime_header:              Option<String>,      // default "last-modified"
    pub mtime_format:              MtimeFormat,         // RFC 1123 (default), ISO-8601, Unix-seconds
    pub system_metadata_headers:   Vec<String>,
    pub user_metadata_header_prefixes: Vec<String>,
    pub content_checksum_header:   Option<String>,
    pub content_checksum_algorithm: Option<ChecksumAlgorithm>,
    pub checksum_headers:          HashMap<ChecksumAlgorithm, String>,
    pub declared_etag:             Option<String>,      // default None
}

pub struct RedirectScope {
    pub physical_url_prefix: String,
    pub operations:          AccessOps,
    pub expires_at:          SystemTime,
}

pub struct ReadRedirect {
    pub request:          HttpRequest,
    pub response_parsing: ResponseParsing,
    pub expires_at:       SystemTime,
    pub scope:            RedirectScope,
    pub audit_id:         String,
    pub policy_epoch:     u64,
}

pub struct WriteRedirect {
    pub request:        HttpRequest,
    pub body_source:    RedirectBodySource,
    pub result_capture: ResultCapture,
    pub expires_at:     SystemTime,
    pub scope:          RedirectScope,
    pub audit_id:       String,
    pub policy_epoch:   u64,
}

pub enum RedirectBodySource {
    Empty,                                 // no request body
    UserBytes { offset: u64, len: u64 },   // bytes from the application's write stream, sliced
    Inline(Vec<u8>),                       // bytes the plugin supplied (e.g. a multipart Complete XML body)
}

pub struct ResultCapture {
    pub headers:        Vec<String>,       // headers to forward back
    pub body_max_bytes: u32,               // default 4096
}

pub struct RedirectResult {
    pub status_code:      u16,
    pub captured_headers: Vec<(String, String)>,
    pub captured_body:    Vec<u8>,         // bounded by ResultCapture.body_max_bytes
}

pub struct WriteRedirectBatch {
    pub continuation: Vec<u8>,             // opaque, plugin-owned continuation echoed back to continue_write
    pub redirects:    Vec<WriteRedirect>,
}

pub struct RedirectResultBatch {
    pub results: Vec<RedirectResult>,
}
```

When no nonempty `declared_etag` is set and `etag_header` names the standard
HTTP `ETag` header, the follower derives
`ObjectInfo.etag_strength` from the wire entity-tag: a valid
nonempty quoted value is `Strong`, an explicit `W/` value is `Weak`, and a bare
or malformed unmarked value is `Unspecified`. For a pinned read, an
`etag_strength` declaration of `Unspecified` or `Strong` compares a strong wire
ETag with the caller's pin before exposing bytes; `Weak` opts out of only that
comparison. A producer uses this opt-out when it enforces the pin upstream
and the redirect's HTTP ETag represents a different validator.
ETag metadata still follows the wire syntax.
For any other header, the value stays opaque and the plugin must set
`etag_strength` from the backend's actual equality promise. The follower
carries a custom header value verbatim, including surrounding quotes or a
literal `W/` prefix; it does not apply HTTP entity-tag normalization to that
value. Leave its strength `Unspecified` when the backend's promise is unknown.
For example, GCS declares its numeric `x-goog-generation` header `Strong`.
Combining partial responses needs a strong validator (RFC 9110 §15.3.7.3), so
mid-stream resume of a single stream needs the same evidence as splitting:
a strong HTTP `ETag` (a syntactically valid, nonempty quoted entity-tag without
`W/`), a producer-declared `Strong` custom validator or etag, or a
`Last-Modified` at least 60 seconds before `Date`. The resumed response must
repeat the selected header value. A weak, bare, or malformed HTTP `ETag` or a
custom header of unknown strength alone does not qualify; such a stream
surfaces its interruption. When another validator qualifies the read, each
part or resumed response must also repeat any configured version header from
the initial response. A nonempty weak, bare, or malformed HTTP `ETag` must
also repeat in that case. The follower captures a strong HTTP `ETag`
independently and sends it as the `If-Match` of each part and resume request.

A producer whose redirect serves bytes from storage whose HTTP `ETag` differs
from the backend's identity sets `declared_etag` to the identity of the bytes
the redirect fetches and `etag_strength` to its equality promise. The Storage
API services client declares `ResourceIdentity.encoded_identity` as `Strong`.
For an address-based redirect, it obtains an identity-pinned `Read` using the
identity from that read's `ResourceInfo` before exposing the redirect. The
original address-based URL can serve a replacement object; an identity-based
URL serves the requested version. If that version has been discarded, an
unconditional read follows the original address redirect without declaring an
identity, leaving it uncacheable. An address read without an identity also
leaves the redirect undeclared and uncacheable. The follower preserves a nonempty
declared value verbatim as `ObjectInfo.etag` in place of any response header,
with the declared `etag_strength`. Whitespace and quotes are part of the
opaque token. When `Strong`, it compares a caller's read pin against that
identity by exact string equality before exposing bytes and
returns `PreconditionFailed` on mismatch. `Weak` and `Unspecified` declarations
do not perform that comparison or provide a strong byte-cache validator.
Every replacement redirect used for resume or a parallel part must retain
the original `Strong` declaration exactly. The follower also checks the
selected response validator when present. When `etag_header` is unset, a strong
HTTP `ETag` can guard resume without being reported as the object's identity.
A wire validator alone guards only the URL that supplied the initial bytes.
For request-scoped grants, the follower permits signing fields to rotate when
the HTTPS storage authority and the signing format agree. It recognizes the
Amazon S3, Cloudflare R2, GCS and Azure Blob storage endpoints. On a custom
HTTP(S) endpoint, both grants must identify the same signing protocol
in `ResponseParsing.version_header` and carry its signing fields. The
headers are `x-amz-version-id` for S3 SigV4, `x-ms-version-id` for Azure Blob
SAS, and `x-goog-generation` for GCS V4. The S3 credential scope and session
token can rotate. A custom S3 endpoint requires the same signing access key
on both grants unless they declare a matching `Strong` etag. Recognized S3
and R2 endpoints permit access-key rotation. GCS permits a new scope for
the same signing principal. A change to the origin, path,
object selectors or signing format requires a matching
producer-declared `Strong` etag. Other rotating query credentials on custom
endpoints require that declaration on the initial and replacement grants
for resume or parallel parts.

The broker wire carries `ResponseParsing.declared_etag` and `etag_strength`,
so the broker client preserves the producer's identity and strength when
forwarding the redirect.

Nucleus LFT redirects declare the omni1 etag of the `read_asset_version` frame that carried the redirect, with `EtagStrength::Strong`, so the follower compares a read pin with it and the byte cache can store the bytes. Because omni1 has no read precondition, the plugin also compares the pin itself before returning the redirect. A strong HTTP `ETag` on the LFT response, when it carries one, also guards resumed transfers; it is not the reported identity. A redirect without an omni1 etag reports no etag, and a pin has nothing to be compared with there: the plugin returns the redirect and the follower serves the pinned read unchecked, as it serves an HTTP response without an `ETag`.

A simple S3 PUT collapses into two Layer calls: `write` returns
`Redirects { state, [put_request] }`, the host runs the request,
calls `continue_write(state, [response])`, and the plugin returns
`Done(result)`. An S3 multipart upload of N parts collapses into
four: `write` returns `Redirects { state, [initiate] }`;
`continue_write` returns `Redirects { state', [upload_part_1, ..., upload_part_N] }`
after parsing the `UploadId`; `continue_write` again returns
`Redirects { state'', [complete] }` after collecting part ETags;
`continue_write` finally returns `Done(result)`. Plugins that can't
redirect (`file`, an SCM plugin) handle their write internally and
return `Done(result)` directly from `write`; they never implement
`continue_write` meaningfully.

**While a write is in a redirect step, no part of the object may be
observable at the backend.** Stage the transfer somewhere a reader cannot
reach — the multipart upload id above, an uncommitted block list — and let
the object become visible only in the transition to `Done`. A caller that
abandons the write mid-flight must leave the address exactly as it was.
Hosts depend on this to keep their own derived state coherent: a mid-flight
step means the address still holds what it held before, so anything a host
computed from it remains valid. A plugin that published partial content there
would silently invalidate those derivations. (The in-tree byte cache is
additionally robust to a plugin that breaks this — it invalidates before
`continue_write` runs — but that is defence in depth, not permission.)

This is achievable only where `continue_write` performs the commit. A
single-redirect fast path — one presigned `PUT` that the caller's own request
commits — has already written the object by the time `continue_write` is
called, so there the verb reports rather than commits, and abandoning after the
`PUT` does change the address.

**Which shape you have is a property of the individual write, not of the
backend.** Several in-tree backends implement both and choose per call — by
`size_hint` against a threshold, or on whatever the remote service answers — so
"does this backend stage?" is the wrong question to ask of your own plugin. The
one to ask is: *for this write, is the commit an outbound call my
`continue_write` makes, or was it the caller's own request?* If your
`continue_write` finalizes — an S3 `CompleteMultipartUpload`, an Azure
`Put Block List`, a Nucleus `create_asset` — you have the guarantee and must
keep it. If the caller's presigned `PUT` was the commit and `continue_write`
only reports
or reads back, you do not have it on that path, whatever the backend does on
others. Keep the staged shape wherever you have a choice, and where you do not,
say so in the plugin's own documentation rather than leaving a reader to assume
the guarantee holds.

**At the Layer boundary, everything `continue_write` receives except the
address is reported input, not an observation you made** — the results, the
redirect batch echoed with them, and the continuation blob inside it. The
reporter is a redirect follower inside a host stack on one route and a remote
client on the other; the broker has both, because its own `write` path follows
redirects in process. Check the
cardinality yourself, because no follower route checks it, and expect any status
to arrive: only the broker's `continue_write` RPC refuses one outside 200..300,
and its cardinality check compares two counts the same caller supplied. On a
follower route, no signature binds the continuation to the operation you issued
it for. The broker's client-driven RPC is the exception: it verifies an
HMAC-SHA256 envelope binding the continuation bytes to the request address and
strips the envelope before Stack dispatch. That host-boundary seal does not
cover redirect results, prevent same-address replay, bind a principal, or
extend to follower routes and non-broker hosts; the Layer SPI itself still
provides no continuation integrity.

The address is the only authenticated part of the call, because authorization is
decided on it. **Derive the object you act on from the address** rather than
taking it from the continuation. Where the provider's handle makes that
impossible, keep whatever comparison you have but say in the code that it is
defence in depth rather than presenting it as the control. The broker seal
protects its client-driven route, but a direct SPI caller or another host can
still supply both sides of a comparison. Acting on whatever object the blob
names lets an unsealed caller pick its own authorization. Values the address
cannot supply — a
server-issued session handle, the preconditions of the original write — have to
travel in the blob. The broker seal authenticates them as part of the batch it
issued for that address, but on an unsealed route they remain caller-chosen
rather than facts. Beyond that, none of these values may be evidence about
connection auth state, credential validity, quota, principal identity, or
metrics. The full rule is *At the Layer boundary, treat everything
`continue_write` receives except the address as reported input* in
[CONFORMANCE.md](../plugin-storage/CONFORMANCE.md).

Reads stay one Layer call. `read` returns `ReadResult` directly; the
host inspects the variant and acts. There is no `continue_read`.

`list_versions` makes no order guarantee. Plugins return
version-pinned `ObjectInfo` values in whatever order their backend's
native list API produces. `supports_version_listing` gates the
operation; `version_list_order` advertises what the backend natively
does (`Newest`, `Oldest`, or `Unordered`).

**`watch_directory` Layer method.** Plugins translate native feeds into a single shape:

```text
pub enum BackendChangeEvent {
    Object {
        address:      Url,
        kind:         ChangeKind,
        etag:         Option<String>,
        at:           SystemTime,
    },
    Lapsed { since: Option<SystemTime> },
}
```

Backends without a native feed leave `supports_watch_directory = false`;
the Layer contract does not include a polling mode (callers can drive `list`
themselves on whatever cadence they choose). Plugins are responsible
for translating native gap conditions into `Lapsed`: a plugin that
can't distinguish "everything fine" from "we dropped events" is
required to emit `Lapsed` defensively on every reconnect. Reconnection is
the plugin's own: a backend that needs a reconnect token to keep one
subscription alive holds it privately, re-subscribes on a recoverable loss,
and emits `Lapsed` when continuity could not be kept. No cursor crosses the
Layer boundary and a subscription always starts from "now".

Every successful concurrent call is an independent logical subscription: from
the point it returns, it receives every event eligible under its own options.
A competing-consumer backend — where each notification is delivered to exactly
one reader, so two watches sharing the connection's queue would cannibalize
each other's events — MUST self-coalesce via the SDK `WatchCoalescer` and pass
the `watch-concurrent-cross-prefix-no-split` conformance scenario. The
coalescer collapses live subscriptions sharing one connection onto a single
recursive, metadata-inclusive physical watch and filters each subscriber. It is
principal-blind: it never interprets a principal itself, and it does not enforce
admission quotas. An adopter whose physical watch is authorized only when it is
opened and cannot reauthorize during its lifetime MUST fence coalescing keys at
credential-identity changes, or replace the physical watch under the new
credential before it delivers anything further. The broker-client fences by cancelling and
replacing its per-connection registry when that generation changes and by
keying within the generation by resolved prefix. S3 instead reauthorizes each
receive request from its shared live credential cell, so its coalescing key may
remain stable across in-place credential rotation. GCS authenticates each pull
or acknowledgement through its immutable connection authenticator; an identity
change requires removing and re-adding the connection, which drops that
connection's coalescer. Hugging Face authorizes its events stream when it
opens it; when the connection's token is replaced it closes that stream and
opens another under the new token, resuming from its private cursor while the
Hub honours it and reporting `Lapsed` otherwise, so the coalescing key stays
stable, the logical watches stay open, and no stream outlives the token it was
opened with. It marks each event with the token it was read under and compares
that with the connection's token up to the hand-off to the coalescer's fan-out,
and its credential update returns only when no event read under the previous
token is still on its way there; an event already on a subscriber's own queue
is the subscriber's. No provider leaves an authorize-once physical watch alive across
an identity change: the broker-client and GCS drop it with its registry or
coalescer, and Hugging Face replaces it.
The broker daemon supplies that central chokepoint with its broker-native
`watch_limit` Layer, enforcing
per-principal and process-total limits across all of its connections and
backends. (The REST gateway's embedded Stack is outside that broker-only
chokepoint.)

The broker-client also adopts `WatchCoalescer` as a transport adapter: each
broker connection coalesces subscriptions with the same resolved prefix onto
one recursive, metadata-inclusive gRPC watch and filters that superset for
each logical subscriber.

Cache `watch_invalidation` opens one identity-free logical subscription per
advertised root because cache invalidation is address-wide, independent of any
caller watch — and, where a root's own watch is refused with
`PermissionDenied`, a bounded number of narrower subscriptions on directories
the cache holds entries for instead. On a competing-consumer backend that
subscription shares the connection's queue with caller watches and may
coalesce onto a single physical
upstream, so the backend's self-coalescing is what lets both still receive every
event; a backend that does not self-coalesce must leave cache watch invalidation
disabled and rely on TTL invalidation.

### Address projection

For Layer calls that return object addresses, plugins return
`ObjectInfo.address` values in the resolved backend namespace they
were handed. The library, which is the only component that knows
about routes and aliases, projects those addresses back into the
caller's namespace before returning them publicly. Projection is a
prefix replacement, not display-label generation: callers derive
labels from parent and child addresses with `parent_and_name` or
equivalent URL parsing.

- **`list`** — each returned `ObjectInfo.address` must be inside the
  requested resolved prefix. The library replaces that prefix with
  the caller's request prefix and leaves the rest of the address
  intact.
- **List-backed `stat`** — when a route sets `wants_list_backed_stat`
  and the host uses `Layer::list_stream` to satisfy an object `stat`, it
  reuses only returned `ObjectInfo` values whose `kind.is_file()`.
- **`list_versions`** — each returned `ObjectInfo.address` is the full
  version-pinned backend address for that version. The library
  projects only the route prefix; the version pin remains part of the
  address.
- **`versioned_address`** — on any projected `ObjectInfo`, and on the
  address-less `update_metadata` / `create_directory` results, the pin
  is a full backend address and is projected exactly like `address`:
  route prefix replaced, query preserved. It must lie inside the same
  resolved scope as `address`.
- **`watch_directory`** — each `BackendChangeEvent::Object` carries a
  full backend address in the watched resolved prefix and is projected
  the same way as `list`.

If a plugin returns an address outside the requested resolved prefix
for any projected result, the host treats it as `Internal`: the
backend violated the Layer contract.

`address_roots` and `watch_address_roots` are **not** differential.
They return absolute addresses, not route-prefix-relative fragments.

### Publishing a scheme fallback root

A connection-owning backend may serve an address on its scheme that no
connection routes — `s3://bucket/key` with no connection for `bucket` —
by publishing one extra `RootInfo` per granted scheme: a **scheme
fallback root**. The route table consults it only after every prefix
misses, so the root says "an address on this scheme that nothing else
routes may be attempted here, anonymously". `ovstorage_plugin::fallback`
carries the contract. Build the root with `scheme_fallback_root` rather
than by hand, and read the operator's grant with
`decode_anonymous_fallback` after `split_anonymous_fallback_keys` has
separated the `anonymous_fallback*` keys from the connection keys your
factory would otherwise seed a static connection from; refuse a
connection request that carries one of those keys, because a layer key
on a connection would be ignored while the operator believed it took
effect.

The root is recognized by marker **and** shape, and both halves are
required:

- `user_metadata["org.omniverse.ovstorage/scheme-fallback"]` is
  `"anonymous"`, matched exactly. An alias presentation patch cannot
  set or remove this key.
- The address is the bare scheme, `{scheme}:///` — `s3:///`, `gs:///`,
  `azure:///` — with path `/` and no query. A scheme the `url` crate
  refuses to spell hostless (`http`, `https`) uses the reserved
  placeholder host instead, `https://anonymous-fallback.invalid/`,
  under a TLD RFC 6761 guarantees never resolves.
- `visibility: Hidden`, `visible: false`, `connection_id: None`,
  `owning_target: None`, source `Static { Programmatic }`. The root is
  a routing fact, not a place a user browses to, and no connection
  exists for it to name.

A hostless root **without** the marker is not a catch-all. `file:///`
and `mem:///` are ordinary roots whose prefix relation already answers
every address under them, and the table treats them as it treats any
prefix root. A **marked** root that names a bucket (`s3://bucket/`) is
not a fallback either: it serves its prefix through the first tier and
the marker on it is inert.

**The two-tier `RouteTable` contract.** `RouteTable::lookup` runs the
longest-prefix scan first. On a miss, it returns the marked root registered for `url.scheme()` if `scheme_fallback_accepts_query` accepts the query. Cloud-scheme roots accept version selectors only. Anonymous HTTP(S) roots accept any query. The signed-in root also accepts Nucleus checkpoint queries. A second-tier hit is **not**
a prefix hit: `relative_suffix(url, &root.root)` is `None` for it, so
never compute a suffix from a hit — derive the bucket, account or
container from the address itself. `RouteTable::lookup_prefix` exposes
the first tier alone, for the question "who serves this exact node";
the host Router's collision check reads it, and the `same_node` guard
in § Recovering a target discards a scheme root for the incumbent
check on its own. Because the type is shared by the Router, every
plugin's internal table and the brokered client, all of them gain the
tier at once: a marked root reaches the same backend whether the
address arrives at the Router or directly at the layer that published
it. A hostless address on the scheme (`s3:///`, `s3:///key`) is a
first-tier hit under the root; refuse every such address with
`InvalidArgument`, because it names no bucket. An address carrying a
credential-bearing query never takes the tier, so no slot sees one
through it.

A fallback root advertises only the bits its slots honour without
touching the wire. Pass your capabilities through
`read_only_capabilities` — `scheme_fallback_root` applies it again
whatever you pass — so every write, delete, copy, rename, directory
mutation, metadata patch and watch bit is false and only the read side
(list, list_stream, recursive list, versions, access check, and the
shape facts) survives. `scheme_fallback_root` leaves
`range_read_strategy` at its default because it does not know your
backend; when your connection roots advertise `Native` ranged reads,
set the same on the returned root, so `root_info_for` answers one
strategy for a fallback-served address and for a configured one on the
same store. Then self-gate: every mutating slot and
`watch_directory` on a fallback-reached address returns
`fallback_mutation_refused(scheme, &node_root)` — typed `Unsupported`,
naming the bucket root a connection would be added for and never the
caller's path — before any body is read or request sent, and `copy`
and `rename` check both ends. Build the client with no credential source
at all, judge every derived outbound host with
`refuse_instance_metadata` before building it, answer `root_info_for`
on a fallback-reached address with the scheme root verbatim, register
no `Connection`, and evict the cached client for a node when an
explicit connection for that node installs.
`ovstorage_plugin::fallback_cache::FallbackCache` is the bounded,
single-flight, budgeted cache the in-tree backends hold those clients
in; its budget answers `ResourceExhausted`.

### Publishing a root's services

A root can carry the services associated with it: the Live Edit service, and whatever else a provider's discovery lists. `RootInfo::services` is a flat list of `ServiceEntry`; `RootInfo::services_refreshed_at_unix_nanos` says when the provider last obtained it (0 when it never did). A root's services are that root's services; consumers filter the list by `(transport, kind)`, comparing a `grpc` kind with `same_grpc_service`, which drops the version segment. A finer-grained association is a finer-grained root, through the existing alias and route machinery, not a field of the entry.

A provider sets these fields on each entry it originates:

- `kind`: the transport-defined identifier. For `grpc`, the fully-qualified service name (`nvidia.omniverse.live.v1alpha.LiveService`); for `http`, the REST API id; for `nucleus`, the Nucleus-defined name. ovstorage defines no vocabulary of its own.
- `endpoint`, `transport` (`grpc`, `http`, `nucleus`, or another a consumer may ignore) and `tls` (`Default` is TLS except on loopback).
- `source`: `Discovered` (the backend's own discovery) or `Declared` (the stack owner's configuration). Provenance only; it does not rank entries. On the plugin ABI, `OvStoragePlugin_ServiceSource` value 1 is unassigned and stays unused.
- `requested_realm`, optionally: the realm the provider expects.
- `metadata`: free key/value pairs.

The provider does not set the realm. When the host converts a root to its public form (the Rust `Stack`, and the C runtime's plugin-to-public conversion), it stamps `auth_realm`, `auth_owning_target`, `auth_connection_id` and `provider` on every entry from the connection that published the root (the root's `owning_target` and `connection_id`), and drops with a WARN an entry whose `requested_realm` differs from that connection's realm. A connection that reports no realm stamps `"none"` with no auth connection. So no provider, broker or configuration can attach another connection's realm to an endpoint it names.

A connection's realm is fixed for its id, and a plugin must keep it so: a connection that signs in to another realm is another connection, with a fresh id (as `replace_connection` gives its successor), and a plugin never reports a new realm for a connection id it has already listed. The C runtime relies on this to answer `root_info_for` from `root_info_for_cached` for a root with services: it keeps the realms of the latest connection listing it read for a stamp, and stamps a cached answer without listing again when that listing has the row for the answer's `owning_target` and connection id. Because an id is unique only within its owning target, an answer with no `owning_target`, or whose publishing connection it has not listed, takes the async path, which lists the connections. A failed listing clears what the C runtime keeps, so until a listing succeeds every answer for a root with services takes the async path and is stamped `"none"`. A plugin that breaks the rule gets cached answers stamped with the realm of the last listing until the next one, while the async path and the Rust `Stack` stamp the new realm.

On the plugin ABI the list is `OvStoragePlugin_RootInfo::services`, a `List<ServiceEntry>` that owns its entries; the host-stamped fields do not cross it. The broker wire carries no per-root services; the broker client publishes the services of its broker's discovery document as `Discovered` entries (see [Services on roots](../plugin-storage/plugin-broker.md#services-on-roots)).

## C-ABI surface

From the library's perspective there is one plugin transport: a
dynamically loaded shared library (`.so` / `.dylib` / `.dll`) opened
through `libloading`. Every plugin binary exports two C-ABI symbols:

- `ovstorage_plugin_manifest_v1` — a `static PluginManifestV1`
  describing the plugin (`struct_size: usize`, `abi_version: u32`,
  NUL-terminated `name` and `version` pointers, `test_only: bool`).
  There is no `plugin_kind` field on the manifest; storage vs. authz
  is disambiguated by cdylib filename prefix and by which symbols
  the loader resolves.
- `ovstorage_plugin_init_v1` — the binary init function. It receives
  a `*const HostCallbacks` and returns
  `PluginInitResultV1 { struct_size, abi_version, plugin_state,
  plugin_vtable, kinds, kind_count }`. The descriptors are borrowed
  for the plugin lifetime. `PluginVTableV1` owns the three creation
  slots; each successful call returns a `LayerHandle` whose
  `LayerVTableV1` contains identity, introspection, object-operation,
  and connection-lifecycle slots.

**Host telemetry callbacks.** `HostCallbacks` is an append-only, size-prefixed
table. Check `struct_size` before reading an optional trailing field. The
optional `counter` callback forwards a metric name, borrowed `MetricLabel`
array, and increment into the host recorder; null means no counter sink.
The content-cache response counter goes through the `metrics` sink instead
when the host's sink provides `add`. Otherwise it goes through `counter` when
the host supplies that callback, and to the plugin's local recorder when it
supplies neither.
The host copies retained data and contains recorder panics. Plugins use bounded
metric names and labels without credentials or object addresses. The Rust
`marshal::HostCallbacks` wrapper accepts shorter tables and reports absent
counter support so callers can use their local recorder. The C baseline
advertises the full `HostCallbacks` size and populates the bounded
`auth_refresh_lock_try_with_refresh` slot; `counter` and `tracer` are null.
Plugins check both `struct_size` coverage and non-null callback support before
use.

The optional trailing `ffi::HostCallbacks::tracer` pointer selects an immutable,
`struct_size`-prefixed `HostTracerV1` table. Read the pointer only when
`HostCallbacks.struct_size` covers the entire field; null means no tracer.
Read table slots only when its own `struct_size` covers them. The Rust
`marshal::HostCallbacks::tracer()` accessor returns `None` for an absent or
undersized table; `ovstorage_plugin::tracer` provides the safe bridge to the
host's OpenTelemetry pipeline. The table's slots are `span_start`,
`span_context`, `current_context`, `span_add_event`, `span_set_attribute`,
`span_set_status`, `span_end`, `inject_trace_context`, `extract_trace_context`,
and `trace_context_destroy`. Each receives `HostCallbacks::host_state`.

The Rust host adapter obtains its tracer from OpenTelemetry's global provider.
Successful `init_tracing` initialization with OTLP traces enabled registers the
pipeline's provider automatically. An embedding application that installs its
own `tracing-opentelemetry` subscriber must also call
`opentelemetry::global::set_tracer_provider(provider.clone())` with the same
provider. Installing only the subscriber leaves the default global provider
disabled, so host spans can export while plugin spans are dropped.

`TraceContext` and `TraceSpan` are opaque, host-owned allocations. Release each
non-null context exactly once with `trace_context_destroy` and each non-null
span exactly once with `span_end`; the safe bridge releases them on drop.
A captured context may outlive its span. The host callback table, tracer table,
and host state must remain valid for all derived handles. Span handles are not
thread-safe: serialize all calls on a given handle. The safe `HostSpan` may
move between threads but cannot be shared for concurrent access. `span_start`
may return null when tracing is disabled; the safe bridge returns `None`.
A null parent starts a root span.

Callback arguments, including strings, attribute arrays, and links, are borrowed
for the call; the host copies any retained data before returning.
`SpanStartRequestV1.links` points to a contiguous array of fully allocated
`SpanLinkV1` records with `sizeof(SpanLinkV1)` stride. Each record's `struct_size`
is a sanity check; it does not change the allocation size or array stride.
A different link layout requires a new version of the array contract.
`inject_trace_context` fills `TraceHeadersV1` with host-owned string views that
remain valid until the source context's `trace_context_destroy`. Do not free
these views or run `Str::drop` on them; the safe bridge copies them immediately.
The W3C carrier is a `(traceparent, tracestate)` string pair.

Request extensions carry UTF-8 W3C headers under `OVSTORAGE_EXT_TRACE_PARENT`
(`org.omniverse.ovstorage/traceparent@1`) and `OVSTORAGE_EXT_TRACE_STATE`
(`org.omniverse.ovstorage/tracestate@1`), named `ext::TRACE_PARENT` and
`ext::TRACE_STATE` in Rust. Plugins use `HostTracer::parent_from_extensions`
to look up and extract the incoming parent. After starting a child span, capture
its context and call `HostTracer::stamp_extensions` before forwarding the
request, so the downstream span becomes that child's child. Stamping replaces
the parent and removes stale state when the new context has no `tracestate`.
Absent or invalid parents yield no context; `tracestate` alone is not a parent.
Keep credentials, payload bytes, signed-URL queries, cache keys, and object
addresses out of span attributes and events.

**Bounded auth-refresh callback.** The optional
`auth_refresh_lock_try_with_refresh` slot follows `tracer` in `HostCallbacks`
and waits at most `lock_timeout_ms` for
the per-`(backend_kind, connection_id)` lock. On a null error return,
`out_acquired == false` means contention and the host has not called
`refresh_fn`; true means the lock was acquired and freshness either skipped
the callback or the callback completed under the lock. A non-null error
return takes precedence over `out_acquired`, which is meaningful only on
success. Check `struct_size` before reading this nullable slot. When the
table is too short or the slot is null, the Rust `marshal::HostCallbacks`
wrapper delegates to the serialized `auth_refresh_lock_with_refresh` callback
and returns `RefreshLockAttempt::Acquired` on success; callback errors propagate.
That compatibility path preserves validation, credential updates, and refresh
on older hosts, but cannot enforce `lock_timeout_ms` on the legacy callback.

When a bounded attempt times out, `ConnectionSet` logs a warning with the
acquisition bound. Refresh can continue with the credential this process held
before the attempt only while it remains valid, without reloading the persisted
head, redeeming a refresh token, or persisting credential state. If that
credential has expired, refresh uses at most two bounded acquisition attempts,
including freshness skips and their zero-window re-entry, then returns a
retriable refresh-lock contention error. It does not return an expired access
token. Recoveries queued behind a
completed bounded attempt share its result rather than each waiting through
another acquisition bound. Initial validation parks the connection with
`BackendUnreachable`, records a `Transient` attempt, and applies a retry cooldown;
an explicit credential update returns `Transient` and keeps the previous
credential. A completed interactive sign-in keeps its fresh credential in
memory, runs the authenticated hook, and reports success. Its persistence is
deferred until the lock can be acquired. Under that lock, the pending interactive
sign-in checks the durable predecessor captured at its local commit before a
refresh grant or write. It may replace that predecessor or its rotations using
the current stored generation as a conditional write expectation. A different
peer sign-in supersedes the pending intent and is preserved without redeeming
the pending token. Missing sign-in markers require an exact predecessor storage
generation match; an empty store permits an absent-record write. Local credential
and identity generations also fence the operation. A sign-in without a refresh
token whose commit is contended queues deletion of the previous durable pair
under the same lock, retaining its local credential while cleanup is pending.
An uncontended access-only sign-in returns `NotPersistable` and leaves the
durable pair intact. An uncontended write that fails with a store error retains
its original generation expectation for retries; a peer rotation wins that
conditional conflict. Cleanup checks the stored pair against
the predecessor's sign-in generation captured at the local commit, using the
exact stored generation when either sign-in marker is unavailable. A different
peer sign-in is preserved and clears the cleanup intent; a failed store read
keeps the intent pending for retry. Contention does not trigger a store read,
write, or refresh grant.
If immediate interactive reconciliation finds a conflicting peer pair, it returns
`AuthCancelled` and blocks new requests using the superseded local identity
before releasing its guards. A deferred wake that discovers supersession also
blocks dispatch before attempting peer adoption. The authenticated hook does not
run for the losing commit. Failed or contended adoption keeps the connection
parked until peer adoption or a new credential commit succeeds; already-started
requests retain their own lifetime.
Durable deletion still requires coordination.
Missing bounded slots use legacy serialization and do not produce
a contention or missing-capability error merely because the slot is absent.

These lock paths apply when the connection has a stable id. On a current-thread
runtime, a separate worker holds the synchronous host lock while the async
transaction runs on the caller runtime. Connections without a stable id keep
their in-process fallback. A freshness skip after acquiring the lock re-enters
with a zero window to coordinate the credential transaction.

The Rust host provides the bounded slot and coordinates processes through an
OS advisory file lock. The in-tree C host also provides the bounded slot for
its in-process refresh locks. The separately callable legacy
`auth_refresh_lock_with_refresh` callback preserves serialization for existing
plugin binaries and hosts without the try slot. Its ABI guarantees no
acquisition bound: legacy calls may wait indefinitely.

**Async callback `status` convention.** Every async vtable method's
`on_complete` callback receives `(status: i32, result, error, user_data)`.
`status == FFI_STATUS_OK` (`0`) is reserved exclusively for success;
every error path returns `FFI_STATUS_ERR` (`-1`). The real
`ErrorCode` lives on the heap-allocated `*mut Error` pointer the
callback receives, never in the integer status word. Outcome
dispatch is pointer-presence based: `error == NULL` is success;
`error != NULL` is failure.

**`*_free` ownership.** The C ABI exposes two distinct allocation
patterns and each `ovstorage_plugin_*_free` export honours exactly
one of them — calling the wrong one is undefined behaviour:

1. **Callback-delivered (heap)** — the plugin's thunk
   `Box::into_raw(Box::new(...))`'s the value and the host receives
   a `*mut T` that *owns* a `Layout::new::<T>` allocation. The
   matching `_free` reclaims it via `Box::from_raw`.
2. **Caller-owned (in-place clear)** — the value lives in storage
   the caller already owns. The matching `_free` does
   `std::ptr::drop_in_place(value)` so nested allocations are
   released without trying to free the outer slot.

Plugin and manifest live in the same binary by construction; there
is no separate file to drift, lose, or forge.

## Ownership and lifetime invariants

- Manifest memory is static and immutable for the lifetime of the
  loaded binary. The host never frees it.
- Plugin, Layer, stream, future, `LocalDelegate`, and
  error handles are opaque. Whoever creates an owned handle also
  exports the destructor for that handle.
- No borrowed pointer, slice, string, header map, options struct,
  or callback reference may be retained after the vtable call
  returns unless the ABI field is explicitly an owned handle.
- `Backend` methods take `&self` semantically and may be called
  concurrently by the host. Plugins must protect non-thread-safe
  SDK clients, refresh-token state, multipart upload maps, and
  native handles internally.
- `Capabilities` are immutable for the lifetime of a `Backend`
  instance.
- `WriteRedirectBatch.continuation` is an opaque, plugin-owned
  continuation blob. The host returns its exact bytes to
  `continue_write`, may persist it only for the lifetime of the
  in-flight operation, and must not inspect or log its contents. A
  host may transparently authenticate the opaque bytes at its boundary:
  the broker's client-driven RPC wraps them in an address-bound HMAC
  envelope and strips it before Layer dispatch. Follower routes and
  non-broker hosts provide no such SPI guarantee, and redirect results
  remain unchecked input. Derive the object you act on from the request
  address instead of decoding it out of the blob, and treat what the
  address cannot supply as caller-chosen on an unsealed route. See *At
  the Layer boundary, treat everything `continue_write` receives except
  the address as reported input* in
  [CONFORMANCE.md](../plugin-storage/CONFORMANCE.md).
- Redirect `HttpRequest.method` is drawn from a fixed allowlist,
  matched exactly and in uppercase: a `ReadRedirect` may use `GET`
  or `HEAD`; a `WriteRedirect` may use `PUT`, `POST`, or `PATCH`.
  Any other method — including a lowercase spelling of a permitted
  one — is rejected with `PermissionDenied` before any network I/O.
  A plugin that needs a non-write verb against the origin (a
  `DELETE` to abort a multipart upload, say) performs it through
  its own client rather than as a redirect.
- A `Content-Length` header you put on a **write** redirect must be
  `1*DIGIT` per RFC 9110. Surrounding whitespace is trimmed, but a sign
  character — `+123` as much as `-123` — is refused with
  `InvalidArgument` before any network I/O, as is an empty value and a
  second `Content-Length` header. The **read** path replays your
  headers unchecked, so a malformed value there reaches the origin
  instead of being refused — that is a gap in the check, not a licence.
  Format it as bare digits on both. Same rule, stated in full, in
  [CONFORMANCE.md](../plugin-storage/CONFORMANCE.md).
- Every redirect must **declare what its credential authorizes**, on
  `RedirectScope.credential`. The four values are `None` (no
  credential; the URL alone fetches the target), `Request`
  (authorizes this one request and expires with the redirect),
  `Connection` (authorizes the connection at large — other objects,
  and time beyond this redirect's expiry), and `Unspecified` (the
  plugin forwards a credential it did not construct and cannot
  classify).

  Declare it, do not compute it: the host cannot. An account-wide
  signature and one scoped to a single blob are the same shape on the
  wire, so no header or URL inspection recovers the difference, and
  only the code that built the credential knows what it covers.
  Derive the value from the branch that constructs the credential — the
  auth mode, the signing call — rather than from the redirect's shape,
  so the two cannot drift apart.

  `Unspecified` is fail-safe, not neutral: a host treats it exactly as
  `Connection`. Declare it honestly when you are copying a header set
  from upstream; guessing `Request` to keep the redirect path is the
  failure this field exists to prevent.

  **Choose `Unspecified` over `Connection` when you do not know rather
  than when you know it is broad**, even though hosts treat the two the
  same today. The two say different things — `Connection` is a claim
  about the credential, `Unspecified` is a statement that you are
  forwarding something you did not construct and cannot introspect — and
  only the second stays true on its own if the upstream narrows what it
  returns. The in-tree OpenDAL and Omniverse Storage Service plugins are
  both `Unspecified` for exactly that reason. Nucleus declares `Connection`
  for LFT writes and for reads matching the session's LFT scheme, host and
  effective port. Off-origin reads carry only the configured `User-Agent`
  and declare `Unspecified` because the server-chosen URL may contain a
  signature. A cleartext (`ws`) session may use its own HTTP LFT origin for
  reads. A TLS (`wss`) session refuses that read with `PermissionDenied`,
  naming the host and asking the operator to serve LFT over HTTPS.

  What the host does with the declaration is the **operator's**
  choice, not the plugin's — the deciding question is whether the
  clients are trusted, which no plugin can know. Under the default
  policy a host withholds redirects declared `Connection` or
  `Unspecified` and moves the bytes itself; an operator may opt in to
  handing them over.

  A host may **lower** a declaration but never raise one: a redirect
  declared `Request` that also carries a header the host cannot
  account for as addressing or conditioning the request is treated as
  `Connection`. So attaching an unusual header to a request-scoped
  redirect costs a proxied transfer, not a disclosure. Prefer scoping
  the credential into the presigned URL where the backend allows it.
- A `LocalDelegate` path is meaningful only on the host that
  received it from the plugin or cache. The plugin must not delete
  or mutate the delegated file while the lease is alive.
- Plugin unload is reverse-topology: all in-flight calls and
  returned streams/delegates must be dropped before backend
  destruction; all backends before factories; all factories before
  plugin-state destruction; plugin-state destruction before the
  shared library is closed.

## Capability vocabulary

`Capabilities` is application-facing through `RootInfo`. It describes
what the caller can do against a root: in Direct mode it reflects the
plugin behavior; in Brokered mode the broker may strip operations its
policy forbids. Dynamic-root plugins publish updated `RootInfo` values
through the `list_address_roots` update stream. The host gates dispatch
on the effective root capabilities.

### Bits are hints, and the two answers are not symmetric

A capability bit is a **hint that lets a caller skip a round-trip it
knows cannot succeed**. It is not an enforcement mechanism and not a
promise:

- **`false` is actionable.** The operation is known to be unavailable
  on this route, so a caller may skip it and a UI may grey it out.
- **`true` is not a guarantee.** It means only "not known to be
  impossible." The operation can still fail — including with
  `Unsupported` — for reasons the bit cannot express: the deployment
  behind a protocol has not implemented the RPC, a policy layer
  intercepts the slot, or the specific arguments fall outside what the
  backend supports.

Two obligations follow.

**Plugin authors: self-gate.** A backend layer that does not support an
operation returns `Unsupported` (or the appropriate typed error) with
**no side effects** when a caller ignores the hint and calls the slot
anyway. The host does not pre-gate on your behalf. Where a capability
varies by deployment rather than by protocol, negotiate it per root in
`capabilities_for_root` rather than hard-coding the protocol's answer —
the services-client plugin does this for folder mode and optimistic
locking.

**Callers: handle `Unsupported` from advertised operations.** Treat a
`true` bit as "worth attempting," never as "will succeed." Masking a
bit is likewise not enforcement: a wrapper that strips a bit from
`root_info_for` changes the hint only, so a policy-enforcing Layer must
also intercept and reject the operation slots it forbids.

### Availability, mechanism, and guarantee are three different claims

For `copy` and `rename` the bits answer three separate questions, and
conflating them is what makes a stack behave inconsistently:

- **Availability** — `supports_copy`, `supports_rename`: the operation
  can be attempted on this root. This is what a caller asking "will
  `copy` work?" wants. A layer that emulates the operation sets it even
  though the backend beneath performs nothing.
- **Mechanism** — `supports_server_side_copy`,
  `supports_server_side_rename`: the backend moves the bytes itself, so
  there is no egress through the host and native metadata and checksums
  survive. Only a backend that really does this sets it; an emulating
  layer never raises it.
- **Guarantee** — `supports_atomic_rename`: the backend's own rename is
  indivisible. It describes the *native* path, not every request: an
  emulated rename is a copy followed by a delete and is never atomic.

An emulating layer clears the mechanism and guarantee bits when emulation is
**certain** — a root reporting no `rename` of its own is never asked, so every
rename against it is copy-then-delete and `supports_atomic_rename = true`
would be a promise the stack cannot keep for any call. It leaves them alone
when emulation is merely *possible*, because that is decided per request.

Availability is a property of the root. Mechanism and guarantee describe
what the backend does when it handles the request itself — and whether it
does is decided per request, not per root, because a backend can perform
most renames server-side and decline the one carrying a precondition it
cannot express. So an emulating layer raises availability and leaves the
other two alone: lowering them would deny a capability that holds for
nearly every request. The degradation is reported per request instead —
`copy_rename_fallback` emits a `tracing` event whenever it emulates.

A backend whose `rename` is its own copy-then-delete therefore reports
`supports_rename = true`, `supports_server_side_rename = false`,
`supports_atomic_rename = false` — all three answers differ, and each is
true.

The bits, stable across the project:

**Concurrency**
- `supports_if_match_write` (writes honor `IfDestExists::MatchEtag(etag)` — real CAS, not best-effort)
- `supports_no_overwrite_write` (writes honor `IfDestExists::Fail`)

**Metadata**
- `supports_native_metadata_patch` (backend can patch `UserMetadata` without rewriting bytes — GCS, Azure, local FS, Perforce)
- `supports_metadata_rewrite_emulation` (backend can emulate metadata patch by full object rewrite — S3, where modifying `x-amz-meta-*` requires `CopyObject`-onto-self)

**Write**
- `writes_are_atomic` (an overwrite is all-or-nothing from the reader's perspective; partial writes are never visible)
- `supports_write` (buffered single-shot `write` is implemented)
- `supports_write_stream` (`write_stream` is implemented)
- `supports_write_redirect` (`write_redirect`, and by implication `continue_write`, is implemented)
- `supports_copy` (availability: `Layer::copy` can be attempted on this root, natively or by emulation above it)
- `supports_server_side_copy` (the backend can execute `Layer::copy` without the host streaming bytes through itself)
- `supports_delete` (`delete` is implemented)
- `supports_if_match_delete` (`delete` honors `DeleteOptions::if_match` before removing the object)

**Naming**
- `supports_rename` (availability: `Layer::rename` can be attempted on this root, natively or by emulation above it)
- `supports_server_side_rename` (the backend can execute `Layer::rename` as a backend operation)
- `supports_atomic_rename` (cross-prefix `rename` is atomic and crash-safe)
- `has_real_directories` (the backend has actual directory inodes that exist independently of contained objects)
- `supports_create_directory` (`create_directory` is implemented)
- `supports_delete_directory` (`delete_directory` is implemented)

**Listing**
- `supports_list` (the backend can serve `list_stream` with `ListOptions { recursive: false, .. }`)
- `wants_list_backed_stat` (the host may use one-level `list` as an object-`stat` accelerator on this route)
- `supports_recursive_list` (the backend can serve `ListOptions { recursive: true, .. }`)
- `populates_subdirectory_metadata` (whether directory-kind `ObjectInfo` metadata fields ever carry useful data on this route)

**Address roots**
- Address roots are published through `list_address_roots` as a snapshot and an optional update stream; changing roots is not a capability claim.

**Range reads**
- `RangeReadStrategy::MaterializeOnly` tells callers that random access requires host materialization. It is caller-side advice about the composed Stack, not a backend capability claim.

**Versions**
- `supports_version_listing` (the backend can serve `list_versions`)
- `version_list_order: Option<VersionListOrder>` (advertises native order: `Some(Newest)`, `Some(Oldest)`, or `Some(Unordered)`)

**Permissions**
- `populates_effective_permissions_on_stat` (whether `ObjectInfo.effective_permissions` is ever `Some` on this route)
- `supports_access_check` (whether `check_access` answers)

**Watches**
- `supports_watch_directory` (the plugin implements `watch_directory` non-trivially)
- `watch_directory_kinds: ChangeKindSet` (which `ChangeKind` variants the backend's feed can distinguish)
- `watch_directory_max_lag: Option<Duration>` (advisory upper bound on event lag the plugin expects under normal conditions)

**Redirect dispatch**
- `redirect_size_threshold: Option<u64>` — smallest size at which `write_redirect` is worth calling. `None` means "always try `write_redirect` first" (the host's optimistic default; honors plugin-side `Unsupported` degrade).

**Kind-level (on `StorageBackendKindDescriptor`, *not* on a per-connection `Capabilities` value)**
- `supports_runtime_add: bool` — the plugin's factory can be invoked from `add_connection` at runtime. Most plugins set `true`. Plugins that hook native libraries with global, non-thread-safe initialization state set `false` and can only be created from static config at process start.

The conformance suite skips a test only if the relevant capability
is absent; every skip cites the capability.

## Object information from the backend

**The dividing line: ovstorage understands a value, or it doesn't.**
Values ovstorage parses, validates, or compares against semantics
live in typed fields on `ObjectInfo`. Values ovstorage merely
shuttles between backend and application live in `SystemMetadata`,
an opaque `String → String` map whose keys are plugin-chosen and
whose semantics are entirely the backend's.

**Typed fields on `ObjectInfo`** (in addition to `address`, `kind`,
`etag`, `etag_strength`, `version`, `versioned_address`, `size`, `mtime`):

- **`checksums: ChecksumSet`** — backend-supplied content hashes.
  The plugin populates one entry per algorithm the backend actually
  returned; an algorithm that's absent means "the backend didn't
  tell us."
- **`effective_permissions: Option<EffectivePermissions>`** — what the
  calling principal is allowed to do against this specific object,
  when the backend can answer for free. **`None` and
  `Some(EffectivePermissions::empty())` mean different things:**
  `None` means the backend didn't tell us; `Some(empty)` means the
  backend told us this principal cannot perform any of these
  operations.

**Opaque values in `SystemMetadata`.** Everything backend-owned that
ovstorage does not understand. Keys are plugin-chosen; ovstorage
neither parses nor normalizes them.

## Conformance harness

The conformance harness is the in-tree controllable plugin the
workspace's conformance suite drives ABI shapes through. It is not
a production backend and not a third-party plugin TCK. It exists so
host conformance suites can exercise ABI shapes that real services
cannot produce reliably on demand: streamed reads that fail
mid-flight, redirects with exact header whitelists, multipart writes
whose final `continue_write` returns `Done`, change streams that
emit `Lapsed` and resume, auth flows that cancel.

The conformance plugin's manifest carries `test_only = true`.
Production hosts treat `test_only = true` plugins as opt-in: direct
loading returns `ErrorCode::PluginRejected` against a default-posture
host, and directory discovery skips the cdylib at debug-log level.
The bundled conformance fixture ships in `<archive>/test-plugins/`,
so a default-posture sweep of `plugins/` never sees it.
See "What's not supported" below.

### Registry entry shape

Every conformance scenario has one registry entry, and the registry
is the only place where scenario behavior is declared. Each entry
carries:

- `name`: the stable string used in URLs, reports, and test filters.
- `vtable_slots`: the `OvStoragePlugin_LayerVTableV1` slots the scenario is
  expected to exercise.
- `required_profile` and `required_capabilities`: the capability
  profile and exact capability bits required before the test is
  meaningful.
- `required_config`: keys such as `scratch_dir`, `redirect_base_url`,
  `required_host`, or `clock = real`.
- `allowed_hosts`: `library`, `broker`, or both. Host-specific
  scenarios must say why the difference exists.
- `expected_calls`: recorder assertions, including negative
  assertions such as "must not call `update_metadata`".
- `failure_contract`: the typed error expected on the primary
  failure path, when the scenario is negative.
- `report_tags`: short tags (`redirect`, `lifetime`, `capability-skip`,
  `broker-parity`, `ffi`) so nightly reports can be grouped without
  parsing names.

Scenario names are append-only once published. If a behavior
changes incompatibly, add a new scenario name and leave the old one
as a compatibility test until the ABI revision that removes it.

## Streaming seams

Every boundary a `Body::Stream` crosses needs a regression test that
asserts the stream is forwarded chunk-by-chunk — never drained to a
buffer in the middle. Buffering at any seam is a memory-DoS vector
on the public REST gateway. **Rule:** if you add a seam, add a
`streaming_invariant` test for it.

### What the test asserts

The shared helper drives a `Body::Stream` of N≥3 chunks totaling ≥
64 MiB at 4 MiB chunk size, with a seam-specific `Recorder`
observing what crosses the boundary. The test asserts:

1. **Max in-flight bytes ≤ chunk_size × small_const.** Buffering
   would push this above 64 MiB.
2. **Chunk count preserved end-to-end.** N out → N observed.
3. **Chunks observed in order, not all-at-once.** The recorder
   timestamps each chunk; the spread must exceed a small floor.

### Inventory

Each row's "Test" column is the home of the seam-specific test that
uses the helper. Rows marked `(missing)` indicate a seam that has no
seam-specific test yet; the marker is about test coverage, not about the
seam itself.

| Seam                                   | Test                                                               |
|----------------------------------------|--------------------------------------------------------------------|
| host ↔ FFI plugin                      | extend the existing host-plugin behaviors test                     |
| host ↔ nucleus gRPC client             | nucleus transport tests (extend `connlib_test.rs`, `sows_test.rs`) |
| broker server ↔ plugin                 | broker streaming-invariant write test (missing)                    |
| REST ↔ host                            | REST streaming-invariant objects test (missing)                    |
| s3 plugin ↔ S3 transport               | s3 plugin streaming-invariant test (missing)                       |
| gcs plugin ↔ GCS transport             | gcs plugin streaming-invariant test (missing)                      |
| azure plugin ↔ Azure transport         | azure plugin streaming-invariant test (missing)                    |
| opendal plugin ↔ opendal               | opendal plugin streaming-invariant test (missing)                  |
| http plugin ↔ HTTP transport           | http plugin streaming-invariant test (missing)                     |
| file plugin ↔ filesystem               | file plugin streaming-invariant test (missing)                     |
| broker-client ↔ broker                 | broker-client streaming-invariant test (missing)                   |
| huggingface plugin ↔ Xet content store | `ovstorage-plugin-huggingface/tests/streaming_invariant.rs`        |

### Deferred-streaming seams

Plugins that return `Unsupported` for `Body::Stream` writes pin the
gap with a test asserting the `Unsupported` return — pre-empting an
accidental disk-spool half-measure that would silently buffer to disk
and present as unbounded memory-and-disk growth under a name that says
"streaming". An honest `Unsupported` is the required answer; a spool is
not a lesser version of streaming.

`huggingface` is the in-tree example of both halves. Its roots that
do not write (anonymous, `read_only`, pinned to a commit or a `refs/`
name) advertise no `supports_write_stream` and answer a streamed body
with `Unsupported` on `write` and on `write_stream` before pulling a
chunk; the plugin's streaming-invariant test pins that refusal by
asserting that zero chunks are pulled. Its roots that write are real
seams. A Storage Bucket write hands the stream to the `hf-xet` client
chunk by chunk. A repository write reads ahead a 10 MiB prefix,
commits a stream that ends within it exactly as it commits bytes, and
hands a longer one to the same client. The same test file holds an
invariant test for each, which holds the content store's answers and
asserts that the stream is pulled no further than the client's upload
window, and a counter-test for each in which a collected stream fails
the same assertion.

### Recorder shapes per seam

- **gRPC seams** (nucleus, broker, broker-client): tonic `Service`
  layer interceptor that records the size + timestamp of each
  out-bound `Bytes` frame.
- **HTTP seams** (REST, http plugin): a hyper `Service` that wraps
  the inner with a stream-tap.
- **FFI seam** (host ↔ plugin): a mock plugin whose
  `body_stream_next_thunk` impl records call counts and chunk sizes.
- **Filesystem seam** (file plugin): poll the temp directory size at
  intervals during the stream and assert it stays well below the
  total payload size.
- **opendal**: the opendal in-memory backend exposes a stream sink
  that already records chunk arrival.

## Build and load

A plugin is a `cdylib` (`.so` / `.dylib` / `.dll`) loaded via
`dlopen`. The loader contract:

1. Open the shared object.
2. Resolve `ovstorage_plugin_manifest_v1`. Validate `struct_size`,
   require the exact Layer ABI version, and refuse `test_only = true`
   unless the host configuration enables test plugins.
3. Resolve `ovstorage_plugin_init_v1`. Call it with the host
   callbacks pointer; the plugin returns `PluginInitResultV1` with its
   kind descriptors and plugin-scoped creation vtable.
4. Stack construction creates each configured Layer and dispatches
   through the resulting `LayerVTableV1`.

The loader accepts only an exact match on the Layer ABI version the host was
built with — 30 in the current source tree and 15 in ovstorage 0.2.1. A direct
load of an incompatible manifest or init result returns
`ErrorCode::IncompatibleType`;
directory discovery skips that artifact and continues loading compatible
neighbors. `ErrorCode::PluginRejected` is reserved for host policy, including
an opted-out `test_only` plugin.

Hosts discover plugins while constructing their plugin registry.
`OVSTORAGE_PLUGIN_DIR` overrides the default `<exe_dir>/plugins/`
directory. Embedded hosts may call `load_plugin` or
`load_plugins_from_dir` against paths controlled by their package or
container image. Direct loading rejects an opted-out `test_only`
plugin; directory discovery skips it at debug level. A directory scan
fails if two plugin libraries advertise the same Layer kind, including
when an upgrade leaves old and new copies of one plugin together. Keep
exactly one installed library for each kind. (A copy built against a
different ABI version does not collide, because it is skipped at the ABI
gate before its kinds are read.)

A minimum viable Rust plugin is two files. The `Cargo.toml` — note that
`version` is your *plugin's* version, independent of the SDK revision selected
by the `ovstorage-plugin` dependency:

```toml
[package]
name    = "my-storage-plugin"
version = "0.1.0"
edition = "2024"

[lib]
crate-type = ["cdylib"]

[dependencies]
ovstorage-plugin = { path = "../ovstorage/ovstorage-core/ovstorage-plugin" }
async-trait      = "0.1"
```

The workspace SDK crates are not published to crates.io. This manifest assumes
an ovstorage source checkout at `../ovstorage` relative to the plugin crate;
adjust the path to your checkout. Use the **same revision as the host**: the
loader requires an exact Layer ABI match. A git dependency pinned to that
revision is also suitable; a package-version-only crates.io dependency is not.

And `src/lib.rs`, verbatim from `ovstorage-core/examples/plugin-rust/src/lib.rs`.
The example's `tests/docs.rs` checks this block against the compiled source
under `cargo test --workspace` (and therefore `make test`), including every
required descriptor field. This is an export/factory scaffold: it deliberately
returns `Unsupported` instead of constructing a working storage backend.

<!-- minimal-plugin-source:start -->
```rust
// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Reference Rust plugin demonstrating the `ovstorage_layer_plugin!` macro.
//!
//! Authors implement a factory trait matching their layer type —
//! [`BackendFactory`] here (plus a `Layer`, omitted for brevity since this
//! example never creates one; see `ovstorage-core/ovstorage-plugin-test-layer`
//! for a minimal working backend Layer) — then invoke the macro at module
//! scope to emit the cdylib symbols the host loader expects:
//! `ovstorage_plugin_manifest_v1` and `ovstorage_plugin_init_v1`. Those frozen
//! symbol names carry the current Layer ABI selected by the manifest's
//! `abi_version`. The plugin's
//! name/version are taken from this crate's `CARGO_PKG_NAME` /
//! `CARGO_PKG_VERSION` at macro-expansion time.

use async_trait::async_trait;
use ovstorage_plugin::{
    BackendFactory, CancellationToken, Error, ErrorCode, LayerConfig, LayerHandle,
    LayerKindDescriptor, LayerType, Result, ovstorage_layer_plugin,
};

/// Trivial factory. `create_backend` always errors with `Unsupported`.
/// Real plugins return an `Arc`'d `Layer` implementation bound to the
/// instance config (root URL, endpoint, credentials schema, …).
#[derive(Default)]
struct ExampleFactory;

#[async_trait]
impl BackendFactory for ExampleFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: "example-rust".into(),
            layer_type: LayerType::Backend,
            display_name: "Example Rust Plugin".into(),
            description: Some("Reference Rust plugin for the ovstorage_layer_plugin! macro".into()),
            config_schema: vec![],
            credential_schema: vec![],
            credential_methods: vec![],
            icon: None,
            accepts_connections: false,
            auth_capable: false,
            // This example creates no backend, so no write's `user_metadata`
            // survives it and there is nothing to declare support for. A real
            // plugin answers for its own write paths: declaring support is what
            // lets an attributing host compose its attribution layer over this
            // kind's branch and, under the default `user_metadata` strategy,
            // stamp a reserved key into the writes that reach it.
            supports_user_metadata: false,
        }
    }

    async fn create_backend(
        &self,
        _name: &str,
        _config: &LayerConfig,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "example-rust factory does not create a backend layer",
        ))
    }
}

ovstorage_layer_plugin!(backend, ExampleFactory::default);
```
<!-- minimal-plugin-source:end -->

A real plugin returns an `Arc`'d `Layer` implementation from
`create_backend` (see `ovstorage-core/ovstorage-plugin-test-layer` for
a minimal working in-memory backend).

`cargo build --release` produces `target/release/libmy_storage_plugin.so`
(or `.dylib` / `.dll`); copy it under the plugin dir and the loader
picks it up.

## Plugin macros

Rust plugin authors get the manifest and init exports from a single
function-like proc macro:

```text
ovstorage_layer_plugin!(backend, MyFactory::default);
ovstorage_layer_plugin!(backend, MyFactory::default, test_only);
ovstorage_layer_plugin!((
    (backend, MyBackendFactory::default),
    (wrapper, MyWrapperFactory::default),
    (router, MyRouterFactory::default),
));
```

Argument shape: a layer-type tag (`backend` / `wrapper` / `router`)
followed by a constructor expression `fn() -> F` where `F` implements
the matching factory trait (`BackendFactory` / `WrapperFactory` /
`RouterFactory`). The bundled form takes one or more
`(tag, constructor)` pairs and exports all of their kinds from the same
cdylib. The macro invokes each constructor once at load time, wraps each
factory in an `Arc`, and installs the factory vector as the plugin's
`LayerPlugin` state behind the ABI-v2 vtable thunks. The host rejects a
plugin that advertises one kind more than once, two discovered plugins
that advertise the same kind, or a plugin that collides with the built-in
`file` kind.

The optional trailing `, test_only` flag flips the manifest's
`test_only` bit for the whole plugin, including every factory in a
bundle. Production hosts configured with
`allow_test_plugins = false` refuse to load such plugins.
Direct loading returns `ErrorCode::PluginRejected`; directory
discovery used by the broker and REST gateway silently skips the
plugin at debug-log level and continues the scan, so a release
archive that ships a test plugin alongside production plugins still
starts cleanly against a default-posture host. Any other token after
the comma is a compile error so misspelled flags don't slip through
silently.

The plugin's name and version come from `CARGO_PKG_NAME` /
`CARGO_PKG_VERSION` at the macro-expansion site (the plugin's own
`Cargo.toml`); the macro reads these via `std::env::var` during
expansion.

### Generated symbols

The expansion declares the two stable plugin exports:

- `ovstorage_plugin_manifest_v1`: `PluginManifestV1` static carrying
  `struct_size`, the compile-time `OVSTORAGE_PLUGIN_ABI_V2_VERSION`
  constant (at or above `OVSTORAGE_PLUGIN_ABI_V2_FLOOR`, then validated
  by exact match), NUL-terminated `name` / `version` pointers, and the
  `test_only` flag.
- `ovstorage_plugin_init_v1`:
  `unsafe extern "C" fn(*const HostCallbacks) -> PluginInitResultV1`.
  The thunk registers the host callbacks, installs the tracing log
  layer and the `metrics` recorder that forwards through the host's
  metrics sink (`ovstorage_plugin::metrics_recorder`), invokes the
  factory constructor, and returns a
  `PluginInitResultV1` carrying the plugin's per-kind factory vtable
  state (`thunks_v2::LayerPlugin`).

Both exports use `#[unsafe(no_mangle)]` (Rust 2024 spelling) to
keep the symbol names exactly what the host loader expects.

### ABI version handshake

The generated `PluginInitResultV1` repeats the manifest's
`OVSTORAGE_PLUGIN_ABI_V2_VERSION`. The host requires an exact match;
plugins do not advertise a compatibility band, and a plugin cannot
declare support for more than one ABI version.

The Layer ABI version is a constant — 30 in the current source tree, with
the typed services list on `RootInfo`, the terminal `watch_directory_push`
vtable slot for owner-driven watch delivery followed by the required
`current_access_token` slot, and the `token_rotated` host callback.
`Connection` reports `access_mode`, `visible`, and `realm`. The ABI keeps
`list_stream` as the one listing slot, streams `list_versions`, omits the watch
cursor, and retains the version-pinned address on object and list metadata,
the requested field masks on the stat and list options, and the reserved-namespace
and annotation-key spellings a plugin links. The ovstorage
0.2.1 artifacts use ABI 15. The per-version history in
the generated `ovstorage_plugin.h` header doc block is authoritative. Read the
constant rather than a number quoted in prose, including this page's. **The two
surfaces spell it differently**, which is worth knowing before you go looking:
Rust has `OVSTORAGE_PLUGIN_ABI_V2_VERSION`, while the generated header emits
`#define OVSTORAGE_PLUGIN_ABI_VERSION`, with no `V2`. The floor is
`OVSTORAGE_PLUGIN_ABI_V2_FLOOR` in Rust and
`OvStoragePlugin_OVSTORAGE_PLUGIN_ABI_V2_FLOOR` in the header, and remains 5.
The header's prose keeps the Rust spellings, so grepping it
turns up both — the `#define` lines are the ones a compiler sees.

Note that the ABI version number, the `v2` in these constant names, and the
ovstorage package version are three separate things. `v2` names the ABI
*family*; the current source tree uses version 30 within it, while the 0.2.1
release uses version 15. A plugin author reasoning about compatibility cares
only about the version number.

#### Migrating a host or plugin to v30

1. Rebuild Rust hosts and plugins against the ABI 30 `ovstorage-plugin`
   crate. Rebuild C and C++ hosts and plugins against `ovstorage_plugin.h`
   from the same release. In a source checkout, regenerate the header with
   `make regenerate-headers`. Deploy matching binaries together. An ABI 30
   host rejects earlier plugins at load with `IncompatibleType`.
2. Replace `full_metadata` in `StatOptions` and `ListOptions` with `fields`.
   Use `InfoFields::empty()` for the default request, combine named fields
   with `|`, or use `InfoFields::all()` to require every named field. At the
   plugin ABI boundary, `fields` is a `uint32_t` mask. ABI 30 fixes the
   bit assignments, with `0x3ff` requesting all ten fields. Replace positional
   C initializers such as `{ true }` with a designated `.fields` initializer:
   the value `true` requests only size. Use `OvStoragePlugin_InfoFields_ALL_BITS`
   to request all fields.
3. Set the two new masks on each root's `Capabilities`. `list_entry_fields`
   declares the fields covered by every listing entry, and `stat_fields`
   declares those covered by every direct stat, even for an empty request.
   Leave either set empty when the backend gives no such guarantee. The
   metadata cache uses these declarations to decide which requests a row
   can answer.

The following vtable and ownership requirements also apply when migrating
from 0.3.x.

- Populate `watch_directory_push` on every Layer vtable. Rust plugin macros
  and the default C vtables provide it. A custom C table can use
  `ovstorage_plugin_watch_directory_push_bridge` over its pull slot or
  `ovstorage_passthrough_watch_directory_push` for a forwarding wrapper.
  Custom push consumers pass a borrowed owner and a complete `ChangeSink`,
  retain the Layer and sink context through terminal delivery, and reclaim
  each transferred event or error.
- Initialize `RootInfo.services` and `services_refreshed_at_unix_nanos`.
  C producers can zero both fields for a root without services. Initialize
  `RootInfo.flags` to zero, or set bit 0 only for a root whose content is
  local and read in place. Rust producers set `RootInfo::reads_in_place`
  for such roots. C consumers that free `RootInfo` field by field must also
  release the services list; the flags carry no ownership.
- Populate `current_access_token` on every Layer vtable. The Rust macro
  supplies the thunk. A custom C table implements the slot or uses the
  appropriate entry from `OVSTORAGE_UNSUPPORTED_VTABLE` or
  `OVSTORAGE_PASSTHROUGH_VTABLE`. A composite routes the request to the
  backend that owns the token.
- Layers that sign in set `Connection.realm` and report token changes through
  the host's `token_rotated` callback. A Rust layer using `ConnectionSet`
  calls `bind_token_target` with its instance name and forwards
  `current_access_token` to the set. Other Rust layers use
  `ovstorage_plugin::token_events`. Hosts provide `token_rotated`, or leave
  it NULL to opt out of token notifications.

v29 tail-appends `declared_etag` to `ResponseParsing`. Because `ResponseParsing`
is embedded by value, this changes the enclosing ABI layouts. An ABI 29 host rejects
every pre-v29 cdylib at load with `IncompatibleType`.

v28 gives `OvStoragePlugin_RootInfo` a typed services list
(`OvStoragePlugin_List_ServiceEntry services`, two reserved pointer slots) and
`services_refreshed_at_unix_nanos` (one slot), leaving one reserved slot. The
struct size and every prior offset are unchanged, but the list owns its
entries, so a pre-v28 consumer would leak them; the exact match refuses
pre-v28 cdylibs. The list needs no vtable slot of its own: it rides on what
`root_info_for` and `list_address_roots` already deliver. See
§ Publishing a root's services.

v28 appends the required `current_access_token` slot after `watch_directory_push`, consuming one reserved pointer (13 to 12); the vtable size is unchanged. The slot takes an `OvStoragePlugin_CurrentAccessTokenRequest` (`{struct_size, extensions, key}`) and completes with an `OvStoragePlugin_AccessToken` (`{struct_size, access_token, expires_at_unix_nanos, generation}`), which the receiver releases with `ovstorage_plugin_access_token_free`; that call zeroes the token bytes first. Errors are `AuthRequired` (the connection is parked), `Unsupported` (its credential is not an access token: static keys, IAM, anonymous access), and `NotFound`. The slot refreshes a token inside the owning layer's refresh skew before answering, never returns refresh material, and never starts a sign-in. Loaders refuse a NULL slot and pre-v28 cdylibs with `IncompatibleType`.

`OvStoragePlugin_HostCallbacks` grows by `struct_size` with `token_rotated(host_state, key, realm, generation, expires_at_unix_nanos, reason)`. It carries no token bytes. `realm` (borrowed, NULL when the connection names none) is the realm of the connection the change belongs to, and a revocation carries the realm of the token it ends. A connection's realm is fixed for its id (§ Publishing a root's services): a connection that signs in to another realm is another connection, with a fresh id, so its reports never share a key with the connection it succeeds. `reason` is an `OvStoragePlugin_TokenChangeReasonV1` value: `Rotated` when the connection holds a new token (first sign-in, refresh, re-sign-in, credential update), `Revoked` when it holds none any more (sign-out, removal, replacement, a rejected refresh that parks it). `generation` is per connection key and process lifetime: 1 for the first token, plus one for every rotation or revocation, continuing across a re-add of the same key and from an incumbent to its `replace_connection` successor. Plugins call it outside their own state locks, report one key's changes in generation order, and read it only when `struct_size` covers it; the host must not call back into the plugin from it.

`byte_cache_failure` is an optional synchronous Layer slot following `current_access_token`. It consumes one reserved pointer, leaving eleven, while preserving the ABI version, vtable size, and existing slot offsets. It accepts a layer instance name and returns that byte cache's retained construction failure without I/O. A null slot or null output reason reports no retained failure. The returned error pointer describes a query failure separately from the output reason; callers release every non-null error with `ovstorage_plugin_error_free`. Rust wrapper defaults and the C pass-through vtable forward the query, and routers search their children.

`OvStoragePlugin_Connection` grows by the tail `realm: Optional<Str>`, as v25 grew it, which changes the stride of `List<Connection>`. A realm names the authority the connection signs in to, normalized as `discovery:<root>/`, `nucleus:<server>/`, or `oidc:<issuer>/`: the kind and host lower-cased, a default port, user info, query, and fragment dropped, and the path always ending in `/`. Hosts answer a token request by realm from it.

v27 appends the required
`watch_directory_push` slot after `replace_connection` and introduces
`OvStoragePlugin_ChangeSink` (`ChangeSink` in Rust). The reserved tail shrinks
from 14 pointers to 13; the vtable size is unchanged. The loader refuses a NULL
push slot and pre-v27 cdylibs with `IncompatibleType`. Macro-built plugins
receive the generated push thunk. Pull `watch_directory` remains available
for Rust and other pull consumers.

The producer copies the sink during the synchronous open prologue and starts
ordered, serialized delivery only after the successful open completion returns.
Each event transfers ownership by value to the sink. Exactly one terminal follows:
`Ended` with a NULL error or `Failed` with an owned error. Cancellation prompts
terminal delivery. A failed open never invokes the sink. The consumer keeps its
context and callbacks valid through terminal return, reclaims transferred events
and errors, and returns promptly without calling back into the producer.

The push slot takes a borrowed `const OvStoragePlugin_LayerHandle *owner`
identifying the invoked layer. Producers must not retain that pointer; forwarding
slots pass their inner layer's handle. Both C default tables install
`ovstorage_plugin_watch_directory_push_bridge`, which bridges `owner`'s own,
possibly decorated, `watch_directory` slot. No function-address comparison or
host-specific marker realization is needed, including across separately linked
plugin images and Rust-hosted C layers. Pure forwarding wrappers can install
`ovstorage_passthrough_watch_directory_push` to forward to the inner push slot.
The compatibility bridge uses a thread to pull events; native push implementations
own their scheduling.

v26 appends the required
`replace_connection` slot after `invalidate_cached_metadata_subtree`, consuming
one reserved pointer. The host rejects every pre-v26 cdylib at load with
`IncompatibleType`. Exact version matching prevents a host from treating an
older plugin's null reserved pointer as an implementation of atomic replacement.
A plugin built with the `ovstorage-plugin` macros gets the slot filled by the
generated thunk. A hand-written vtable installs its implementation or
`OVSTORAGE_UNSUPPORTED_VTABLE`'s entry; a forwarding wrapper can install
`OVSTORAGE_PASSTHROUGH_VTABLE`'s entry. Unsupported backends fail closed rather
than emulate replacement with separate remove and add operations.

v25 tail-appends optional
`access_mode` and `visible` fields to `Connection`. Because `Connection` is
embedded by value, a pre-v25 cdylib's connection rows would be read at the wrong
stride. The host rejects every pre-v25 cdylib at load with `IncompatibleType`.
v24 includes
`ReadCapExceeded = 41` in `ErrorCode`; a pre-v24 Rust consumer's `#[repr(C)]`
enum cannot represent that discriminant, so accepting it is undefined behavior.
The exact-match ABI handshake rejects mixed versions before error delivery.
The host rejects every pre-v24 cdylib at load with `IncompatibleType`.
v22 tail-appends `supports_if_match_delete` to `Capabilities` and
`user_metadata_header_prefixes` to `ResponseParsing`; v23 adds the terminal
`invalidate_cached_metadata_subtree` vtable hook, so a cache layer loaded from
a cdylib is reached by a caller's subtree invalidation. Backends whose `delete` honors
`if_match` set the capability bit, and backends that issue read redirects list
their user-metadata header prefixes so redirected reads carry caller metadata.
A plugin built with the `ovstorage-plugin` macros gets the new slot filled by
the generated thunks; a hand-written vtable installs
`OVSTORAGE_PASSTHROUGH_VTABLE`'s or `OVSTORAGE_UNSUPPORTED_VTABLE`'s entry
unless it holds a metadata cache of its own.

**When a change needs a version bump.** The default is that it does. One narrow
case is exempt, and it is exempt only when *all* of its conditions hold. Check
them in **both directions**, because a version that does not bump lets an old
binary pair with a new one either way round:

- the growth consumes slots already reserved in a struct's tail, the struct's
  size is unchanged, and every existing field keeps its offset;
- the new field's alignment is satisfied by the bytes it takes over;
- **old producer, new consumer:** the all-zero bytes an older binary leaves
  there decode as a valid, *correct* value — not merely a parseable one;
- **new producer, old consumer:** the bytes mean nothing to the older binary, so
  the new field must impose no obligation it cannot know about. A field it must
  free, unmap, close, or otherwise act on is not exempt, because the older
  binary will do none of those things.

`RootInfo::case_insensitive` consumes one reserved tail pointer slot without
an ABI version bump and satisfies all four conditions: size and existing
offsets stay fixed, the slot satisfies a `bool`'s alignment, zero means exact
matching (the prior behaviour), and a `bool` imposes no ownership or other
obligation on an older consumer.

`RootInfo::flags` consumes the last reserved pointer slot as a `u64` word.
On the supported 64-bit platforms, its size and alignment match that slot:
`flags` occupies the final eight bytes of `RootInfo`, and its size and preceding
offsets are unchanged by this addition. Layout assertions pin these facts in Rust and the generated C
header tests. Bit 0 means reads in place; zero means not advertised and retains
normal caching behavior. Older consumers can ignore the word: it adds no
ownership or other obligation. Producers zero unknown bits and consumers ignore
them. Future booleans may use further bits under these same conditions; assigned
bits retain their meanings.

The `owning_target` append is an exception to the last condition. `RootInfo`
gained `owning_target` against three of its eight reserved pointers, and it
satisfies the layout conditions and the zero-decode condition: an older plugin
zeroes those bytes and a zeroed `Optional` reads as absent, which is the truth.
It does **not** satisfy the fourth. `owning_target` is an owning `Optional<Str>`,
so a plugin built against the current header can return `Some` to a host built
against the ABI version before the field existed, and that host — seeing only
reserved pointers — never runs the release path. The pairing stays
memory-safe, which is what the in-tree comment claims, but it leaks the string
on every call. Treat the `owning_target` append as an accepted exception rather
than the pattern to copy. This pairing is reachable only *within* the v2 ABI family.

Consuming reserved bytes is therefore not by itself a licence to skip the bump.
A field with no valid zero representation, one whose zero means something false
rather than "absent", one needing stricter alignment than the slot provides, or
one that changes who owns or drops a value, all break an older binary while
looking like a tail append. Under exact-version matching those are semantic
conditions you must check, not consequences the layout gives you — and the
ownership case is listed among the shapes that bump, three paragraphs down, for
exactly this reason.

Everything else bumps. The shapes below are drawn from the ABI versions this
project has spent. It is a record rather than
a taxonomy — do not read the list as exhaustive, and do not read it as a
porting checklist either.

- **An insertion that moves an existing field.** Two bools —
  `supports_copy` and `supports_rename` — were added to the middle of
  `Capabilities` rather than its tail, shifting every field below them and
  every struct embedding it by value, so a cdylib built against the older
  header misreads the whole block.
- **A trailing field in a struct with no reserved tail.** `ReadOptions` gained
  `max_bytes` at the end and bumped anyway, because there was no reserved
  budget to spend. "At the tail" is not the exemption; "into reserved slots"
  is. The optional versioned address on `ObjectInfo` and `BackendItemInfo`
  is the same shape and bumps for the same reason. The matching flag on the
  `struct_size`-prefixed `StatOptions` / `ListOptions` lands in padding those
  structs already carry, so `struct_size` cannot see it and the exact-match
  version check is the only guard.
- **A field whose type changes.** Re-typing the `Extensions` entries swapped one
  two-word representation for another, moving nothing — the bytes simply mean
  something else. (The ABI version that carried this also carried a layout
  change, so read the bullet for the shape rather than as a clean example.)
- **A function-pointer signature change.** Adding a request-context parameter to
  the introspection slots changed no struct at all. It is invisible to the
  `struct_size` handshake, which is exactly why it needs the version.
- **A change to who owns a value.** Moving every ABI buffer onto the shared OS
  heap left most layouts untouched; the bump is what forces the rebuild that
  carries the allocator choice, which a cdylib bakes in at compile time. (The
  ABI version that carried this also carried a real layout change, so it is not
  a pure example — the ownership half is the part worth learning from.)

So the question is not "did the bytes move" but "could a binary built against
the header one ABI version earlier still be right about this value". Some of
that is checked
mechanically — the reserved-tail appends carry a `const` assertion pinning
the sizes it spent and its offset relative to the field before it — but the
assertion is narrower than it looks: it catches a reordering around the appended
field, not growth somewhere above it, which moves both offsets together and
leaves every clause true. Treat the version decision as yours to make, not as
something the compiler will make for you.

### Allocator contract

Values that cross the ABI live on the **process-wide operating-system
heap** — `malloc`/`free` on POSIX, the process heap on Win32 — not on
whatever allocator the producing binary happens to install. That covers
the outer heap envelope of a result and every `Str`, `Bytes`, and `List`
buffer nested inside it, in both directions.

This matters because `#[global_allocator]` is a per-artifact choice: a
plugin cdylib and its host each pick their own. A plugin is free to
install jemalloc, mimalloc, or any other allocator — that choice governs
the plugin's own internal allocations and nothing else. A value handed
across the ABI must not come from it, because the receiving binary
releases that value through its own allocator.

Rust plugins get this for free: `ovstorage-plugin`'s marshalling layer
routes every ABI buffer through `std::alloc::System`, which
`#[global_allocator]` cannot redirect. Plugins written directly against
the C header use `malloc`/`free` (or, on Win32, `HeapAlloc`/`HeapFree`
against `GetProcessHeap()`) for the same buffers, and must not substitute
a private arena or a statically linked CRT's heap.

**Request buffers are ABI-heap allocations too.** The rule binds the caller
of a Layer vtable as much as the plugin behind it. That includes a host
driving a loaded plugin, a wrapper calling its inner handle, and native code
driving a handle it received from `export_handle` through the raw vtable. A
slot owns the request it is handed: it adopts every buffer the request owns
during its synchronous prologue and releases each one through the ABI heap,
whether it does the work or declines. So everything a request owns, which is
every `Str`, `Bytes`, and `List` buffer reachable from it (the address, option
and metadata strings, a buffered `Body`'s bytes, a `local_file` path), comes
from `malloc` on POSIX or `HeapAlloc(GetProcessHeap(), ...)` on Win32, and
never from a stack array, a string literal, a C++ container's storage, an
arena, or the allocator the calling binary installed. The same holds for each
chunk a streamed `Body`'s `next_fn` yields and each error it writes, because
the slot receives ownership of those as well, and the slot calls that
stream's `drop_fn` exactly once.

The caller keeps what the request does not own. The request struct itself
stays the caller's storage, and may live on the stack because the slot does
not keep the pointer past the call. `extensions` is borrowed for the call and
stays the caller's to release. A request the caller built but never handed to
a slot, for example because its own setup failed partway, is released with the
release helper for the slot's request type, declared in `ovstorage_defaults.h`
and implemented by the C sources' `src/plugin_values.c`. The helper frees
exactly the buffers a slot would have adopted. Helpers are named after the
request type, not the slot: `materialize` takes an
`OvStoragePlugin_ReadRequest`, so its request is released with
`ovstorage_plugin_read_request_release`, and `probe` takes an
`OvStoragePlugin_LayerConnectionRequest`, released with
`ovstorage_plugin_layer_connection_request_release`.

Routing a release through an exported `ovstorage_plugin_*_free` symbol is
**not** a substitute. Those exports ship in the `ovstorage-plugin` rlib,
which links into the host and into every plugin cdylib, so each binary
carries its own copy and a call from Rust binds to the caller's — the
caller's heap, which is the thing being worked around.

### Panic safety

The `catch_unwind` walls in the ABI-v2 thunk runtime around
per-method async dispatch are the panic-safety contract: they convert
a plugin panic to `ErrorCode::Internal` before it can unwind across
the C ABI. The workspace keeps the default `panic = "unwind"` for both
`dev` and `release` so those walls can catch. The generated
`ovstorage_plugin_init_v1` deliberately does not wrap its body in
`catch_unwind` — a panic in the plugin author's factory constructor
escapes the `extern "C"` init fn and is force-aborted by rustc (≥1.81,
guaranteed on edition 2024) rather than unwinding the C frame, which
is the desired hard-fail.

## ABI roadmap

The Layer ABI uses exact version matching. Plugin authors depend on
`ovstorage-plugin`; the macro writes its
`OVSTORAGE_PLUGIN_ABI_V2_VERSION` into both manifest and init result.
A host running a different ABI rejects the cdylib with
`IncompatibleType`. Compatibility for a future
frozen ABI requires an explicit new versioning decision rather than an
inferred version band.

## ABI-stability rules

The plugin C ABI freezes at **ABI 1.0** — a milestone of the ABI's own
versioning, not the ovstorage 1.0 release — and once that ships, a break is an
**ABI 2.0**. Neither number tracks the package version.
Until that freeze, the ABI version simply increments.
Four layered defenses authors must understand:

- **`struct_size` handshake on every options struct.** Every
  `OvStoragePlugin_*Options` struct (read, write, list, stat, etc.)
  carries `size_t struct_size` as its first field. The callee validates
  `struct_size >= sizeof(known_minimum)` before reading any tail
  field; an undersized struct returns `InvalidArgument` rather than
  reading uninitialized memory. Newer callers passing a larger size
  remain compatible because the callee ignores fields past its
  known maximum. This handshake operates *within* one ABI version and
  does not soften the exact-version gate described under [ABI version
  handshake](#abi-version-handshake): a plugin declaring a different ABI
  version is refused before any options struct is read, so `struct_size`
  never gets the chance to bridge a plugin built against a different ABI
  version to this host.
- **Reserved padding on request structs and vtables.** Every plugin
  request struct ends with reserved pointer slots. The Layer and plugin
  vtables end with zero-initialized reserved-fn slots. Additive growth
  consumes the next free slot in tree order; existing fields never
  reorder. This is a *narrower* set than the rule above: the
  `*Options` structs have no reserved slots (the two directory ones
  are the only exception), so a new option is added by appending the
  field and bumping `struct_size` — the prefix check is the whole
  guarantee there.
- **Exact ABI handshake.** `PluginManifestV1` and
  `PluginInitResultV1` carry `OVSTORAGE_PLUGIN_ABI_V2_VERSION`; the
  host requires exact equality before reading the v2 init result.
- **Enum fields are integers.** Every field a plugin writes whose value is one of the header's enums (a tag, a kind, a reason, an error code, the `StreamStep` a `next_fn` returns) is declared as `uint32_t`, or `uint8_t` for `ObjectKindV1` and `EtagStrengthV1`; the `typedef enum` beside it names the values. A plugin built against another header revision can write a value the host does not know, so the host never reads one as an enum: it converts each with a checked match. An unknown value fails that value's decode with an `Internal` error naming the enum, ends a stream with that error for a `StreamStep`, decodes as `Internal` for an error code (the error and its message still arrive), and drops a service entry whose `tls` or `source` is unknown, with a WARN. The Rust host and the C runtime apply the same rule. Every stream signature returns `StreamStep` as `uint32_t`, including the body stream the host supplies; other fields the host writes and the plugin reads keep their enum types.

The first two rules are specific to `ovstorage_plugin.h`, which crosses a
real `dlopen` boundary. The application C API in `ovstorage.h` uses
neither: it ships as source compiled together with its implementation, so
its public structs carry no `struct_size` and no reserved padding.

## What's not supported

- **`test_only = true` plugins are host-gated, not package-gated.**
  The host's `allow_test_plugins` setting is the opt-in; a
  default-posture host treats a `test_only` cdylib as unloadable.
  Direct loading surfaces `ErrorCode::PluginRejected`; directory
  discovery skips the cdylib silently at debug-log
  level. The release archive ships the conformance plugin under
  `<archive>/test-plugins/`, beside the production `plugins/`.
  The C API has only by-path `ovstorage_load_plugin(path, allow_test_plugins, …)`
  and no skip-capable directory scan, so keeping the fixture separate
  lets C hosts load every file in `plugins/` without encountering it.
  Downstream host authors opt in for testing by enabling
  `allow_test_plugins` and loading an explicit path under `test-plugins/`.
- **No plugin sandboxing.** Plugins run in-process with the host's
  privileges. There is no seccomp filter, no namespace isolation,
  no capability dropping. Operators who need plugin isolation must
  run the plugin behind a separate process.
- **No plugin hot-reload.** Loaded plugins live for the host
  process's lifetime. Replacing a `.so` requires restarting the
  host.
