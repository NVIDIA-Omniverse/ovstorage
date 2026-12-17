# Connection plumbing for storage plugins

A connection-owning backend combines the SDK's `ConnectionSet` auth lifecycle
with its own provider clients and `RouteTable`. This section describes the
minimum wiring for a backend that accepts runtime connections. The
`ovstorage-cloud/ovstorage-plugin-huggingface/src/layer.rs` and `driver.rs`
files are a complete static-token implementation; `ovstorage-plugin-s3` adds
refreshable credentials and anonymous fallback. Use those source files from
the same checkout as your host and SDK.

## Separate the three kinds of state

- **Factory/Layer:** retain the instance name from `create_backend`, descriptor,
  `ProductIdentity`, an `Arc<ConnectionSet<Driver>>`, and a locked instance set
  plus derived `RouteTable<Arc<Instance>>`. Set `accepts_connections = true` in
  the descriptor. Leave `auth_capable = false` for a storage backend: that
  flag identifies kinds usable as listener authentication Layers, not backends
  that accept credentials.
- **Instance:** one connection ID, provider client, and its `RootInfo` values.
  The provider client and auth driver share a live credential cell. The driver
  installs a verified credential into that cell; requests read a consistent
  snapshot of it. The instance's roots and capabilities reflect its configured
  resource and authorization shape, not just the backend kind.
- **ConnectionSet:** authoritative connection views, auth state, events,
  single-flight bring-up, recovery, refresh scheduling, and persistence hooks.
  Do not maintain a second independent auth-state machine in the Layer.

Construct the set with `ConnectionSet::with_defaults()` and call
`bind_token_target(name)` before adding connections. A connection ID is not a
Layer name: check `ConnectionKey.target` against that name before using its
`id`, and return `NotFound` for a wrong target or missing connection.

### Product identity is not connection config

At factory entry, clone the `LayerConfig` map and use
`ovstorage_plugin::product_identity::ProductIdentity::take(&mut config)?`.
Retain the identity on the Layer; decide whether to seed a connection from the
**remaining** settings, so product metadata alone does not create one. Before
parsing any runtime connection, probe, or anonymous client configuration, call
`product_identity.apply(&mut request.config)`. This preserves host precedence
for `ovstorage_product_name` / `ovstorage_product_version`. Exclude these keys
from stable connection IDs. Pass `ProductIdentity::token()` (or the parsed
config's token) to HTTP client construction; never concatenate raw product
text into a User-Agent.

## Implement the driver, not an auth state machine

Implement `ovstorage_plugin::connection::ConnectionAuthDriver` for one
connection's protocol context. Its required methods are:

| Method | Minimal correct behavior |
|---|---|
| `backend_kind` | Return the descriptor's kind string. |
| `obtain` | Validate the supplied bundle and prepare a private candidate. Return `Obtained::Anonymous`, `Bearer { credentials, expires_at }`, or `AwaitingInteractive` as appropriate. Never install into the live client here. |
| `verify` | Test the **candidate** against the configured resource, respecting cancellation/deadlines. Do not test the incumbent credential by accident. |

For a static bearer, both `GrantPolicy` arms can return the unchanged effective
bundle with no expiry. For rotating credentials, `NonConsumingOnly` must return
`Obtained::WouldConsume` if testing would consume a one-time token. A probe
must not spend a refresh token. Return the effective post-rotation bundle for
consuming grants, so the set can persist it even if verification fails.

Override `activate` when the transport has a live credential cell: install the
verified candidate atomically, fenced by `expected_gen` / `identity_gen`, and
return `false` if a concurrent winner superseded it. `activate_replacing`
defaults to `activate`; override it if a full replacement must also clear
auxiliary refresh state. Keep `verify` free of live installation so a rejected
update cannot poison a working connection. The static-token `HfDriver` shows
this fence with a token cell and generation counter.

`refresh`, `interactive`, stable identity and secret-store hooks are optional,
not success stubs. Leave unsupported flows at their defaults. If persistence
is supported, implement the host secret-store transaction hooks and stable
identity rather than writing plaintext to plugin-owned files. `obtain` itself
must not read or write the store. Keep secrets out of connection views and logs.

## Wire the Layer slots

Use this order; publishing only half of a connection leaves host introspection
and data-path routing inconsistent.

1. **`add_connection`:** validate target and kind, apply product identity,
   parse provider configuration, validate credential shape, construct a client
   and driver sharing a live cell, and build a `Connection` with truthful
   source/capabilities and `owning_target`. Call
   `add_connection_deferred(connection, driver, credentials, cancel)`. The set
   owns obtain/verify/activate. An `AwaitingAuth` parked connection is a valid
   result, not necessarily an add failure.
2. Derive roots (including config-derived roots for a parked connection), call
   `set_addresses(&id, addresses, capabilities)`, and install the instance.
   Under one short write lock, validate route conflicts and rebuild
   `RouteTable::build` from all installed `(RootInfo, Arc<Instance>)` pairs.
   Do not hold this lock across network awaits. If installation fails, call
   `unregister_connection(&id).await` to roll back the provisional enrollment;
   report a rollback failure rather than silently leaking a connection.
3. Call `announce_connection(&id)` **after** routing and roots are visible.
   Return `connection(&id)` so the caller receives the set's current auth view.
   The deferred API avoids an `Added` event with empty addresses followed by
   a premature `Updated` event.

The remaining slots delegate to the same set, with Layer-owned routing work:

| Layer slot | Implementation |
|---|---|
| `list_connections` | Check cancellation, subscribe with `connection_set.subscribe()` **before** taking `connection_set.list_connections()`, and return that snapshot plus `Some(updates)`. This avoids losing changes between snapshot and subscription. Handle lag errors by re-snapshotting; do not assemble a snapshot from stale instance copies. |
| `remove_connection` | Validate the key; await `connection_set.remove_connection(&id)` to retire auth work and stored credentials, then remove the instance and rebuild routes under one write guard before returning success. |
| `update_connection_credentials` | Validate key and supported credential shape before mutation. Call `update_credentials(&id, request.input.credentials, cancel).await?`; return `connection(&id)`. Read the live credential cell on subsequent I/O. Reject shape changes that would alter roots or capabilities with `Unsupported`; use remove/add or the replacement contract instead. |
| `probe` | Construct a **temporary** driver and client, apply identity, parse/validate config, then call `probe_connection(driver, credentials, cancel)`. Convert `ProbeOutcome` into a transient `Connection` view. Never enroll it, install routes, emit connection events, or persist it. `Rejected` is a delivered verdict, including provider/I/O failures captured by the set; cancellation, invalid arguments, and internal errors remain errors. |
| `authenticate_connection` | Delegate to `authenticate(&id, capability, cancel)` only if interactive auth is supported; otherwise return `Unsupported` with state unchanged. |
| `update_connection_attributes` / `replace_connection` | Leave typed defaults when not supported. An implementation validates all patch fields before applying any; replacement stages and validates a successor while the incumbent serves, then swaps atomically per the Layer trait contract. |

For example, after target/credential-shape validation, the credential-update
core is:

```rust,ignore
self.connection_set
    .update_credentials(&id, request.input.credentials, cancel)
    .await?;
self.connection_set
    .connection(&id)
    .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))
```

For `list_address_roots`, expose installed roots and a root update stream if
they can change. `root_info_for` and every object operation resolve against the
same table. Clone the matched instance under a read lock, release the lock,
then perform I/O. Use `RouteTable::lookup` rather than string-prefix matching;
pass the **full address** to the provider client. The table selects a client,
it does not strip a root prefix. Scheme fallback roots require an explicit
host grant; see [the storage guide](README.md#addresses-and-versions).

Wrap replayable provider operations with `connection_set.with_recovery(&id,
closure)` so auth failures participate in the set's recovery/classification.
A closure must be safe to run again; do not replay a consumed upload iterator
or an ambiguous mutation. Tie the Layer's removal and cancellation paths to
the set's teardown so refresh tasks cannot outlive enrollment.

## Verify the wiring

Use local scripted provider fixtures to test add/list/remove, rejected and
successful credential rotation, wrong-target keys, parked connections,
non-consuming probes, and routing immediately after a change. Assert that a
probe leaves both snapshots and route tables untouched, and that failed
verification leaves incumbent I/O working. These are lifecycle tests even for
a read-only plugin: object capability bits do not disable them. Run the
[storage guide's verification steps](README.md#verification) before review.
