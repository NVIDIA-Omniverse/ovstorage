---
description: >-
  How a USD request travels from UsdStage::Open through the ovstorage resolver
  and storage stack to S3, HTTP or other storage and back, including
  materialization, reloads, USDZ packages and saves.
---

# How USD content flows through ovstorage

This page follows one USD request from `UsdStage::Open` to the bytes on a storage backend and back. It explains what each component does, when data is actually fetched, and how saves reach storage. Exact contracts are in the resolver [architecture reference](../ovstorage-usd-resolver/docs/architecture.md) and [configuration reference](../ovstorage-usd-resolver/docs/configuration.md).

## The pieces

| Component | Responsibility |
| --- | --- |
| **OpenUSD** (`Usd`, `Sdf`, `Ar`) | Composes stages, parses layers, owns package (USDZ) internals, and keeps opened layers in its layer registry |
| **ovstorage USD resolver** | A chained primary `ArResolver`. It checks routes, anchors relative paths, and hands OpenUSD local files for remote objects |
| **StorageBridge** | The narrow contract between the resolver and ovstorage: `stat`, read, `materialize`, and write, with normalized errors |
| **ovstorage Stack** | The Layers declared in `ovstorage.toml`: optional wrappers (cache, retry, redirect, alias), a router, and backend plugins holding connections and credentials |
| **Origin** | The storage service itself, such as an S3 bucket, an HTTP server, or a local filesystem |

The resolver holds no byte cache and no credentials. Caching, routing, retries, and authentication are all configured on the ovstorage side.

## What the resolver claims

The plugin registers one chained primary resolver, `OvStorageUsdPrimaryResolver`.
Select it before the first OpenUSD resolver use. It serves identifiers routed by
the configured ovstorage stack, including `omniverse://` when a provider routes
that address. `ResolverOptions::remoteUriSchemes` narrows the fixed remote
schemes (`s3`, `http`, `https`, `hf`) for a storage.

| Asset path | Handled by |
| --- | --- |
| URI with a matching route, such as `s3://bucket/scene/root.usd` | This resolver |
| Relative path inside a remote layer, such as `./props/chair.usd` | This resolver, anchored to the layer's URI |
| Local file or bare search path | OpenUSD's filesystem resolver by default |
| URI without a matching route | A host-selected downstream resolver handles it. With the default downstream, opening an enabled core URL reports the missing storage or route. Other unrouted `scheme://` URLs resolve to an empty path. |

The primary uses the storage available to the calling thread: a bound ovstorage
context's `ResolverStorage`, or the process default when no ovstorage context
is bound. Register the default with Python `set_default_storage(storage)` or
C++ `setDefaultResolverStorage(storage)`; it serves unbound reads and writes on
every thread. Python `storage.bind()` and C++ `ScopedDefaultContext` or
`ArResolverContextBinder` with `makeOpenUsdResolverContext` override it,
including null or read-only storage. Workers needing that selection bind their
own copy. Saves use the binding present when they run, not automatically the
storage used to open the stage. Legacy `DefaultStorageScope` arguments are
deprecated and ignored; omit them.

## Opening a remote stage

```mermaid
sequenceDiagram
    autonumber
    participant App as Host app
    participant Usd as OpenUSD (Usd/Sdf/Ar)
    participant Res as ovstorage USD resolver
    participant Br as StorageBridge
    participant Stk as ovstorage Stack
    participant Be as Backend plugin
    participant Org as Origin storage

    App->>Res: bind context (Storage.bind / ScopedDefaultContext)
    App->>Usd: UsdStage::Open("s3://bucket/scene/root.usd")
    Usd->>Res: CreateIdentifier(path) — check route and normalize
    Usd->>Res: Resolve(identifier)
    opt resolveVerifiesExistence
        Res->>Br: stat(identifier)
        Br->>Stk: stat
        Stk-->>Br: Info or NotFound
    end
    opt identifier names a layer
        Res->>Br: stat(identifier) for GetAssetInfo
        Br->>Stk: stat
        Stk-->>Br: size and ETag
    end
    Res-->>Usd: ArResolvedPath (same identifier)
    Usd->>Res: OpenAsset(resolved)
    Res->>Br: materialize(outer identifier)
    Br->>Stk: read_local_file
    alt cache Layer hit (if configured)
        Stk-->>Br: local file under lease
    else miss
        Stk->>Be: read via router → connection
        alt backend returns bytes
            Be->>Org: GET (with connection credentials)
            Org-->>Be: bytes
            Be-->>Stk: bytes
        else backend returns a redirect (every s3 read)
            Be-->>Stk: redirect
            Stk->>Org: redirect_follower fetches the URL
            Org-->>Stk: bytes
        end
        Stk-->>Br: local file under lease (cache Layer fills)
    end
    Br-->>Res: MaterializedAsset (lease)
    Res-->>Usd: ArFilesystemAsset over leased file
    Usd->>Usd: parse layer, discover sublayers/references/payloads
```

1. **Identify.** `CreateIdentifier` normalizes the path, or joins a relative path to its anchor, after checking the storage route.
2. **Resolve.** By default `Resolve` returns a routed identifier without fetching the object. Hosts that need `Resolve` to prove existence turn on `resolveVerifiesExistence`. It issues a `stat` and caches only successes and authoritative `NotFound` results, with time limits and a size bound. In either mode, `Resolve` of a layer (an identifier with a USD file format's extension) issues the `stat` that `GetAssetInfo` reports, because OpenUSD asks for a new layer's asset info while it holds a lock every layer open takes, and a storage request made there would make layers open one at a time.
3. **Open.** `OpenAsset` strips any SDF format arguments and package inner path, then asks the bridge to **materialize** the outer object. OpenUSD gets an ordinary `ArFilesystemAsset` over a local file. That file stays valid as long as the asset holds its lease.
4. **Compose.** OpenUSD parses the layer and repeats the same steps for each sublayer, reference, and loaded payload.

## Inside the ovstorage Stack

A `materialize` call travels through the Layers the configuration declares, from the outermost one inward:

- **Wrappers**, where configured. `byte_cache` returns a cached local file under a lease, or fills on a miss. `metadata_cache` serves `stat`. `retry` and `redirect_follower` change how failures and redirects are handled. A Stack without a wrapper has none of its behavior, so an `s3` Stack needs `redirect_follower`: the S3 plugin answers every read with a redirect that the follower fetches.
- The **router** chooses the connection that serves the address prefix.
- The **backend plugin** speaks the provider protocol to the origin with that connection's credentials.

A `file` backend returns the file's own path without copying. For remote backends, the Stack or the bridge provides the local file. If no Layer can produce a local file, the bridge reads the whole object into a temporary file whose lease deletes it on release. Either way, ovstorage, not the resolver, decides when local files are cleaned up. Ownership details are in the [Layer ownership registry](../ovstorage/docs/public/plugin-storage/OWNERSHIP.md).

## Dependencies, metadata, and reloads

```mermaid
sequenceDiagram
    participant Usd as OpenUSD
    participant Res as ovstorage USD resolver
    participant Br as StorageBridge
    Usd->>Res: CreateIdentifier("./props/chair.usd", anchor=root.usd URI)
    Res-->>Usd: s3://bucket/scene/props/chair.usd
    Usd->>Res: Resolve
    Res->>Br: stat (for GetAssetInfo)
    Usd->>Res: GetAssetInfo
    Res-->>Usd: version, size (no request)
    Usd->>Res: OpenAsset
    Res->>Br: materialize (same path as above)
    Usd->>Res: GetModificationTimestamp
    Res->>Br: stat
    Note over Usd,Res: dropping the ArAsset releases the lease<br/>and ovstorage owns local-file cleanup
```

- `GetModificationTimestamp` reports the backend's modification time from `stat`. OpenUSD uses it to decide whether a layer needs reloading.
- `GetAssetInfo` sets `version` from the object's ETag, and fills `resolverInfo` with `url`, `size`, and `etag`. When OpenUSD opens a layer, it answers from the `stat` the preceding `Resolve` made and sends no request of its own; a call that no `Resolve` directly preceded issues the `stat` itself.
- OpenUSD keeps opened layers in its registry, so reopening a stage in the same process may fetch nothing. Payloads opened with `UsdStage::LoadNone` aren't fetched until they're loaded.

## Packages (USDZ)

```mermaid
sequenceDiagram
    participant Usd as OpenUSD package resolver
    participant Res as ovstorage USD resolver
    participant Br as StorageBridge
    Usd->>Res: OpenAsset("s3://b/asset.usdz")
    Res->>Br: materialize(outer only)
    Br-->>Res: leased local .usdz
    Res-->>Usd: ArFilesystemAsset
    Usd->>Usd: read [inner.usd] from local package
```

Only the outer package is fetched. OpenUSD's package resolver then reads its members from the local file. A relative path inside a package stays package-relative. An absolute URI inside a package resolves on its own. Errors distinguish a missing outer package from a missing inner member.

## Saving to remote storage

```mermaid
sequenceDiagram
    participant Usd as OpenUSD (SdfLayer::Save)
    participant Res as ovstorage USD resolver
    participant Br as StorageBridge
    participant Stk as ovstorage Stack
    Usd->>Res: CanWriteAssetToPath — route write capability
    Usd->>Res: OpenAssetForWrite(mode)
    opt Update on existing object
        Res->>Br: materialize seed (record ETag)
    end
    Res-->>Usd: writable asset on private staged file
    Usd->>Res: Write(...) then Close()
    Res->>Br: write(whole object, precondition)
    Note right of Br: Replace → overwrite<br/>Update missing → create-only<br/>Update existing → If-Match where supported
    Br->>Stk: write → router → backend → origin
    Stk-->>Res: ok, or Conflict / PreconditionFailed / PermissionDenied
```

Writes upload whole objects:

- `CanWriteAssetToPath` checks that the route can be written. It is a capability check, not a permission guarantee; permission and quota failures appear at `Close`.
- Package members can't be written individually. To replace a package, name the outer `.usdz` directly.
- A rejected precondition is reported as `Conflict` or `PreconditionFailed` and is never retried as an overwrite.
- The shipped HTTP provider is read-only.

## When something fails

The resolver never reports authentication, routing, transient, or backend errors as a missing asset. Only an authoritative storage `NotFound` means absent. When OpenUSD can't open a remote layer, check the storage connection first (`ovstorage list-connections`, then `ovstorage list <address>`). Then watch the resolver:

```sh
ovstorage-usd-resolver doctor --uri s3://bucket/scene/root.usd --stack-config ovstorage.toml
ovstorage-usd-resolver trace s3://bucket/scene/root.usd --stack-config ovstorage.toml --json
```

`trace` reports each operation, such as `create_identifier`, `resolve`, and `open_asset`, with its storage status. Credentials are redacted from identifiers and messages. See the [CLI reference](../ovstorage-usd-resolver/docs/cli-reference.md).

## Related

- [Resolver configuration](../ovstorage-usd-resolver/docs/configuration.md): options, context binding, and the existence cache.
- [ovstorage configuration](../ovstorage/docs/public/configuration.md): Layers, connections, caches, and credentials.
- [Embedding example](../ovstorage-usd-resolver/examples/embed_resolver/): a runnable host that loads providers, builds a Stack, binds a context, and opens a stage.
