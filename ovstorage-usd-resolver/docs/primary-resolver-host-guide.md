# Host Guide: the Chained Primary Resolver

This guide is for hosts, such as Kit and other OVStage applications, that make
the plugin's chained primary resolver type, `OvStorageUsdPrimaryResolver`,
OpenUSD's primary resolver. It covers:

- how the chained primary handles routed and local identifiers;
- the startup order;
- how to choose the downstream resolver;
- how local paths stay local by default, and how to route them through the stack;
- the context-binding contract OVStage relies on;
- how policy on local files reaches USD.

The type is decision D-0019 (see the
[decision summary](decisions/README.md)), and
[architecture.md](architecture.md#resolver-registration-posture) describes how
it routes. The host API is in
[`openusd_host.hpp`](../include/ovstorage_usd_resolver/openusd_host.hpp) and
[`host.hpp`](../include/ovstorage_usd_resolver/host.hpp). The
`ovstorage_usd_resolver.kit_shaped_primary_smoke` test runs the startup order
described here, end to end, against a stack the host builds.

The C++ samples on this page are compiled, unchanged, in the OpenUSD plugin
test build (`ovstorage_usd_resolver_doc_samples`). The samples that include
`host.hpp` are compiled only when the build also has the ovstorage SDK.

## Selecting the Chained Primary

The plugin registers only `OvStorageUsdPrimaryResolver`
(`kPrimaryResolverTypeName`). It registers no URI schemes. When selected as
OpenUSD's primary resolver, it receives every identifier except those OpenUSD
dispatches to another plugin's URI resolver.

The primary serves remote identifiers of any scheme when the active storage
has a route for them. For `s3`, `http`, `https` and `hf`, the scheme must also
be enabled in that storage. Any other scheme, such as `msc://`, needs only a
route, not a rebuild (#442). A host can add a route after startup. By default,
the primary handles native paths and `file:` URLs with OpenUSD's filesystem
assets. UNC paths require the host to enable network share access. The
downstream handles the remaining identifiers, including bare search-path
names. An unrouted `scheme://` identifier stays absolute during identifier
creation. With the default downstream, an enabled core-scheme identifier
outside the storage's routes resolves to its normalized form so a stage open
can report the missing route. If no storage reaches the thread, opening the
normalized core identifier reports how to bind storage. Disabled core schemes
and other unrouted URLs resolve to an empty path.

**Hosts that relied on the URI type** must select the chained primary before
the first `ArGetResolver()`. Call `ArSetPreferredResolver(kPrimaryResolverTypeName)`
after registering the plugin, or use `ovstorage_usd_resolver_initialize` or
`initialize(stack)` to select it during initialization. To keep using a
previous primary resolver, choose it as the downstream with
`setPrimaryDownstreamResolver` before OpenUSD constructs the primary.
Without a preference, OpenUSD selects the first eligible plugin primary type
in type-name order, with `ArDefaultResolver` last.

## Startup Order

The first `ArGetResolver()` fixes the primary resolver for the life of the
process. OpenUSD silently ignores a later preference. At startup the host

1. registers the plugin with `registerResolverPlugin(dir, false)`, deferring
   the dispatch check;
2. chooses a downstream with `setPrimaryDownstreamResolver`, if it wants one
   other than `ArDefaultResolver`, and sets `setPrimaryNetworkShareAccess` if
   it allows network shares. Local paths stay local by default. To route them
   through the stack, call `setPrimaryLocalFormRouting(LocalFormRouting::Route)`;
3. calls `ArSetPreferredResolver(kPrimaryResolverTypeName)`;
4. calls `verifyResolverDispatch()` to initialize the resolver and confirm that
   OpenUSD selected the chained primary. Treat a failure as fatal.

All four steps come before anything else touches OpenUSD's resolver. That
includes `UsdStage::Open`, `SdfLayer` APIs, an `ArResolverContextBinder`, and
`ovstage_create_instance`. `ovstage_create_instance` reads the current
context with `ArGetResolver().GetCurrentContext()`, so in a process where
nothing has used OpenUSD yet it is that first call. Any library the host loads
that calls `ArSetPreferredResolver` itself must also run its call before then,
or not at all. Building the stack and creating the storage do not touch
OpenUSD, so they can come before or after these steps.

```cpp
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include <pxr/usd/ar/resolver.h>

#include <string>

namespace ovsr = ovstorage::usd_resolver;

// Run before anything calls ArGetResolver(): before the first stage open,
// before any context is bound, and before ovstage_create_instance.
ovsr::StorageStatus selectChainedPrimary(const std::string& resolverPluginDirectory)
{
    ovsr::StorageStatus status = ovsr::registerResolverPlugin(resolverPluginDirectory, false);
    if (!status.ok())
    {
        return status;
    }
    PXR_NS::ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);

    // Verify that OpenUSD selected the chained primary as its underlying resolver.
    return ovsr::verifyResolverDispatch();
}
```

A host using the native package builds its stack with its own copy of
ovstorage's C runtime. It exports a handle to that stack and passes it to
`createStorageForSharedStack` in the plugin shared library. Link
`ovstorage::usd_resolver_openusd` to use this entry point from `host.hpp`.
Both runtimes must use the same ovstorage plugin ABI. Same-copy adoption
with `createStorageForStack` is available only in static source builds.
OVStage reads a nonempty `Resolve()` as "the asset exists", so the sample
enables `resolveVerifiesExistence`.

```cpp
#include "ovstorage_usd_resolver/host.hpp"

#include <memory>
#include <utility>

namespace ovsr = ovstorage::usd_resolver;

// The host retains its original handle. Exporting takes a separate reference.
std::shared_ptr<ovsr::ResolverStorage> adoptHostStack(const ovstorage_layer_handle_t* hostStack)
{
    ovsr::ResolverOptions options = ovsr::defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    OvStoragePlugin_LayerHandle exported{};
    ovstorage_error_t error{};
    if (ovstorage_export_handle(hostStack, &exported, &error) != OVSTORAGE_STATUS_OK)
    {
        ovstorage_clear_error(&error);
        return nullptr;
    }
    auto created = ovsr::createStorageForSharedStack(exported, std::move(options));
    if (created.status.code == ovsr::StorageErrorCode::InvalidArgument)
    {
        // Only this result leaves the exported reference with the host.
        exported.vtable->drop(exported.state);
    }
    return created.ok() ? created.storage : nullptr;
}
```

With verification on, `Resolve` asks the stack whether each routed object
exists, and so does `CreateIdentifier` for an MDL module named by a
search-path form (`OmniPBR.mdl`) under a routed anchor. An authoritative
`NotFound` leaves that name bare. Every other answer keeps it joined to the
anchor: found, or inconclusive, such as a timeout or a permission error. With
verification off a remote module is not probed and the name is joined. An
anchored identifier therefore does not prove that the module exists next to
the layer. The resolver remembers these probes' missing answers for
`resolveExistenceNegativeTtl`. With no cache scope open, `Resolve`'s own check
of an identifier never takes one: it asks the stack again, so a layer the host
creates through another client resolves as soon as the stack reports it. A
`metadata_cache` listing of the directory taken before the create can delay
that until the listing expires or is dropped. An open `ArResolverScopedCache`
keeps the first answer it gets about an object, a miss included: if the scope
recorded a miss before another client created the layer, a `Resolve` in that
scope still returns an empty path. A host that sets the negative TTL to zero
composes ovstorage's `metadata_cache` above its remote routes: each probe is an
existence-only stat, which that layer answers from the parent directory's
listing on routes that opt into list-backed stats. One complete listing, once
cached, serves every probe in its directory; fetching it costs one backend
request per page, so more than one for a directory the backend paginates. A
directory with more entries than the layer's `max_entries` is not cached, and a
probe of a missing object in it falls back to a backend stat. Without that
layer every probe of a missing object is a backend round trip; see
[Existence probe cost](configuration.md#existence-probe-cost).

Kit's loader must replace its pre-create call to `ArGetResolver().Resolve`
with `ovsr::resolveForExistenceCheck(editLayerIdentifier)` from
`openusd_host.hpp`. This call-site change marks the miss as expected.
Updating the resolver package alone leaves the ordinary lookup in place,
which warns on a verified missing edit layer.

When Sdf performs the lookups itself, wrap the operation in an
`ovsr::ExpectedMissScope` from the same header. For example, a host can
give a layer its new identifier if the registry has no layer by that name.

```cpp
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include <pxr/usd/sdf/layer.h>

#include <string>

namespace ovsr = ovstorage::usd_resolver;

void assignIdentifierIfUnused(PXR_NS::SdfLayer& layer, const std::string& newIdentifier)
{
    ovsr::ExpectedMissScope expectedMiss;
    if (!PXR_NS::SdfLayer::Find(newIdentifier))
    {
        layer.SetIdentifier(newIdentifier);
    }
}
```

The scope silences the resolver's verified `not_found` warning for every
lookup on this thread until the outermost scope ends. Each lookup still
returns its usual result and emits its usual traces. Keep ordinary layer
opens outside the scope so a missing layer can report its cause.

End any enclosing `ArResolverScopedCache` before opening the layer. A quiet
probe can cache an empty result there. A later lookup of the same identifier
in that scope can reuse the empty result without entering the resolver to
check the object or post a warning. In a fresh scope the open can see the new
layer, or warn if it is still missing.

## Choosing the Downstream

The downstream serves every call the primary type does not route or own:
bare names on a search path, relative paths under no anchor or an ordinary
native one, and identifiers no route claims, except that identifier creation
keeps an unrouted `scheme://` identifier absolute itself. Local identifiers
are the primary type's own. The primary type creates one instance with
`ArCreateResolver` when OpenUSD constructs it, and owns that instance. The
downstream is not registered with OpenUSD, so calls reach it only through the
primary type.

- **Default: `ArDefaultResolver`.** This needs no call. Search-path names and
  relative paths resolve exactly as with stock OpenUSD. An `ArDefaultResolverContext`
  in a bound context gives the search path, and `setDefaultSearchPath`
  (`openusd_context.hpp`) sets the process-wide one. Both keep working,
  because the downstream is an `ArDefaultResolver`.
- **Another `ArResolver` type.** Call `setPrimaryDownstreamResolver` with its
  `TfType` or its registered type name, after registering the plugin that
  declares it and before the first `ArGetResolver()`. A host that used to make
  its own resolver primary can keep it as the downstream this way. Until
  OpenUSD constructs the primary type, each call replaces the previous choice.
  From then on the downstream is fixed for the life of the process, and a call
  returns `Unavailable`, naming the downstream in use, and changes nothing. An
  empty or unknown name, a type that is not an `ArResolver`, a type no
  registered plugin declares, or the primary type itself returns
  `InvalidArgument` and changes nothing.

  `setPrimaryDownstreamResolver` is an entry point of the plugin library, so
  the host links `ovstorage::usd_resolver_openusd`. A downstream other than
  `ArDefaultResolver` brings its own search-path configuration:
  `setDefaultSearchPath` updates `ArDefaultResolver` only.

The primary type passes context calls to the downstream:

- `CreateDefaultContext` and `CreateDefaultContextForAsset` return one
  `ArResolverContext` holding the resolver's context object and the
  downstream's own objects.
- `BindContext` and `UnbindContext` are forwarded, so the downstream reads its
  own object from the bound context.
- `GetCurrentContext` returns the downstream's current context, merged by
  OpenUSD with its thread stack, which holds the resolver's object.

Cache scopes reach the downstream only when its plugInfo declares
`implementsScopedCaches: true`, as they would if it were OpenUSD's primary
resolver.

For routed identifiers, a cache scope also keeps stat results per provider
object: one full stat that `Resolve`'s existence check, `GetAssetInfo` and
`GetModificationTimestamp` share, and one existence-only stat for the MDL
and search-root probes. A host that opens a stage and then calls
`UsdStage::Reload` should hold one `ArResolverScopedCache` around both: each
layer named by its identifier then costs one stat for the open and the reload
together, instead of one or more per call. A layer named by a bare name that
a remote search root supplies costs that full stat plus the search's
existence-only probes: at most one for each remote root tried, up to the one
that holds it, and none for a root whose answer the scope already holds.
Nothing expires inside a scope, so end it when the operation ends. A later
reload in a new scope asks the stack again. If the host's `metadata_cache`
can supply the requested fields from a directory listing, it can return a
timestamp from before another client's write until the listing expires or is
invalidated. Sublayers that OpenUSD prefetches on its worker threads are
opened outside the host's scope and are statted as with no scope open.

```cpp
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include <pxr/usd/ar/resolver.h>

#include <string>

namespace ovsr = ovstorage::usd_resolver;

// `downstreamTypeName` names a registered ArResolver type, for example the
// resolver the host used to make primary. Its plugin is registered first.
ovsr::StorageStatus selectChainedPrimaryWithDownstream(
    const std::string& resolverPluginDirectory,
    const std::string& downstreamTypeName)
{
    ovsr::StorageStatus status = ovsr::registerResolverPlugin(resolverPluginDirectory, false);
    if (status.ok())
    {
        status = ovsr::setPrimaryDownstreamResolver(downstreamTypeName);
    }
    if (!status.ok())
    {
        return status;
    }
    PXR_NS::ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    return ovsr::verifyResolverDispatch();
}
```

## Local Paths: Kept Local by Default

A standalone host gets `LocalFormRouting::KeepLocal` by default. The chained
primary resolver handles native paths, UNC paths and `file:` URLs without
querying the stack, even when a route covers `file:///`. It resolves them to
native paths and uses OpenUSD's filesystem assets for reads, writes and
timestamps. Under a native anchor the downstream resolver anchors relative
names, preserving `ArDefaultResolver`'s look-here-first rule. Network shares
still require the host's permission. Remote identifiers continue to use the
stack, including remote aliases that map to local directories.

With `KeepLocal`, the stack's access policy and absence cache apply only to
routed identifiers. Local `Resolve` checks the filesystem on every call, so
it can see files created outside the stack regardless of the negative TTL.

A host that wants the stack to serve local USD I/O calls
`setPrimaryLocalFormRouting(LocalFormRouting::Route)` in startup step 2.
Each call before OpenUSD constructs the primary type replaces the previous
choice. Construction at the first `ArGetResolver()` fixes the choice for the
process. Later calls return `Unavailable`. In `Route` mode, the resolver asks
the stack about each local path as a `file:` URL. With a route covering
`file:///`, the host accepts three changes to local USD I/O:

- **Saves are staged.** A local save goes through the resolver's writable
  asset: the layer is written to a staging file, read back whole and written
  again through the stack, instead of once, in place, by OpenUSD's
  `ArFilesystemWritableAsset`.
- **Bare names are checked through the route.** Under a routed local anchor,
  with `ArDefaultResolver` downstream, a search-path name (`@near-root.png@`
  in `B/sub.usda`, not `./` or `../`) follows stock `ArDefaultResolver`'s
  look-here-first: joined (`B/near-root.png`) when the file is next to the
  layer, otherwise left bare when no route claims it there or the route
  answers NotFound (any other answer, such as `Unavailable`, keeps the join),
  to resolve through the bound
  `ArDefaultResolverContext`'s search path, such as the root layer's
  directory in a stage's default context, and the default search path
  (#417). Unlike stock `ArDefaultResolver`, a name missing on disk is also
  asked of the route, since an alias may serve it next to the layer. Each
  `CreateIdentifier` of such a name adds one routing query (`root_info_for`)
  and one probe: `Resolve`'s cached probe when the storage verifies existence,
  otherwise an uncached `stat`. With verification, a `Resolve` scope-cache hit
  no longer saves that routing query. A UDIM pattern stays joined, but UDIM
  tile names, which `UsdShadeUdimUtils` anchors one at a time, follow the
  rule, so without verification a tile enumeration makes up to 100 probes
  next to the layer, plus what `Resolve` needs to search remote search roots
  for tiles left bare. Under a `file:` anchor a name with a raw `?` or `#`
  keeps its URL join, and an escaped name left bare is searched for decoded
  (`a%20b.usda` as `a b.usda`). Before
  #417 every such name was joined, so a name found only in a search directory
  never composed.
- **The stack's policy and absence cache apply.** A routed local path is read
  and written through the stack, so the stack's policy decides access to it
  (see [Policy on Local Files](#policy-on-local-files)). With existence
  verification, the storage keeps a local file's absence as it keeps a remote
  one's. With no cache scope open, `Resolve` of the file never takes that
  answer. The look-here-first check of a name next to a layer looks on disk
  first, so the next check finds a file another writer has created there. It
  takes the kept answer only for what the route alone serves at that address,
  such as an alias's target in other storage. That stays missing to the check
  while the miss stays cached: until the negative TTL ends, or until an
  unscoped `Resolve` of the same path finds the object and its answer replaces
  the miss. A host that wants none kept turns absence caching off
  (`resolveExistenceNegativeTtl = 0`).

One change from earlier releases is not a difference between the modes:
`Sdf.Layer.CreateNew(Sdf.ComputeAssetPathRelativeToLayer(layer, "new.usda"))`
creates the layer in the working directory in a routing host too, as it does
with `KeepLocal` and stock `ArDefaultResolver`. A name missing next to the
layer stays bare (#417) and is anchored there. `CreateIdentifierForNewAsset`
still joins, so anchor a new layer's name with
`ArResolver::CreateIdentifierForNewAsset` to create it next to the layer.

Kit explicitly selects `KeepLocal` because its stack also serves the Client
Library. A standalone host gets the same behavior without calling the setter.

```cpp
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include <pxr/usd/ar/resolver.h>

#include <string>

namespace ovsr = ovstorage::usd_resolver;

// The stack's `file` layer serves another consumer; USD keeps local paths
// local, as stock OpenUSD does.
ovsr::StorageStatus selectChainedPrimaryKeepingLocalPathsLocal(const std::string& resolverPluginDirectory)
{
    ovsr::StorageStatus status = ovsr::registerResolverPlugin(resolverPluginDirectory, false);
    if (status.ok())
    {
        status = ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::KeepLocal);
    }
    if (!status.ok())
    {
        return status;
    }
    PXR_NS::ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    return ovsr::verifyResolverDispatch();
}
```

To opt into routed local I/O at startup:

```cpp
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include <pxr/usd/ar/resolver.h>

#include <string>

namespace ovsr = ovstorage::usd_resolver;

ovsr::StorageStatus selectChainedPrimaryRoutingLocalPaths(const std::string& resolverPluginDirectory)
{
    ovsr::StorageStatus status = ovsr::registerResolverPlugin(resolverPluginDirectory, false);
    if (status.ok())
    {
        status = ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route);
    }
    if (!status.ok())
    {
        return status;
    }
    PXR_NS::ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    return ovsr::verifyResolverDispatch();
}
```

## The Context-Binding Contract OVStage Relies On

OVStage 0.4 (kit#612) takes its resolver context from the thread that creates
an instance:

- `ovstage_create_instance` captures `ArGetResolver().GetCurrentContext()` on
  the calling thread, merged with `ArGetResolver().CreateDefaultContext()`.
  When both hold an object of the same type, the bound object wins. With
  nothing bound, the instance keeps the default context.
- Population binds that captured context around the layer opens it runs on
  its worker threads, where nothing else is bound.
- A context or default configured after `ovstage_create_instance` is seen
  only by instances created afterwards.

For the chained primary type, the host therefore:

- finishes the startup order above before the first `ovstage_create_instance`;
- binds one `ArResolverContext` around `ovstage_create_instance`. That context
  holds the resolver's context object (`makeContext(storage)`) and, with the
  default downstream, an `ArDefaultResolverContext` carrying the host's search
  path. The capture keeps both: OpenUSD merges the primary type's current
  context, the downstream's, with its thread stack, which holds the resolver's
  object. The instance's workers then serve routed identifiers through the
  host's storage and everything else through the downstream.

```cpp
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include <pxr/usd/ar/defaultResolverContext.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/ar/resolverContextBinder.h>

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace ovsr = ovstorage::usd_resolver;

// `createInstance` calls ovstage_create_instance, which captures the context
// bound here.
void createInstanceWithContext(
    const std::shared_ptr<ovsr::ResolverStorage>& storage,
    const std::vector<std::string>& searchPath,
    const std::function<void()>& createInstance)
{
    // One context, two objects: the resolver's, for routed identifiers, and
    // ArDefaultResolver's search path, for the downstream.
    const PXR_NS::ArResolverContext context(
        ovsr::makeContext(storage, "host"), PXR_NS::ArDefaultResolverContext(searchPath));
    PXR_NS::ArResolverContextBinder binder(context);
    createInstance();
}
```

A host with one storage can register it with `setDefaultResolverStorage(storage)`
(`openusd_context.hpp`, D-0018), or Python `set_default_storage(storage)`.
The default supplies default contexts and serves every call with no ovstorage
context bound, reads and writes alike. A bound ovstorage context always wins,
including null or read-only storage; a binding containing no ovstorage object
does not override. The explicit-scope APIs and `DefaultStorageScope` are
deprecated and ignored, warn once per process, and are scheduled for removal
in 2.0.0. Omit the scope argument.

A write uses what is bound *when it runs*, not the storage the stage was
opened with. With `main` registered as the default, a stage opened under
`with other.bind():` and saved after the block is written through `main`:

```python
r.set_default_storage(main)          # unbound calls use `main`
with other.bind():
    stage2 = Usd.Stage.Open("s3://other-bucket/scene.usd")
stage2.DefinePrim("/X", "Xform")
stage2.Save()                        # nothing bound: written through `main`
```

A host that uses several storages binds the stage's own context around its
saves, as Kit's C++ save paths do:

```cpp
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/usd/stage.h>

void saveUnderItsOwnContext(const PXR_NS::UsdStageRefPtr& stage)
{
    PXR_NS::ArResolverContextBinder binder(stage->GetPathResolverContext());
    stage->Save();
}
```

If a host cannot tolerate a missing binding sending work through the default,
it leaves the process default unset. Deprecated scopes no longer restrict
unbound calls.

Every copy of the captured context holds the storage, and through it the
host's stack. Copies outlive the instance in two ways:

- The instance holds its captured context until `ovstage_destroy_instance`.
- Each layer opened under that context stores its own copy. The storage
  therefore lives as long as any such layer, not just the instance. OpenUSD
  shares layers across the process, so a layer that another instance or the
  host still has open keeps the context it was first opened under, and with
  it that storage, after the instance that opened it is destroyed.

A host that replaces its storage, or must release its stack and provider
plugins while such layers may still be open, calls
`ResolverStorage::close()`, as `makeContext` in `openusd_host.hpp` describes.
The copies stay valid, but later remote opens through them fail closed.

Host code that opens stages itself, outside OVStage, passes the context to
`UsdStage::Open(path, context)` as well as binding it. A stage opened without
a context composes under the default context for its root layer, which has the
root layer's directory as its `ArDefaultResolverContext`, not the host's search
path.

## Policy on Local Files

By default the primary type reads and writes local paths with OpenUSD's
filesystem assets (see [Local Paths: Kept Local by Default](#local-paths-kept-local-by-default)).
When the host selects `Route`, the resolver asks `root_info_for` about each
local path's `file:` URL. Stack policy reaches USD only for addresses the
stack still routes:

- **A deny that leaves the address routed is enforced.** The authz layer
  keeps an address routed, as `Visible` or `Hidden`, while the principal
  keeps some data grant at or below it. A write-only deny, or a read deny
  that leaves stat or list allowed, therefore goes through the stack and is
  enforced.
- **An address the principal has no data grant on is opened locally.** Authz
  decides visibility per requested address, not per root, and answers such
  an address with `NoRoute`, deliberately the same answer as for an absent
  root. That covers a `file` root hidden from the principal and also a
  `deny *` sub-prefix under a visible root: with `*` allowed on `file:/srv/`
  and denied on `file:/srv/secret/`, a layer referencing
  `/srv/secret/a.usd` is read directly. The resolver cannot tell this
  `NoRoute` from an absent route.
- **A root the hide layer hides stays routed.** Hiding is presentation-only:
  the hide layer returns the root marked hidden and never changes dispatch.

So authz over `file` roots is not a way to keep USD away from local files. A
host that needs USD to refuse a local path keeps that path out of the USD
process's reach (file-system permissions, a separate process) and uses authz
on `file` roots only for denies that leave the path routed. This is not a
security boundary in either case: policy enforced inside the process cannot
stop other code in the same process from opening the files. D-0019 (item 8)
records the decision.

## What the Smoke Test Checks

`ovstorage_usd_resolver.kit_shaped_primary_smoke` runs in a build with the
OpenUSD plugin, the ovstorage C sources and the HTTP provider plugin. In one process, it:

1. registers the plugin with the dispatch check deferred, builds the host's
   HTTP stack over a loopback origin, and adopts it with
   the source build's `createStorageForStack`;
2. selects and verifies the chained primary. It checks that neither `http`
   nor `dasset` has a registered URI resolver, so OpenUSD sends both to the
   primary. It binds the merged context around an `ovstage_create_instance`-shaped
   capture;
3. on a worker thread, opens a local stage. The stage references a routed
   remote layer, a relative local layer and a bare search-path name, over an
   unknown-scheme (`dasset://`) sublayer;
4. checks that each resolves through the right resolver:
   - the remote layer through the storage and the host's stack;
   - the local layers on the filesystem, with the default downstream resolving
     search-path names;
   - the unknown scheme stays absolute in identifier creation and resolves
     through the downstream too, which resolves it empty, so the stage
     reports one composition error for it;
   - nothing else reaches ovstorage;
5. edits and saves the root layer, and checks that every asset path keeps the
   form it was written in;
6. checks that the remote layer, held after the stage and the captured
   context are released, still holds the storage until it is released too.
