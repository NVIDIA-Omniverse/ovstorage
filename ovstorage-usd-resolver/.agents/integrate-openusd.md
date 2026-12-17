# Integrate OpenUSD

Start with:

1. [`examples/embed_resolver/`](../examples/embed_resolver/)
2. [`docs/architecture.md`](../docs/architecture.md)
3. [`docs/configuration.md`](../docs/configuration.md)
4. [`docs/compatibility-matrix.md`](../docs/compatibility-matrix.md)
5. [`docs/primary-resolver-host-guide.md`](../docs/primary-resolver-host-guide.md),
   for a host that makes the chained primary type OpenUSD's primary resolver

Integration reminders:

- acquire the exact 0.1 Linux x86_64 SDK with
  `python3 tools/dependencies/acquire_openusd_sdk.py --output
  .deps/openusd/25.11.kit.4-gl.21081`; other OpenUSD 25.11 distributions are
  not release-tested or assumed binary-compatible;
- install the platform OpenGL development package before linking the plugin
  (`libgl1-mesa-dev` on Debian or Ubuntu Linux);
- build the optional plugin target with
  `-DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=ON` and
  `-DOVS_USD_SDK_ROOT=.deps/openusd/25.11.kit.4-gl.21081`;
- build and run the source-consumer proof with
  `-DOVS_USD_RESOLVER_BUILD_EXAMPLES=ON`; its subprocess smoke requires an
  ovstorage SDK layout that includes provider plugins;
- create a `ResolverStorage` from `ResolverOptions`, wrap it with
  `makeOpenUsdResolverContext()`, and either pass that context explicitly or
  bind it with `ArResolverContextBinder` before opening remote USD;
- a host that builds the process's one ovstorage stack adopts it with
  `include/ovstorage_usd_resolver/host.hpp` instead of composing a second one,
  and registers through `openusd_host.hpp`: register with the dispatch check
  deferred before any OpenUSD use, select `OvStorageUsdPrimaryResolver` with
  `ArSetPreferredResolver`, and optionally choose a downstream resolver
  with `setPrimaryDownstreamResolver` (by `TfType` or registered type name;
  refused after the first `ArGetResolver()`), and, only for a host that trusts
  every layer it opens to name SMB shares, allow network shares with
  `setPrimaryNetworkShareAccess` (denied by default, refused after the first
  `ArGetResolver()`, and never effective on Linux or macOS). Local paths stay local by default.
  A host whose stack should serve USD's local I/O calls
  `setPrimaryLocalFormRouting(LocalFormRouting::Route)` before the first
  `ArGetResolver()`. Later calls are refused. Then call
  `verifyResolverDispatch()` and treat a failure as fatal. After every change
  the host makes to its stack's roots (a connection added, removed or
  replaced, such as a sign-in, or an alias changed), call
  `refreshAddressRoots(storage)`, which sends `ArNotice::ResolverChanged`
  only when a changed root covers an address the storage was asked about
  (or the comparison is incomplete), so no scope check of your own is
  needed; ovstorage reports no such change itself.
  Keep the copy
  that built the stack, and its provider plugins, loaded until the storage is
  released. That happens only when the last stage, binder or context copy that
  holds it is gone, not when the host drops its own handle. Every copy of
  ovstorage's C runtime in the process, the host's included, keeps its
  `ovstorage_*` symbols out of the global scope. Compile the ovstorage SDK's C sources with their matching headers and hidden
  visibility in the host. Link `ovstorage::usd_resolver_openusd`, export the
  stack with `ovstorage_export_handle` and pass the exported handle to
  `createStorageForSharedStack` from `host.hpp`. Accept handles only from
  trusted in-process code. Drop the exported reference only if adoption
  returns `InvalidArgument`.
- distinguish process registration from thread-local binding:
  `setDefaultResolverStorage(storage)` serves all unbound calls on every
  thread, reads and writes alike. `ArResolverContextBinder` and
  `ScopedDefaultContext` select a storage explicitly and override the default,
  including a null or read-only storage. Workers needing that selection must
  bind their own copy. A write uses what is bound when it runs, so a host with
  several storages binds `stage->GetPathResolverContext()` around saves.
  To require explicit binding for remote work, leave the default unset.
  `DefaultStorageScope` and the explicit-scope overload are deprecated and
  ignored, warn once per process, and are scheduled for removal in 2.0.0 (D-0018);
- for Kit-style hosts, call `setDefaultSearchPath` from `openusd_context.hpp`
  with the ordered search directories (local directories and remote search
  roots) before first USD use; a host with remote roots also calls
  `refreshAddressRoots` after sign-in or reconnect; the entity
  resolver must call it again on each change. This reaches root and session
  opens through the default context, and `PXR_AR_DEFAULT_SEARCH_PATH` keeps
  working after the host entries. Serialize calls against OpenUSD work;
  already-composed bare-name layers keep their file until re-opened. See
  [host-supplied search path](../docs/architecture.md#host-supplied-search-path)
  for validation, precedence, and primary-resolver requirements;
- for Kit-style hosts, forward `omni.usd_resolver.set_checkpoint_message` to
  `setDefaultWriteMessage` / `clearDefaultWriteMessage` in
  `openusd_context.hpp` (or Python `set_write_message` / `clear_write_message`).
  Use `ScopedWriteMessage` for synchronous saves on the constructing thread;
  it overrides the process default, and an empty scope suppresses that default.
  The resolver captures the message when each asset opens for write, so set,
  await save, then clear is safe. Keep the default set until all layers have
  opened, and coordinate overlapping saves that need different messages.
  See [embedded usage](../docs/configuration.md#embedded-usage) for backend
  handling and the local-write exception;
- configure its concrete bridge with either a host-built `LayerHandle` or an
  ovstorage StackConfig path. For the latter, supply a trusted generic plugin
  directory when the graph uses kinds other than built-in `file`;
- use `ResolverOptions::remoteUriSchemes` to narrow the fixed remote schemes
  (`s3`, `http`, `https`, `hf`) for a storage. To serve another scheme,
  configure a provider route for its identifiers in the host stack.
  `openusd_primary_only_schemes` exercises routed opens with a fake bridge.
  Qualify a concrete provider with a stage open through its actual route;
- enable `ResolverOptions::resolveVerifiesExistence` for legacy-replacement
  hosts whose clients treat a nonempty `Resolve()` as an
  existence signal; keep the generic default off for hosts that want the
  scheme-only low-latency path;
- prove local USD still works without ovstorage;
- prove remote USD uses ovstorage;
- keep public S3-backed HTTPS proof distinct from native `s3://` proof;
- keep S3 endpoint, compatibility-profile, and credential configuration in
  the ovstorage graph. Resolver 0.1 is release-qualified against AWS S3;
  non-AWS S3-compatible profiles are inherited ovstorage capabilities unless
  separately qualified by this repository;
- keep native `hf://` identifiers intact and let ovstorage's Hugging Face
  provider follow its own redirects; configure renderer-side MDL and texture
  consumers separately because they are outside this resolver;
- verify package/USDZ behavior with a materialized remote outer package,
  including absolute dependencies that select another routed scheme;
- treat `UsdStage::Open` returning non-null as necessary but insufficient:
  assert expected prims/layers, zero composition errors, and zero failed
  resolver trace events for composed-scene acceptance;
- report failures with resolver, OpenUSD, ovstorage, and backend boundaries
  clearly separated.

For optional locally built Python packages and their consumer validation, follow
[the local Python package guide](../docs/python-wheels.md). Do not substitute `usd-core` for
the selected Kit nopy ABI or claim that the wheel supplies USD Python bindings.
