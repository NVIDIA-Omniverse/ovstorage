# Integrate ovstage

Start with the generic OpenUSD integration contract in
[`integrate-openusd.md`](integrate-openusd.md). A host that makes the chained
primary type OpenUSD's primary resolver also follows the
[primary-resolver host guide](../docs/primary-resolver-host-guide.md): its
startup order, its choice of downstream and the context it binds around
`ovstage_create_instance`. Then apply these host-specific requirements:

- register the resolver plugin before the first `ArGetResolver()` call;
- choose any preferred primary resolver (`ArSetPreferredResolver`) before
  verifying dispatch or binding a context, because both construct OpenUSD's
  resolver and a preference set afterwards is silently ignored;
- treat a failed dispatch check as fatal at startup: when the primary resolver
  can also open a scheme, a late registration loads remote scenes through it
  with no error;
- construct the ovstorage-backed resolver storage before creating the ovstage
  instance. A host that owns the process's ovstorage stack links
  `ovstorage::usd_resolver_openusd`, exports the stack with
  `ovstorage_export_handle` and passes the handle to
  `createStorageForSharedStack` from `host.hpp`. Use `openusd_host.hpp` for
  registration, the dispatch check and the context.
- set `ResolverOptions::resolveVerifiesExistence` to `true` because this host
  treats a nonempty `Resolve()` result as an existence signal;
- call `setDefaultSearchPath` from `openusd_context.hpp` with the host's ordered
  search directories (local directories and remote search roots) before
  `ovstage_create_instance`, and again whenever they change; with remote roots,
  also call `refreshAddressRoots` after sign-in or reconnect. The context captured at create time needs no rebuild because
  this search path is process-wide. Serialize changes against OpenUSD work;
  already-composed bare-name layers keep their file until re-opened (see
  [host-supplied search path](../docs/architecture.md#host-supplied-search-path));
- carry the captured `ArResolverContext` onto worker threads and bind it around
  OpenUSD work, or, in a host with one storage, register it with
  `setDefaultResolverStorage(storage)` so OVStage's own threads reach it for
  reads and writes unbound (D-0018); the explicit-scope overload and
  `DefaultStorageScope` are deprecated and ignored, warn once per process,
  and are scheduled for removal in 2.0.0. A bound ovstorage context still wins;
  bind the stage's context around saves that must use its storage;
- expose resolver, ovstorage, and provider failures through application
  diagnostics; and
- leave renderer-side MDL and texture IO with the host's separately configured
  asset system.

The embedding host owns resolver registration and its exact USD ABI. Do not
assume an OVStage binary bundles this resolver or exposes the storage adapter
from an integration prototype. A Python binding around a host call does not
implicitly bind host-created worker threads. Verify the actual consumer SDK
and adapter, including worker context propagation, in an installed OVStage test.
The resolver has no OmniClient or Carbonite dependency; that is not a promise
of Nucleus support in the default scheme profile.

`CONFIG` and `BORROWED_STACK` describe the ovstage integration adapter modes,
not resolver API options or a guarantee about every published OVStage build. A `CONFIG` integration supplies an ovstorage StackConfig path and
trusted plugin directory. A `BORROWED_STACK` integration supplies a host-built
`LayerHandle`. Both modes construct the same resolver `StorageBridge` and use
the same OpenUSD context contract.
