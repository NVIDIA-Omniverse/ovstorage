// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

use crate::*;

pub type LayerHandle = Arc<dyn Layer>;
pub type LayerConfig = HashMap<String, ConfigValue>;

/// Per-request observation of whether a copy or rename used host emulation.
///
/// This is native-wrapper context and never crosses the plugin ABI. A caller
/// attaches a clone to [`Extensions`] with [`Extensions::insert_local`] before
/// issuing the request, then reads [`Self::path`] after it completes.
#[derive(Clone, Default)]
pub struct TransferOutcome {
    path: Arc<std::sync::atomic::AtomicU8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferPath {
    Native,
    Emulated,
}

impl TransferOutcome {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn path(&self) -> Option<TransferPath> {
        match self.path.load(std::sync::atomic::Ordering::Acquire) {
            1 => Some(TransferPath::Native),
            2 => Some(TransferPath::Emulated),
            _ => None,
        }
    }

    #[doc(hidden)]
    pub fn mark_native(&self) {
        let _ = self.path.compare_exchange(
            0,
            1,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
    }

    #[doc(hidden)]
    pub fn mark_emulated(&self) {
        self.path.store(2, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Clone, Default)]
pub struct Extensions {
    entries: BTreeMap<String, Vec<u8>>,
    /// Native-wrapper-only context. These values clone with a request inside
    /// one process and are deliberately omitted by the FFI marshaller.
    local: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extensions")
            .field("entries", &self.entries)
            .field("local_values", &self.local.len())
            .finish()
    }
}

impl PartialEq for Extensions {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for Extensions {}

impl Extensions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: impl Into<String>, value: Vec<u8>) -> Option<Vec<u8>> {
        self.entries.insert(key.into(), value)
    }

    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    pub fn remove(&mut self, key: &str) -> Option<Vec<u8>> {
        self.entries.remove(key)
    }

    /// Attach native wrapper context that must not cross a plugin ABI
    /// boundary. Cloning the extensions refcount-shares the value.
    #[doc(hidden)]
    pub fn insert_local<T: Any + Send + Sync>(&mut self, value: T) -> Option<Arc<T>> {
        self.local
            .insert(TypeId::of::<T>(), Arc::new(value))
            .and_then(|prior| prior.downcast::<T>().ok())
    }

    /// Read native wrapper context previously attached by [`Self::insert_local`].
    #[doc(hidden)]
    pub fn get_local<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.local
            .get(&TypeId::of::<T>())
            .and_then(|value| value.downcast_ref())
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate the entries in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.entries
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_slice()))
    }
}

impl IntoIterator for Extensions {
    type Item = (String, Vec<u8>);
    type IntoIter = std::collections::btree_map::IntoIter<String, Vec<u8>>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request<T> {
    pub extensions: Extensions,
    pub input: T,
}

impl<T> Request<T> {
    pub fn new(input: T) -> Self {
        Self {
            extensions: Extensions::new(),
            input,
        }
    }
}

/// Fail fast when the caller's token has ALREADY fired, for a slot whose only
/// meaningful observation point is entry.
///
/// The [`Layer`] contract makes [`ErrorCode::Cancelled`] the answer for a token
/// that fired before the operation completed. The three runtime-state queries
/// (`root_info_for` / `list_address_roots` / `list_connections`) are often
/// short enough that entry is the only place an implementor can check — but
/// "short" is not "free", and answering an already-cancelled caller with a
/// successful snapshot is wrong however cheap the answer was. Sharing one
/// helper keeps every implementor's phrasing and error code identical, so
/// hosts cannot disagree about what a fired token yields.
///
/// # Errors
///
/// - [`ErrorCode::Cancelled`] — `cancel` is present and already fired.
pub fn bail_if_cancelled(cancel: &Option<CancellationToken>) -> Result<()> {
    match cancel {
        Some(token) if token.is_cancelled() => Err(Error::new(
            ErrorCode::Cancelled,
            "cancelled before the query started",
        )),
        _ => Ok(()),
    }
}

/// The [`ConnectionKey::target`](crate::ConnectionKey) attributable to a layer
/// from its `owned_targets` ALONE: its sole entry when it declares exactly one
/// — the connection-owning name a loaded plugin reports across the ABI, not its
/// outer host name — and `None` otherwise.
///
/// `None` is the honest answer for a layer owning several targets, because no
/// name it has is a routable one: a Router's target table is built from exactly
/// these entries, so a composite's outer host name is not in it and a key built
/// on it answers `NotFound` at `route_target` against a graph that holds the
/// connection.
///
/// THE single home for the rule. [`leaf_owning_target`] is this plus a fallback,
/// so the two cannot drift.
pub fn sole_owning_target(owned_targets: &[String]) -> Option<String> {
    match owned_targets {
        [only] => Some(only.clone()),
        _ => None,
    }
}

/// The [`ConnectionKey::target`](crate::ConnectionKey) a connection op routes
/// to for a host-side leaf that owns a root: [`sole_owning_target`], else its
/// own `name`. Shared by [`Layer::owning_target_for`]'s default and the
/// loaded-plugin host-fill in `ovstorage-plugin`'s `root_info_for`.
///
/// The `name` fallback belongs to a **root**, not to a connection. A
/// [`RootInfo`] carries the address it is about, so a caller
/// handed an unroutable name still has [`Layer::owning_target_for`] to fall back
/// on. A [`Connection`] carries no such recourse — one parked
/// in `AwaitingAuth` publishes no address at all — so connection attribution
/// takes [`sole_owning_target`] and reports `None` rather than a name that fails
/// at use.
pub fn leaf_owning_target(owned_targets: &[String], name: &str) -> String {
    sole_owning_target(owned_targets).unwrap_or_else(|| name.to_string())
}

/// The uniform operation surface every layer in a chain implements.
///
/// # Errors contract
///
/// `Layer` is implemented by arbitrary backends, wrappers, routers, and
/// loaded plugins, so no operation's error set is closed. Each
/// `Result`-returning method documents its contract set — the
/// [`ErrorCode`]s a caller must be prepared to handle for that operation.
/// On top of each per-method set, any operation may surface:
///
/// - [`ErrorCode::Cancelled`] — every method taking
///   `cancel: Option<CancellationToken>` returns this when the token fires
///   before the operation completes.
/// - [`ErrorCode::Internal`] — an implementation fault (e.g. a plugin
///   bridge or background-task failure) that is not the caller's fault and
///   is not safe to blindly retry.
/// - Transient-bucket codes ([`ErrorCode::Transient`],
///   [`ErrorCode::DeadlineExceeded`], …) — upstream I/O failures that are
///   safe to retry; see [`ErrorBucket::retryable`].
/// - [`ErrorCode::PermissionDenied`] or [`ErrorCode::AuthRequired`] — when
///   an authorization layer gates the chain.
#[async_trait]
pub trait Layer: Send + Sync {
    fn name(&self) -> &str;

    fn descriptor(&self) -> LayerKindDescriptor;

    /// The wrapped inner layer, when this layer is a wrapper.
    ///
    /// Wrapper layers implement this to return their `inner` handle; every
    /// pass-through default method below then delegates to it automatically,
    /// so a wrapper only writes bespoke bodies for the operations it actually
    /// intercepts, and a newly added `Layer` slot delegates through existing
    /// wrappers by default instead of silently reverting to the backend
    /// `Unsupported` default. Backend and router layers keep
    /// the `None` default, which preserves the `Unsupported`/empty defaults.
    ///
    /// This is host-side composition machinery, not an operational slot: it
    /// has no `OvStorage_LayerVTable` entry and never crosses the plugin ABI.
    /// A new operational slot's default body must use the same
    /// `inner_layer()` match shape so wrappers stay delegation-safe.
    fn inner_layer(&self) -> Option<&LayerHandle> {
        None
    }

    /// Whether this layer and every wrapper down to a native redirect follower
    /// preserve both the request-local extension map and buffered write bytes.
    ///
    /// This is host-side composition machinery, not an operational ABI slot.
    /// It defaults to false so FFI, language adapters, and body-transforming
    /// wrappers cannot accidentally opt a byte cache into the private buffered
    /// write-capture protocol merely by exposing an inner layer.
    #[doc(hidden)]
    fn supports_buffered_write_capture(&self) -> bool {
        false
    }

    /// The retained cache-open failure for the named `byte_cache` layer.
    ///
    /// A pass-through cache returns the error that selected its mode at stack
    /// construction. This synchronous query performs no I/O and never retries
    /// the root, so repairing it does not change the answer for this stack.
    /// `None` means no retained failure is reported for `target`; it does not
    /// probe the root or assert that a cache is present. Wrappers forward the
    /// query and routers search their children by layer instance name.
    /// This is host-owned byte-cache diagnostics; see
    /// `docs/public/plugin-storage/OWNERSHIP.md`.
    ///
    /// The optional plugin ABI slot returns `None` when the producer does not
    /// provide this query. A bridge failure is returned separately from the
    /// retained cache error.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::Internal`] — the plugin bridge cannot complete the query.
    fn byte_cache_failure(&self, target: &str) -> Result<Option<Error>> {
        match self.inner_layer() {
            Some(inner) => inner.byte_cache_failure(target),
            None => Ok(None),
        }
    }

    /// Drop every cached entry under `prefix`, in this layer and in every layer
    /// below it that this one can reach — see the plugin-boundary note below.
    ///
    /// The lifecycle counterpart to a `Lapsed` event. Change events reach every
    /// cache in a stack because they travel back up through the stacked
    /// `watch_directory` wrappers, but the notification drain's own lifecycle
    /// sweeps — the one it arms when a watch opens, and the ones it runs when a
    /// watch is retired, rebound or dies — are invoked directly by the layer
    /// that OWNS the drain. In the shipped byte-over-metadata composition only
    /// the byte layer carries `watch_invalidation`, so without a path down the
    /// chain those sweeps clear the byte cache and leave the metadata rows
    /// beneath it answering for a subtree no watch was covering.
    ///
    /// Forwarding by default, like [`Layer::owned_targets`], so a wrapper that
    /// merely exposes an inner layer participates without knowing about caches.
    /// A layer holding its own cache overrides this to call the default and
    /// then clear its own entries — bottom-up, so that once this layer's cache
    /// is clear, a miss here cannot refill from a cache below that the sweep
    /// has not reached yet.
    ///
    /// **It walks the host-side wrapper chain only, and stops at a plugin
    /// boundary.** It has no vtable slot, so the proxy standing in for a layer
    /// across the ABI overrides neither this nor [`Layer::inner_layer`] and
    /// therefore takes the no-op default. A cache reached only through such a
    /// proxy does not receive these sweeps and falls back to whatever expiry it
    /// has of its own. Giving it a slot would put a host composition detail into
    /// the frozen ABI and oblige every plugin to answer a question it has no
    /// caches to answer; the alternative for a cache pair that must stay
    /// connected across the boundary is a private channel established when the
    /// wrappers are built, rather than this universal trait method.
    fn invalidate_cached_subtree(&self, prefix: &Url) {
        if let Some(inner) = self.inner_layer() {
            inner.invalidate_cached_subtree(prefix);
        }
    }

    /// Drop every cached **metadata** entry at and below `prefix`, in this
    /// layer and in every layer below it.
    ///
    /// The caller-driven counterpart to [`Layer::invalidate_cached_subtree`],
    /// and deliberately narrower: a host asking for a fresh listing of a
    /// subtree wants the stat and list rows dropped, not the object bytes a
    /// byte cache holds under a validator that is still correct. A byte cache
    /// therefore does NOT override this — it keeps its bytes and forwards —
    /// while a metadata cache clears the same rows it clears for a lifecycle
    /// sweep. Bytes a caller does want dropped go out with
    /// [`Layer::invalidate_cached_subtree`], which the watch machinery drives.
    ///
    /// Unlike the lifecycle sweep, this one **crosses the plugin boundary**:
    /// it has a terminal vtable slot, so a stack that loads its metadata cache
    /// from a cdylib is reached exactly as a host-composed one is. That is the
    /// difference in kind between the two hooks — this is a caller-visible
    /// verb on the public surface (`ovstorage_invalidate_cached_metadata_subtree`),
    /// not an internal detail of how one host composed its wrappers.
    ///
    /// Forwarding by default, like [`Layer::invalidate_cached_subtree`], so a
    /// wrapper that merely exposes an inner layer participates without knowing
    /// about caches.
    ///
    /// Host-owned (`docs/public/plugin-storage/OWNERSHIP.md`): cache wrappers
    /// and routing layers override this — to clear their own rows, or to fan
    /// the sweep out — while a backend holds no host cache rows to answer for
    /// and leaves the default in place, a successful no-op at the bottom of a
    /// chain.
    fn invalidate_cached_metadata_subtree(&self, prefix: &Url) {
        if let Some(inner) = self.inner_layer() {
            inner.invalidate_cached_metadata_subtree(prefix);
        }
    }

    fn owned_targets(&self) -> Vec<String> {
        let mut targets = if self.descriptor().accepts_connections {
            vec![self.name().to_string()]
        } else {
            Vec::new()
        };
        if let Some(inner) = self.inner_layer() {
            targets.extend(inner.owned_targets());
        }
        targets
    }

    /// Per-URL root introspection: resolve the [`RootInfo`] for `url`.
    ///
    /// This is one of three **runtime-state queries** — with
    /// [`list_address_roots`](Layer::list_address_roots) and
    /// [`list_connections`](Layer::list_connections) — that inspect live
    /// backend state rather than fixed manifest metadata. All three are `async`
    /// and cancellable: an implementation may perform filesystem or network I/O
    /// to answer, and must honor `cancel` exactly like the data ops
    /// (`stat`/`read`/…) do — observing the token and returning promptly once
    /// it fires. A `None` token means "no cancellation".
    ///
    /// `cx` carries the same per-request [`Extensions`] bag the data ops
    /// receive through [`Request::extensions`], so these introspection slots
    /// are context-carrying too. The bag holds request *facts* (e.g. the
    /// caller principal under `ext::PRINCIPAL_ID`), never instructions: a Layer
    /// may read `cx` to gate or filter its answer, but a Layer that does not
    /// gate introspection simply forwards `cx` unchanged through the
    /// `inner_layer()` delegation, exactly like the data-op defaults. Backends
    /// and other leaf Layers accept `cx` and ignore it.
    ///
    /// # Synchronous structural methods
    ///
    /// The remaining non-data methods — [`name`](Layer::name),
    /// [`descriptor`](Layer::descriptor),
    /// [`owned_targets`](Layer::owned_targets),
    /// [`list_kinds`](Layer::list_kinds), and
    /// [`inner_layer`](Layer::inner_layer) — stay synchronous under a strict
    /// no-I/O contract. Each performs only bounded in-memory work over
    /// already-resolved manifest/topology state: no filesystem or network
    /// access, no blocking locks, no async-runtime entry (no `block_on`), and
    /// no dependency on a foreign event loop or the Python GIL. In particular
    /// [`list_kinds`](Layer::list_kinds) reports manifest/fixed-graph metadata
    /// — the layer kinds wired into this chain at build time — not runtime
    /// discovery, which is why it stays synchronous rather than joining the
    /// three cancellable queries above.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NoRoute`] — no configured root matches `url`.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the query
    ///   answered.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn root_info_for(
        &self,
        url: &Url,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        match self.inner_layer() {
            Some(inner) => inner.root_info_for(url, cx, cancel).await,
            None => Err(unsupported("root_info_for")),
        }
    }

    /// Answer [`Layer::root_info_for`] from the state this layer has already
    /// published in memory, without waiting.
    ///
    /// The answer MAY NOT BE CURRENT. It reflects the routes, connections and
    /// configuration the layer had published when the call was made; a change
    /// still being applied, or one another thread holds a lock for, is not
    /// waited for. A caller that needs current information calls the async
    /// [`root_info_for`](Layer::root_info_for), which waits for settled state.
    /// A Router holds an address whose only route is an anonymous scheme
    /// fallback while a connection is added or awaits sign-in, so meanwhile
    /// this may return the fallback's root where the held lookup returns the
    /// connection's. A caller that must not wait, such as one managing the
    /// connection a held lookup would wait for, uses this and falls back to
    /// the async lookup when it declines.
    ///
    /// `None` declines, and the caller uses `root_info_for`; `Some` is the
    /// answer (or error) for the published state. The method never waits: no
    /// network or backend I/O, no lock wait, no runtime entry and no spawned
    /// task. Cache-only path resolution is allowed; decline if resolution
    /// could need filesystem I/O. The foreign ABI bridge may briefly lock its
    /// teardown counter on release; no producer code runs under that lock.
    /// Wrappers opt in explicitly so their async policy is never bypassed.
    fn root_info_for_cached(&self, _url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
        None
    }

    /// The owning Layer instance name serving `url`: the
    /// [`ConnectionKey::target`](crate::ConnectionKey) a connection op
    /// (`add`/`remove`/`authenticate`/`update_credentials`) must address to
    /// reach the connection behind `url`. Distinct from
    /// [`RootInfo::layer_kind`](crate::RootInfo), the descriptor kind:
    /// connection ops route by the graph-unique instance name, so a backend
    /// Layer named differently from its kind (e.g. `s3_prod` of kind `s3`) is
    /// still reachable. `None` when no Layer here serves `url`.
    ///
    /// This is host-side composition machinery, not an operational slot: like
    /// [`inner_layer`](Layer::inner_layer) it has no `OvStorage_LayerVTable`
    /// entry and never crosses the plugin ABI. It resolves ownership from the
    /// values that DO cross the ABI, so it survives a loaded composite plugin
    /// (a wrapper/router `.so` that internally owns a differently-named
    /// backend): a wrapper delegates to its inner; a host-side leaf that serves
    /// `url` returns its sole [`owned_targets`](Layer::owned_targets) entry
    /// (the connection-owning name a loaded plugin reports across the ABI, not
    /// its own root name), falling back to its [`name`](Layer::name) when it
    /// declares no single owned target. A router layer overrides this to route
    /// by `url` first (it has no single inner). See
    /// [`root_info_for`](Layer::root_info_for) for the `cx` context contract.
    ///
    /// Resolving ownership asks [`root_info_for`](Layer::root_info_for) whether
    /// a leaf serves `url`, so this joins that method's cancellable async group
    /// rather than the synchronous no-I/O slots.
    async fn owning_target_for(
        &self,
        url: &Url,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Option<String> {
        if let Some(inner) = self.inner_layer() {
            return inner.owning_target_for(url, cx, cancel).await;
        }
        // A host-side leaf owns `url` only if it serves it. Its routing target
        // is its connection-owning name: `owned_targets` reports that even for
        // a loaded plugin whose internal composition the host cannot traverse
        // (the plugin's backend name, not the host layer name), so a single
        // owned target is authoritative over `name()`.
        if self.root_info_for(url, cx, cancel).await.is_err() {
            return None;
        }
        Some(leaf_owning_target(&self.owned_targets(), self.name()))
    }

    /// Enumerate every Layer kind reachable from here. This is fixed
    /// manifest/topology metadata, so it stays synchronous under the no-I/O
    /// contract described on [`root_info_for`](Layer::root_info_for), which
    /// also defines the `cx` context contract.
    ///
    /// # Errors
    ///
    /// The default body cannot fail on its own; it propagates any error
    /// from the delegated inner [`list_kinds`](Layer::list_kinds). A
    /// plugin-bridged layer may surface [`ErrorCode::Internal`]; a gating
    /// layer may answer [`ErrorCode::PermissionDenied`].
    fn list_kinds(&self, cx: &Extensions) -> Result<Vec<LayerKindDescriptor>> {
        let mut kinds = vec![self.descriptor()];
        if let Some(inner) = self.inner_layer() {
            kinds.extend(inner.list_kinds(cx)?);
        }
        Ok(kinds)
    }

    /// Snapshot of address roots plus an optional live update stream. See
    /// [`root_info_for`](Layer::root_info_for) for the `cx` context contract.
    ///
    /// # Errors
    ///
    /// The leaf default answers an empty snapshot rather than an error.
    /// Aggregating implementations (e.g. the router) propagate child
    /// failures:
    ///
    /// - [`ErrorCode::Transient`] — backend I/O while enumerating roots.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired during the fan-out.
    async fn list_address_roots(
        &self,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        match self.inner_layer() {
            Some(inner) => inner.list_address_roots(cx, cancel).await,
            None => Ok((
                RootInfoSnapshot {
                    roots: Vec::new(),
                    updates: false,
                },
                None,
            )),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — nothing exists at the address.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not inspect the
    ///   address.
    /// - [`ErrorCode::InvalidArgument`] — the address cannot be mapped to
    ///   this backend's storage.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the stat
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        match self.inner_layer() {
            Some(inner) => inner.stat(request, cancel).await,
            None => Err(unsupported("stat")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — no object exists at the address.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not read the
    ///   object.
    /// - [`ErrorCode::PreconditionFailed`] — a stale `if_match`, refused
    ///   before any byte is yielded. Every mutating verb reports the same
    ///   code for a refused caller precondition.
    /// - [`ErrorCode::ObjectModified`] — the object changed after streaming
    ///   began (a mid-flight re-check or a resumed range with a different
    ///   validator), delivered as a terminal stream error. Bytes already
    ///   delivered are not rolled back.
    /// - [`ErrorCode::InvalidArgument`] — the address or byte range is
    ///   malformed, or the address names a directory rather than an
    ///   object. A backend advertising `has_real_directories` owes this
    ///   refusal. The `read-on-directory-type-mismatch` conformance scenario
    ///   checks it where a provider's harness can drive the scenario at all —
    ///   nucleus and services-client advertise the capability but skip it,
    ///   their verdict being server-side and their canned-frame harnesses
    ///   unable to script it, so for those the requirement stands unpinned
    ///   in-tree.
    ///
    ///   A backend that answers `read` with a presigned redirect holds no kind
    ///   verdict of its own and must ask the service for one before it signs.
    ///   What it does with the answer is asymmetric on purpose: an affirmative
    ///   directory verdict refuses, and anything else — a refused question, a
    ///   failure, an answer carrying no kind — signs, because a backend that
    ///   invented a refusal there would fail readable objects for every caller
    ///   whose credentials cannot reach the kind probe. So the obligation is to
    ///   ASK and to honour a verdict it gets; the scenario exercises the
    ///   affirmative-verdict case, and has no way to express the rest.
    /// - [`ErrorCode::Unsupported`] — the object is not readable as bytes
    ///   (e.g. a special filesystem object); also the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the read
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    ///
    /// A [`ReadResult::Stream`] reports failures after this call returns
    /// as `Err` items on the stream, using the same codes.
    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        match self.inner_layer() {
            Some(inner) => inner.read(request, cancel).await,
            None => Err(unsupported("read")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not write the
    ///   address.
    /// - [`ErrorCode::AlreadyExists`] — the destination exists and the
    ///   options demand creating a fresh object.
    /// - [`ErrorCode::PreconditionFailed`] — a destination etag precondition
    ///   did not match.
    /// - [`ErrorCode::InvalidArgument`] — the address or options are
    ///   malformed (e.g. the destination is a directory).
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the write
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        match self.inner_layer() {
            Some(inner) => inner.write(request, cancel).await,
            None => Err(unsupported("write")),
        }
    }

    /// # Errors
    ///
    /// The same contract as [`write`](Layer::write):
    /// [`ErrorCode::NoRoute`], [`ErrorCode::PermissionDenied`],
    /// [`ErrorCode::AlreadyExists`], [`ErrorCode::PreconditionFailed`],
    /// [`ErrorCode::InvalidArgument`], [`ErrorCode::Unsupported`] (the
    /// leaf default), [`ErrorCode::Cancelled`], and
    /// [`ErrorCode::Transient`].
    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        match self.inner_layer() {
            Some(inner) => inner.write_stream(request, cancel).await,
            None => Err(unsupported("write_stream")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::Unsupported`] — the backend does not speak the
    ///   redirected-write protocol (callers fall back to
    ///   [`write`](Layer::write)); also the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not write the
    ///   address.
    /// - [`ErrorCode::InvalidArgument`] — the address or options are
    ///   malformed.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the batch was
    ///   issued.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn write_redirect(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        match self.inner_layer() {
            Some(inner) => inner.write_redirect(request, cancel).await,
            None => Err(unsupported("write_redirect")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::RedirectExpired`] — a redirect grant from the
    ///   preceding [`write_redirect`](Layer::write_redirect) lapsed
    ///   before the caller continued.
    /// - [`ErrorCode::StagingExpired`] — the staged upload was reclaimed
    ///   before the commit.
    /// - [`ErrorCode::CommitAmbiguous`] — the commit outcome is unknown;
    ///   the caller must verify before retrying.
    /// - [`ErrorCode::PreconditionFailed`] — a destination etag precondition
    ///   did not match; nothing was committed.
    /// - [`ErrorCode::InvalidArgument`] — the continuation does not match
    ///   an in-flight redirected write.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the step
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn continue_write(
        &self,
        request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        match self.inner_layer() {
            Some(inner) => inner.continue_write(request, cancel).await,
            None => Err(unsupported("continue_write")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the target does not exist. The
    ///   built-in file backend treats a missing target as success
    ///   (idempotent delete), but not every backend does.
    /// - [`ErrorCode::PreconditionFailed`] — an `if_match` precondition did
    ///   not match the object's current etag.
    /// - [`ErrorCode::InvalidArgument`] — the target is a directory (use
    ///   [`delete_directory`](Layer::delete_directory)).
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not delete the
    ///   object.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the delete
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        match self.inner_layer() {
            Some(inner) => inner.delete(request, cancel).await,
            None => Err(unsupported("delete")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the source does not exist.
    /// - [`ErrorCode::AlreadyExists`] — the destination exists and the
    ///   options demand creating a fresh object.
    /// - [`ErrorCode::PreconditionFailed`] — a source or destination etag
    ///   precondition did not match, checked before anything is committed.
    /// - [`ErrorCode::ObjectModified`] — the source changed *during* a
    ///   transfer that had already started, such as a backend's re-check
    ///   of `if_source` after staging the bytes.
    /// - [`ErrorCode::CommitAmbiguous`] — the store accepted the copy and
    ///   its outcome is unknown, such as a copy the store finishes
    ///   asynchronously whose completion could not be observed. The
    ///   destination may or may not hold the copy; the caller must verify
    ///   before retrying.
    /// - [`ErrorCode::Unsupported`] — this layer does not perform the
    ///   operation for this request and no `copy_rename_fallback` layer is
    ///   composed above it. Differing roots are one such reason, as is a
    ///   precondition the backend cannot enforce; also the leaf default,
    ///   when [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the source
    ///   or destination.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not read the
    ///   source or write the destination.
    /// - [`ErrorCode::ResourceExhausted`] — an emulated transfer exceeded
    ///   its buffering limit.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired mid-transfer.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        match self.inner_layer() {
            Some(inner) => inner.copy(request, cancel).await,
            None => Err(unsupported("copy")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the source does not exist.
    /// - [`ErrorCode::AlreadyExists`] — the destination exists and the
    ///   options demand creating a fresh object.
    /// - [`ErrorCode::PreconditionFailed`] — a source or destination etag
    ///   precondition did not match, checked before anything is committed.
    /// - [`ErrorCode::ObjectModified`] — the source changed *during* a
    ///   transfer that had already started. An emulated rename runs as a
    ///   copy, so it inherits the copy path's post-staging re-check.
    /// - [`ErrorCode::Unsupported`] — this layer does not perform the
    ///   operation for this request and no `copy_rename_fallback` layer is
    ///   composed above it. Differing roots are one such reason, as is a
    ///   precondition the backend cannot enforce; also the leaf default,
    ///   when [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the source
    ///   or destination.
    /// - [`ErrorCode::CommitAmbiguous`] — an emulated rename committed the
    ///   destination but could not confirm the source delete, so the object
    ///   may exist at both addresses. An emulated rename whose copy reports
    ///   this code, as [`copy`](Layer::copy) does, returns it and sends no
    ///   source delete.
    /// - [`ErrorCode::DirectoryNotEmpty`] — a directory is renamed onto a
    ///   destination directory that has children, which a native rename cannot
    ///   replace. Non-retryable: replaying the rename cannot empty it. A
    ///   *file* renamed onto a directory is a different refusal and does not
    ///   reach this code.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not move the
    ///   object.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the rename
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        match self.inner_layer() {
            Some(inner) => inner.rename(request, cancel).await,
            None => Err(unsupported("rename")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — nothing exists at the address.
    /// - [`ErrorCode::PreconditionFailed`] — an `if_match` precondition
    ///   did not match the object's current etag, detected before anything
    ///   is written.
    /// - [`ErrorCode::InvalidArgument`] — the metadata patch is malformed.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not modify the
    ///   object's metadata.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the update
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        match self.inner_layer() {
            Some(inner) => inner.update_metadata(request, cancel).await,
            None => Err(unsupported("update_metadata")),
        }
    }

    /// # Errors
    ///
    /// A denial is not an error — it is reported in the returned
    /// [`AccessDecision`]. The call itself fails with:
    ///
    /// - [`ErrorCode::NotFound`] — nothing exists at the address.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the check
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn check_access(
        &self,
        request: Request<CheckAccessRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        match self.inner_layer() {
            Some(inner) => inner.check_access(request, cancel).await,
            None => Err(unsupported("check_access")),
        }
    }

    /// # Ownership
    ///
    /// `materialize` is a host-owned slot. In a composed [`Stack`],
    /// `ByteCacheWrapper` and `RedirectFollowerWrapper` produce the local file,
    /// and `FileBackend` returns the path it already owns. A backend
    /// plugin MUST NOT implement this slot: it leaves the trait default in
    /// place and the composed `Stack` supplies the behavior.
    ///
    /// Ownership follows a layer's position in the composed `Stack`: host
    /// wrapper or built-in `file` backend versus backend-plugin leaf. Local
    /// availability is a property of the composed `Stack`, not a backend
    /// capability, so there is no capability bit for it and none may be added.
    /// [`docs/public/plugin-storage/OWNERSHIP.md`](../../../docs/public/plugin-storage/OWNERSHIP.md)
    /// is the registry of record.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — no object exists at the address.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not read the
    ///   object.
    /// - [`ErrorCode::InvalidArgument`] — the address names a directory
    ///   rather than an object. Refuse it here rather than returning a
    ///   [`LocalDelegate`]: the delegate is a path the *host* opens, so a
    ///   directory that is not caught up front fails at the host's `open`,
    ///   far from the call that asked for it. The same guard belongs on any
    ///   op whose result is a handle the caller opens itself.
    ///
    ///   Also returned when `range` is set and the layer's delegate is the
    ///   object's own file: that path names every byte, so no delegate holds
    ///   only the window. The built-in `file` backend refuses it before any
    ///   filesystem call. `RedirectFollowerWrapper` stages the window when it
    ///   falls back to a read; the cache wrappers forward a ranged request to
    ///   their inner layer unchanged.
    /// - [`ErrorCode::PreconditionFailed`] — the supplied `if_match` does
    ///   not match the object's current etag.
    /// - [`ErrorCode::Unsupported`] — the layer cannot produce a local
    ///   file for the object; also the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the object was
    ///   materialized.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn materialize(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<LocalDelegate> {
        match self.inner_layer() {
            Some(inner) => inner.materialize(request, cancel).await,
            None => Err(unsupported("materialize")),
        }
    }

    /// Stream the objects below a prefix.
    ///
    /// This is the directory-listing slot. There is no page window and no
    /// continuation token on this surface: a backend that enumerates in
    /// pages follows its own tokens inside the returned stream, applying
    /// backpressure by fetching the next page only when the consumer polls
    /// past the current one. Entry ordering is backend-defined and is not
    /// contractual. Cancellation uses the token supplied when the stream is
    /// opened: firing it ends the stream with one terminal
    /// [`ErrorCode::Cancelled`] item, while dropping the stream releases its
    /// resources promptly. Stopping a stream makes no promise that the
    /// listing can be resumed; a caller that needs the rest lists again.
    ///
    /// A caller that wants a buffered `Vec` collects the stream through
    /// [`collect_list_stream`] with an explicit
    /// bound, which refuses to report a truncated listing as complete.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the prefix does not exist.
    /// - [`ErrorCode::InvalidArgument`] — the prefix is an object rather
    ///   than a directory.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the prefix.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not enumerate
    ///   the prefix.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired while opening or consuming
    ///   the stream.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    ///
    /// After this call returns, listing failures surface as `Err` items on
    /// the returned [`ListStream`], using the same codes; the stream ends
    /// after its first `Err`.
    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        match self.inner_layer() {
            Some(inner) => inner.list_stream(request, cancel).await,
            None => Err(unsupported("list_stream")),
        }
    }

    /// Update a named layer's live configuration.
    ///
    /// The target is the configured layer instance name, not a storage URL.
    /// Wrappers forward requests for other names through their inner layer;
    /// a layer that owns the name but does not expose a mutable setting
    /// returns [`ErrorCode::Unsupported`].
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — `target` names no layer in this chain.
    /// - [`ErrorCode::InvalidArgument`] — the key or value is invalid for the
    ///   named layer.
    /// - [`ErrorCode::Unsupported`] — the named layer has no runtime
    ///   configuration surface.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the update finished.
    async fn update_layer_config(
        &self,
        request: Request<LayerConfigUpdateRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if request.input.target == self.name() {
            return Err(unsupported("update_layer_config"));
        }
        match self.inner_layer() {
            Some(inner) => inner.update_layer_config(request, cancel).await,
            None => Err(Error::new(ErrorCode::NotFound, "target layer not found")),
        }
    }

    /// Stream the retained versions of one object.
    ///
    /// Version history follows the same streaming contract as
    /// [`Layer::list_stream`]: no page window, no continuation token, the
    /// backend follows its own tokens inside the stream, and the order is
    /// whatever [`Capabilities::version_list_order`] advertises.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::Unsupported`] — the backend is not versioned; also
    ///   the leaf default, when [`inner_layer`](Layer::inner_layer) is
    ///   `None`.
    /// - [`ErrorCode::NotFound`] — nothing exists at the address.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not enumerate
    ///   versions.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired while opening or
    ///   consuming the stream.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn list_versions(
        &self,
        request: Request<ListVersionsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        match self.inner_layer() {
            Some(inner) => inner.list_versions(request, cancel).await,
            None => Err(unsupported("list_versions")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — nothing exists at the address.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not inspect the
    ///   object.
    /// - [`ErrorCode::PreconditionFailed`] — the supplied `if_match` does
    ///   not match the object's current etag. Only a backend that evaluates
    ///   `if_match` on this verb reports it; the built-in `file` backend
    ///   does.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the lookup
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn get_latest_version(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        match self.inner_layer() {
            Some(inner) => inner.get_latest_version(request, cancel).await,
            None => Err(unsupported("get_latest_version")),
        }
    }

    /// Subscribe to changes under a directory prefix.
    ///
    /// The returned [`ChangeStream`] carries a blocking Pull iterator or an
    /// owner-driven Push stream. Async consumers use [`ChangeStream::into_stream`];
    /// consuming either form through [`Iterator`] can block the calling thread.
    ///
    /// Concurrent successful calls are independent logical subscriptions:
    /// from the point each call returns, every subscription receives every
    /// event eligible under its own options. A competing-consumer transport
    /// (each notification delivered to exactly one reader) must self-coalesce
    /// overlapping subscriptions onto one physical consumer in the backend via
    /// the SDK `WatchCoalescer` and pass the
    /// `watch-concurrent-cross-prefix-no-split` conformance scenario, rather
    /// than allowing concurrent calls to split the event stream. For a fixed
    /// prefix and poll interval, a recursive watch MUST contain every event
    /// eligible for the corresponding non-recursive watch, and a
    /// metadata-inclusive watch MUST contain every event eligible when metadata
    /// changes are excluded. This strict-superset contract permits one physical
    /// watch to serve narrower logical subscriptions by filtering.
    ///
    /// A subscription is live-only. It starts from the moment the backend
    /// watch is established and carries no caller-visible resume position:
    /// stopping and reopening a stream never replays what happened in
    /// between. A backend that needs a reconnect token to keep one
    /// subscription alive holds that token privately. Whenever continuity
    /// cannot be maintained the stream yields [`ChangeEvent::Lapsed`] rather
    /// than dropping changes silently, and the consumer rebuilds derived state
    /// with a fresh [`Layer::list_stream`] while the watch stays open. The
    /// intended synchronization order is watch, wait for establishment, then
    /// list, reconciling the overlap by the backend's ordering guarantees or
    /// fresh reads.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the watched prefix does not exist.
    /// - [`ErrorCode::InvalidArgument`] — the prefix is an object rather
    ///   than a directory.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the prefix.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not watch the
    ///   prefix.
    /// - [`ErrorCode::Unsupported`] — the backend cannot watch; also the
    ///   leaf default, when [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Internal`] — the initial snapshot task failed.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the stream was
    ///   established.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    ///
    /// After this call returns, watch failures surface as `Err` frames on
    /// the returned [`ChangeStream`], using the same codes.
    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        match self.inner_layer() {
            Some(inner) => inner.watch_directory(request, cancel).await,
            None => Err(unsupported("watch_directory")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::AlreadyExists`] — the address is already occupied
    ///   by an object.
    /// - [`ErrorCode::InvalidArgument`] — the address is malformed for
    ///   this backend.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not create the
    ///   directory.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the create
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        match self.inner_layer() {
            Some(inner) => inner.create_directory(request, cancel).await,
            None => Err(unsupported("create_directory")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::DirectoryNotEmpty`] — the directory still holds
    ///   entries.
    /// - [`ErrorCode::InvalidArgument`] — the target is an object (use
    ///   [`delete`](Layer::delete)) or a symlink, which `delete_directory`
    ///   does not remove or follow.
    /// - [`ErrorCode::NotFound`] — the directory does not exist.
    /// - [`ErrorCode::NoRoute`] — no configured root matches the address.
    /// - [`ErrorCode::PermissionDenied`] — the caller may not remove the
    ///   directory.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the remove
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable backend I/O failure.
    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        match self.inner_layer() {
            Some(inner) => inner.delete_directory(request, cancel).await,
            None => Err(unsupported("delete_directory")),
        }
    }

    /// probe is fed typed-in credentials only; saved/refresh-only connections are
    /// checked via the registered warm-continue `add_connection` path.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — `target` names no layer in this chain.
    /// - [`ErrorCode::InvalidArgument`] — the connection config is
    ///   malformed or incomplete for the backend kind.
    /// - [`ErrorCode::PermissionDenied`], [`ErrorCode::AuthRequired`], or
    ///   [`ErrorCode::CredentialUnavailable`] — the typed-in credentials
    ///   were rejected or are insufficient.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the probe
    ///   finished.
    /// - [`ErrorCode::Transient`] — the backend was unreachable.
    async fn probe(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        match self.inner_layer() {
            Some(inner) => inner.probe(request, cancel).await,
            None => Err(unsupported("probe")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — `target` names no layer in this chain.
    /// - [`ErrorCode::InvalidArgument`] — the connection config is
    ///   malformed or incomplete for the backend kind.
    /// - [`ErrorCode::AlreadyExists`] — an equivalent connection or rule
    ///   is already registered.
    /// - [`ErrorCode::PermissionDenied`], [`ErrorCode::AuthRequired`], or
    ///   [`ErrorCode::CredentialUnavailable`] — the supplied credentials
    ///   were rejected or are insufficient.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the connection
    ///   was registered.
    /// - [`ErrorCode::Transient`] — the backend was unreachable.
    /// - [`ErrorCode::CommitAmbiguous`] — the connection WAS registered on
    ///   its backend, but a layer above it could not confirm that its own
    ///   derived state caught up (the router's route table, for one). Not
    ///   retryable: re-issuing would report `AlreadyExists` for a connection
    ///   that exists. Re-read [`list_connections`](Layer::list_connections)
    ///   instead.
    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        match self.inner_layer() {
            Some(inner) => inner.add_connection(request, cancel).await,
            None => Err(unsupported("add_connection")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the key names no registered
    ///   connection.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the removal
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable I/O failure while
    ///   deregistering.
    /// - [`ErrorCode::CommitAmbiguous`] — the connection WAS deregistered,
    ///   but a layer above it could not confirm its own derived state caught
    ///   up. Not retryable: re-issuing would report `NotFound` for a
    ///   connection that is already gone. Re-read
    ///   [`list_connections`](Layer::list_connections) instead.
    async fn remove_connection(
        &self,
        key: Request<ConnectionKey>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        match self.inner_layer() {
            Some(inner) => inner.remove_connection(key, cancel).await,
            None => Err(unsupported("remove_connection")),
        }
    }

    /// Snapshot of connections plus an optional live update stream. See
    /// [`root_info_for`](Layer::root_info_for) for the `cx` context contract.
    ///
    /// # Errors
    ///
    /// The leaf default answers an empty snapshot rather than an error.
    /// Aggregating implementations (e.g. the router) propagate child
    /// failures:
    ///
    /// - [`ErrorCode::Transient`] — backend I/O while enumerating
    ///   connections.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired during the fan-out.
    async fn list_connections(
        &self,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        match self.inner_layer() {
            Some(inner) => inner.list_connections(cx, cancel).await,
            None => Ok((
                ConnectionSnapshot {
                    connections: Vec::new(),
                    updates: false,
                },
                None,
            )),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the key names no registered
    ///   connection.
    /// - [`ErrorCode::InvalidArgument`] — the credential bundle is
    ///   malformed for the backend kind.
    /// - [`ErrorCode::PermissionDenied`], [`ErrorCode::AuthRequired`], or
    ///   [`ErrorCode::CredentialUnavailable`] — the new credentials were
    ///   rejected.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the update
    ///   completed.
    /// - [`ErrorCode::Transient`] — the backend was unreachable.
    async fn update_connection_credentials(
        &self,
        request: Request<UpdateConnectionCredentialsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        match self.inner_layer() {
            Some(inner) => inner.update_connection_credentials(request, cancel).await,
            None => Err(unsupported("update_connection_credentials")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the key names no registered
    ///   connection.
    /// - [`ErrorCode::InvalidArgument`] — the attribute patch is
    ///   malformed.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the update
    ///   completed.
    /// - [`ErrorCode::Transient`] — retryable I/O failure while
    ///   persisting the patch.
    /// - [`ErrorCode::CommitAmbiguous`] — the patch WAS applied, but a layer
    ///   above it could not confirm its own derived state caught up. Not
    ///   retryable; re-read [`list_connections`](Layer::list_connections)
    ///   instead. Re-reading after `CommitAmbiguous` or cancellation shows all
    ///   four patchable attributes: `display_name`, `user_metadata`,
    ///   `access_mode`, and `visible`.
    async fn update_connection_attributes(
        &self,
        request: Request<UpdateConnectionAttributesRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        match self.inner_layer() {
            Some(inner) => inner.update_connection_attributes(request, cancel).await,
            None => Err(unsupported("update_connection_attributes")),
        }
    }

    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the key names no registered
    ///   connection.
    /// - [`ErrorCode::Unsupported`] — the connection's backend has no
    ///   interactive authentication flow; also the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::InvalidArgument`] — the request does not match the
    ///   advertised [`InteractiveAuthCapability`].
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before the flow
    ///   started.
    ///
    /// Flow failures after the stream is established —
    /// [`ErrorCode::AuthRequired`], [`ErrorCode::AuthCancelled`], and
    /// [`ErrorCode::AuthExpired`] — surface as `Err` events on the
    /// returned [`AuthEventStream`].
    async fn authenticate_connection(
        &self,
        request: Request<AuthenticateRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthEventStream> {
        match self.inner_layer() {
            Some(inner) => inner.authenticate_connection(request, cancel).await,
            None => Err(unsupported("authenticate_connection")),
        }
    }

    /// Install `connection` as the successor of `key.id` on `key.target` and
    /// retire the incumbent as one operation under the owning layer's single
    /// write guard. No [`root_info_for`](Layer::root_info_for),
    /// [`list_address_roots`](Layer::list_address_roots), or data-path route
    /// lookup observes a moment where neither connection serves.
    ///
    /// The successor gets a fresh id. A successor root that collides only with
    /// the incumbent is accepted. Every error from the owning layer leaves the
    /// incumbent serving unchanged; an upper layer can report
    /// [`ErrorCode::CommitAmbiguous`] after the replacement commits.
    ///
    /// Under the same write guard as the route swap, subscribers observe
    /// [`ConnectionChange::Added`] for the successor before
    /// [`ConnectionChange::Removed`] for the incumbent, and
    /// [`RootInfoChange::Added`] before [`RootInfoChange::Removed`] or
    /// [`RootInfoChange::Updated`]. A subscriber mirror never holds neither row.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the target or incumbent is unknown.
    /// - [`ErrorCode::InvalidArgument`] — the successor request is malformed.
    /// - [`ErrorCode::RouteConflict`] — a connection other than the incumbent
    ///   serves the successor's node.
    /// - [`ErrorCode::PermissionDenied`], [`ErrorCode::AuthRequired`], or
    ///   [`ErrorCode::CredentialUnavailable`] — the replacement is not
    ///   authorized or the successor's credentials are rejected or unavailable.
    /// - [`ErrorCode::Unsupported`] — the leaf default, when
    ///   [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired before commit.
    /// - [`ErrorCode::CommitAmbiguous`] — a layer above the owner could not
    ///   confirm its derived state. Not retryable; re-read
    ///   [`list_connections`](Layer::list_connections).
    async fn replace_connection(
        &self,
        request: Request<ReplaceConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        match self.inner_layer() {
            Some(inner) => inner.replace_connection(request, cancel).await,
            None => Err(unsupported("replace_connection")),
        }
    }

    /// The access token the connection `key` currently holds, for a host
    /// component that talks to the same realm without signing in again.
    ///
    /// Refreshes a token that is inside the owning layer's refresh skew before
    /// answering. Never returns refresh material and never starts a sign-in.
    /// A pure wrapper forwards to its inner layer; a router routes by
    /// `key.target`; a composite answers for its internal owning backend.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::NotFound`] — the target or connection is unknown.
    /// - [`ErrorCode::AuthRequired`] — the connection is parked awaiting
    ///   sign-in or its credentials were refused.
    /// - [`ErrorCode::Unsupported`] — the connection's credential is not an
    ///   access token (static keys, IAM, anonymous access); also the leaf
    ///   default, when [`inner_layer`](Layer::inner_layer) is `None`.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired first.
    async fn current_access_token(
        &self,
        key: Request<ConnectionKey>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessToken> {
        match self.inner_layer() {
            Some(inner) => inner.current_access_token(key, cancel).await,
            None => Err(unsupported("current_access_token")),
        }
    }
}

#[async_trait]
pub trait BackendFactory: Send + Sync {
    fn descriptor(&self) -> LayerKindDescriptor;

    /// # Errors
    ///
    /// - [`ErrorCode::InvalidArgument`] — `config` is malformed or
    ///   incomplete for this kind.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired during construction.
    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle>;
}

#[async_trait]
pub trait WrapperFactory: Send + Sync {
    fn descriptor(&self) -> LayerKindDescriptor;

    /// # Errors
    ///
    /// - [`ErrorCode::InvalidArgument`] — `config` is malformed or
    ///   incomplete for this kind.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired during construction.
    async fn create_wrapper(
        &self,
        name: &str,
        config: &LayerConfig,
        inner: LayerHandle,
        cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle>;
}

#[async_trait]
pub trait RouterFactory: Send + Sync {
    fn descriptor(&self) -> LayerKindDescriptor;

    /// # Errors
    ///
    /// - [`ErrorCode::InvalidArgument`] — `config` is malformed, or two
    ///   children claim the same connection target.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired during construction.
    /// - Any error a child returns while the router enumerates its
    ///   address roots (see [`Layer::list_address_roots`]).
    async fn create_router(
        &self,
        name: &str,
        config: &LayerConfig,
        children: Vec<LayerHandle>,
        cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerSpec {
    pub name: String,
    pub kind: String,
    pub layer_type: LayerType,
    pub config: LayerConfig,
    pub inner: Option<String>,
    pub children: Vec<String>,
}

impl LayerSpec {
    pub fn backend(name: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            layer_type: LayerType::Backend,
            config: LayerConfig::new(),
            inner: None,
            children: Vec::new(),
        }
    }

    pub fn wrapper(
        name: impl Into<String>,
        kind: impl Into<String>,
        inner: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            layer_type: LayerType::Wrapper,
            config: LayerConfig::new(),
            inner: Some(inner.into()),
            children: Vec::new(),
        }
    }

    pub fn router(name: impl Into<String>, kind: impl Into<String>, children: Vec<String>) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            layer_type: LayerType::Router,
            config: LayerConfig::new(),
            inner: None,
            children,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackSpec {
    pub root: String,
    pub layers: Vec<LayerSpec>,
    pub connections: Vec<LayerConnectionRequest>,
}

impl StackSpec {
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            layers: Vec::new(),
            connections: Vec::new(),
        }
    }
}

/// A built layer chain, addressable through the [`Layer`] trait.
///
/// `Stack` is the canonicalization boundary for the chain: its [`Layer`] impl
/// [`canonicalize`]s every address-bearing request (and `root_info_for` query)
/// before delegating to `root`, so **every layer below sees a canonical URL
/// spelling** — the precondition the alias/rewrite wrappers, the caches
/// (cache-key identity), and the router rely on. Because the contract is
/// enforced at the `Stack` boundary, consumers using any binding get the same
/// validation. See
/// [`crate::address`] for the canonicalization rule itself.
pub struct Stack {
    product_identity: crate::product_identity::ProductIdentity,
    spec: StackSpec,
    root: LayerHandle,
    connection_defaults: ConnectionDefaults,
    persistence_id: Option<StackPersistenceId>,
}

#[derive(Default)]
struct ConnectionDefaults {
    values: HashMap<String, ConfigValue>,
    kinds: HashSet<String>,
}

struct StackPersistenceId {
    value: String,
    kinds: HashSet<String>,
}

impl Stack {
    pub fn builder(root: impl Into<String>) -> StackBuilder {
        StackBuilder::new(root)
    }

    pub fn spec(&self) -> &StackSpec {
        &self.spec
    }

    /// The immutable host declaration, retained independently of layer config.
    pub fn product_identity(&self) -> &crate::product_identity::ProductIdentity {
        &self.product_identity
    }

    pub fn root(&self) -> &LayerHandle {
        &self.root
    }

    /// [`Layer::root_info_for`] for an address given as a string, the input
    /// the C and Python surfaces take.
    ///
    /// The address is read with [`parse_address`],
    /// from its spelling as written, so the same string gives the same answer
    /// here as on those surfaces. (A C stack whose root layer is the built-in
    /// file backend does not apply the rule: it refuses `..` segments.) A
    /// [`Url`] built with `Url::parse` has
    /// already had the parser's dot-segment pass (`s3://b/a/b%2Fc/../d` is
    /// `s3://b/a/d` by then, where the spelling as written is `s3://b/a/b/d`).
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::InvalidArgument`] — `address` is not a valid address.
    /// - Any error [`Layer::root_info_for`] returns.
    pub async fn root_info_for_address(
        &self,
        address: &str,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        let url = crate::address::parse_address(address)?;
        self.root_info_for(&url, cx, cancel).await
    }

    /// [`Layer::root_info_for_cached`] for an address given as a string; see
    /// [`root_info_for_address`](Self::root_info_for_address).
    pub fn root_info_for_address_cached(
        &self,
        address: &str,
        cx: &Extensions,
    ) -> Option<Result<RootInfo>> {
        match crate::address::parse_address(address) {
            Ok(url) => self.root_info_for_cached(&url, cx),
            Err(error) => Some(Err(error)),
        }
    }

    /// Fill the host-supplied connection defaults into `request`, refusing a
    /// request that spells one of them itself.
    ///
    /// The defaults exist so an operator sets one host-level value that every
    /// eligible connection inherits. A connection that also carries one of
    /// those keys is a second spelling of the same policy, and whichever
    /// spelling won silently would leave a state an operator cannot debug from
    /// the outside — so it is refused instead, for every kind: a kind that does
    /// not declare the keys would only ignore or reject them, but the operator
    /// still wrote two spellings. The descriptor gate then decides which kinds
    /// receive the values; a kind that does not declare every key gets none.
    fn apply_connection_defaults(&self, request: &mut ConnectionRequest) -> Result<()> {
        let defaults = &self.connection_defaults;
        let mut hand_set: Vec<&str> = request
            .config
            .keys()
            .filter(|key| {
                defaults.values.contains_key(*key) || crate::content_cache::is_host_owned_key(key)
            })
            .map(String::as_str)
            .collect();
        if !hand_set.is_empty() {
            hand_set.sort_unstable();
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "connection for backend kind '{}' sets `{}` directly, which the host \
                     supplies as a connection default; remove it from the connection and \
                     configure the host-level setting instead",
                    request.backend_kind,
                    hand_set.join("`, `"),
                ),
            ));
        }

        if !defaults.kinds.contains(&request.backend_kind) {
            return Ok(());
        }
        for (key, value) in &defaults.values {
            request.config.insert(key.clone(), value.clone());
        }
        Ok(())
    }

    fn apply_persistence_id(&self, request: &mut ConnectionRequest) {
        let Some(persistence_id) = &self.persistence_id else {
            return;
        };
        if !persistence_id.kinds.contains(&request.backend_kind) {
            return;
        }
        request
            .config
            .entry(PERSISTENCE_ID_KEY.into())
            .or_insert(ConfigValue::String(persistence_id.value.clone()));
    }
}

/// The realms of a layer's connections, keyed by `(owning_target,
/// connection_id)`. A listed connection without a realm maps to `None`, which
/// is distinct from a connection that is not listed at all.
#[derive(Default)]
struct PublishingRealms(HashMap<(Option<String>, ConnectionId), Option<String>>);

impl PublishingRealms {
    /// The realm of the connection that published `info`.
    ///
    /// Connection ids are unique only within their owner, so a root that
    /// names its owner is matched against that owner's connection alone. A
    /// root without an owner falls back to its connection id only when
    /// exactly one listed connection carries that id. Every other case — an
    /// unlisted connection, one without a realm, an ambiguous id — is `None`.
    fn realm_for(&self, info: &RootInfo) -> Option<String> {
        let id = info.connection_id.as_ref()?;
        if info.owning_target.is_some() {
            return self
                .0
                .get(&(info.owning_target.clone(), id.clone()))
                .cloned()
                .flatten();
        }
        let mut matching = self
            .0
            .iter()
            .filter(|((_, listed), _)| listed == id)
            .map(|(_, realm)| realm);
        match (matching.next(), matching.next()) {
            (Some(realm), None) => realm.clone(),
            _ => None,
        }
    }
}

/// The realms of `layer`'s connections, read only when one of `roots`
/// carries services.
async fn publishing_realms(
    layer: &LayerHandle,
    roots: &[RootInfo],
    cx: &Extensions,
) -> PublishingRealms {
    let mut realms = PublishingRealms::default();
    if roots
        .iter()
        .all(|root| root.services.is_empty() || root.connection_id.is_none())
    {
        return realms;
    }
    // A listing failure stamps the roots `NO_AUTH_REALM`, which only narrows
    // what a consumer may sign in to.
    let Ok((snapshot, _)) = layer.list_connections(cx, None).await else {
        return realms;
    };
    for connection in snapshot.connections {
        let realm = connection
            .realm
            .as_deref()
            .and_then(|realm| crate::normalize_realm(realm).ok());
        realms
            .0
            .insert((connection.owning_target, connection.id), realm);
    }
    realms
}

/// Stamp the realm of every service on `info` from the connection that
/// published it (see [`PublishingRealms::realm_for`]). A root whose
/// connection reports no realm, or cannot be identified, stamps
/// `NO_AUTH_REALM`.
fn stamp_root_services(info: &mut RootInfo, realms: &PublishingRealms) {
    let realm = realms.realm_for(info);
    crate::services::stamp_services_logged(info, realm.as_deref());
}

/// Whether the host asking for root info stamps the services itself (see
/// [`crate::ext::HOST_STAMPS_ROOT_SERVICES`]).
fn host_stamps_services(cx: &Extensions) -> bool {
    cx.get(crate::ext::HOST_STAMPS_ROOT_SERVICES).is_some()
}

#[async_trait]
impl Layer for Stack {
    fn name(&self) -> &str {
        self.root.name()
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.root.descriptor()
    }

    /// Introspection and lifecycle slots delegate to `root`. Connection
    /// creation, replacement, and probes apply the host's connection defaults,
    /// persistence id, and product identity; address-bearing slots canonicalize
    /// before delegating.
    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.root)
    }

    // `Stack` is transparent — it presents the root layer's identity rather
    // than adding a layer of its own (see `name`/`descriptor` above), so the
    // self-prepending wrapper defaults for these two slots would double-count
    // the root layer.

    fn owned_targets(&self) -> Vec<String> {
        self.root.owned_targets()
    }

    fn list_kinds(&self, cx: &Extensions) -> Result<Vec<LayerKindDescriptor>> {
        self.root.list_kinds(cx)
    }

    /// Host-owned keys are prepared in a fixed order: the connection defaults
    /// first refuse a caller that spells a host-default or `content_cache_*`
    /// key and fill the defaults for an eligible kind, then the persistence id
    /// fills an absent key (a connection default also counts as explicit).
    /// Finally, product identity is applied with precedence over caller values.
    /// Product identity's keys are disjoint from the other settings.
    async fn add_connection(
        &self,
        mut request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        self.apply_connection_defaults(&mut request.input.connection)?;
        self.apply_persistence_id(&mut request.input.connection);
        self.product_identity
            .apply(&mut request.input.connection.config);
        self.root.add_connection(request, cancel).await
    }

    /// Prepared exactly like [`add_connection`](Self::add_connection).
    async fn replace_connection(
        &self,
        mut request: Request<ReplaceConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        self.apply_connection_defaults(&mut request.input.connection)?;
        self.apply_persistence_id(&mut request.input.connection);
        self.product_identity
            .apply(&mut request.input.connection.config);
        self.root.replace_connection(request, cancel).await
    }

    /// Prepared exactly like [`add_connection`](Self::add_connection).
    async fn probe(
        &self,
        mut request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        self.apply_connection_defaults(&mut request.input.connection)?;
        self.apply_persistence_id(&mut request.input.connection);
        self.product_identity
            .apply(&mut request.input.connection.config);
        self.root.probe(request, cancel).await
    }

    async fn root_info_for(
        &self,
        url: &Url,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        let canonical = try_canonicalize(url.clone())?;
        let mut info = self.root.root_info_for(&canonical, cx, cancel).await?;
        if host_stamps_services(cx) {
            return Ok(info);
        }
        let realms = publishing_realms(&self.root, std::slice::from_ref(&info), cx).await;
        stamp_root_services(&mut info, &realms);
        Ok(info)
    }

    /// Answers as the root layer's no-wait lookup does, which may not be
    /// current. A root carrying services needs its publishing connection's
    /// realm, which only [`Layer::root_info_for`] reads, so such an answer
    /// declines; a root with none is the same answer the async lookup stamps.
    /// A host that stamps services itself is answered with the root as it is.
    fn root_info_for_cached(&self, url: &Url, cx: &Extensions) -> Option<Result<RootInfo>> {
        let canonical = match try_canonicalize(url.clone()) {
            Ok(canonical) => canonical,
            Err(error) => return Some(Err(error)),
        };
        match self.root.root_info_for_cached(&canonical, cx)? {
            Ok(info) if !info.services.is_empty() && !host_stamps_services(cx) => None,
            answer => Some(answer),
        }
    }

    /// `Stack` is the public boundary, so it stamps every root's service
    /// realms here, on the snapshot and on every update frame, unless the
    /// host asking stamps them itself.
    async fn list_address_roots(
        &self,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        use futures::StreamExt as _;

        if host_stamps_services(cx) {
            return self.root.list_address_roots(cx, cancel).await;
        }
        let (mut snapshot, updates) = self.root.list_address_roots(cx, cancel).await?;
        let realms = publishing_realms(&self.root, &snapshot.roots, cx).await;
        snapshot
            .roots
            .iter_mut()
            .for_each(|root| stamp_root_services(root, &realms));
        let layer = self.root.clone();
        let cx = cx.clone();
        let updates = updates.map(|stream| -> RootInfoUpdateStream {
            Box::pin(stream.then(move |change| {
                let layer = layer.clone();
                let cx = cx.clone();
                async move {
                    let mut change = change?;
                    let (RootInfoChange::Snapshot(roots)
                    | RootInfoChange::Added(roots)
                    | RootInfoChange::Removed(roots)
                    | RootInfoChange::Updated(roots)) = &mut change;
                    let realms = publishing_realms(&layer, roots, &cx).await;
                    roots
                        .iter_mut()
                        .for_each(|root| stamp_root_services(root, &realms));
                    Ok(change)
                }
            }))
        });
        Ok((snapshot, updates))
    }

    /// The default body delegates straight through, which would route an
    /// unnormalized URL. `Stack` is the normalization boundary, so it
    /// canonicalizes here for the same reason it does on every request slot.
    /// An address with no canonical form has no owner.
    async fn owning_target_for(
        &self,
        url: &Url,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Option<String> {
        let canonical = try_canonicalize(url.clone()).ok()?;
        self.root.owning_target_for(&canonical, cx, cancel).await
    }

    async fn stat(
        &self,
        mut request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.stat(request, cancel).await
    }

    async fn read(
        &self,
        mut request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.read(request, cancel).await
    }

    async fn write(
        &self,
        mut request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.write(request, cancel).await
    }

    async fn write_stream(
        &self,
        mut request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.write_stream(request, cancel).await
    }

    async fn write_redirect(
        &self,
        mut request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.write_redirect(request, cancel).await
    }

    async fn continue_write(
        &self,
        mut request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.continue_write(request, cancel).await
    }

    async fn delete(
        &self,
        mut request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.delete(request, cancel).await
    }

    async fn copy(
        &self,
        mut request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        request.input.source = try_canonicalize(request.input.source)?;
        request.input.destination = try_canonicalize(request.input.destination)?;
        self.root.copy(request, cancel).await
    }

    async fn rename(
        &self,
        mut request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        request.input.source = try_canonicalize(request.input.source)?;
        request.input.destination = try_canonicalize(request.input.destination)?;
        self.root.rename(request, cancel).await
    }

    async fn update_metadata(
        &self,
        mut request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.update_metadata(request, cancel).await
    }

    async fn check_access(
        &self,
        mut request: Request<CheckAccessRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.check_access(request, cancel).await
    }

    async fn materialize(
        &self,
        mut request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<LocalDelegate> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.materialize(request, cancel).await
    }

    async fn list_stream(
        &self,
        mut request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        request.input.prefix = try_canonicalize(request.input.prefix)?;
        self.root.list_stream(request, cancel).await
    }

    async fn update_layer_config(
        &self,
        request: Request<LayerConfigUpdateRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        self.root.update_layer_config(request, cancel).await
    }

    async fn list_versions(
        &self,
        mut request: Request<ListVersionsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.list_versions(request, cancel).await
    }

    async fn get_latest_version(
        &self,
        mut request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.get_latest_version(request, cancel).await
    }

    async fn watch_directory(
        &self,
        mut request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        request.input.prefix = try_canonicalize(request.input.prefix)?;
        self.root.watch_directory(request, cancel).await
    }

    async fn create_directory(
        &self,
        mut request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.create_directory(request, cancel).await
    }

    async fn delete_directory(
        &self,
        mut request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        request.input.address = try_canonicalize(request.input.address)?;
        self.root.delete_directory(request, cancel).await
    }
}

pub struct StackBuilder {
    product_identity: crate::product_identity::ProductIdentity,
    spec: StackSpec,
    factories: HashMap<String, FactoryEntry>,
    factory_collisions: Vec<String>,
    attached: HashMap<String, LayerHandle>,
    connection_defaults: HashMap<String, ConfigValue>,
    persistence_id: Option<String>,
}

impl StackBuilder {
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            product_identity: Default::default(),
            spec: StackSpec::new(root),
            factories: HashMap::new(),
            factory_collisions: Vec::new(),
            attached: HashMap::new(),
            connection_defaults: HashMap::new(),
            persistence_id: None,
        }
    }

    /// Declare product identity for configured and future backend connections.
    pub fn product_identity(mut self, name: Option<String>, version: Option<String>) -> Self {
        self.product_identity = crate::product_identity::ProductIdentity::new(name, version);
        self
    }

    /// Propagate a persistence id to configured connections, runtime additions,
    /// and probes of backend kinds declaring `persistence_id` in `config_schema`.
    /// Eligibility follows the request's backend kind, including kinds exposed
    /// by attached layers through [`Layer::list_kinds`], not its target layer.
    ///
    /// This propagates the supplied value; it does not derive an identity. An
    /// explicit per-connection value, even `""`, wins, as does a value supplied
    /// through [`Self::connection_config_defaults`]. An empty stack-level value
    /// means unset. Invalid values fail [`Self::build`] with
    /// [`ErrorCode::InvalidArgument`] under [`validate_persistence_id`].
    ///
    /// For requests through nested Stacks, the first eligible outer Stack fills
    /// an absent key before attached inner Stacks see the request. Its value
    /// takes precedence over their stack-level values. Leave the outer value
    /// unset to retain distinct inner Stack ids, or supply an explicit
    /// per-connection value. Existing inner connections and requests made
    /// directly to an inner Stack are unaffected by the outer value.
    ///
    /// This provides credential hygiene for mutually unaware components sharing
    /// one process; it is not a security boundary.
    pub fn persistence_id(mut self, value: &str) -> Self {
        self.persistence_id = Some(value.to_owned());
        self
    }

    pub fn layer(mut self, spec: LayerSpec) -> Self {
        self.spec.layers.push(spec);
        self
    }

    /// Mount a pre-built [`LayerHandle`] under `name` as a child. `build()`
    /// uses the handle verbatim instead of resolving a factory, and
    /// `validate_graph` counts the attached name as one reference like any
    /// declared layer — so a shared attached handle is still rejected. This is
    /// the primitive that lets several per-listener stacks (e.g. one authz
    /// Layer per authenticated listener) share one inner `Stack`.
    pub fn attach(mut self, name: impl Into<String>, handle: LayerHandle) -> Self {
        self.attached.insert(name.into(), handle);
        self
    }

    pub fn connection(mut self, connection: LayerConnectionRequest) -> Self {
        self.spec.connections.push(connection);
        self
    }

    /// Supply defaults for connection config fields declared by a backend.
    ///
    /// A backend kind is eligible only when its factory descriptor declares
    /// every supplied key; other kinds receive none of them. The host owns
    /// these keys outright: a connection — declared here or added at runtime,
    /// of any kind — that sets one of them itself is refused with
    /// [`ErrorCode::InvalidArgument`] (at build for a declared connection, from
    /// [`Layer::add_connection`] for a runtime one) rather than letting either
    /// spelling silently win.
    pub fn connection_config_defaults(mut self, defaults: HashMap<String, ConfigValue>) -> Self {
        self.connection_defaults = defaults;
        self
    }

    pub fn backend_factory(mut self, factory: Arc<dyn BackendFactory>) -> Self {
        let descriptor = factory.descriptor();
        if self
            .factories
            .insert(descriptor.kind.clone(), FactoryEntry::Backend(factory))
            .is_some()
        {
            self.factory_collisions.push(descriptor.kind);
        }
        self
    }

    pub fn wrapper_factory(mut self, factory: Arc<dyn WrapperFactory>) -> Self {
        let descriptor = factory.descriptor();
        if self
            .factories
            .insert(descriptor.kind.clone(), FactoryEntry::Wrapper(factory))
            .is_some()
        {
            self.factory_collisions.push(descriptor.kind);
        }
        self
    }

    pub fn router_factory(mut self, factory: Arc<dyn RouterFactory>) -> Self {
        let descriptor = factory.descriptor();
        if self
            .factories
            .insert(descriptor.kind.clone(), FactoryEntry::Router(factory))
            .is_some()
        {
            self.factory_collisions.push(descriptor.kind);
        }
        self
    }

    /// # Errors
    ///
    /// The same contract as [`build_with_cancel`](Self::build_with_cancel)
    /// (with no cancellation token).
    pub async fn build(self) -> Result<Stack> {
        self.build_with_cancel(None).await
    }

    /// # Errors
    ///
    /// - [`ErrorCode::InvalidArgument`] — the layer graph is invalid: a
    ///   layer declared more than once, referenced but not declared,
    ///   referenced by two parents, shaped wrongly for its `layer_type`,
    ///   part of a cycle, or two registered factories advertise the same kind.
    ///   Also returned when the stack-level persistence id is invalid.
    /// - [`ErrorCode::NotConfigured`] — a declared kind has no registered
    ///   factory.
    /// - [`ErrorCode::Cancelled`] — `cancel` fired during the build.
    /// - Any error a factory returns while instantiating a layer, an attached
    ///   layer returns while listing kinds for persistence id propagation, or a
    ///   layer returns while applying a configured connection (see
    ///   [`Layer::add_connection`]).
    pub async fn build_with_cancel(self, cancel: Option<CancellationToken>) -> Result<Stack> {
        if let Some(kind) = self.factory_collisions.first() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("more than one Layer factory advertises kind '{kind}'"),
            ));
        }
        let persistence_value = match self.persistence_id.as_deref() {
            None | Some("") => None,
            Some(value) => Some(validate_persistence_id(value)?.to_owned()),
        };
        let specs = self.layer_map()?;
        validate_graph(&self.spec.root, &specs, &self.factories, &self.attached)?;
        let mut memo = HashMap::new();
        let root = instantiate_layer(
            &self.spec.root,
            &specs,
            &self.factories,
            &self.attached,
            &mut memo,
            &cancel,
        )
        .await?;

        let default_kinds = self
            .factories
            .values()
            .filter_map(|entry| match entry {
                FactoryEntry::Backend(factory) => {
                    let descriptor = factory.descriptor();
                    self.connection_defaults
                        .keys()
                        .all(|key| {
                            descriptor
                                .config_schema
                                .iter()
                                .any(|field| field.key == *key)
                        })
                        .then_some(descriptor.kind)
                }
                FactoryEntry::Wrapper(_) | FactoryEntry::Router(_) => None,
            })
            .collect();
        let mut persistence_kinds = HashSet::new();
        if persistence_value.is_some() {
            let persistence_kind = |descriptor: LayerKindDescriptor| {
                (descriptor.layer_type == LayerType::Backend
                    && descriptor
                        .config_schema
                        .iter()
                        .any(|field| field.key == PERSISTENCE_ID_KEY))
                .then_some(descriptor.kind)
            };
            persistence_kinds.extend(
                self.factories
                    .values()
                    .filter_map(|entry| match entry {
                        FactoryEntry::Backend(factory) => Some(factory.descriptor()),
                        FactoryEntry::Wrapper(_) | FactoryEntry::Router(_) => None,
                    })
                    .filter_map(persistence_kind),
            );
            for attached in self.attached.values() {
                persistence_kinds.extend(
                    attached
                        .list_kinds(&Extensions::new())?
                        .into_iter()
                        .filter_map(persistence_kind),
                );
            }
        }
        let stack = Stack {
            product_identity: self.product_identity,
            spec: self.spec,
            root,
            connection_defaults: ConnectionDefaults {
                values: self.connection_defaults,
                kinds: default_kinds,
            },
            persistence_id: persistence_value.map(|value| StackPersistenceId {
                value,
                kinds: persistence_kinds,
            }),
        };

        for connection in &stack.spec.connections {
            // A build-time connection apply is a trusted host/config action that
            // flows through the management slots un-gated: the built-in auth Layer
            // does not gate management ops, so the host applies its own configured
            // `[[connections]]` without a per-principal check.
            //
            // Same preparation order as `Stack::add_connection`: refuse a
            // hand-set host-default/content-cache key and fill the defaults,
            // fill an absent persistence id, then apply product identity with
            // precedence over its disjoint keys.
            let mut connection = connection.clone();
            stack.apply_connection_defaults(&mut connection.connection)?;
            stack.apply_persistence_id(&mut connection.connection);
            stack
                .product_identity
                .apply(&mut connection.connection.config);
            let target = connection.target.clone();
            match stack
                .root
                .add_connection(Request::new(connection), cancel.clone())
                .await
            {
                Ok(_) => {}
                // A declared connection whose caller-facing route is already
                // served cannot be routed no matter how the host reacts to
                // it: the address it would answer for resolves to the
                // connection that claimed the route first. Refusing to build
                // therefore buys nothing for that connection while costing
                // every unrelated backend in the graph — one duplicated
                // `[[connections]]` entry would stop the whole host, and a
                // host that auto-restarts turns that into a restart loop.
                //
                // So this is reported and skipped, not fatal. The runtime
                // `add_connection` path still returns the refusal, where a
                // caller is present to read it and act.
                //
                // The arm below catches `RouteConflict` and nothing else,
                // the code that conventionally means "the caller-facing route
                // is already served". Skipping is safe exactly when that
                // convention holds: if the refusing Layer already holds — or has
                // reserved — a connection publishing the newcomer's root,
                // then the addresses the newcomer would answer for resolve
                // to the incumbent within that Layer whatever the host does,
                // so skipping costs it nothing. Every in-tree backend Layer
                // that returns the code satisfies it: nucleus keys on
                // exact-root equality, and plugin-http, s3, azure, gcs,
                // opendal and huggingface key on node equality (`assets` and `assets/` are one root), which
                // satisfies it for the same reason — the route table merges
                // those two spellings, so the newcomer's addresses resolve to
                // the incumbent there as well. What the requirement forbids is
                // refusing a root that merely *contains* the newcomer's.
                //
                // This arm does not verify that; it is a requirement placed
                // on a Layer that returns the code, not a checked fact. A
                // Layer returning `RouteConflict` for a *containing* root
                // would break it — `x://h/a/` refusing `x://h/a/b/`, which
                // are independently routable under longest-prefix lookup —
                // and its connection would be dropped rather than shadowed.
                //
                // The CROSS-Layer collision reaches this arm too, and satisfies
                // the same requirement. Two sibling Layers each see only their
                // own roots, so neither can refuse the other's; the Router
                // refuses it for them, at the aggregation boundary where both
                // are visible (`Router::cross_child_conflict`). It refuses on
                // node equality and never on containment, and it rolls the
                // newcomer back off its child before returning.
                //
                // Crucially it refuses only when EVERY address the newcomer
                // publishes collides. That is what makes the requirement above
                // hold rather than merely resemble it: this arm's licence to
                // skip comes from the newcomer's addresses resolving to the
                // incumbent whatever the host does, and for a connection
                // publishing five roots of which one collides, four of them
                // resolve to nothing once it is skipped. Those partial cases
                // are shadowed by the Router and never reach here, so the
                // connections this arm drops are exactly the ones that had
                // nothing left to serve. Skipping is therefore right here as
                // well: without the refusal that connection would be
                // registered, probed with its own credential, and then
                // permanently unroutable.
                //
                // Do not widen this arm. A broader catch would swallow
                // refusals that mean something else — the alias layer's
                // duplicate-*id* `AlreadyExists` names no address at all, and
                // skipping it would silently drop an enforced visibility
                // rule. Every other error still aborts the build, which is
                // what a malformed `root_url` or an unknown target relies on.
                //
                // This loop is mirrored in `ovstorage-python`'s composer
                // (`ovstorage-core/ovstorage-python/src/lib.rs`), which runs
                // its own copy so it can capture each returned `Connection`
                // id. Any change to this arm belongs there too — the copy
                // shipped without this tolerance and aborted a Python host's
                // whole stack build on one duplicate.
                // The C host mirror is `ovc_stack_apply_connection` in
                // `ovstorage-c-source/src/stack.c`.
                Err(err) if err.code() == ErrorCode::RouteConflict => {
                    tracing::warn!(
                        target: "ovstorage.stack",
                        layer = %target,
                        reason = %crate::redact::redact_message(err.message()),
                        "skipping a declared connection whose route is already served; \
                         the rest of the stack is unaffected"
                    );
                }
                // `CommitAmbiguous` reaches here for two different facts, and
                // only ONE of them is survivable.
                //
                // A refusal whose rollback failed — a Router turning down a
                // sibling's root, on a backend that leaves `remove_connection`
                // to the trait default, which `file` does, so two `file` layers
                // over one root is a copy-pasted `[[ovstorage.connections]]`
                // entry away — leaves a connection that is registered and will
                // NEVER route, because the refusing Layer withholds its roots.
                // Nothing a host does changes that, so dying for it costs every
                // unrelated backend in the graph and loops an auto-restarting
                // host for nothing.
                //
                // A post-commit CATCH-UP that failed is the opposite: the
                // connection is registered, wanted, and merely unpublished. With
                // an `updates: false` child no watcher republishes it and no
                // rebuild is scheduled, so tolerating it would hand back a Stack
                // that answers `NoRoute` for a declared connection, forever,
                // while reporting success — exactly what `Router::route_catch_up`
                // makes its `?` load-bearing to prevent. That one propagates.
                //
                // The code cannot tell them apart and only the producer knows,
                // so the producer says which via
                // [`NEXT_ACTION_REFUSED_LEFTOVER`]; an unmarked
                // `CommitAmbiguous` is treated as the reconcile failure it most
                // likely is.
                //
                // It is tolerated for the same reason `RouteConflict` is, and
                // the reason is the stronger of the two here: aborting buys that
                // connection nothing — it is registered whatever the host does,
                // and where the Router refused it, it is quarantined out of the
                // route table so it cannot serve — while costing every unrelated
                // backend in the graph, and a host that auto-restarts loops on
                // it. A config mistake in one connection must not be able to
                // stop a host from starting when the graph itself is fine.
                //
                // This is NOT the widening warned against above: that is about
                // codes meaning some OTHER failure, where skipping would drop a
                // rule the operator declared. This code says the opposite — the
                // mutation happened — so the declared connection is present, not
                // silently discarded, and the warning says which and why. The
                // runtime paths still see the code untouched: `ovstorage connect`
                // reports it, exits 20, and tells the operator not to retry.
                //
                // **Unless the caller asked to stop.** A fired token is not a
                // config mistake to be survived: the caller is leaving, the
                // connection committed anyway, and answering `Ok` would hand
                // back a Stack whose remaining connections were never applied
                // while claiming everything landed. What the token buys is an
                // exit, not a different outcome, so the ambiguity travels — and
                // the loop stops rather than applying the rest into a context
                // that has been cancelled.
                Err(err)
                    if err.code() == ErrorCode::CommitAmbiguous
                        && err.next_action() == Some(crate::NEXT_ACTION_REFUSED_LEFTOVER)
                        && !cancel.as_ref().is_some_and(|token| token.is_cancelled()) =>
                {
                    tracing::warn!(
                        target: "ovstorage.stack",
                        layer = %target,
                        reason = %crate::redact::redact_message(err.message()),
                        "a declared connection was registered but this graph could not confirm \
                         it; continuing so the rest of the stack starts. It may not route until \
                         a later rebuild, and where it was refused for another layer's root it \
                         will not route at all — the message says which"
                    );
                }
                Err(err) => return Err(err),
            }
        }

        Ok(stack)
    }

    fn layer_map(&self) -> Result<HashMap<String, LayerSpec>> {
        let mut specs = HashMap::new();
        for spec in &self.spec.layers {
            let mut resolved = spec.clone();
            let receives_identity = match self.factories.get(&spec.kind) {
                Some(FactoryEntry::Backend(_)) => true,
                Some(FactoryEntry::Wrapper(factory)) => {
                    use crate::product_identity::{PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY};
                    let schema = factory.descriptor().config_schema;
                    [PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY]
                        .iter()
                        .all(|key| schema.iter().any(|field| field.key == *key))
                }
                _ => false,
            };
            if receives_identity {
                self.product_identity.apply(&mut resolved.config);
            }
            if specs.insert(spec.name.clone(), resolved).is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("layer '{}' is declared more than once", spec.name),
                ));
            }
        }
        Ok(specs)
    }
}

/// Name the reserved product identity keys when a backend factory refuses a
/// layer config that holds nothing else.
///
/// A host that declares a product identity stamps the reserved keys into
/// every backend layer's config, so a factory built against an SDK that
/// predates them sees a non-empty table where it expects an empty one and
/// either seeds a bogus static connection or rejects the keys as unknown. The
/// factory's own message cannot say which keys arrived, so the host does.
///
/// Only a refusal that is plausibly about the config is explained: an
/// `InvalidArgument` error, or one whose message names a reserved key. A
/// factory that fails for another reason (a load failure, an internal error)
/// keeps its own diagnosis so the operator is pointed at the real cause.
fn explain_reserved_only_config(name: &str, config: &LayerConfig, error: Error) -> Error {
    use crate::product_identity::{PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY, is_product_identity_key};
    let only_reserved = !config.is_empty() && config.keys().all(|key| is_product_identity_key(key));
    let about_config = error.code() == ErrorCode::InvalidArgument
        || error.message().contains(PRODUCT_NAME_KEY)
        || error.message().contains(PRODUCT_VERSION_KEY);
    if !only_reserved || !about_config {
        return error;
    }
    let mut explained = Error::new(
        error.code(),
        format!(
            "layer '{name}' declares no config of its own, but its backend factory refused the \
             reserved product identity keys {PRODUCT_NAME_KEY}/{PRODUCT_VERSION_KEY} the host \
             stamps into every backend layer config: {}",
            error.message()
        ),
    );
    if let Some(context) = error.context() {
        explained = explained.with_context(context.clone());
    }
    if let Some(next_action) = error.next_action() {
        explained = explained.with_next_action(next_action);
    }
    explained
}

enum FactoryEntry {
    Backend(Arc<dyn BackendFactory>),
    Wrapper(Arc<dyn WrapperFactory>),
    Router(Arc<dyn RouterFactory>),
}

impl FactoryEntry {
    fn descriptor(&self) -> LayerKindDescriptor {
        match self {
            Self::Backend(factory) => factory.descriptor(),
            Self::Wrapper(factory) => factory.descriptor(),
            Self::Router(factory) => factory.descriptor(),
        }
    }
}

fn validate_graph(
    root: &str,
    specs: &HashMap<String, LayerSpec>,
    factories: &HashMap<String, FactoryEntry>,
    attached: &HashMap<String, LayerHandle>,
) -> Result<()> {
    let mut visits = HashMap::<String, usize>::new();
    let mut active = HashSet::new();
    walk(root, specs, factories, attached, &mut visits, &mut active)?;
    for (name, count) in visits {
        if count > 1 {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("layer '{name}' is referenced more than once"),
            ));
        }
    }
    Ok(())
}

fn walk(
    name: &str,
    specs: &HashMap<String, LayerSpec>,
    factories: &HashMap<String, FactoryEntry>,
    attached: &HashMap<String, LayerHandle>,
    visits: &mut HashMap<String, usize>,
    active: &mut HashSet<String>,
) -> Result<()> {
    // An attached handle is an opaque pre-built leaf: it has no `LayerSpec`,
    // factory, or children to descend into, but it counts as a reference so a
    // handle shared by two parents is still rejected.
    if attached.contains_key(name) {
        *visits.entry(name.to_string()).or_insert(0) += 1;
        return Ok(());
    }

    let spec = specs.get(name).ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("layer '{name}' is referenced but not declared"),
        )
    })?;
    let descriptor = factory_for(spec, factories)?.descriptor();
    if descriptor.layer_type != spec.layer_type {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("layer '{}' declares a mismatched layer_type", spec.name),
        ));
    }
    validate_config_keys(spec, &descriptor)?;
    validate_shape(spec)?;

    *visits.entry(name.to_string()).or_insert(0) += 1;
    if !active.insert(name.to_string()) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("layer graph contains a cycle at '{name}'"),
        ));
    }

    for child in child_names(spec) {
        walk(child, specs, factories, attached, visits, active)?;
    }
    active.remove(name);
    Ok(())
}

fn validate_shape(spec: &LayerSpec) -> Result<()> {
    match spec.layer_type {
        LayerType::Backend => {
            if spec.inner.is_some() || !spec.children.is_empty() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("backend layer '{}' must not declare children", spec.name),
                ));
            }
        }
        LayerType::Wrapper => {
            if spec.inner.is_none() || !spec.children.is_empty() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "wrapper layer '{}' must declare exactly one inner",
                        spec.name
                    ),
                ));
            }
        }
        LayerType::Router => {
            // A router routes to children, never to an `inner`. Zero children is
            // a valid degenerate state (a Stack with no backends configured):
            // every address then routes to `NoRoute`.
            if spec.inner.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "router layer '{}' must not declare an inner (it routes to children)",
                        spec.name
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Refuse a wrapper or router layer whose config holds a key its kind does not
/// declare.
///
/// A kind declares the keys its factory reads in its descriptor's
/// `config_schema`; the reserved product identity keys are the host's and are
/// accepted on every layer. Any other key is a misspelling or a setting that
/// belongs to another kind, and a factory that ignored it would keep the
/// default the operator meant to change. The check runs before any factory is
/// called, so it covers a foreign plugin's kinds as well as the in-tree ones.
///
/// The refusal names the undeclared keys and not the declared ones: a schema
/// also lists a kind's retired keys, which its factory refuses, and naming
/// those as accepted would send the operator to a key that fails the build.
/// Its text, with the keys in byte order, is the same in both hosts.
///
/// A backend layer is not checked here. Its table is a static connection for
/// the kind plus the layer's own policy keys (the scheme-fallback grants and
/// their tunables), and its `config_schema` is the kind's connection schema,
/// which does not list the policy keys, so the schema alone cannot say what a
/// backend table may hold.
///
/// `ovc_stack_validate_layer_config` in `ovstorage-c-source/src/stack.c` is
/// the C host's copy of this rule.
fn validate_config_keys(spec: &LayerSpec, descriptor: &LayerKindDescriptor) -> Result<()> {
    if spec.layer_type == LayerType::Backend {
        return Ok(());
    }
    let declares = |key: &str| {
        descriptor
            .config_schema
            .iter()
            .any(|field| field.key == key)
    };
    let mut unknown: Vec<&str> = spec
        .config
        .keys()
        .map(String::as_str)
        .filter(|key| !crate::product_identity::is_product_identity_key(key) && !declares(key))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    unknown.sort_unstable();
    let unknown = unknown
        .iter()
        .map(|key| format!("`{key}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Err(Error::new(
        ErrorCode::InvalidArgument,
        format!(
            "layer `{}` (kind `{}`) sets unknown config key {unknown}",
            spec.name, spec.kind
        ),
    ))
}

fn child_names(spec: &LayerSpec) -> impl Iterator<Item = &str> {
    spec.inner
        .iter()
        .map(String::as_str)
        .chain(spec.children.iter().map(String::as_str))
}

fn factory_for<'a>(
    spec: &LayerSpec,
    factories: &'a HashMap<String, FactoryEntry>,
) -> Result<&'a FactoryEntry> {
    factories.get(&spec.kind).ok_or_else(|| {
        Error::new(
            ErrorCode::NotConfigured,
            format!("no factory registered for layer kind '{}'", spec.kind),
        )
    })
}

async fn instantiate_layer(
    name: &str,
    specs: &HashMap<String, LayerSpec>,
    factories: &HashMap<String, FactoryEntry>,
    attached: &HashMap<String, LayerHandle>,
    memo: &mut HashMap<String, LayerHandle>,
    cancel: &Option<CancellationToken>,
) -> Result<LayerHandle> {
    if let Some(existing) = memo.get(name) {
        return Ok(existing.clone());
    }

    // A pre-built attached handle is used verbatim — no factory resolution.
    if let Some(handle) = attached.get(name) {
        memo.insert(name.to_string(), handle.clone());
        return Ok(handle.clone());
    }

    let spec = specs.get(name).ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("layer '{name}' is referenced but not declared"),
        )
    })?;

    let handle = match factory_for(spec, factories)? {
        FactoryEntry::Backend(factory) => factory
            .create_backend(name, &spec.config, cancel.clone())
            .await
            .map_err(|error| explain_reserved_only_config(name, &spec.config, error))?,
        FactoryEntry::Wrapper(factory) => {
            let inner_name = spec
                .inner
                .as_deref()
                .expect("wrapper shape validated before instantiation");
            let inner = Box::pin(instantiate_layer(
                inner_name, specs, factories, attached, memo, cancel,
            ))
            .await?;
            factory
                .create_wrapper(name, &spec.config, inner, cancel.clone())
                .await?
        }
        FactoryEntry::Router(factory) => {
            let mut children = Vec::with_capacity(spec.children.len());
            for child in &spec.children {
                children.push(
                    Box::pin(instantiate_layer(
                        child, specs, factories, attached, memo, cancel,
                    ))
                    .await?,
                );
            }
            factory
                .create_router(name, &spec.config, children, cancel.clone())
                .await?
        }
    };

    memo.insert(name.to_string(), handle.clone());
    Ok(handle)
}

fn unsupported(slot: &str) -> Error {
    Error::new(
        ErrorCode::Unsupported,
        format!("layer does not support {slot}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct StreamRecordingLayer {
        observed_prefix: std::sync::Mutex<Option<Url>>,
    }

    #[async_trait]
    impl Layer for StreamRecordingLayer {
        fn name(&self) -> &str {
            "stream-recorder"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("stream-recorder", LayerType::Backend, false)
        }

        async fn owning_target_for(
            &self,
            url: &Url,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Option<String> {
            *self.observed_prefix.lock().unwrap() = Some(url.clone());
            Some("stream-recorder".to_string())
        }

        async fn list_stream(
            &self,
            request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ListStream> {
            *self.observed_prefix.lock().unwrap() = Some(request.input.prefix);
            Ok(Box::pin(futures::stream::empty()))
        }
    }

    #[tokio::test]
    async fn stack_list_stream_canonicalizes_prefix_before_delegating() {
        let recorder = Arc::new(StreamRecordingLayer {
            observed_prefix: std::sync::Mutex::new(None),
        });
        let stack = Stack {
            product_identity: Default::default(),
            spec: StackSpec::new("stream-recorder"),
            root: recorder.clone(),
            connection_defaults: ConnectionDefaults::default(),
            persistence_id: None,
        };
        let uncanonical = Url::parse("test://ROOT/a/../b%2Fc#client-only").unwrap();
        let expected = try_canonicalize(uncanonical.clone()).unwrap();
        assert_ne!(uncanonical, expected);

        let mut stream = stack
            .list_stream(
                Request::new(ListRequest {
                    prefix: uncanonical,
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();

        assert!(stream.next().await.is_none());
        assert_eq!(*recorder.observed_prefix.lock().unwrap(), Some(expected));
    }

    #[tokio::test]
    async fn stack_entry_refuses_addresses_without_a_canonical_form() {
        let recorder = Arc::new(StreamRecordingLayer {
            observed_prefix: std::sync::Mutex::new(None),
        });
        let stack = Stack {
            product_identity: Default::default(),
            spec: StackSpec::new("stream-recorder"),
            root: recorder.clone(),
            connection_defaults: ConnectionDefaults::default(),
            persistence_id: None,
        };

        // A Url passed directly to Stack has already had Url::parse's RFC 3986
        // dot-segment resolution applied (`a//../b` -> `a/b`), so it reaches
        // the inner layer in its canonical RFC 3986 form `test://root/a/b`.
        let parsed_dot_url = Url::parse("test://ROOT/a//../b").unwrap();
        assert_eq!(parsed_dot_url.as_str(), "test://ROOT/a/b");
        let expected_canonical = Url::parse("test://root/a/b").unwrap();
        assert_eq!(
            stack
                .owning_target_for(&parsed_dot_url, &Extensions::new(), None)
                .await,
            Some("stream-recorder".to_string())
        );
        assert_eq!(
            recorder.observed_prefix.lock().unwrap().take(),
            Some(expected_canonical)
        );
        // An escaped separator decodes before dot segments are removed, so
        // these normalize rather than being refused.
        for (spelling, expected) in [
            ("test://ROOT/a%2F..%2Fb", "test://root/b"),
            ("test://ROOT/a%2F%2F..%2Fb", "test://root/a/b"),
            ("test://ROOT/a/%2F../b", "test://root/a/b"),
            ("test://ROOT/a//..%2Fb", "test://root/a/b"),
            ("test://ROOT/a/b%2Fc%2F../d", "test://root/a/b/d"),
        ] {
            let url = Url::parse(spelling).unwrap();
            assert_eq!(
                stack
                    .owning_target_for(&url, &Extensions::new(), None)
                    .await,
                Some("stream-recorder".to_string()),
                "{spelling}"
            );
            assert_eq!(
                recorder.observed_prefix.lock().unwrap().take(),
                Some(Url::parse(expected).unwrap()),
                "{spelling}"
            );
        }
        for refused_spelling in [
            "test://ROOT/a%2F..%2F..%2Fb",
            "test://ROOT/..%2Fb",
            "test:a/b",
            "test:a%2F..%2Fb",
            "file://srv/%43:/x",
            "test://%6%32ucket/a",
            "test://%6%31/a",
            "test://%6%32@host/a",
            "test://host/a?revision=%6%32",
        ] {
            *recorder.observed_prefix.lock().unwrap() = None;
            let url = Url::parse(refused_spelling).unwrap();
            let err = match stack
                .list_stream(
                    Request::new(ListRequest {
                        prefix: url.clone(),
                        options: ListOptions::default(),
                    }),
                    None,
                )
                .await
            {
                Ok(_) => panic!("{refused_spelling} must be refused at Stack::list_stream"),
                Err(err) => err,
            };
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{refused_spelling}");
            assert_eq!(
                *recorder.observed_prefix.lock().unwrap(),
                None,
                "{refused_spelling} must not reach the inner layer"
            );

            let stat_err = stack
                .stat(
                    Request::new(StatRequest {
                        address: url.clone(),
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .expect_err(&format!(
                    "{refused_spelling} must be refused at Stack::stat"
                ));
            assert_eq!(
                stat_err.code(),
                ErrorCode::InvalidArgument,
                "{refused_spelling}"
            );

            assert_eq!(
                stack
                    .owning_target_for(&url, &Extensions::new(), None)
                    .await,
                None,
                "{refused_spelling} has no canonical form and therefore no owning target"
            );
            assert_eq!(
                *recorder.observed_prefix.lock().unwrap(),
                None,
                "{refused_spelling} must not call inner owning_target_for"
            );
        }
    }

    #[test]
    fn leaf_owning_target_is_sole_owning_target_plus_the_name_fallback() {
        // The two rules are one function and a fallback, so they cannot drift.
        // Asserted directly, because the drift this prevents is silent: a
        // connection attributed by the leaf rule would carry a layer name that
        // no `route_target` can find.
        let sole = vec!["inner-a".to_string()];
        let several = vec!["inner-a".to_string(), "inner-b".to_string()];
        let none: Vec<String> = Vec::new();

        assert_eq!(sole_owning_target(&sole), Some("inner-a".to_string()));
        assert_eq!(sole_owning_target(&several), None);
        assert_eq!(sole_owning_target(&none), None);

        for targets in [&sole, &several, &none] {
            assert_eq!(
                leaf_owning_target(targets, "outer"),
                sole_owning_target(targets).unwrap_or_else(|| "outer".to_string()),
            );
        }
        // The divergence that matters, spelled out: where a composite has no
        // sole target, the leaf rule answers with a name and the connection
        // rule declines. `Some("outer")` is the answer a connection must NOT
        // get, because `outer` is not one of the targets the graph routes.
        assert_eq!(leaf_owning_target(&several, "outer"), "outer".to_string());
        assert_eq!(sole_owning_target(&several), None);
    }

    #[test]
    fn extensions_clone_local_values_without_serializing_them() {
        let marker = Arc::new(());
        let mut extensions = Extensions::new();
        extensions.insert("wire", vec![1, 2, 3]);
        extensions.insert_local(Arc::clone(&marker));

        let cloned = extensions.clone();
        assert!(Arc::ptr_eq(
            cloned.get_local::<Arc<()>>().expect("local marker"),
            &marker
        ));

        let mut wire_only = Extensions::new();
        wire_only.insert("wire", vec![1, 2, 3]);
        assert_eq!(cloned, wire_only);
        assert_eq!(
            cloned.into_iter().collect::<Vec<_>>(),
            vec![("wire".to_string(), vec![1, 2, 3])]
        );
    }

    #[test]
    fn layer_trait_is_object_safe_send_sync() {
        fn assert_layer_object(_: Arc<dyn Layer + Send + Sync>) {}
        assert_layer_object(Arc::new(MockLayer::new(
            "object-safe",
            descriptor("mock", LayerType::Backend, false),
        )));
    }

    #[tokio::test]
    async fn product_identity_reaches_a_wrapper_that_declares_it() {
        use crate::product_identity::{PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY};
        let factory = DeclaringFactory::new("wrapper", &[PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY]);
        Stack::builder("wrapper")
            .product_identity(Some("Kit".into()), Some("107.1".into()))
            .backend_factory(Arc::new(MockBackendFactory {
                accepts_connections: false,
            }))
            .wrapper_factory(factory.clone())
            .layer(LayerSpec::wrapper("wrapper", "wrapper", "backend"))
            .layer(LayerSpec::backend("backend", "backend"))
            .build()
            .await
            .unwrap();
        let built = factory.built.lock().unwrap();
        assert_eq!(
            built[0][PRODUCT_NAME_KEY],
            ConfigValue::String("Kit".into())
        );
        assert_eq!(
            built[0][PRODUCT_VERSION_KEY],
            ConfigValue::String("107.1".into())
        );
    }

    #[tokio::test]
    async fn product_identity_does_not_reach_strict_wrapper_or_router_factories() {
        Stack::builder("wrapper")
            .product_identity(Some("Kit".into()), Some("107.1".into()))
            .backend_factory(Arc::new(MockBackendFactory {
                accepts_connections: false,
            }))
            .wrapper_factory(Arc::new(MockWrapperFactory))
            .router_factory(Arc::new(MockRouterFactory))
            .layer(LayerSpec::wrapper("wrapper", "wrapper", "router"))
            .layer(LayerSpec::router(
                "router",
                "router",
                vec!["backend".into()],
            ))
            .layer(LayerSpec::backend("backend", "backend"))
            .build()
            .await
            .unwrap();
    }

    /// A backend factory that fails for a reason unrelated to its config.
    struct UnavailableBackendFactory;

    #[async_trait]
    impl BackendFactory for UnavailableBackendFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("unavailable", LayerType::Backend, true)
        }

        async fn create_backend(
            &self,
            _name: &str,
            _config: &LayerConfig,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            Err(Error::new(
                ErrorCode::Internal,
                "backend library failed to load",
            ))
        }
    }

    /// A backend factory that predates the product identity contract and
    /// treats any non-empty layer config as a static connection to seed.
    struct PreContractBackendFactory;

    #[async_trait]
    impl BackendFactory for PreContractBackendFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("legacy", LayerType::Backend, true)
        }

        async fn create_backend(
            &self,
            _name: &str,
            config: &LayerConfig,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            // Sort so the refusal names keys in a fixed order regardless of
            // the map's iteration order.
            let mut keys: Vec<&str> = config.keys().map(String::as_str).collect();
            keys.sort_unstable();
            if !keys.is_empty() {
                let listed = keys
                    .iter()
                    .map(|key| format!("'{key}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("unknown config key {listed}"),
                ));
            }
            Ok(Arc::new(MockLayer::new("legacy", self.descriptor())))
        }
    }

    #[tokio::test]
    async fn reserved_only_config_refusal_names_the_product_identity_keys() {
        let error = Stack::builder("legacy")
            .product_identity(Some("Kit".into()), Some("107.1".into()))
            .backend_factory(Arc::new(PreContractBackendFactory))
            .layer(LayerSpec::backend("legacy", "legacy"))
            .build()
            .await
            .err()
            .expect("the legacy factory refuses the stamped keys");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(
            error.message().contains("ovstorage_product_name"),
            "{error}"
        );
        assert!(
            error.message().contains("ovstorage_product_version"),
            "{error}"
        );
        assert!(error.message().contains("unknown config key"), "{error}");

        // A layer with settings of its own reports the factory's message
        // unchanged: the refusal may be about those settings.
        let mut configured = LayerSpec::backend("legacy", "legacy");
        configured
            .config
            .insert("root".into(), ConfigValue::String("/data".into()));
        let error = Stack::builder("legacy")
            .product_identity(Some("Kit".into()), Some("107.1".into()))
            .backend_factory(Arc::new(PreContractBackendFactory))
            .layer(configured)
            .build()
            .await
            .err()
            .expect("the legacy factory refuses the layer's own key");
        assert_eq!(
            error.message(),
            "unknown config key 'ovstorage_product_name', 'ovstorage_product_version', 'root'",
            "{error}"
        );
        assert!(
            !error.message().contains("declares no config of its own"),
            "{error}"
        );

        // Without a declared identity the legacy factory sees the empty
        // config it expects.
        Stack::builder("legacy")
            .backend_factory(Arc::new(PreContractBackendFactory))
            .layer(LayerSpec::backend("legacy", "legacy"))
            .build()
            .await
            .map(drop)
            .expect("an undeclared identity leaves the config empty");

        // A failure unrelated to the config keeps the factory's own diagnosis
        // even though the host stamped only the reserved keys.
        let error = Stack::builder("unavailable")
            .product_identity(Some("Kit".into()), Some("107.1".into()))
            .backend_factory(Arc::new(UnavailableBackendFactory))
            .layer(LayerSpec::backend("unavailable", "unavailable"))
            .build()
            .await
            .err()
            .expect("the unavailable factory fails");
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(error.message(), "backend library failed to load", "{error}");
    }

    #[tokio::test]
    async fn stack_builder_rejects_duplicate_factory_kinds() {
        let result = Stack::builder("root")
            .backend_factory(Arc::new(MockBackendFactory {
                accepts_connections: false,
            }))
            .backend_factory(Arc::new(MockBackendFactory {
                accepts_connections: true,
            }))
            .layer(LayerSpec::backend("root", "backend"))
            .build()
            .await;
        let error = match result {
            Ok(_) => panic!("duplicate factory kinds must not silently overwrite"),
            Err(error) => error,
        };

        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(
            error
                .message()
                .contains("more than one Layer factory advertises kind 'backend'"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn stack_builder_rejects_cycles() {
        let err = match Stack::builder("a")
            .wrapper_factory(Arc::new(MockWrapperFactory))
            .layer(LayerSpec::wrapper("a", "wrapper", "b"))
            .layer(LayerSpec::wrapper("b", "wrapper", "a"))
            .build()
            .await
        {
            Ok(_) => panic!("cycle should be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("cycle"), "{err}");
    }

    /// A wrapper and a router kind that declare `keys` and record the config
    /// each layer they build was given.
    struct DeclaringFactory {
        kind: &'static str,
        keys: &'static [&'static str],
        built: Arc<std::sync::Mutex<Vec<LayerConfig>>>,
    }

    impl DeclaringFactory {
        fn new(kind: &'static str, keys: &'static [&'static str]) -> Arc<Self> {
            Arc::new(Self {
                kind,
                keys,
                built: Arc::default(),
            })
        }

        fn descriptor_of(&self, layer_type: LayerType) -> LayerKindDescriptor {
            let mut descriptor = descriptor(self.kind, layer_type, false);
            descriptor.config_schema = self
                .keys
                .iter()
                .map(|key| ConfigField {
                    key: (*key).to_string(),
                    display_name: (*key).to_string(),
                    kind: ConfigFieldKind::Integer,
                    required: false,
                    default: None,
                    help: None,
                    example: None,
                    group: None,
                    advanced: false,
                })
                .collect();
            descriptor
        }
    }

    #[async_trait]
    impl WrapperFactory for DeclaringFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            self.descriptor_of(LayerType::Wrapper)
        }

        async fn create_wrapper(
            &self,
            name: &str,
            config: &LayerConfig,
            inner: LayerHandle,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            self.built.lock().unwrap().push(config.clone());
            Ok(Arc::new(MockLayer::with_inner(
                name,
                WrapperFactory::descriptor(self),
                inner,
            )))
        }
    }

    #[async_trait]
    impl RouterFactory for DeclaringFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            self.descriptor_of(LayerType::Router)
        }

        async fn create_router(
            &self,
            name: &str,
            config: &LayerConfig,
            children: Vec<LayerHandle>,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            self.built.lock().unwrap().push(config.clone());
            Ok(Arc::new(MockLayer::with_children(
                name,
                RouterFactory::descriptor(self),
                children,
            )))
        }
    }

    fn with_config(mut spec: LayerSpec, entries: &[(&str, ConfigValue)]) -> LayerSpec {
        for (key, value) in entries {
            spec.config.insert((*key).to_string(), value.clone());
        }
        spec
    }

    /// The defect this guards: `ttl_second = 5` used to build a cache with the
    /// default TTL. The refusal comes from the builder, before the wrapper's
    /// factory or the layer beneath it is built.
    #[tokio::test]
    async fn a_wrapper_layer_with_an_undeclared_key_is_refused_before_any_factory_runs() {
        let backend_creates = Arc::new(AtomicUsize::new(0));
        let cache = DeclaringFactory::new("cache", &["max_entries", "ttl_seconds"]);
        let error = match Stack::builder("cache")
            .backend_factory(Arc::new(CountingBackendFactory {
                creates: backend_creates.clone(),
            }))
            .wrapper_factory(cache.clone())
            .layer(with_config(
                LayerSpec::wrapper("cache", "cache", "backend"),
                &[
                    ("ttl_second", ConfigValue::Int(5)),
                    ("max_entries", ConfigValue::Int(100)),
                    ("max_entry", ConfigValue::Int(100)),
                ],
            ))
            .layer(LayerSpec::backend("backend", "backend"))
            .build()
            .await
        {
            Ok(_) => panic!("a misspelled wrapper key must fail the build"),
            Err(error) => error,
        };

        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            error.message(),
            "layer `cache` (kind `cache`) sets unknown config key `max_entry`, `ttl_second`"
        );
        assert!(cache.built.lock().unwrap().is_empty());
        assert_eq!(backend_creates.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_router_layer_with_an_undeclared_key_is_refused() {
        let router = DeclaringFactory::new("routes", &[]);
        let error = match Stack::builder("routes")
            .router_factory(router.clone())
            .layer(with_config(
                LayerSpec::router("routes", "routes", Vec::new()),
                &[("childern", ConfigValue::Int(1))],
            ))
            .build()
            .await
        {
            Ok(_) => panic!("an undeclared router key must fail the build"),
            Err(error) => error,
        };

        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            error.message(),
            "layer `routes` (kind `routes`) sets unknown config key `childern`"
        );
        assert!(router.built.lock().unwrap().is_empty());
    }

    /// The reserved product identity keys are the host's, so a layer may carry
    /// them whatever its kind declares.
    #[tokio::test]
    async fn declared_and_product_identity_keys_reach_wrapper_and_router_factories() {
        use crate::product_identity::{PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY};

        let cache = DeclaringFactory::new("cache", &["max_entries", "ttl_seconds"]);
        let router = DeclaringFactory::new("routes", &["fan_out"]);
        let identity = [
            (PRODUCT_NAME_KEY, ConfigValue::String("Kit".into())),
            (PRODUCT_VERSION_KEY, ConfigValue::String("107.1".into())),
        ];
        let mut cache_config = vec![("ttl_seconds", ConfigValue::Int(5))];
        cache_config.extend(identity.clone());
        let mut router_config = vec![("fan_out", ConfigValue::Int(2))];
        router_config.extend(identity);
        Stack::builder("cache")
            .backend_factory(Arc::new(MockBackendFactory {
                accepts_connections: false,
            }))
            .wrapper_factory(cache.clone())
            .router_factory(router.clone())
            .layer(with_config(
                LayerSpec::wrapper("cache", "cache", "routes"),
                &cache_config,
            ))
            .layer(with_config(
                LayerSpec::router("routes", "routes", vec!["backend".into()]),
                &router_config,
            ))
            .layer(LayerSpec::backend("backend", "backend"))
            .build()
            .await
            .expect("declared keys and the reserved identity keys build");

        let keys = |factory: &DeclaringFactory| {
            let built = factory.built.lock().unwrap();
            assert_eq!(built.len(), 1);
            let mut keys: Vec<String> = built[0].keys().cloned().collect();
            keys.sort();
            keys
        };
        assert_eq!(
            keys(&cache),
            [PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY, "ttl_seconds"]
        );
        assert_eq!(
            keys(&router),
            ["fan_out", PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY]
        );
    }

    /// A backend layer's table is a static connection plus the layer's policy
    /// keys, neither of which the builder can judge from the kind's connection
    /// schema, so the table goes to the backend factory as written.
    #[tokio::test]
    async fn a_backend_layer_table_is_left_to_its_factory() {
        let creates = Arc::new(AtomicUsize::new(0));
        Stack::builder("backend")
            .backend_factory(Arc::new(CountingBackendFactory {
                creates: creates.clone(),
            }))
            .layer(with_config(
                LayerSpec::backend("backend", "backend"),
                &[(
                    "anonymous_fallback",
                    ConfigValue::Toml("anonymous_fallback = [\"s3\"]\n".into()),
                )],
            ))
            .build()
            .await
            .expect("the builder does not judge a backend table");
        assert_eq!(creates.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stack_builder_rejects_duplicate_connection_owner() {
        let err = match Stack::builder("router")
            .backend_factory(Arc::new(MockBackendFactory {
                accepts_connections: true,
            }))
            .router_factory(Arc::new(MockRouterFactory))
            .layer(LayerSpec::router(
                "router",
                "router",
                vec!["backend".into(), "backend".into()],
            ))
            .layer(LayerSpec::backend("backend", "backend"))
            .build()
            .await
        {
            Ok(_) => panic!("duplicate connection owner should be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("referenced more than once"), "{err}");
    }

    #[tokio::test]
    async fn stack_builder_rejects_shared_non_connection_layers() {
        let backend_creates = Arc::new(AtomicUsize::new(0));
        let err = match Stack::builder("router")
            .backend_factory(Arc::new(CountingBackendFactory {
                creates: backend_creates.clone(),
            }))
            .wrapper_factory(Arc::new(MockWrapperFactory))
            .router_factory(Arc::new(MockRouterFactory))
            .layer(LayerSpec::router(
                "router",
                "router",
                vec!["left".into(), "right".into()],
            ))
            .layer(LayerSpec::wrapper("left", "wrapper", "backend"))
            .layer(LayerSpec::wrapper("right", "wrapper", "backend"))
            .layer(LayerSpec::backend("backend", "backend"))
            .build()
            .await
        {
            Ok(_) => panic!("shared non-connection layer should be rejected"),
            Err(err) => err,
        };

        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(
            err.message()
                .contains("layer 'backend' is referenced more than once"),
            "{err}"
        );
        assert_eq!(backend_creates.load(Ordering::SeqCst), 0);
    }

    /// A pre-built `LayerHandle` mounted with `attach` builds as a child and
    /// routed ops reach it — the primitive that lets per-listener auth stacks
    /// share one inner `Stack`.
    #[tokio::test]
    async fn attach_mounts_a_prebuilt_handle_as_child() {
        let inner: LayerHandle = build_probe_inner_stack();
        let stack = Stack::builder("top")
            .wrapper_factory(Arc::new(PassthroughWrapperFactory))
            .layer(LayerSpec::wrapper("top", "passthrough", "inner"))
            .attach("inner", inner.clone())
            .build()
            .await
            .expect("attach builds a 2-node tree");
        // a routed op reaches the attached inner
        assert!(stack.stat(probe_stat_request(), None).await.is_ok());
    }

    /// The same attached name referenced by two parents is still rejected by
    /// `validate_graph` — an attached handle counts as one reference like any
    /// other layer.
    #[tokio::test]
    async fn attach_handle_counts_as_one_reference() {
        let inner: LayerHandle = build_probe_inner_stack();
        let err = match Stack::builder("router")
            .router_factory(Arc::new(MockRouterFactory))
            .wrapper_factory(Arc::new(PassthroughWrapperFactory))
            .layer(LayerSpec::router(
                "router",
                "router",
                vec!["a".into(), "b".into()],
            ))
            .layer(LayerSpec::wrapper("a", "passthrough", "inner"))
            .layer(LayerSpec::wrapper("b", "passthrough", "inner"))
            .attach("inner", inner)
            .build()
            .await
        {
            Ok(_) => panic!("shared attached handle should be rejected"),
            Err(err) => err,
        };
        assert!(err.message().contains("referenced more than once"), "{err}");
    }

    #[tokio::test]
    async fn router_factory_receives_owned_targets_for_wrapped_backend() {
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        Stack::builder("router")
            .backend_factory(Arc::new(MockBackendFactory {
                accepts_connections: true,
            }))
            .wrapper_factory(Arc::new(MockWrapperFactory))
            .router_factory(Arc::new(OwnedTargetsRouterFactory {
                observed: observed.clone(),
            }))
            .layer(LayerSpec::router(
                "router",
                "router",
                vec!["wrapper".into()],
            ))
            .layer(LayerSpec::wrapper("wrapper", "wrapper", "backend"))
            .layer(LayerSpec::backend("backend", "backend"))
            .build()
            .await
            .unwrap();

        assert_eq!(
            *observed.lock().unwrap(),
            vec![("wrapper".to_string(), vec!["backend".to_string()])]
        );
    }

    #[tokio::test]
    async fn stack_builder_threads_cancellation_to_factories_and_connections() {
        let counters = Arc::new(CancelCounters::default());
        let cancel = CancellationToken::new();
        Stack::builder("router")
            .backend_factory(Arc::new(CancelBackendFactory {
                counters: counters.clone(),
            }))
            .wrapper_factory(Arc::new(CancelWrapperFactory {
                counters: counters.clone(),
            }))
            .router_factory(Arc::new(CancelRouterFactory {
                counters: counters.clone(),
            }))
            .layer(LayerSpec::router(
                "router",
                "router",
                vec!["wrapper".into()],
            ))
            .layer(LayerSpec::wrapper("wrapper", "wrapper", "backend"))
            .layer(LayerSpec::backend("backend", "backend"))
            .connection(LayerConnectionRequest {
                target: "router".into(),
                connection: ConnectionRequest {
                    backend_kind: "router".into(),
                    config: HashMap::new(),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            })
            .build_with_cancel(Some(cancel))
            .await
            .unwrap();

        assert_eq!(counters.backend.load(Ordering::SeqCst), 1);
        assert_eq!(counters.wrapper.load(Ordering::SeqCst), 1);
        assert_eq!(counters.router.load(Ordering::SeqCst), 1);
        assert_eq!(counters.connection.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stack_builder_builds_bottom_up_and_applies_connections() {
        let stack = Stack::builder("wrapper")
            .backend_factory(Arc::new(MockBackendFactory {
                accepts_connections: true,
            }))
            .wrapper_factory(Arc::new(MockWrapperFactory))
            .layer(LayerSpec::wrapper("wrapper", "wrapper", "backend"))
            .layer(LayerSpec::backend("backend", "backend"))
            .connection(LayerConnectionRequest {
                target: "backend".into(),
                connection: ConnectionRequest {
                    backend_kind: "backend".into(),
                    config: HashMap::new(),
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            })
            .build()
            .await
            .unwrap();

        let (snapshot, _) = stack
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.connections[0].id.0, "created");
    }

    #[tokio::test]
    async fn stack_persistence_id_is_schema_scoped_and_explicit_values_win() {
        for eligible in [true, false] {
            for stack_value in [None, Some(""), Some("component one")] {
                for explicit in [None, Some("explicit"), Some("")] {
                    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
                    let config: HashMap<_, _> = explicit
                        .map(|value| (PERSISTENCE_ID_KEY.into(), ConfigValue::String(value.into())))
                        .into_iter()
                        .collect();
                    let request = test_connection_request("backend", "recording", config.clone());
                    let mut builder = Stack::builder("backend")
                        .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                            kind: "recording",
                            config_keys: if eligible {
                                vec![PERSISTENCE_ID_KEY]
                            } else {
                                vec!["unrelated"]
                            },
                            observed: observed.clone(),
                        }))
                        .layer(LayerSpec::backend("backend", "recording"))
                        .connection(request.clone());
                    if let Some(value) = stack_value {
                        builder = builder.persistence_id(value);
                    }
                    let stack = builder.build().await.unwrap();
                    stack
                        .add_connection(Request::new(request.clone()), None)
                        .await
                        .unwrap();
                    stack
                        .replace_connection(
                            Request::new(test_replace_request(request.clone())),
                            None,
                        )
                        .await
                        .unwrap();
                    stack.probe(Request::new(request), None).await.unwrap();

                    let mut expected = config;
                    if eligible
                        && explicit.is_none()
                        && let Some(value) = stack_value.filter(|value| !value.is_empty())
                    {
                        expected
                            .insert(PERSISTENCE_ID_KEY.into(), ConfigValue::String(value.into()));
                    }
                    let observed = observed.lock().unwrap();
                    assert_eq!(observed.len(), 4, "build, runtime add, replace, probe");
                    for request in observed.iter() {
                        assert_eq!(
                            request.connection.config, expected,
                            "eligible={eligible}, stack={stack_value:?}, explicit={explicit:?}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn stack_persistence_id_reaches_registered_kinds_without_layers() {
        for eligible in [false, true] {
            for explicit in [None, Some("explicit"), Some("")] {
                let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
                let unused = Arc::new(std::sync::Mutex::new(Vec::new()));
                let config: HashMap<_, _> = explicit
                    .map(|value| (PERSISTENCE_ID_KEY.into(), ConfigValue::String(value.into())))
                    .into_iter()
                    .collect();
                let request = test_connection_request("wrapper", "registered", config.clone());
                let stack = Stack::builder("wrapper")
                    .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                        kind: "receiver",
                        config_keys: vec![],
                        observed: observed.clone(),
                    }))
                    .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                        kind: "registered",
                        config_keys: if eligible {
                            vec![PERSISTENCE_ID_KEY]
                        } else {
                            vec!["unrelated"]
                        },
                        observed: unused.clone(),
                    }))
                    .wrapper_factory(Arc::new(PassthroughWrapperFactory))
                    .layer(LayerSpec::wrapper("wrapper", "passthrough", "backend"))
                    .layer(LayerSpec::backend("backend", "receiver"))
                    .persistence_id("component")
                    .connection(request.clone())
                    .build()
                    .await
                    .unwrap();
                stack
                    .add_connection(Request::new(request.clone()), None)
                    .await
                    .unwrap();
                stack.probe(Request::new(request), None).await.unwrap();

                let mut expected = config;
                if eligible && explicit.is_none() {
                    expected.insert(
                        PERSISTENCE_ID_KEY.into(),
                        ConfigValue::String("component".into()),
                    );
                }
                let observed = observed.lock().unwrap();
                assert_eq!(observed.len(), 3, "build, runtime add, probe");
                for request in observed.iter() {
                    assert_eq!(
                        request.connection.config, expected,
                        "eligible={eligible}, explicit={explicit:?}"
                    );
                }
                assert!(unused.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn stack_persistence_id_reaches_attached_backends() {
        for wrapped in [false, true] {
            for eligible in [false, true] {
                for explicit in [None, Some("explicit"), Some("")] {
                    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
                    let factory = ConfigRecordingBackendFactory {
                        kind: "recording",
                        config_keys: if eligible {
                            vec![PERSISTENCE_ID_KEY]
                        } else {
                            vec!["unrelated"]
                        },
                        observed: observed.clone(),
                    };
                    let mut attached = factory
                        .create_backend("backend", &LayerConfig::new(), None)
                        .await
                        .unwrap();
                    if wrapped {
                        attached = Arc::new(MinimalWrapper { inner: attached });
                    }
                    let config: HashMap<_, _> = explicit
                        .map(|value| (PERSISTENCE_ID_KEY.into(), ConfigValue::String(value.into())))
                        .into_iter()
                        .collect();
                    let request = test_connection_request("attached", "recording", config.clone());
                    let stack = Stack::builder("attached")
                        .attach("attached", attached)
                        .persistence_id("component")
                        .connection(request.clone())
                        .build()
                        .await
                        .unwrap();
                    stack
                        .add_connection(Request::new(request.clone()), None)
                        .await
                        .unwrap();
                    stack.probe(Request::new(request), None).await.unwrap();

                    let mut expected = config;
                    if eligible && explicit.is_none() {
                        expected.insert(
                            PERSISTENCE_ID_KEY.into(),
                            ConfigValue::String("component".into()),
                        );
                    }
                    let observed = observed.lock().unwrap();
                    assert_eq!(observed.len(), 3, "build, runtime add, probe");
                    for request in observed.iter() {
                        assert_eq!(
                            request.connection.config, expected,
                            "wrapped={wrapped}, eligible={eligible}, explicit={explicit:?}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn outer_stack_persistence_id_precedes_two_attached_stacks() {
        for outer_value in [None, Some(""), Some("host")] {
            for explicit in [None, Some("connection"), Some("")] {
                let mut builder = Stack::builder("router")
                    .router_factory(Arc::new(MockRouterFactory))
                    .layer(LayerSpec::router(
                        "router",
                        "router",
                        vec!["left".into(), "right".into()],
                    ));
                if let Some(value) = outer_value {
                    builder = builder.persistence_id(value);
                }
                let mut components = Vec::new();
                for (name, inner_value) in [("left", "component-a"), ("right", "component-b")] {
                    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
                    let inner = Stack::builder(name)
                        .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                            kind: "recording",
                            config_keys: vec![PERSISTENCE_ID_KEY],
                            observed: observed.clone(),
                        }))
                        .layer(LayerSpec::backend(name, "recording"))
                        .persistence_id(inner_value)
                        .connection(test_connection_request(name, "recording", HashMap::new()))
                        .build()
                        .await
                        .unwrap();
                    let config = explicit
                        .map(|value| (PERSISTENCE_ID_KEY.into(), ConfigValue::String(value.into())))
                        .into_iter()
                        .collect();
                    let request = test_connection_request(name, "recording", config);
                    builder = builder
                        .attach(name, Arc::new(inner))
                        .connection(request.clone());
                    components.push((inner_value, observed, request));
                }
                let stack = builder.build().await.unwrap();
                for (inner_value, observed, request) in components {
                    stack
                        .add_connection(Request::new(request.clone()), None)
                        .await
                        .unwrap();
                    stack.probe(Request::new(request), None).await.unwrap();

                    let expected = explicit
                        .or(outer_value.filter(|value| !value.is_empty()))
                        .unwrap_or(inner_value);
                    let observed = observed.lock().unwrap();
                    assert_eq!(
                        observed.len(),
                        4,
                        "inner build, outer build, runtime add, probe"
                    );
                    assert_eq!(
                        observed[0].connection.config.get(PERSISTENCE_ID_KEY),
                        Some(&ConfigValue::String(inner_value.into())),
                        "connections created before attachment retain the inner Stack id"
                    );
                    for request in &observed[1..] {
                        assert_eq!(
                            request.connection.config.get(PERSISTENCE_ID_KEY),
                            Some(&ConfigValue::String(expected.into())),
                            "outer={outer_value:?}, inner={inner_value}, explicit={explicit:?}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn stack_persistence_id_uses_backend_kind_for_wrapper_targets() {
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let request = test_connection_request("wrapper", "recording", HashMap::new());
        let stack = Stack::builder("wrapper")
            .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                kind: "recording",
                config_keys: vec![PERSISTENCE_ID_KEY],
                observed: observed.clone(),
            }))
            .wrapper_factory(Arc::new(PassthroughWrapperFactory))
            .layer(LayerSpec::wrapper("wrapper", "passthrough", "backend"))
            .layer(LayerSpec::backend("backend", "recording"))
            .persistence_id("component")
            .connection(request.clone())
            .build()
            .await
            .unwrap();
        stack
            .add_connection(Request::new(request.clone()), None)
            .await
            .unwrap();
        stack.probe(Request::new(request), None).await.unwrap();

        let observed = observed.lock().unwrap();
        assert_eq!(observed.len(), 3, "build, runtime add, probe");
        for request in observed.iter() {
            assert_eq!(
                request.connection.config.get(PERSISTENCE_ID_KEY),
                Some(&ConfigValue::String("component".into()))
            );
        }
    }

    #[tokio::test]
    async fn connection_default_persistence_id_wins_over_stack_value() {
        for value in ["default-account", ""] {
            let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
            let defaults =
                HashMap::from([(PERSISTENCE_ID_KEY.into(), ConfigValue::String(value.into()))]);
            let request = test_connection_request("backend", "recording", HashMap::new());
            let stack = Stack::builder("backend")
                .persistence_id("stack-account")
                .connection_config_defaults(defaults.clone())
                .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                    kind: "recording",
                    config_keys: vec![PERSISTENCE_ID_KEY],
                    observed: observed.clone(),
                }))
                .layer(LayerSpec::backend("backend", "recording"))
                .connection(request.clone())
                .build()
                .await
                .unwrap();
            stack
                .add_connection(Request::new(request.clone()), None)
                .await
                .unwrap();
            stack.probe(Request::new(request), None).await.unwrap();

            let observed = observed.lock().unwrap();
            assert_eq!(observed.len(), 3, "build, runtime add, probe");
            for request in observed.iter() {
                assert_eq!(request.connection.config, defaults);
            }
        }
    }

    #[tokio::test]
    async fn attached_only_persistence_id_ignores_ineligible_host_defaults() {
        for value in ["default-account", ""] {
            let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
            let factory = ConfigRecordingBackendFactory {
                kind: "recording",
                config_keys: vec![PERSISTENCE_ID_KEY],
                observed: observed.clone(),
            };
            let attached = factory
                .create_backend("attached", &LayerConfig::new(), None)
                .await
                .unwrap();
            let defaults =
                HashMap::from([(PERSISTENCE_ID_KEY.into(), ConfigValue::String(value.into()))]);
            let request = test_connection_request("attached", "recording", HashMap::new());
            let stack = Stack::builder("attached")
                .attach("attached", attached.clone())
                .persistence_id("component")
                .connection_config_defaults(defaults.clone())
                .connection(request.clone())
                .build()
                .await
                .unwrap();
            stack
                .add_connection(Request::new(request.clone()), None)
                .await
                .unwrap();
            stack.probe(Request::new(request), None).await.unwrap();

            for explicit in [value, "explicit", ""] {
                let request = test_connection_request(
                    "attached",
                    "recording",
                    HashMap::from([(
                        PERSISTENCE_ID_KEY.into(),
                        ConfigValue::String(explicit.into()),
                    )]),
                );
                assert_eq!(
                    stack
                        .add_connection(Request::new(request.clone()), None)
                        .await
                        .unwrap_err()
                        .code(),
                    ErrorCode::InvalidArgument
                );
                assert_eq!(
                    stack
                        .probe(Request::new(request.clone()), None)
                        .await
                        .unwrap_err()
                        .code(),
                    ErrorCode::InvalidArgument
                );
                let error = Stack::builder("attached")
                    .attach("attached", attached.clone())
                    .persistence_id("component")
                    .connection_config_defaults(defaults.clone())
                    .connection(request)
                    .build()
                    .await
                    .err()
                    .expect("explicit values conflict even when the default is ineligible");
                assert_eq!(error.code(), ErrorCode::InvalidArgument);
            }

            let observed = observed.lock().unwrap();
            assert_eq!(observed.len(), 3, "build, runtime add, probe");
            for request in observed.iter() {
                assert_eq!(
                    request.connection.config,
                    HashMap::from([(
                        PERSISTENCE_ID_KEY.into(),
                        ConfigValue::String("component".into()),
                    )]),
                );
            }
        }
    }

    #[tokio::test]
    async fn invalid_stack_persistence_id_precedes_graph_validation_and_instantiation() {
        for value in [
            " account",
            "account ",
            "\taccount",
            "account\n",
            " ",
            "\u{a0}account",
        ] {
            for root in ["backend", "missing"] {
                let creates = Arc::new(AtomicUsize::new(0));
                let error = Stack::builder(root)
                    .persistence_id(value)
                    .backend_factory(Arc::new(CountingBackendFactory {
                        creates: creates.clone(),
                    }))
                    .layer(LayerSpec::backend("backend", "backend"))
                    .connection(test_connection_request(
                        "backend",
                        "backend",
                        HashMap::new(),
                    ))
                    .build()
                    .await
                    .err()
                    .expect("invalid persistence id must fail the build");
                assert_eq!(error.code(), ErrorCode::InvalidArgument);
                assert_eq!(
                    error.message(),
                    validate_persistence_id(value).unwrap_err().message()
                );
                assert_eq!(creates.load(Ordering::SeqCst), 0);
            }
        }
    }

    #[tokio::test]
    async fn empty_stack_persistence_id_matches_an_unset_value() {
        let mut configs = Vec::new();
        for stack_value in [None, Some("")] {
            let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
            let config = HashMap::from([("verify_tls".into(), ConfigValue::Bool(true))]);
            let request = test_connection_request("backend", "recording", config.clone());
            let mut builder = Stack::builder("backend")
                .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                    kind: "recording",
                    config_keys: vec!["persistence_id", "verify_tls"],
                    observed: observed.clone(),
                }))
                .layer(LayerSpec::backend("backend", "recording"))
                .connection(request.clone());
            if let Some(value) = stack_value {
                builder = builder.persistence_id(value);
            }
            let stack = builder.build().await.unwrap();
            stack
                .add_connection(Request::new(request.clone()), None)
                .await
                .unwrap();
            stack.probe(Request::new(request), None).await.unwrap();

            let observed = observed.lock().unwrap();
            assert_eq!(observed.len(), 3, "build, runtime add, probe");
            for request in observed.iter() {
                assert_eq!(request.connection.config, config);
            }
            configs.push(
                observed
                    .iter()
                    .map(|request| request.connection.config.clone())
                    .collect::<Vec<_>>(),
            );
        }
        assert_eq!(configs[0], configs[1]);
    }

    #[tokio::test]
    async fn padded_stack_persistence_id_rejects_before_connections_reach_backend() {
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let error = Stack::builder("backend")
            .persistence_id(" padded ")
            .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                kind: "recording",
                config_keys: vec!["persistence_id"],
                observed: observed.clone(),
            }))
            .layer(LayerSpec::backend("backend", "recording"))
            .connection(test_connection_request(
                "backend",
                "recording",
                HashMap::new(),
            ))
            .build()
            .await
            .err()
            .expect("padded persistence id must fail the build");

        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(error.message().contains("persistence_id"));
        assert!(observed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn connection_config_defaults_reach_declared_and_runtime_connections() {
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let defaults = test_connection_defaults();
        let stack = Stack::builder("backend")
            .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                kind: "declaring-backend",
                config_keys: vec!["cache_url", "verify_tls"],
                observed: observed.clone(),
            }))
            .layer(LayerSpec::backend("backend", "declaring-backend"))
            .connection(test_connection_request(
                "backend",
                "declaring-backend",
                HashMap::new(),
            ))
            .connection_config_defaults(defaults.clone())
            .build()
            .await
            .unwrap();

        stack
            .add_connection(
                Request::new(test_connection_request(
                    "backend",
                    "declaring-backend",
                    HashMap::new(),
                )),
                None,
            )
            .await
            .unwrap();

        let observed = observed.lock().unwrap();
        assert_eq!(observed.len(), 2);
        assert_eq!(observed[0].connection.config, defaults);
        assert_eq!(observed[1].connection.config, defaults);
    }

    #[tokio::test]
    async fn probe_and_replace_inherit_and_enforce_the_same_host_defaults_as_add() {
        for keys in [vec!["cache_url", "verify_tls"], vec!["cache_url"]] {
            let eligible = keys.len() == 2;
            let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
            let defaults = test_connection_defaults();
            let stack = Stack::builder("backend")
                .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                    kind: "recording",
                    config_keys: keys,
                    observed: observed.clone(),
                }))
                .layer(LayerSpec::backend("backend", "recording"))
                .connection_config_defaults(defaults.clone())
                .build()
                .await
                .unwrap();
            stack
                .probe(
                    Request::new(test_connection_request(
                        "backend",
                        "recording",
                        HashMap::new(),
                    )),
                    None,
                )
                .await
                .unwrap();
            let expected = if eligible { defaults } else { HashMap::new() };
            assert_eq!(observed.lock().unwrap()[0].connection.config, expected);
            stack
                .replace_connection(
                    Request::new(test_replace_request(test_connection_request(
                        "backend",
                        "recording",
                        HashMap::new(),
                    ))),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(observed.lock().unwrap()[1].connection.config, expected);
            let error = stack
                .probe(
                    Request::new(test_connection_request(
                        "backend",
                        "recording",
                        HashMap::from([("verify_tls".into(), ConfigValue::Bool(true))]),
                    )),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            let error = stack
                .replace_connection(
                    Request::new(test_replace_request(test_connection_request(
                        "backend",
                        "recording",
                        HashMap::from([("verify_tls".into(), ConfigValue::Bool(true))]),
                    ))),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                observed.lock().unwrap().len(),
                2,
                "the rejected requests never reach the backend"
            );
        }
    }

    #[tokio::test]
    async fn connection_config_defaults_skip_kinds_missing_any_declared_key() {
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stack = Stack::builder("backend")
            .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                kind: "non-declaring-backend",
                config_keys: vec!["cache_url"],
                observed: observed.clone(),
            }))
            .layer(LayerSpec::backend("backend", "non-declaring-backend"))
            .connection(test_connection_request(
                "backend",
                "non-declaring-backend",
                HashMap::new(),
            ))
            .connection_config_defaults(test_connection_defaults())
            .build()
            .await
            .unwrap();

        stack
            .add_connection(
                Request::new(test_connection_request(
                    "backend",
                    "non-declaring-backend",
                    HashMap::new(),
                )),
                None,
            )
            .await
            .unwrap();

        let observed = observed.lock().unwrap();
        assert_eq!(observed.len(), 2);
        assert!(observed[0].connection.config.is_empty());
        assert!(observed[1].connection.config.is_empty());
    }

    /// A connection that spells a host-default key itself is refused — declared
    /// or runtime, declaring kind or not. The host owns those keys; two
    /// spellings of one policy must never resolve by one silently winning.
    #[tokio::test]
    async fn connection_config_setting_a_host_default_key_is_refused() {
        // Declared: the build itself fails, before any backend sees a request.
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let error = Stack::builder("backend")
            .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                kind: "declaring-backend",
                config_keys: vec!["cache_url", "verify_tls"],
                observed: observed.clone(),
            }))
            .layer(LayerSpec::backend("backend", "declaring-backend"))
            .connection(test_connection_request(
                "backend",
                "declaring-backend",
                HashMap::from([(
                    "cache_url".to_string(),
                    ConfigValue::String("http://declared.example".into()),
                )]),
            ))
            .connection_config_defaults(test_connection_defaults())
            .build()
            .await
            .err()
            .expect("a declared connection spelling a host default must fail the build");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(
            error.message().contains("cache_url"),
            "the refusal must name the offending key: {}",
            error.message()
        );
        assert!(
            observed.lock().unwrap().is_empty(),
            "the refusal must land before the backend sees the connection"
        );

        // Runtime: the same refusal from `add_connection`, and equally for a
        // kind that does not declare the keys — it would never receive the
        // defaults, but the operator still wrote two spellings.
        for (kind, config_keys) in [
            ("declaring-backend", vec!["cache_url", "verify_tls"]),
            ("non-declaring-backend", vec!["cache_url"]),
        ] {
            let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
            let stack = Stack::builder("backend")
                .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                    kind,
                    config_keys,
                    observed: observed.clone(),
                }))
                .layer(LayerSpec::backend("backend", kind))
                .connection_config_defaults(test_connection_defaults())
                .build()
                .await
                .unwrap();

            let error = stack
                .add_connection(
                    Request::new(test_connection_request(
                        "backend",
                        kind,
                        HashMap::from([("verify_tls".to_string(), ConfigValue::Bool(true))]),
                    )),
                    None,
                )
                .await
                .expect_err("a runtime connection spelling a host default must be refused");
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{kind}");
            assert!(
                error.message().contains("verify_tls"),
                "{kind}: the refusal must name the offending key: {}",
                error.message()
            );
            assert!(
                observed.lock().unwrap().is_empty(),
                "{kind}: the refusal must land before the backend sees the connection"
            );
        }
    }

    /// A wrapper that overrides only `inner_layer` (plus the
    /// required `name`/`descriptor`) must delegate every pass-through slot to
    /// its inner layer through the trait defaults — no bespoke method bodies.
    struct MinimalWrapper {
        inner: LayerHandle,
    }

    #[async_trait]
    impl Layer for MinimalWrapper {
        fn name(&self) -> &str {
            "minimal-wrapper"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("minimal-wrapper", LayerType::Wrapper, false)
        }

        fn inner_layer(&self) -> Option<&LayerHandle> {
            Some(&self.inner)
        }
    }

    #[tokio::test]
    async fn replace_connection_leaf_default_is_unsupported() {
        let leaf = StreamRecordingLayer {
            observed_prefix: std::sync::Mutex::new(None),
        };
        let error = leaf
            .replace_connection(
                Request::new(test_replace_request(test_connection_request(
                    "stream-recorder",
                    "stream-recorder",
                    HashMap::new(),
                ))),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert!(error.message().contains("replace_connection"));
    }

    #[tokio::test]
    async fn replace_connection_forwards_request_cancellation_and_error_through_stack_and_wrapper()
    {
        struct ReplaceRecorder {
            expected: Request<ReplaceConnectionRequest>,
        }

        #[async_trait]
        impl Layer for ReplaceRecorder {
            fn name(&self) -> &str {
                "replace-recorder"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor("replace-recorder", LayerType::Backend, true)
            }

            async fn replace_connection(
                &self,
                request: Request<ReplaceConnectionRequest>,
                cancel: Option<CancellationToken>,
            ) -> Result<Connection> {
                assert_eq!(request, self.expected);
                cancel
                    .expect("cancellation token reaches the owner")
                    .cancel();
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "replacement denied",
                ))
            }
        }

        let mut request = Request::new(test_replace_request(test_connection_request(
            "replace-recorder",
            "replace-recorder",
            HashMap::from([("endpoint".into(), ConfigValue::String("test://new/".into()))]),
        )));
        request.extensions.insert("trace", b"replace".to_vec());
        request.input.connection.credentials.fields.insert(
            "token".into(),
            SecretValue::Bytes(SecretBytes(b"successor-secret".to_vec())),
        );
        request.input.connection.persist = true;
        request.input.connection.display_name = Some("successor".into());
        let wrapper = Arc::new(MinimalWrapper {
            inner: Arc::new(ReplaceRecorder {
                expected: request.clone(),
            }),
        });
        let stack = Stack::builder("wrapper")
            .attach("wrapper", wrapper)
            .build()
            .await
            .unwrap();
        let cancel = CancellationToken::new();
        let error = stack
            .replace_connection(request, Some(cancel.clone()))
            .await
            .unwrap_err();
        assert!(cancel.is_cancelled());
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert_eq!(error.message(), "replacement denied");
    }

    /// Records every operational-slot invocation and answers with a
    /// `NotFound` sentinel, so a delegated call is distinguishable from the
    /// `Unsupported` a missed delegation (leaf default) would produce.
    #[derive(Default)]
    struct RecordingLayer {
        calls: std::sync::Mutex<Vec<&'static str>>,
    }

    impl RecordingLayer {
        fn record<T>(&self, slot: &'static str) -> Result<T> {
            self.calls.lock().unwrap().push(slot);
            Err(Error::new(ErrorCode::NotFound, "recorded"))
        }
    }

    macro_rules! recording_layer_impl {
        ($(($method:ident, $request:ty, $response:ty)),* $(,)?) => {
            #[async_trait]
            impl Layer for RecordingLayer {
                fn name(&self) -> &str {
                    "recorder"
                }

                fn descriptor(&self) -> LayerKindDescriptor {
                    descriptor("recorder", LayerType::Backend, true)
                }

                async fn root_info_for(
                    &self,
                    _url: &Url,
                    _cx: &Extensions,
                    _cancel: Option<CancellationToken>,
                ) -> Result<RootInfo> {
                    self.record("root_info_for")
                }

                async fn list_address_roots(
                    &self,
                    _cx: &Extensions,
                    _cancel: Option<CancellationToken>,
                ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
                    self.record("list_address_roots")
                }

                async fn list_connections(
                    &self,
                    _cx: &Extensions,
                    _cancel: Option<CancellationToken>,
                ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
                    self.record("list_connections")
                }

                $(
                    async fn $method(
                        &self,
                        _request: Request<$request>,
                        _cancel: Option<CancellationToken>,
                    ) -> Result<$response> {
                        self.record(stringify!($method))
                    }
                )*
            }
        };
    }

    recording_layer_impl!(
        (stat, StatRequest, ObjectInfo),
        (read, ReadRequest, ReadResult),
        (write, WriteRequest, WriteResult),
        (write_stream, WriteRequest, WriteResult),
        (write_redirect, WriteRequest, WriteRedirectBatch),
        (continue_write, ContinueWriteRequest, WriteStep),
        (delete, DeleteRequest, ()),
        (copy, CopyRequest, WriteStep),
        (rename, RenameRequest, ()),
        (update_metadata, UpdateMetadataRequest, BackendItemInfo),
        (check_access, CheckAccessRequest, AccessDecision),
        (materialize, ReadRequest, LocalDelegate),
        (list_stream, ListRequest, ListStream),
        (list_versions, ListVersionsRequest, ListStream),
        (get_latest_version, ReadRequest, ObjectInfo),
        (watch_directory, WatchDirectoryRequest, ChangeStream),
        (create_directory, CreateDirectoryRequest, BackendItemInfo),
        (delete_directory, DeleteDirectoryRequest, ()),
        (probe, LayerConnectionRequest, Connection),
        (add_connection, LayerConnectionRequest, Connection),
        (remove_connection, ConnectionKey, ()),
        (
            update_connection_credentials,
            UpdateConnectionCredentialsRequest,
            Connection
        ),
        (
            update_connection_attributes,
            UpdateConnectionAttributesRequest,
            Connection
        ),
        (
            authenticate_connection,
            AuthenticateRequest,
            AuthEventStream
        ),
    );

    #[tokio::test]
    async fn wrapper_defaults_delegate_every_pass_through_slot_to_inner() {
        let recorder = Arc::new(RecordingLayer::default());
        let wrapper = MinimalWrapper {
            inner: recorder.clone(),
        };

        let url = || Url::parse("test://root/obj").unwrap();
        let read = || ReadRequest {
            address: url(),
            options: ReadOptions::default(),
        };
        let write = || WriteRequest {
            address: url(),
            body: Body::Bytes(Vec::new()),
            options: WriteOptions::default(),
        };
        let connection = || LayerConnectionRequest {
            target: "recorder".into(),
            connection: ConnectionRequest {
                backend_kind: "recorder".into(),
                config: HashMap::new(),
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            },
        };
        let key = || ConnectionKey {
            target: "recorder".into(),
            id: ConnectionId("c1".into()),
        };

        // Every pass-through slot, driven through the wrapper in the frozen
        // vtable slot order, must reach the recorder (the `NotFound` sentinel;
        // a missed delegation would surface the leaf `Unsupported` default).
        let sentinel = ErrorCode::NotFound;
        assert_eq!(
            wrapper
                .root_info_for(&url(), &Extensions::new(), None)
                .await
                .unwrap_err()
                .code(),
            sentinel
        );
        let code = match wrapper.list_address_roots(&Extensions::new(), None).await {
            Ok(_) => panic!("`list_address_roots` unexpectedly succeeded"),
            Err(err) => err.code(),
        };
        assert_eq!(code, sentinel, "`list_address_roots` did not delegate");
        macro_rules! assert_delegates {
            ($method:ident, $request:expr) => {
                let code = match wrapper.$method(Request::new($request), None).await {
                    Ok(_) => panic!(concat!(
                        "`",
                        stringify!($method),
                        "` unexpectedly succeeded"
                    )),
                    Err(err) => err.code(),
                };
                assert_eq!(
                    code, sentinel,
                    concat!("`", stringify!($method), "` did not delegate"),
                );
            };
        }
        assert_delegates!(
            stat,
            StatRequest {
                address: url(),
                options: StatOptions::default(),
            }
        );
        assert_delegates!(read, read());
        assert_delegates!(write, write());
        assert_delegates!(write_stream, write());
        assert_delegates!(write_redirect, write());
        assert_delegates!(
            continue_write,
            ContinueWriteRequest {
                address: url(),
                redirects: WriteRedirectBatch {
                    continuation: Vec::new(),
                    redirects: Vec::new(),
                },
                results: RedirectResultBatch {
                    results: Vec::new(),
                },
            }
        );
        assert_delegates!(
            delete,
            DeleteRequest {
                address: url(),
                options: DeleteOptions::default(),
            }
        );
        assert_delegates!(
            copy,
            CopyRequest {
                source: url(),
                destination: url(),
                options: CopyOptions::default(),
            }
        );
        assert_delegates!(
            rename,
            RenameRequest {
                source: url(),
                destination: url(),
                options: RenameOptions::default(),
            }
        );
        assert_delegates!(
            update_metadata,
            UpdateMetadataRequest {
                address: url(),
                options: UpdateMetadataOptions::default(),
            }
        );
        assert_delegates!(
            check_access,
            CheckAccessRequest {
                address: url(),
                operations: AccessOps::default(),
            }
        );
        assert_delegates!(materialize, read());
        assert_delegates!(
            list_stream,
            ListRequest {
                prefix: url(),
                options: ListOptions::default(),
            }
        );
        assert_delegates!(
            list_versions,
            ListVersionsRequest {
                address: url(),
                options: ListVersionsOptions::default(),
            }
        );
        assert_delegates!(get_latest_version, read());
        assert_delegates!(
            watch_directory,
            WatchDirectoryRequest {
                prefix: url(),
                options: WatchDirectoryOptions::default(),
            }
        );
        assert_delegates!(
            create_directory,
            CreateDirectoryRequest {
                address: url(),
                options: CreateDirectoryOptions::default(),
            }
        );
        assert_delegates!(
            delete_directory,
            DeleteDirectoryRequest {
                address: url(),
                options: DeleteDirectoryOptions,
            }
        );
        assert_delegates!(probe, connection());
        assert_delegates!(add_connection, connection());
        assert_delegates!(remove_connection, key());
        let code = match wrapper.list_connections(&Extensions::new(), None).await {
            Ok(_) => panic!("`list_connections` unexpectedly succeeded"),
            Err(err) => err.code(),
        };
        assert_eq!(code, sentinel, "`list_connections` did not delegate");
        assert_delegates!(
            update_connection_credentials,
            UpdateConnectionCredentialsRequest {
                key: key(),
                credentials: SecretBundle::default(),
            }
        );
        assert_delegates!(
            update_connection_attributes,
            UpdateConnectionAttributesRequest {
                key: key(),
                patch: AttributePatch::default(),
            }
        );
        assert_delegates!(
            authenticate_connection,
            AuthenticateRequest {
                key: key(),
                capability: InteractiveAuthCapability::None,
                auto_open_browser: false,
            }
        );

        // The recorder saw exactly the slots above, in order.
        assert_eq!(
            *recorder.calls.lock().unwrap(),
            vec![
                "root_info_for",
                "list_address_roots",
                "stat",
                "read",
                "write",
                "write_stream",
                "write_redirect",
                "continue_write",
                "delete",
                "copy",
                "rename",
                "update_metadata",
                "check_access",
                "materialize",
                "list_stream",
                "list_versions",
                "get_latest_version",
                "watch_directory",
                "create_directory",
                "delete_directory",
                "probe",
                "add_connection",
                "remove_connection",
                "list_connections",
                "update_connection_credentials",
                "update_connection_attributes",
                "authenticate_connection",
            ],
        );

        // Structural defaults compose the wrapper with the inner layer.
        assert_eq!(wrapper.owned_targets(), vec!["recorder".to_string()]);
        let kinds: Vec<String> = wrapper
            .list_kinds(&Extensions::new())
            .unwrap()
            .into_iter()
            .map(|kind| kind.kind)
            .collect();
        assert_eq!(kinds, vec!["minimal-wrapper", "recorder"]);

        // A leaf without an inner layer keeps the `Unsupported` default, so a
        // backend that opts out of a slot is untouched by the delegation hook.
        let leaf = MockLayer::new("leaf", descriptor("leaf", LayerType::Backend, false));
        assert_eq!(
            leaf.stat(
                Request::new(StatRequest {
                    address: url(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err()
            .code(),
            ErrorCode::Unsupported,
        );
    }

    /// `Stack` presents the root layer's identity (`name`/`descriptor`
    /// mirror `root`), so its `owned_targets`/`list_kinds` must not
    /// self-prepend the way the wrapper delegation defaults do — that would
    /// double-count the root layer.
    #[test]
    fn stack_presents_root_identity_without_adding_a_layer() {
        let recorder: LayerHandle = Arc::new(RecordingLayer::default());
        let stack = Stack {
            product_identity: Default::default(),
            spec: StackSpec::new("recorder"),
            root: recorder,
            connection_defaults: ConnectionDefaults::default(),
            persistence_id: None,
        };
        assert_eq!(stack.owned_targets(), vec!["recorder".to_string()]);
        let kinds: Vec<String> = stack
            .list_kinds(&Extensions::new())
            .unwrap()
            .into_iter()
            .map(|kind| kind.kind)
            .collect();
        assert_eq!(kinds, vec!["recorder".to_string()]);
    }

    struct MockLayer {
        name: String,
        descriptor: LayerKindDescriptor,
        inner: Option<LayerHandle>,
        children: Vec<LayerHandle>,
        connection_cancel_observer: Option<Arc<CancelCounters>>,
        connections: std::sync::Mutex<Vec<Connection>>,
    }

    impl MockLayer {
        fn new(name: &str, descriptor: LayerKindDescriptor) -> Self {
            Self {
                name: name.into(),
                descriptor,
                inner: None,
                children: Vec::new(),
                connection_cancel_observer: None,
                connections: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn with_inner(name: &str, descriptor: LayerKindDescriptor, inner: LayerHandle) -> Self {
            Self {
                name: name.into(),
                descriptor,
                inner: Some(inner),
                children: Vec::new(),
                connection_cancel_observer: None,
                connections: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn with_children(
            name: &str,
            descriptor: LayerKindDescriptor,
            children: Vec<LayerHandle>,
        ) -> Self {
            Self {
                name: name.into(),
                descriptor,
                inner: None,
                children,
                connection_cancel_observer: None,
                connections: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn with_connection_cancel_observer(
            name: &str,
            descriptor: LayerKindDescriptor,
            observer: Arc<CancelCounters>,
            children: Vec<LayerHandle>,
        ) -> Self {
            Self {
                name: name.into(),
                descriptor,
                inner: None,
                children,
                connection_cancel_observer: Some(observer),
                connections: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl Layer for MockLayer {
        fn name(&self) -> &str {
            &self.name
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            self.descriptor.clone()
        }

        fn owned_targets(&self) -> Vec<String> {
            let mut targets = if self.descriptor.accepts_connections {
                vec![self.name.clone()]
            } else {
                Vec::new()
            };
            if let Some(inner) = &self.inner {
                targets.extend(inner.owned_targets());
            }
            for child in &self.children {
                targets.extend(child.owned_targets());
            }
            targets
        }

        async fn probe(
            &self,
            request: Request<LayerConnectionRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            for child in &self.children {
                if child
                    .owned_targets()
                    .iter()
                    .any(|target| target == &request.input.target)
                {
                    return child.probe(request, cancel).await;
                }
            }
            Err(unsupported("probe"))
        }

        async fn add_connection(
            &self,
            request: Request<LayerConnectionRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            if cancel.is_some()
                && let Some(observer) = &self.connection_cancel_observer
            {
                observer.connection.fetch_add(1, Ordering::SeqCst);
            }
            if self.name != request.input.target {
                if let Some(inner) = &self.inner {
                    return inner.add_connection(request, cancel).await;
                }
                for child in &self.children {
                    if child
                        .owned_targets()
                        .iter()
                        .any(|target| target == &request.input.target)
                    {
                        return child.add_connection(request, cancel).await;
                    }
                }
                return Err(Error::new(ErrorCode::NotFound, "target not found"));
            }
            let connection = Connection {
                id: ConnectionId("created".into()),
                backend_kind: request.input.connection.backend_kind,
                display_name: "created".into(),
                source: ConnectionSource::Runtime { persisted: false },
                capabilities: Capabilities::empty(),
                current_addresses: Vec::new(),
                auth_state: ConnectionAuthState::Anonymous,
                last_probed: None,
                user_metadata: UserMetadata::new(),
                owning_target: None,
                access_mode: None,
                visible: None,
                realm: None,
            };
            self.connections.lock().unwrap().push(connection.clone());
            Ok(connection)
        }

        async fn list_connections(
            &self,
            cx: &Extensions,
            cancel: Option<CancellationToken>,
        ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
            // Snapshot the local connections and drop the guard before any
            // `await` so the future stays `Send`.
            let mut connections = self.connections.lock().unwrap().clone();
            if let Some(inner) = &self.inner {
                connections.extend(
                    inner
                        .list_connections(cx, cancel.clone())
                        .await?
                        .0
                        .connections,
                );
            }
            for child in &self.children {
                connections.extend(
                    child
                        .list_connections(cx, cancel.clone())
                        .await?
                        .0
                        .connections,
                );
            }
            Ok((
                ConnectionSnapshot {
                    connections,
                    updates: false,
                },
                None,
            ))
        }
    }

    struct CountingBackendFactory {
        creates: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl BackendFactory for CountingBackendFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("backend", LayerType::Backend, false)
        }

        async fn create_backend(
            &self,
            name: &str,
            _config: &LayerConfig,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            self.creates.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(MockLayer::new(name, self.descriptor())))
        }
    }

    #[derive(Default)]
    struct CancelCounters {
        backend: AtomicUsize,
        wrapper: AtomicUsize,
        router: AtomicUsize,
        connection: AtomicUsize,
    }

    struct CancelBackendFactory {
        counters: Arc<CancelCounters>,
    }

    #[async_trait]
    impl BackendFactory for CancelBackendFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("backend", LayerType::Backend, false)
        }

        async fn create_backend(
            &self,
            name: &str,
            _config: &LayerConfig,
            cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            if cancel.is_some() {
                self.counters.backend.fetch_add(1, Ordering::SeqCst);
            }
            Ok(Arc::new(MockLayer::new(name, self.descriptor())))
        }
    }

    struct CancelWrapperFactory {
        counters: Arc<CancelCounters>,
    }

    #[async_trait]
    impl WrapperFactory for CancelWrapperFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("wrapper", LayerType::Wrapper, false)
        }

        async fn create_wrapper(
            &self,
            name: &str,
            _config: &LayerConfig,
            inner: LayerHandle,
            cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            if cancel.is_some() {
                self.counters.wrapper.fetch_add(1, Ordering::SeqCst);
            }
            Ok(Arc::new(MockLayer::with_inner(
                name,
                self.descriptor(),
                inner,
            )))
        }
    }

    struct CancelRouterFactory {
        counters: Arc<CancelCounters>,
    }

    #[async_trait]
    impl RouterFactory for CancelRouterFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("router", LayerType::Router, false)
        }

        async fn create_router(
            &self,
            name: &str,
            _config: &LayerConfig,
            children: Vec<LayerHandle>,
            cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            if cancel.is_some() {
                self.counters.router.fetch_add(1, Ordering::SeqCst);
            }
            Ok(Arc::new(MockLayer::with_connection_cancel_observer(
                name,
                self.descriptor(),
                self.counters.clone(),
                children,
            )))
        }
    }

    struct MockBackendFactory {
        accepts_connections: bool,
    }

    struct ConfigRecordingBackendFactory {
        kind: &'static str,
        config_keys: Vec<&'static str>,
        observed: Arc<std::sync::Mutex<Vec<LayerConnectionRequest>>>,
    }

    #[async_trait]
    impl BackendFactory for ConfigRecordingBackendFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            let mut descriptor = descriptor(self.kind, LayerType::Backend, true);
            descriptor.config_schema = self
                .config_keys
                .iter()
                .map(|key| ConfigField {
                    key: (*key).to_string(),
                    display_name: (*key).to_string(),
                    kind: ConfigFieldKind::Text,
                    required: false,
                    default: None,
                    help: None,
                    example: None,
                    group: None,
                    advanced: false,
                })
                .collect();
            descriptor
        }

        async fn create_backend(
            &self,
            name: &str,
            _config: &LayerConfig,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            Ok(Arc::new(ConfigRecordingLayer {
                name: name.to_string(),
                descriptor: self.descriptor(),
                observed: self.observed.clone(),
            }))
        }
    }

    struct ConfigRecordingLayer {
        name: String,
        descriptor: LayerKindDescriptor,
        observed: Arc<std::sync::Mutex<Vec<LayerConnectionRequest>>>,
    }

    #[async_trait]
    impl Layer for ConfigRecordingLayer {
        fn name(&self) -> &str {
            &self.name
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            self.descriptor.clone()
        }

        fn owned_targets(&self) -> Vec<String> {
            vec![self.name.clone()]
        }

        async fn probe(
            &self,
            request: Request<LayerConnectionRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            self.add_connection(request, cancel).await
        }

        async fn replace_connection(
            &self,
            request: Request<ReplaceConnectionRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            self.add_connection(
                Request {
                    extensions: request.extensions,
                    input: LayerConnectionRequest {
                        target: request.input.key.target,
                        connection: request.input.connection,
                    },
                },
                cancel,
            )
            .await
        }

        async fn add_connection(
            &self,
            request: Request<LayerConnectionRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            self.observed.lock().unwrap().push(request.input.clone());
            Ok(Connection {
                id: ConnectionId("recorded".into()),
                backend_kind: request.input.connection.backend_kind,
                display_name: "recorded".into(),
                source: ConnectionSource::Runtime { persisted: false },
                capabilities: Capabilities::empty(),
                current_addresses: Vec::new(),
                auth_state: ConnectionAuthState::Anonymous,
                last_probed: None,
                user_metadata: UserMetadata::new(),
                owning_target: None,
                access_mode: None,
                visible: None,
                realm: None,
            })
        }
    }

    #[tokio::test]
    async fn flat_cache_keys_are_refused_without_host_defaults() {
        use crate::content_cache::{TLS_VERIFY_KEY, URL_KEY};
        for key in [URL_KEY, TLS_VERIFY_KEY] {
            let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
            let factory = Arc::new(ConfigRecordingBackendFactory {
                kind: "custom",
                config_keys: vec![URL_KEY, TLS_VERIFY_KEY],
                observed: observed.clone(),
            });
            let request = test_connection_request(
                "backend",
                "custom",
                HashMap::from([(key.into(), ConfigValue::String("forbidden".into()))]),
            );
            let stack = Stack::builder("backend")
                .backend_factory(factory.clone())
                .layer(LayerSpec::backend("backend", "custom"))
                .build()
                .await
                .unwrap();
            assert_eq!(
                stack
                    .add_connection(Request::new(request.clone()), None)
                    .await
                    .unwrap_err()
                    .code(),
                ErrorCode::InvalidArgument
            );
            assert_eq!(
                stack
                    .probe(Request::new(request.clone()), None)
                    .await
                    .unwrap_err()
                    .code(),
                ErrorCode::InvalidArgument
            );
            assert_eq!(
                stack
                    .replace_connection(Request::new(test_replace_request(request.clone())), None)
                    .await
                    .unwrap_err()
                    .code(),
                ErrorCode::InvalidArgument
            );
            let error = Stack::builder("backend")
                .backend_factory(factory)
                .layer(LayerSpec::backend("backend", "custom"))
                .connection(request)
                .build()
                .await
                .err()
                .unwrap();
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert!(observed.lock().unwrap().is_empty());
        }
    }

    /// Product identity, persistence id, and connection defaults reach every
    /// prepared connection together. Each preserves the others' keys: a caller-spelled
    /// product identity key is overridden rather than refused, and a
    /// caller-spelled cache key is still refused with an identity declared.
    #[tokio::test]
    async fn product_identity_and_connection_defaults_compose() {
        use crate::product_identity::{PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY};
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let defaults = test_connection_defaults();
        let stack = Stack::builder("backend")
            .product_identity(Some("Kit".into()), Some("107.1".into()))
            .persistence_id("component")
            .backend_factory(Arc::new(ConfigRecordingBackendFactory {
                kind: "declaring-backend",
                config_keys: vec!["cache_url", "verify_tls", PERSISTENCE_ID_KEY],
                observed: observed.clone(),
            }))
            .layer(LayerSpec::backend("backend", "declaring-backend"))
            .connection(test_connection_request(
                "backend",
                "declaring-backend",
                HashMap::new(),
            ))
            .connection_config_defaults(defaults.clone())
            .build()
            .await
            .unwrap();

        let caller = HashMap::from([(
            PRODUCT_NAME_KEY.to_string(),
            ConfigValue::String("CallerOverride".into()),
        )]);
        stack
            .add_connection(
                Request::new(test_connection_request(
                    "backend",
                    "declaring-backend",
                    caller.clone(),
                )),
                None,
            )
            .await
            .unwrap();
        stack
            .probe(
                Request::new(test_connection_request(
                    "backend",
                    "declaring-backend",
                    caller.clone(),
                )),
                None,
            )
            .await
            .unwrap();
        stack
            .replace_connection(
                Request::new(test_replace_request(test_connection_request(
                    "backend",
                    "declaring-backend",
                    caller,
                ))),
                None,
            )
            .await
            .unwrap();

        let mut expected = defaults;
        expected.insert(
            PERSISTENCE_ID_KEY.into(),
            ConfigValue::String("component".into()),
        );
        expected.insert(
            PRODUCT_NAME_KEY.to_string(),
            ConfigValue::String("Kit".into()),
        );
        expected.insert(
            PRODUCT_VERSION_KEY.to_string(),
            ConfigValue::String("107.1".into()),
        );
        {
            let observed = observed.lock().unwrap();
            assert_eq!(observed.len(), 4, "declared, runtime, probe and replace");
            for request in observed.iter() {
                assert_eq!(request.connection.config, expected);
            }
        }

        let error = stack
            .add_connection(
                Request::new(test_connection_request(
                    "backend",
                    "declaring-backend",
                    HashMap::from([(
                        crate::content_cache::URL_KEY.to_string(),
                        ConfigValue::String("http://hand-set.example".into()),
                    )]),
                )),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            observed.lock().unwrap().len(),
            4,
            "the refused connection never reaches the backend"
        );
    }

    fn test_replace_request(request: LayerConnectionRequest) -> ReplaceConnectionRequest {
        ReplaceConnectionRequest {
            key: ConnectionKey {
                target: request.target,
                id: ConnectionId("incumbent".into()),
            },
            connection: request.connection,
        }
    }

    fn test_connection_defaults() -> HashMap<String, ConfigValue> {
        HashMap::from([
            (
                "cache_url".to_string(),
                ConfigValue::String("http://cache.example".into()),
            ),
            ("verify_tls".to_string(), ConfigValue::Bool(false)),
        ])
    }

    fn test_connection_request(
        target: &str,
        backend_kind: &str,
        config: HashMap<String, ConfigValue>,
    ) -> LayerConnectionRequest {
        LayerConnectionRequest {
            target: target.to_string(),
            connection: ConnectionRequest {
                backend_kind: backend_kind.to_string(),
                config,
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            },
        }
    }

    #[async_trait]
    impl BackendFactory for MockBackendFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("backend", LayerType::Backend, self.accepts_connections)
        }

        async fn create_backend(
            &self,
            name: &str,
            _config: &LayerConfig,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            Ok(Arc::new(MockLayer::new(name, self.descriptor())))
        }
    }

    struct MockWrapperFactory;

    #[async_trait]
    impl WrapperFactory for MockWrapperFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("wrapper", LayerType::Wrapper, false)
        }

        async fn create_wrapper(
            &self,
            name: &str,
            config: &LayerConfig,
            inner: LayerHandle,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            assert!(
                config.is_empty(),
                "factory rejects unknown configuration keys"
            );
            Ok(Arc::new(MockLayer::with_inner(
                name,
                self.descriptor(),
                inner,
            )))
        }
    }

    struct MockRouterFactory;

    #[async_trait]
    impl RouterFactory for MockRouterFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("router", LayerType::Router, false)
        }

        async fn create_router(
            &self,
            name: &str,
            config: &LayerConfig,
            children: Vec<LayerHandle>,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            assert!(
                config.is_empty(),
                "factory rejects unknown configuration keys"
            );
            Ok(Arc::new(MockLayer::with_children(
                name,
                self.descriptor(),
                children,
            )))
        }
    }

    type ObservedRouterChildren = Arc<std::sync::Mutex<Vec<(String, Vec<String>)>>>;

    struct OwnedTargetsRouterFactory {
        observed: ObservedRouterChildren,
    }

    #[async_trait]
    impl RouterFactory for OwnedTargetsRouterFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("router", LayerType::Router, false)
        }

        async fn create_router(
            &self,
            name: &str,
            _config: &LayerConfig,
            children: Vec<LayerHandle>,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            let mut observed = self.observed.lock().unwrap();
            *observed = children
                .iter()
                .map(|child| (child.name().to_string(), child.owned_targets()))
                .collect();
            Ok(Arc::new(MockLayer::with_children(
                name,
                self.descriptor(),
                children,
            )))
        }
    }

    /// A leaf backend whose `stat` answers `Ok`, so a routed op that reaches it
    /// is distinguishable from the `Unsupported`/`NotFound` a missed hop yields.
    struct ProbeInner;

    #[async_trait]
    impl Layer for ProbeInner {
        fn name(&self) -> &str {
            "probe-inner"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("probe-inner", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            Ok(ObjectInfo::from((
                request.input.address,
                BackendItemInfo::default(),
            )))
        }
    }

    /// A pre-built `LayerHandle` a builder can `attach`.
    fn build_probe_inner_stack() -> LayerHandle {
        Arc::new(ProbeInner)
    }

    fn probe_stat_request() -> Request<StatRequest> {
        Request::new(StatRequest {
            address: Url::parse("test://root/obj").unwrap(),
            options: StatOptions::default(),
        })
    }

    /// A wrapper factory whose layer delegates every pass-through slot to its
    /// inner (via the `inner_layer()` default), so a routed op reaches the
    /// attached child.
    struct PassthroughWrapperFactory;

    #[async_trait]
    impl WrapperFactory for PassthroughWrapperFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("passthrough", LayerType::Wrapper, false)
        }

        async fn create_wrapper(
            &self,
            _name: &str,
            _config: &LayerConfig,
            inner: LayerHandle,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            Ok(Arc::new(MinimalWrapper { inner }))
        }
    }

    fn realms_of(rows: &[(Option<&str>, &str, Option<&str>)]) -> PublishingRealms {
        PublishingRealms(
            rows.iter()
                .map(|(owner, id, realm)| {
                    (
                        (owner.map(str::to_owned), ConnectionId((*id).into())),
                        realm.map(str::to_owned),
                    )
                })
                .collect(),
        )
    }

    fn published_by(owner: Option<&str>, id: &str) -> RootInfo {
        let mut info = services_root();
        info.owning_target = owner.map(str::to_owned);
        info.connection_id = Some(ConnectionId(id.into()));
        info
    }

    #[test]
    fn a_root_never_borrows_another_owners_realm() {
        let other = "oidc:https://other-issuer.example/";
        // The publisher's connection exists without a realm; another owner
        // reuses its connection id with a realm.
        let realms = realms_of(&[
            (Some("svc"), "c1", None),
            (Some("other"), "c1", Some(other)),
        ]);
        assert_eq!(realms.realm_for(&published_by(Some("svc"), "c1")), None);
        assert_eq!(
            realms
                .realm_for(&published_by(Some("other"), "c1"))
                .as_deref(),
            Some(other)
        );
        // An unlisted publisher stamps none even when the id is listed elsewhere.
        assert_eq!(realms.realm_for(&published_by(Some("gone"), "c1")), None);
        // Without an owner, the id must be unambiguous across owners.
        assert_eq!(realms.realm_for(&published_by(None, "c1")), None);
        let unique = realms_of(&[(Some("other"), "c2", Some(other))]);
        assert_eq!(
            unique.realm_for(&published_by(None, "c2")).as_deref(),
            Some(other)
        );
        assert_eq!(unique.realm_for(&published_by(None, "c3")), None);
    }

    /// A backend publishing one root with services, from a connection that
    /// reports a realm.
    struct ServicesBackend;

    const SERVICES_REALM: &str = "discovery:https://svc.example.com/";

    fn services_root() -> RootInfo {
        let entry = |kind: &str, requested: Option<&str>| crate::ServiceEntry {
            kind: kind.into(),
            endpoint: "grpcs://live.example:443".into(),
            transport: "grpc".into(),
            requested_realm: requested.map(str::to_owned),
            ..crate::ServiceEntry::default()
        };
        RootInfo {
            root: Url::parse("https://svc.example.com/").unwrap(),
            display_name: None,
            layer_kind: "services_backend".into(),
            connection_id: Some(ConnectionId("c1".into())),
            owning_target: Some("svc".into()),
            reads_in_place: false,
            case_insensitive: false,
            capabilities: Capabilities::empty(),
            range_read_strategy: RangeReadStrategy::default(),
            source: RouteSource::ConnectionContributed {
                connection_id: ConnectionId("c1".into()),
            },
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: UserMetadata::new(),
            services: vec![
                entry("live", None),
                entry("matching", Some(SERVICES_REALM)),
                entry("other", Some("nucleus:other.example.com/")),
            ],
            services_refreshed_at_unix_nanos: 1,
        }
    }

    #[async_trait]
    impl Layer for ServicesBackend {
        fn name(&self) -> &str {
            "svc"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("services_backend", LayerType::Backend, true)
        }

        async fn root_info_for(
            &self,
            _url: &Url,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<RootInfo> {
            Ok(services_root())
        }

        async fn list_address_roots(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
            let updates: RootInfoUpdateStream = Box::pin(futures::stream::iter(vec![Ok(
                RootInfoChange::Updated(vec![services_root()]),
            )]));
            Ok((
                RootInfoSnapshot {
                    roots: vec![services_root()],
                    updates: true,
                },
                Some(updates),
            ))
        }

        async fn list_connections(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
            Ok((
                ConnectionSnapshot {
                    connections: vec![Connection {
                        id: ConnectionId("c1".into()),
                        backend_kind: "services_backend".into(),
                        display_name: "svc".into(),
                        source: ConnectionSource::Runtime { persisted: false },
                        capabilities: Capabilities::empty(),
                        current_addresses: Vec::new(),
                        auth_state: ConnectionAuthState::Anonymous,
                        last_probed: None,
                        user_metadata: UserMetadata::new(),
                        owning_target: Some("svc".into()),
                        access_mode: None,
                        visible: None,
                        // Stamped in its own spelling; the host normalizes it.
                        realm: Some("DISCOVERY:https://SVC.example.com".into()),
                    }],
                    updates: false,
                },
                None,
            ))
        }
    }

    struct ServicesBackendFactory;

    #[async_trait]
    impl BackendFactory for ServicesBackendFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("services_backend", LayerType::Backend, true)
        }

        async fn create_backend(
            &self,
            _name: &str,
            _config: &LayerConfig,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            Ok(Arc::new(ServicesBackend))
        }
    }

    fn assert_stamped_with_connection_realm(info: &RootInfo) {
        let kinds: Vec<&str> = info.services.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            ["live", "matching"],
            "the differing request is dropped"
        );
        for entry in &info.services {
            assert_eq!(entry.auth_realm.as_deref(), Some(SERVICES_REALM));
            assert_eq!(entry.auth_owning_target.as_deref(), Some("svc"));
            assert_eq!(entry.auth_connection_id, Some(ConnectionId("c1".into())));
        }
    }

    #[tokio::test]
    async fn stack_stamps_services_with_the_publishing_connections_realm() {
        let stack = Stack::builder("svc")
            .backend_factory(Arc::new(ServicesBackendFactory))
            .layer(LayerSpec::backend("svc", "services_backend"))
            .build()
            .await
            .unwrap();
        let cx = Extensions::default();
        let url = Url::parse("https://svc.example.com/a").unwrap();
        assert_stamped_with_connection_realm(&stack.root_info_for(&url, &cx, None).await.unwrap());
        let (snapshot, updates) = stack.list_address_roots(&cx, None).await.unwrap();
        assert_stamped_with_connection_realm(&snapshot.roots[0]);
        let mut updates = updates.unwrap();
        let Some(Ok(RootInfoChange::Updated(roots))) = updates.next().await else {
            panic!("an update frame");
        };
        assert_stamped_with_connection_realm(&roots[0]);
    }

    /// [`ServicesBackend`] with an in-memory root lookup: it answers both
    /// lookups with `answer`, and records the addresses it was asked about
    /// and how often its connections were listed.
    struct CachedRootBackend {
        answer: parking_lot::Mutex<RootInfo>,
        asked: parking_lot::Mutex<Vec<String>>,
        listings: std::sync::atomic::AtomicUsize,
    }

    impl CachedRootBackend {
        fn stack_over(answer: RootInfo) -> (Arc<Self>, Stack) {
            let backend = Arc::new(Self {
                answer: parking_lot::Mutex::new(answer),
                asked: parking_lot::Mutex::new(Vec::new()),
                listings: std::sync::atomic::AtomicUsize::new(0),
            });
            let stack = futures::executor::block_on(
                Stack::builder("svc")
                    .backend_factory(Arc::new(CachedRootBackendFactory(backend.clone())))
                    .layer(LayerSpec::backend("svc", "services_backend"))
                    .build(),
            )
            .unwrap();
            (backend, stack)
        }

        fn listings(&self) -> usize {
            self.listings.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Layer for CachedRootBackend {
        fn name(&self) -> &str {
            "svc"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("services_backend", LayerType::Backend, true)
        }

        async fn root_info_for(
            &self,
            url: &Url,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<RootInfo> {
            self.asked.lock().push(url.to_string());
            Ok(self.answer.lock().clone())
        }

        fn root_info_for_cached(&self, url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
            self.asked.lock().push(url.to_string());
            Some(Ok(self.answer.lock().clone()))
        }

        async fn list_address_roots(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
            Ok((
                RootInfoSnapshot {
                    roots: vec![self.answer.lock().clone()],
                    updates: false,
                },
                None,
            ))
        }

        async fn list_connections(
            &self,
            cx: &Extensions,
            cancel: Option<CancellationToken>,
        ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
            self.listings
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ServicesBackend.list_connections(cx, cancel).await
        }
    }

    struct CachedRootBackendFactory(Arc<CachedRootBackend>);

    #[async_trait]
    impl BackendFactory for CachedRootBackendFactory {
        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("services_backend", LayerType::Backend, true)
        }

        async fn create_backend(
            &self,
            _name: &str,
            _config: &LayerConfig,
            _cancel: Option<CancellationToken>,
        ) -> Result<LayerHandle> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn stack_sync_root_lookup_gives_the_async_answer_or_declines() {
        let cx = Extensions::default();
        let url = Url::parse("https://SVC.example.com/a").unwrap();
        let lookups = |stack: &Stack| {
            (
                stack.root_info_for_cached(&url, &cx),
                futures::executor::block_on(stack.root_info_for(&url, &cx, None)).unwrap(),
            )
        };

        // No services: nothing to stamp, so the answer is final in memory.
        let mut plain = services_root();
        plain.services.clear();
        let (backend, stack) = CachedRootBackend::stack_over(plain);
        let (sync, deferred) = lookups(&stack);
        assert_eq!(sync.unwrap().unwrap(), deferred);
        assert_eq!(backend.listings(), 0);
        // Both lookups hand the root layer the canonical spelling.
        assert_eq!(
            *backend.asked.lock(),
            ["https://svc.example.com/a", "https://svc.example.com/a"]
        );

        // Services a connection published take its realm from the listing,
        // which the in-memory lookup does not wait for: it declines, and the
        // async lookup lists and stamps.
        let (backend, stack) = CachedRootBackend::stack_over(services_root());
        let (sync, deferred) = lookups(&stack);
        assert!(sync.is_none());
        assert_stamped_with_connection_realm(&deferred);
        assert_eq!(backend.listings(), 1);
    }

    #[test]
    fn stack_leaves_stamping_to_a_host_that_stamps() {
        let mut cx = Extensions::default();
        cx.insert(crate::ext::HOST_STAMPS_ROOT_SERVICES, Vec::new());
        let url = Url::parse("https://svc.example.com/a").unwrap();
        let (backend, stack) = CachedRootBackend::stack_over(services_root());

        let sync = stack.root_info_for_cached(&url, &cx).unwrap().unwrap();
        let deferred = futures::executor::block_on(stack.root_info_for(&url, &cx, None)).unwrap();
        let (snapshot, _) =
            futures::executor::block_on(stack.list_address_roots(&cx, None)).unwrap();
        for info in [&sync, &deferred, &snapshot.roots[0]] {
            // Every entry reaches the host, the differing request included:
            // the host's one listing decides what is dropped.
            assert_eq!(info, &services_root());
        }
        assert_eq!(backend.listings(), 0);
    }

    #[test]
    fn stack_string_lookups_read_the_address_as_written() {
        let cx = Extensions::default();
        let mut plain = services_root();
        plain.services.clear();
        let (backend, stack) = CachedRootBackend::stack_over(plain);
        let written = "s3://Bucket/a/b%2Fc/../d";

        futures::executor::block_on(stack.root_info_for_address(written, &cx, None)).unwrap();
        stack
            .root_info_for_address_cached(written, &cx)
            .unwrap()
            .unwrap();
        // `Url::parse` spends the `..` on the whole `b%2Fc` segment.
        let parsed = Url::parse(written).unwrap();
        futures::executor::block_on(stack.root_info_for(&parsed, &cx, None)).unwrap();
        assert_eq!(
            *backend.asked.lock(),
            ["s3://bucket/a/b/d", "s3://bucket/a/b/d", "s3://bucket/a/d"]
        );

        for refused in ["not a url", "s3://b/a/../../x"] {
            let error =
                futures::executor::block_on(stack.root_info_for_address(refused, &cx, None))
                    .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{refused}");
            let error = stack
                .root_info_for_address_cached(refused, &cx)
                .unwrap()
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{refused}");
        }
    }

    fn descriptor(
        kind: &str,
        layer_type: LayerType,
        accepts_connections: bool,
    ) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: kind.into(),
            layer_type,
            display_name: kind.into(),
            description: None,
            config_schema: Vec::new(),
            credential_schema: Vec::new(),
            credential_methods: Vec::new(),
            icon: None,
            accepts_connections,
            auth_capable: false,
            // These are graph-wiring fixtures rather than storage: nothing
            // built here persists a write, so no host should compose an
            // attribution layer over one.
            supports_user_metadata: false,
        }
    }
}
