// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Built-in native `file://` backend.
//!
//! This module hosts the in-tree [`FileBackend`] and its factory, extracted
//! from `layers.rs` so the file backend can grow metadata/watch/owner logic
//! without crowding the router and wrapper machinery.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use parking_lot::RwLock;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use url::Url;

use crate::address;
use crate::layers::{FILE_BACKEND_KIND, descriptor};
use crate::routing::fresh_id;
use crate::*;

mod errors;
mod owner;
mod temp;
mod watch;

use errors::map_io;
use temp::{TempFileGuard, create_new_temp_sibling, is_atomic_write_temp_sibling};

#[derive(Default)]
pub struct FileBackendFactory;

/// Parse a `root` config value, accepted in two forms: a `file:` URL (the
/// native Layer contract) or a plain filesystem path (accepted by the host
/// connection schema, so roots like `/data/assets` must keep working).
fn root_url_from_config(raw: &str) -> Result<Url> {
    root_url_from_config_key(raw, "root")
}

/// [`root_url_from_config`] with the config key it is loading, so a diagnostic
/// names the field the operator wrote rather than always naming `root`. Both
/// keys accept both spellings and both go through this.
fn root_url_from_config_key(raw: &str, key: &str) -> Result<Url> {
    match Url::parse(raw) {
        Ok(url) if url.scheme().eq_ignore_ascii_case("file") => {
            // A `file:` URL here is a configuration address, so it is refused
            // for carrying a query or a fragment on the rule every config
            // loader in the workspace shares. `address::parse` would drop the
            // fragment and `is_ancestor_or_self` would pin the route to the
            // exact query, so neither is what the spelling reads like.
            //
            // The filesystem-path form below is NOT refused, and that is the
            // one place the rule bends rather than an oversight: there a `?` or
            // a `#` is an ordinary byte in a directory name, not a delimiter,
            // so the correct treatment is to escape it rather than to refuse a
            // legal path.
            if let Some(component) = address::refused_config_component(raw) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "file connection '{key}' must not carry a {}; an address names a \
                         node, and a file route is matched on its path alone. A filesystem \
                         path containing that character is accepted in the plain-path form",
                        component.name()
                    ),
                ));
            }
            // A `file:` URL whose first path segment reads as a Windows drive
            // letter parsed with NO HOST under `url` 2.5.8: measured,
            // `file://server/C:/data/` became `file:///C:/data/`. `file_path`
            // refuses an authority that is not empty or `localhost`, but by the
            // time it looked there was none — so a root spelling a remote share
            // installed and served the LOCAL disk of the same name, and on
            // Windows a write or delete beneath it landed on `C:\data`. `url`
            // 2.5.9 keeps the host, and the spelling still means the local disk
            // to every parser that follows the older URL Standard text, so it is
            // refused on its shape with a diagnostic of its own, below. Under
            // 2.5.8 nothing later could reconstruct the authority the parse
            // destroyed, which is what made this the direction that cannot be
            // undone.
            //
            // **Only the authority is asked about**, not the whole returned-
            // address contract. Normalizing a config address's PATH is what
            // `address::parse` is for, so a dot segment, a separator run or a
            // Windows `\` separator here is resolved rather than refused —
            // `file:///C:\data\` names the same local root as
            // `file:///C:/data/`, and both parse to one URL. And `file:/data/`
            // — a published spelling of a root, and the one this file's own
            // `route_address_from_config` doc uses as its example — has no
            // authority for either rewrite to move. The whole predicate refuses
            // all of them, which would break documented configurations to close
            // a hazard none of those spellings carries.
            //
            // The diagnostic says the address resolves to a DIFFERENT authority
            // rather than that it lost one: this refuses a host being created
            // and a host being moved as well as one being destroyed, and
            // `https:///h/x` or `file:\\server\share\x` never spelled an
            // authority to lose.
            if ovstorage_layer::file_share_names_drive_letter(&url) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "file connection '{key}' names a Windows drive letter under a host \
                         (it parses to `{url}`); URL parsers disagree about whether that is \
                         the share or the local disk, so it cannot be loaded. Write a local \
                         drive with no host, as `file:///C:/...`; the file backend serves only \
                         local paths, so a remote share is not a file connection in any spelling"
                    ),
                ));
            }
            if !ovstorage_layer::parsing_preserves_authority(raw) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "file connection '{key}' does not resolve to the authority its \
                         spelling names: it resolves to `{url}`. Write the address as it \
                         resolves, or correct it if that is not the node you meant"
                    ),
                ));
            }
            address::ConfigAddress::scope(raw).map(address::ConfigAddress::into_url)
        }
        // A Windows drive path (`C:\data`, `C:/data`) parses as scheme `c`.
        Ok(_) if is_windows_drive_path(raw) => root_url_from_filesystem_path(raw),
        Ok(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("file connection '{key}' must be a file: URL or a filesystem path"),
        )),
        Err(url::ParseError::RelativeUrlWithoutBase) => root_url_from_filesystem_path(raw),
        Err(error) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("file connection '{key}' is not a valid URL: {error}"),
        )),
    }
}

/// Resolve the route (caller-facing) address a file connection contributes.
///
/// When the config carries a `prefix`, that prefix — not the broader
/// `root` — is the address the connection routes, so `root=/srv` +
/// `prefix=file:/srv/public/` exposes only `/srv/public`, never all of `/srv`.
/// The prefix must resolve strictly under `root` (realpath containment); a
/// cross-root or escaping prefix is rejected rather than silently widened.
/// With no `prefix`, the root itself is the route (unchanged behavior).
fn route_address_from_config(config: &LayerConfig, root: &Url) -> Result<Url> {
    match config.get("prefix") {
        None => Ok(root.clone()),
        Some(ConfigValue::String(raw)) => {
            let prefix = root_url_from_config_key(raw, "prefix")?;
            let prefix_extent = LocalExtent::of(&prefix)?;
            let root_extent = LocalExtent::of(root)?;
            let contained = match (&root_extent, &prefix_extent) {
                (LocalExtent::Machine, _) => Ok(()),
                (LocalExtent::Directory(_), LocalExtent::Machine) => Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "the file scheme root contains every local path",
                )),
                (LocalExtent::Directory(root_path), LocalExtent::Directory(prefix_path)) => {
                    let canonical_root = canonicalize_scope_root(root_path)?;
                    ensure_path_within_root(prefix_path, &canonical_root)
                }
            };
            contained.map_err(|error| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "file connection 'prefix' ({raw}) must resolve under the configured \
                         root ({root_extent}); cross-root rewriting is not supported: {}",
                        error.message()
                    ),
                )
            })?;
            Ok(prefix)
        }
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            "file connection 'prefix' must be a file: URL string",
        )),
    }
}

/// The local filesystem a `file:` address covers: one native directory, or,
/// for the scheme root on Windows, every local path. The scheme root names no
/// native directory there, so it has no path to canonicalize; containment
/// under it holds for every address that names a local path. On POSIX the
/// scheme root is the directory `/`.
enum LocalExtent {
    #[cfg_attr(not(windows), allow(dead_code))]
    Machine,
    Directory(PathBuf),
}

impl LocalExtent {
    /// Refuses an address that names neither a native path nor the scheme
    /// root, with `file_path`'s `InvalidArgument`.
    fn of(url: &Url) -> Result<Self> {
        #[cfg(windows)]
        if is_file_scheme_root(url) {
            return Ok(Self::Machine);
        }
        file_path(url).map(Self::Directory)
    }
}

impl std::fmt::Display for LocalExtent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Machine => f.write_str("the file scheme root"),
            Self::Directory(path) => write!(f, "{}", path.display()),
        }
    }
}

fn is_windows_drive_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Normalize a filesystem path into the canonical trailing-slash `file:` root.
///
/// **A filesystem path is not a URL, so every byte the URL parser would read as
/// structure is escaped before the string becomes one.** Those bytes are
/// ordinary characters in a directory name, and interpolating one into
/// `file:{path}` hands it to the parser as syntax. Two families, and the
/// parser treats them differently:
///
/// - `?` and `#` are delimiters. Measured, the unescaped form resolves
///   `/srv/da#ta` to `/srv/da` — the operator names one directory and is served
///   its parent — and `/srv/da?ta` to `/srv/da`.
/// - TAB, LF and CR are *removed* before the parser decides anything, so
///   `/srv/a<TAB>b` resolves to `/srv/ab`, a different directory with no
///   delimiter involved.
///
/// `%` is escaped first and for a third reason: it is what makes the other
/// escapes escapes, so escaping it afterwards would rewrite them. It also
/// stops `/srv/a%20b` resolving to `/srv/a b`, a directory that need not exist.
///
/// `/` is not escaped, because it is the separator in both grammars and that is
/// what makes this interpolation work at all.
///
/// **Two residuals, both stated rather than closed.**
///
/// A path beginning `//` opens an authority rather than a doubled separator, so
/// `//srv/x` parses with host `srv`. Nothing refuses it: with no `prefix`
/// configured the root is published as `file://srv/x/`, and since
/// `is_ancestor_or_self` compares hosts while every request address is
/// host-less, the connection is silently unroutable. Configure a `prefix` and
/// it becomes a load error instead, because `file_path` refuses a remote share.
///
/// A `\` is folded to `/` by the conversion below, unconditionally, and that
/// conversion is load-bearing for the Windows spellings this function exists to
/// accept — including the drive path the caller routes here. So on a platform
/// where `\` is an ordinary byte, `/srv/back\slash` resolves to
/// `/srv/back/slash`. Closing it needs the conversion gated on the running
/// platform, which makes one config file mean two things depending on where it
/// is loaded, and that is a decision above this function.
fn root_url_from_filesystem_path(raw: &str) -> Result<Url> {
    let mut path = raw
        .replace('\\', "/")
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D");
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if !path.ends_with('/') {
        path.push('/');
    }
    address::ConfigAddress::scope(&format!("file:{path}")).map(address::ConfigAddress::into_url)
}

#[async_trait]
impl BackendFactory for FileBackendFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        file_descriptor()
    }

    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let roots = match config.get("root") {
            Some(ConfigValue::String(root)) => {
                // The static `[ovstorage.root]` / config-as-Stack path honors
                // the same `prefix` contract as `add_connection`: with a
                // `prefix`, the exposed route narrows to the prefix instead of
                // silently widening to all of `root`.
                let root = root_url_from_config(root)?;
                vec![route_address_from_config(config, &root)?]
            }
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "file backend root config must be a string",
                ));
            }
            None if config.get("prefix").is_some() => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "file backend 'prefix' requires a 'root' to scope it",
                ));
            }
            None => Vec::new(),
        };
        // Opt-in realpath jail for the static-config root(s). Off by default
        // (virtual-tree model). `add_connection` parses the same key from each
        // connection's own config, so the policy is per root, not backend-wide.
        let confine_to_root = confine_to_root_from_config(config)?;
        let unscoped_case_configured = config.get("case_insensitive").is_some();
        let case_insensitive = case_insensitive_from_config(config)?;
        let roots = roots
            .into_iter()
            .map(|url| RootScope {
                url,
                confine_to_root,
                case_insensitive,
                unscoped: false,
            })
            .collect();
        Ok(Arc::new(FileBackend {
            name: name.to_string(),
            roots: RwLock::new(roots),
            unscoped_case_insensitive: case_insensitive,
            unscoped_case_configured,
            connections: RwLock::new(Vec::new()),
            target_locks: std::sync::Mutex::new(HashMap::new()),
        }))
    }
}

/// Parse the optional `confine_to_root` bool from a layer/connection config.
/// A wrong-typed value fails the build rather than silently disabling the jail
/// an operator asked for (matching the cache wrappers' convention). Shared by
/// [`FileBackendFactory::create_backend`] (static config) and
/// [`FileBackend::add_connection`] (per-connection config) so both parse and
/// reject identically.
fn confine_to_root_from_config(config: &LayerConfig) -> Result<bool> {
    match config.get("confine_to_root") {
        None => Ok(false),
        Some(ConfigValue::Bool(value)) => Ok(*value),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            "file backend 'confine_to_root' must be a boolean",
        )),
    }
}

/// Parse the root's lexical matching rule for static and connection config.
/// The platform default can be overridden for mounts with different case rules.
fn case_insensitive_from_config(config: &LayerConfig) -> Result<bool> {
    match config.get("case_insensitive") {
        None => Ok(cfg!(windows)),
        Some(ConfigValue::Bool(value)) => Ok(*value),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            "file backend 'case_insensitive' must be a boolean",
        )),
    }
}

/// A served root plus the containment policy for addresses under it.
///
/// `confine_to_root` is stored **per root** (not backend-global) so the two
/// composition paths can carry different policies: the static
/// `[ovstorage.root]` / Stack config supplies it to
/// [`FileBackendFactory::create_backend`], while a runtime
/// [`FileBackend::add_connection`] reads it from the connection's own config —
/// and one backend serving several connections can mix policies. When `true`,
/// [`FileBackend::checked_path_for`] additionally enforces realpath containment
/// (an in-root symlink whose target resolves outside the root is denied with
/// `PermissionDenied`) and recursive `list`/`watch_directory` walkers re-jail
/// each descended directory. When `false` (the default) only lexical
/// containment applies and operator-configured in-root symlinks may redirect
/// outside the root — the "virtual tree" model (see the module note and
/// `docs/public/plugin-storage/plugin-file.md`). Default-off because no
/// client-facing SPI can create symlinks: the only links in a served tree are
/// ones the operator wired up on disk by explicit intent, so following them is
/// operator-controlled indirection, not a client-reachable escape.
#[derive(Clone)]
struct RootScope {
    url: Url,
    confine_to_root: bool,
    case_insensitive: bool,
    unscoped: bool,
}

type SelectedRootScope<'a> = Option<(&'a RootScope, PathBuf)>;
type ScopeResolution<'a> = (SelectedRootScope<'a>, Option<PathBuf>);
/// A resolved address: its native path, the canonical root of the tightest
/// enclosing `confine_to_root` jail, and the configured root that owns it.
type CheckedScope = (PathBuf, Option<PathBuf>, Option<RootScope>);

struct FileBackend {
    name: String,
    roots: RwLock<Vec<RootScope>>,
    unscoped_case_insensitive: bool,
    unscoped_case_configured: bool,
    connections: RwLock<Vec<Connection>>,
    /// Per-path async locks, interned on first use (see
    /// [`FileBackend::target_lock`]). Each mutex is held across a check-then-act
    /// sequence on its path so in-process precondition races on the same path
    /// serialize: `write_atomic`/`delete`/`create_directory`/
    /// `delete_directory` take a single path lock, while `copy`/`rename` take a
    /// source+destination pair in canonical order via
    /// [`FileBackend::lock_source_and_destination`]. Cross-process races on the
    /// same filesystem still need `renameat2(RENAME_NOREPLACE)`, not implemented
    /// here.
    target_locks: std::sync::Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
}

#[async_trait]
impl Layer for FileBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        file_descriptor()
    }

    async fn root_info_for(
        &self,
        url: &Url,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        bail_if_cancelled(&cancel)?;
        // The async lookup canonicalizes paths for enclosing confine_to_root
        // roots. Cancellation is checked at entry, before that filesystem work.
        let scope = self.root_info_scope(url, &self.roots.read())?;
        Ok(self.root_info(&scope, &self.connections.read()))
    }

    fn root_info_for_cached(&self, url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
        let roots = self.roots.try_read()?;
        // A confine_to_root jail that encloses the address needs
        // `canonicalize` syscalls, so the sync lookup declines it unless the
        // kernel's path cache alone shows the address stays inside. Roots
        // that do not enclose the address need no I/O.
        if jail_may_enclose(url, &roots) {
            match Self::cached_jail_check(url, &roots) {
                CachedJail::NoneApplies => {}
                CachedJail::Holds(scope) => {
                    let connections = self.connections.try_read()?;
                    return Some(Ok(self.root_info(&scope, &connections)));
                }
                CachedJail::Unknown => return None,
            }
        }
        let connections = self.connections.try_read()?;
        Some(
            self.root_info_scope(url, &roots)
                .map(|scope| self.root_info(&scope, &connections)),
        )
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        bail_if_cancelled(&cancel)?;
        // In-memory snapshot of the configured root scopes; no filesystem
        // access, so past the entry check there is nothing left to interrupt.
        #[cfg(windows)]
        if self.roots.read().is_empty() {
            return Ok((
                RootInfoSnapshot {
                    roots: vec![self.root_info(
                        &file_scheme_root_scope(self.unscoped_case_insensitive),
                        &self.connections.read(),
                    )],
                    updates: false,
                },
                None,
            ));
        }
        Ok((
            RootInfoSnapshot {
                roots: self
                    .roots
                    .read()
                    .iter()
                    .map(|scope| self.root_info(scope, &self.connections.read()))
                    .collect(),
                updates: false,
            },
            None,
        ))
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        #[cfg(windows)]
        if is_file_scheme_root(&request.input.address)
            && self.scheme_root_scope(&self.roots.read()).is_some()
        {
            return Ok(synthetic_directory_info(file_scheme_root()));
        }
        let path = self.checked_path_for(&request.input.address)?;
        let include_modified_by = request
            .input
            .options
            .fields
            .contains(InfoFields::MODIFIED_BY);
        stat_path(&request.input.address, &path, include_modified_by).await
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        bail_if_cancelled(&cancel)?;
        let path = self.checked_path_for(&request.input.address)?;
        // Single stat: feed the same metadata to special-file rejection and the
        // info/etag/owner computation so the read path never stats twice.
        let metadata = tokio::fs::metadata(&path).await.map_err(map_io)?;
        owner::reject_special_file(&metadata)?;
        // Ahead of the if_match and range branches so every arm agrees: a
        // directory is a type mismatch. The ranged arm needs the guard most —
        // Linux permits a read-only `open(2)` of a directory, so
        // `open_ranged_stream` succeeds and the EISDIR only surfaces when the
        // caller polls the first chunk, a half-established stream failing far
        // from the call that asked for it.
        reject_directory_target(&metadata, "read target is a directory; use list()")?;
        let len = metadata.len();
        let info = stat_path_with_meta(&request.input.address, &path, metadata, true).await?;
        check_read_precondition(request.input.options.if_match.as_deref(), &info)?;
        // A ranged read streams ONLY the requested window off disk via
        // `open_ranged_stream` (matching the cdylib), never materializing the
        // whole object. A whole-object read returns a `LocalDelegate`, which
        // the broker's raw-read path streams directly (it
        // streams the delegate itself; buffering callers like `read_bytes`
        // are bulk-buffered by the byte-cache wrapper instead).
        // Cancellation is honoured at entry and forwarded onto the ranged
        // stream, which yields one terminal Cancelled error and then ends.
        // The delegate arm has no stream; the host (`LayerExt::read_stream`)
        // binds the token when it opens the delegate.
        if let Some(range) = request.input.options.range {
            let stream = crate::read_helpers::cancel_read_stream(
                open_ranged_stream(&path, len, range).await?,
                cancel,
            );
            return Ok(ReadResult::Stream { stream, info });
        }
        Ok(ReadResult::LocalDelegate(LocalDelegate {
            path,
            info,
            guard: None,
        }))
    }

    async fn materialize(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<LocalDelegate> {
        bail_if_cancelled(&cancel)?;
        // The delegate is the whole file, so no path it could return holds only
        // a window. Refused ahead of every filesystem call, the address
        // resolution included.
        if request.input.options.range.is_some() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "materialize does not accept a byte range",
            ));
        }
        let path = self.checked_path_for(&request.input.address)?;
        // Mirror `read`'s guard: a host that opens the returned delegate would
        // otherwise block on a FIFO/device. One stat feeds both the special-
        // file rejection and the info, so the materialize path never stats twice.
        let metadata = tokio::fs::metadata(&path).await.map_err(map_io)?;
        owner::reject_special_file(&metadata)?;
        reject_directory_target(&metadata, "materialize target is a directory; use list()")?;
        let info = stat_path_with_meta(&request.input.address, &path, metadata, true).await?;
        // The delegate is the file itself, so the precondition is checked here,
        // as `read` checks it, before the path is handed out.
        check_read_precondition(request.input.options.if_match.as_deref(), &info)?;
        Ok(LocalDelegate {
            path: path.clone(),
            info,
            guard: None,
        })
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        bail_if_cancelled(&cancel)?;
        let path = self.checked_path_for(&request.input.address)?;
        self.write_atomic(
            &request.input.address,
            &path,
            request.input.options,
            request.input.body,
            &cancel,
        )
        .await
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        self.write(request, cancel).await
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        bail_if_cancelled(&cancel)?;
        let path = self.checked_path_for(&request.input.address)?;
        // Hold the target lock across the if_match check and the unlink so a
        // concurrent write/rename can't slip between the etag check and the
        // remove (the same check-then-act class write_atomic closes).
        let lock = self.target_lock(&path);
        let _guard_lock = lock.lock().await;
        // A call cancelled while it waited for the lock removes nothing.
        bail_if_cancelled_during("delete", &cancel)?;
        // delete is idempotent: a missing target is success, and a
        // precondition on a missing target is satisfied vacuously.
        let mut target_missing = false;
        if let Some(expected) = &request.input.options.if_match {
            match tokio::fs::metadata(&path).await {
                Ok(_) => {
                    let info = stat_path(&request.input.address, &path, false).await?;
                    if info.etag.as_ref() != Some(expected) {
                        return Err(etag_mismatch(info.etag));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => target_missing = true,
                Err(err) => return Err(map_io(err)),
            }
        }
        if !target_missing {
            match tokio::fs::remove_file(&path).await {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    if let Some(mismatch) = leaf_type_mismatch(
                        &path,
                        false,
                        "delete target is a directory; use delete_directory()",
                    )
                    .await
                    {
                        return Err(mismatch);
                    }
                    return Err(map_io(err));
                }
            }
        }
        Ok(())
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        #[cfg(windows)]
        let synthetic_root = is_file_scheme_root(&request.input.prefix)
            && self.scheme_root_scope(&self.roots.read()).is_some();
        #[cfg(windows)]
        if synthetic_root {
            reject_recursive_synthetic_root_list(&request.input.options)?;
        }
        bail_if_cancelled(&cancel)?;

        #[cfg(windows)]
        if synthetic_root {
            let stream = futures::stream::iter(windows_drive_roots()?.into_iter().map(Ok));
            return Ok(cancel_list_stream(Box::pin(stream), cancel));
        }

        let (prefix_path, confine_root) = self.checked_scope_for(&request.input.prefix)?;
        let physical_prefix = path_to_file_url(&prefix_path)?;
        let visible_prefix = request.input.prefix;
        let recursive = request.input.options.recursive;
        let include_modified_by = request
            .input
            .options
            .fields
            .contains(InfoFields::MODIFIED_BY);
        let stream_cancel = cancel.clone();
        let stream = async_stream::try_stream! {
            // Keep one live cursor per active DFS level. `ReadDir` performs a
            // bounded pull from the operating system, so a wide directory can
            // yield its first entry without retaining all of its children.
            // File roots have real directories, so their streams may preserve
            // the filesystem's natural traversal order.
            let root_directory = match tokio::fs::read_dir(&prefix_path).await {
                Ok(directory) => directory,
                Err(err) => {
                    // Only the prefix itself is probed: a wrong-shaped
                    // component deeper in a recursive descent still surfaces
                    // the mapped error.
                    if let Some(mismatch) = leaf_type_mismatch(
                        &prefix_path,
                        true,
                        "list prefix is a file, not a directory",
                    )
                    .await
                    {
                        Err(mismatch)?;
                    }
                    Err(map_io(err))?
                }
            };
            let mut directories = vec![root_directory];

            while let Some(entry_path) = next_file_list_path(
                &mut directories,
                confine_root.as_deref(),
                &stream_cancel,
            )
            .await?
            {
                bail_if_cancelled(&stream_cancel)?;
                let address = address::replace_prefix(
                    &path_to_file_url(&entry_path)?,
                    &physical_prefix,
                    &visible_prefix,
                )?;
                let info = stat_path(&address, &entry_path, include_modified_by).await?;
                bail_if_cancelled(&stream_cancel)?;
                let is_directory = info.kind.is_directory();

                // `yield` is the backpressure boundary. No child directory is
                // opened until the consumer asks for the next entry.
                yield info;

                if recursive && is_directory {
                    bail_if_cancelled(&stream_cancel)?;
                    directories.push(tokio::fs::read_dir(entry_path).await.map_err(map_io)?);
                }
            }
        };
        Ok(cancel_list_stream(Box::pin(stream), cancel))
    }

    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        let (root, confine_root) = self.checked_scope_for(&request.input.prefix)?;
        let base_address = address::to_directory(&request.input.prefix)?;
        let options = request.input.options;
        // The initial snapshot is synchronous (the stream is a blocking
        // sync-Iterator), so take it off the async executor on the blocking
        // pool rather than stalling a worker thread. `confine_root` (Some when
        // the matched root armed the jail) re-jails every descended directory so
        // a poll snapshot cannot enumerate an escaping in-root symlink's target.
        let stream = tokio::task::spawn_blocking(move || {
            watch::FileChangeStream::new(root, base_address, options, confine_root, cancel)
        })
        .await
        .map_err(|join_err| {
            Error::new(
                ErrorCode::Internal,
                format!("watch_directory initial scan task: {join_err}"),
            )
        })??;
        Ok(ChangeStream::from_iter(stream))
    }

    async fn get_latest_version(
        &self,
        request: Request<ReadRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let path = self.checked_path_for(&request.input.address)?;
        let info = stat_path(&request.input.address, &path, true).await?;
        // The live state is the only version, so the one stat that answers the
        // call is also what `if_match` is checked against, as `read` checks it.
        check_read_precondition(request.input.options.if_match.as_deref(), &info)?;
        Ok(info)
    }

    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        bail_if_cancelled(&cancel)?;
        let path = self.checked_path_for(&request.input.address)?;
        // A directory address shares the per-path lock with `delete_directory`
        // so a recreate cannot interleave with a removal of the same path.
        let lock = self.target_lock(&path);
        let _guard_lock = lock.lock().await;
        // A call cancelled while it waited for the lock creates nothing.
        bail_if_cancelled_during("create_directory", &cancel)?;
        tokio::fs::create_dir_all(&path).await.map_err(map_io)?;
        Ok(stat_path(&request.input.address, &path, true).await?.into())
    }

    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        bail_if_cancelled(&cancel)?;
        let path = self.checked_path_for(&request.input.address)?;
        // Hold the per-path lock across the empty check and the dir removal so
        // a concurrent `create_directory` on the same address serializes with
        // the removal instead of interleaving with it.
        let lock = self.target_lock(&path);
        let _guard_lock = lock.lock().await;
        // A call cancelled while it waited for the lock removes nothing.
        bail_if_cancelled_during("delete_directory", &cancel)?;
        // `rmdir` on a link fails with ENOTDIR, which `map_io` maps to NotFound.
        // Refuse rather than unlink: no API can create this operator-configured
        // state, so the link is not this backend's to remove or follow.
        if let Ok(metadata) = tokio::fs::symlink_metadata(&path).await
            && metadata.file_type().is_symlink()
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "delete_directory target is a symlink; the entry is operator-configured on disk and delete_directory will not remove or follow it",
            )
            .with_next_action(
                "remove the link on the host filesystem, or address the link's target directly",
            ));
        }
        let mut entries = match tokio::fs::read_dir(&path).await {
            Ok(entries) => entries,
            Err(err) => {
                if let Some(mismatch) = leaf_type_mismatch(
                    &path,
                    true,
                    "delete_directory target is a file; use delete()",
                )
                .await
                {
                    return Err(mismatch);
                }
                return Err(map_io(err));
            }
        };
        // Every entry blocks the removal, so for the entries the API can create
        // this scan's verdict matches the one `remove_dir` will reach. A
        // same-directory atomic-write staging temp — hidden from `list`/`watch`,
        // but a real entry to the kernel — is set aside and decided by the lock
        // its writer holds: a live write refuses the removal as the
        // `DirectoryNotEmpty` it is, and a temp left by a writer that died is
        // cleared. Both verdicts are reached before anything is touched. Only a
        // name the backend's own generator can emit is set aside; any other
        // entry, hidden or not — a `.ovstorage-meta` directory included — keeps
        // the honest `DirectoryNotEmpty`.
        let mut staging = Vec::new();
        while let Some(entry) = entries.next_entry().await.map_err(map_io)? {
            let entry_path = entry.path();
            if temp::is_clearable_staging_temp(&entry_path) {
                staging.push(entry_path);
                continue;
            }
            return Err(Error::new(
                ErrorCode::DirectoryNotEmpty,
                "directory is not empty",
            ));
        }
        temp::clear_orphaned_staging_temps(&staging).await?;
        tokio::fs::remove_dir(&path).await.map_err(map_io)
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let source = self.checked_path_for(&request.input.source)?;
        let destination = self.checked_path_for(&request.input.destination)?;
        // Hold BOTH the source and destination locks across the whole operation,
        // acquired in canonical order to avoid an ABBA deadlock between a
        // copy(A→B) and a concurrent copy(B→A). The source lock keeps the
        // if_source etag from being invalidated before the bytes are read; the
        // destination lock serializes the if_dest check→commit (as before).
        let _guards = self
            .lock_source_and_destination(&source, &destination)
            .await;
        if let Some(expected) = &request.input.options.if_source {
            let info = stat_path(&request.input.source, &source, false).await?;
            if info.etag.as_ref() != Some(expected) {
                return Err(etag_mismatch(info.etag));
            }
        }
        apply_destination_precondition(&destination, &request.input.options.if_dest).await?;
        // Reject a special-file source (fifo/socket/device) before opening it:
        // `tokio::fs::copy` follows to the target and would block a worker
        // indefinitely on a fifo. `metadata` follows symlinks so we inspect the
        // effective object that would actually be read (an in-root symlink is
        // followed to its target, which is exactly the virtual-tree model
        // unless `confine_to_root` re-arms the realpath jail in
        // `checked_path_for`).
        let source_metadata = tokio::fs::metadata(&source).await.map_err(map_io)?;
        owner::reject_special_file(&source_metadata)?;
        if let Some(parent) = destination.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(map_io)?;
        }
        // Commit the destination through the same O_EXCL temp sibling + rename
        // as `write_atomic`. `tokio::fs::copy` opens the destination
        // O_CREAT|O_TRUNC and therefore FOLLOWS a final-component symlink; the
        // temp+rename commit instead REPLACES the final-component link entry, so
        // a `copy` never writes through a final-component symlink regardless of
        // the `confine_to_root` setting. A directory symlink earlier in the path
        // (`vdir -> /data/real`) is still followed, so `copy served/vdir/obj`
        // lands in `/data/real/obj` — the intended operator-configured virtual
        // tree, not an escape (the write path has always behaved this way).
        // Honor the caller's cancellation token while staging: a large copy
        // must abort promptly rather than run to completion after the request
        // is cancelled (the armed guard removes the partial temp file).
        let (tmp, tmp_file) = create_new_temp_sibling(&destination).await?;
        let guard = TempFileGuard::arm(tmp.clone());
        let stage_future = write_body(tmp_file, Body::LocalFile(source.clone()), &cancel);
        let staged = match &cancel {
            Some(token) => {
                tokio::select! {
                    biased;
                    () = token.cancelled() => {
                        return Err(Error::new(ErrorCode::Cancelled, "copy cancelled by caller"));
                    }
                    result = stage_future => result?,
                }
            }
            None => stage_future.await?,
        };
        // Re-check `if_source` against the staged bytes before committing. The
        // source lock excludes only writers inside this process, so an external
        // writer can replace the source between the pre-read check above and
        // the read that just finished. Detecting that here costs one stat and
        // leaves the destination untouched — the armed guard removes the staged
        // temp — instead of committing content that never matched the caller's
        // precondition. The check narrows the window rather than closing it: a
        // writer racing this stat still wins.
        if let Some(expected) = &request.input.options.if_source {
            let info = stat_path(&request.input.source, &source, false).await?;
            if info.etag.as_ref() != Some(expected) {
                return Err(Error::new(
                    ErrorCode::ObjectModified,
                    "source modified during copy",
                ));
            }
        }
        // Mirror `tokio::fs::copy`'s permission propagation before the commit.
        tokio::fs::set_permissions(&tmp, source_metadata.permissions())
            .await
            .map_err(map_io)?;
        tokio::fs::rename(&tmp, &destination)
            .await
            .map_err(map_io)?;
        // The handle, and the lock it carries, close once the rename has
        // published; the lock's range never overlaps content, so a reader that
        // already found the object is unaffected.
        drop(staged);
        guard.commit();
        sync_parent(&destination).await?;
        // `CopyOptions.message` is a per-operation annotation this backend has
        // nowhere to keep; the contract lets a backend drop it.
        Ok(WriteStep::Done(WriteResult {
            info: stat_path(&request.input.destination, &destination, true).await?,
        }))
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        bail_if_cancelled(&cancel)?;
        let source = self.checked_path_for(&request.input.source)?;
        let destination = self.checked_path_for(&request.input.destination)?;
        // Hold BOTH the source and destination locks across the whole operation,
        // acquired in canonical order to avoid an ABBA deadlock between a
        // rename(A→B) and a concurrent rename/copy(B→A). The source lock keeps
        // the if_source etag from being invalidated before the move; the
        // destination lock serializes the if_dest check→commit (as before).
        let _guards = self
            .lock_source_and_destination(&source, &destination)
            .await;
        // A call cancelled while it waited for the locks moves nothing.
        bail_if_cancelled_during("rename", &cancel)?;
        if let Some(expected) = &request.input.options.if_source {
            let info = stat_path(&request.input.source, &source, false).await?;
            if info.etag.as_ref() != Some(expected) {
                return Err(etag_mismatch(info.etag));
            }
        }
        apply_destination_precondition(&destination, &request.input.options.if_dest).await?;
        if let Some(parent) = destination.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(map_io)?;
        }
        // `RenameOptions.message` is dropped for the same reason as in `copy`.
        tokio::fs::rename(&source, &destination)
            .await
            .map_err(map_io)
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        // The address is still validated so a malformed or out-of-scope URL
        // reports its own error rather than a blanket `Unsupported`.
        self.checked_path_for(&request.input.address)?;
        Err(unsupported_user_metadata("update_metadata"))
    }

    async fn check_access(
        &self,
        request: Request<CheckAccessRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        let path = self.checked_path_for(&request.input.address)?;
        // SPI: check_access on a missing target returns NotFound, not an empty
        // AccessDecision. An errored probe (e.g. a permission failure walking to
        // the target) must propagate, not be reported as a clean NotFound or, on
        // the metadata reads below, masquerade as `allowed`.
        match tokio::fs::try_exists(&path).await {
            Ok(true) => {}
            Ok(false) => return Err(Error::new(ErrorCode::NotFound, "file does not exist")),
            Err(err) => return Err(map_io(err)),
        }
        let ops = request.input.operations;
        let mut denied_ops = AccessOps::default();
        let metadata = tokio::fs::metadata(&path).await.map_err(map_io)?;
        let readonly = metadata.permissions().readonly();
        let denies_writes = metadata_denies_writes(&metadata);
        // Delete unlinks the dentry from the PARENT directory, so a parent
        // that denies writes denies delete even when the file itself is
        // writable.
        let parent_denies_writes = match path.parent() {
            Some(parent) => {
                metadata_denies_writes(&tokio::fs::metadata(parent).await.map_err(map_io)?)
            }
            None => false,
        };
        if ops.write && denies_writes {
            denied_ops.write = true;
        }
        // The target's own read-only flag still denies its delete: Windows
        // refuses to remove a directory that carries the attribute, even
        // though it does not refuse creating entries in it.
        if ops.delete && (readonly || parent_denies_writes) {
            denied_ops.delete = true;
        }
        if ops.update_metadata && denies_writes {
            denied_ops.update_metadata = true;
        }
        let allowed = denied_ops == AccessOps::default();
        Ok(AccessDecision {
            allowed,
            denied_ops,
            reason: if allowed {
                None
            } else {
                Some("filesystem metadata denies at least one requested operation".into())
            },
        })
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        let root =
            request.input.connection.config.get("root").ok_or_else(|| {
                Error::new(ErrorCode::InvalidArgument, "file connection needs root")
            })?;
        let root = match root {
            ConfigValue::String(raw) => root_url_from_config(raw)?,
            _ => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "file connection root must be a string",
                ));
            }
        };
        // The route the connection contributes is the `prefix` (validated to be
        // within `root`) when present, else the root itself. Scoping both the
        // advertised route and the containment scope to the prefix keeps a
        // legacy `prefix` config from widening into a route for all of `root`.
        let route = route_address_from_config(&request.input.connection.config, &root)?;
        // Per-connection realpath jail: the same key `create_backend` reads for
        // static config, parsed (and wrong-type-rejected) here so a brokered
        // deployment can arm the jail on the connection it adds at runtime — the
        // path all connection-driven compositions take (the backend is built
        // with an empty config, then this contributes the root + its policy).
        let confine_to_root = confine_to_root_from_config(&request.input.connection.config)?;
        let case_insensitive = case_insensitive_from_config(&request.input.connection.config)?;
        let connection = Connection {
            id: ConnectionId(fresh_id("file")),
            backend_kind: FILE_BACKEND_KIND.to_string(),
            display_name: request
                .input
                .connection
                .display_name
                .unwrap_or_else(|| "File".to_string()),
            source: ConnectionSource::Runtime {
                persisted: request.input.connection.persist,
            },
            capabilities: file_capabilities(),
            current_addresses: vec![route.clone()],
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: Some(SystemTime::now()),
            user_metadata: UserMetadata::new(),
            // This layer owns the connection, and its instance name is the
            // `ConnectionKey::target` that reaches it -- the same name
            // `owned_targets` reports and `remove_connection` gates on. Stamped
            // at construction so the row carries it wherever it goes, including
            // out of `ConnectionSet`'s change stream.
            owning_target: Some(self.name.clone()),
            access_mode: None,
            visible: None,
            realm: None,
        };
        self.connections.write().push(connection.clone());
        self.roots.write().push(RootScope {
            url: route,
            confine_to_root,
            case_insensitive,
            unscoped: false,
        });
        Ok(connection)
    }

    async fn list_connections(
        &self,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        bail_if_cancelled(&cancel)?;
        // In-memory snapshot read of the connection list; no filesystem
        // access, so past the entry check there is nothing left to interrupt.
        Ok((
            ConnectionSnapshot {
                connections: self.connections.read().clone(),
                updates: false,
            },
            None,
        ))
    }
}

impl FileBackend {
    fn checked_path_for(&self, url: &Url) -> Result<PathBuf> {
        Ok(self.checked_scope_for(url)?.0)
    }

    /// The configured root that serves `path`, with the path under that
    /// root's own spelling. A scheme-root scope names no native directory, so
    /// it is never selected here.
    fn selected_scope<'a>(path: &Path, roots: &'a [RootScope]) -> Option<(&'a RootScope, PathBuf)> {
        let mut selected = None;
        for scope in roots {
            // A root URL that cannot name a native path is unroutable. It must
            // not make every otherwise valid root fail to resolve.
            let Ok(root_path) = file_path(&scope.url).map(|path| normalize_path(&path)) else {
                continue;
            };
            if path_within_scope(path, &root_path, scope.case_insensitive) {
                let is_longer = selected.as_ref().is_none_or(
                    |(existing_scope, existing_root): &(&RootScope, PathBuf)| {
                        let depth = root_path.components().count();
                        let existing_depth = existing_root.components().count();
                        depth > existing_depth
                            || (depth == existing_depth
                                && scope.confine_to_root
                                && !existing_scope.confine_to_root)
                    },
                );
                if is_longer {
                    selected = Some((scope, root_path));
                }
            }
        }
        let (scope, root_path) = selected?;
        // A folded spelling selects this configured scope, not a sibling
        // with a different case on a case-sensitive filesystem. Preserve the
        // request's suffix and retain its URL separately for returned metadata.
        let suffix: PathBuf = path
            .components()
            .skip(root_path.components().count())
            .collect();
        // Joining an empty suffix adds a separator, which is invalid when the
        // configured prefix names a file rather than a directory.
        let resolved_path = if suffix.as_os_str().is_empty() {
            root_path
        } else {
            root_path.join(suffix)
        };
        Some((scope, resolved_path))
    }

    fn scopes_for_path<'a>(path: &Path, roots: &'a [RootScope]) -> Result<ScopeResolution<'a>> {
        let Some((scope, resolved_path)) = Self::selected_scope(path, roots) else {
            // A scheme-root scope names no native directory, so the selection
            // skips it; it owns every local path no narrower root claims. No
            // jail encloses such a path, since an enclosing root would have
            // been selected.
            #[cfg(windows)]
            if let Some(scope) = roots.iter().find(|scope| is_file_scheme_root(&scope.url)) {
                return Ok((Some((scope, path.to_path_buf())), None));
            }
            return Ok((None, None));
        };
        let mut tightest_confine = None;
        for enclosing in roots.iter().filter(|root| root.confine_to_root) {
            let Ok(root_path) = file_path(&enclosing.url).map(|path| normalize_path(&path)) else {
                continue;
            };
            if path_within_scope(path, &root_path, enclosing.case_insensitive)
                || path_within_scope(&resolved_path, &root_path, enclosing.case_insensitive)
            {
                // Every enclosing jail applies to the selected physical path,
                // including when a nested root supplies its own spelling.
                let canonical_root = canonicalize_scope_root(&root_path)?;
                ensure_path_within_root(&resolved_path, &canonical_root)?;
                if tightest_confine.as_ref().is_none_or(|existing: &PathBuf| {
                    canonical_root.components().count() > existing.components().count()
                }) {
                    tightest_confine = Some(canonical_root);
                }
            }
        }
        Ok((Some((scope, resolved_path)), tightest_confine))
    }

    /// What can be said without file-system work about the
    /// `confine_to_root` jails around `url`, applying each jail as
    /// [`FileBackend::scopes_for_path`] does. A jail holds when the address
    /// exists under that jail's root as the root is spelled, with no symbolic
    /// link on the way: its canonical path is then the path itself, so the
    /// jail check would pass.
    fn cached_jail_check(url: &Url, roots: &[RootScope]) -> CachedJail {
        // An address the scope resolver refuses or leaves unrouted meets no
        // jail on the way to that answer. That includes an address of
        // another scheme, which can still name a local path.
        if url.scheme() != "file" {
            return CachedJail::NoneApplies;
        }
        let Ok(path) = file_path(url).map(|path| normalize_path(&path)) else {
            return CachedJail::NoneApplies;
        };
        if is_atomic_write_temp_sibling(&path) {
            return CachedJail::NoneApplies;
        }
        let Some((scope, resolved_path)) = Self::selected_scope(&path, roots) else {
            return CachedJail::NoneApplies;
        };
        let mut applies = false;
        for enclosing in roots.iter().filter(|root| root.confine_to_root) {
            let Ok(root_path) = file_path(&enclosing.url).map(|path| normalize_path(&path)) else {
                continue;
            };
            if path_within_scope(&path, &root_path, enclosing.case_insensitive)
                || path_within_scope(&resolved_path, &root_path, enclosing.case_insensitive)
            {
                if !resolved_path.starts_with(&root_path) {
                    return CachedJail::Unknown;
                }
                applies = true;
            }
        }
        if !applies {
            CachedJail::NoneApplies
        } else if cached_without_symlinks(&resolved_path) {
            CachedJail::Holds(scope.clone())
        } else {
            CachedJail::Unknown
        }
    }

    /// Resolve and namespace-check `url`, returning the native path and — when
    /// the matched root is in `confine_to_root` mode — its canonicalized root so
    /// recursive `list`/`watch_directory` walkers can re-jail each descended
    /// directory (a plain `checked_path_for` only jails the addressed path
    /// itself, not the entries a recursive walk discovers through it).
    fn checked_scope_for(&self, url: &Url) -> Result<(PathBuf, Option<PathBuf>)> {
        let (path, confine_root, _) = self.checked_scope_for_root(url)?;
        Ok((path, confine_root))
    }

    fn checked_scope_for_root(&self, url: &Url) -> Result<CheckedScope> {
        Self::scope_for_root(url, &self.roots.read())?.ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidArgument,
                "file URL is outside the configured roots",
            )
        })
    }

    /// [`FileBackend::checked_scope_for_root`] with the out-of-root case left
    /// to the caller: `Ok(None)` when roots are configured and none owns the
    /// address. Every other refusal (a URL that names no local path, a
    /// backend-internal address, a `confine_to_root` jail) is still an error.
    fn scope_for_root(url: &Url, roots: &[RootScope]) -> Result<Option<CheckedScope>> {
        let path = normalize_path(&file_path(url)?);
        // An atomic-write temp sibling is backend-internal: it is a write in
        // flight, not an object, so a caller cannot address one directly.
        if is_atomic_write_temp_sibling(&path) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "file URL addresses backend-internal storage",
            ));
        }
        if roots.is_empty() {
            return Ok(Some((path, None, None)));
        }
        let (selected, confine_root) = Self::scopes_for_path(&path, roots)?;
        Ok(selected.map(|(scope, path)| (path, confine_root, Some(scope.clone()))))
    }

    /// The scope that owns the synthetic `file:///` directory on Windows, if
    /// this backend serves it: the unscoped scope when no root is configured,
    /// else the first configured root whose address is the scheme root.
    #[cfg(windows)]
    fn scheme_root_scope(&self, roots: &[RootScope]) -> Option<RootScope> {
        if roots.is_empty() {
            return Some(file_scheme_root_scope(self.unscoped_case_insensitive));
        }
        roots
            .iter()
            .find(|scope| is_file_scheme_root(&scope.url))
            .cloned()
    }

    /// The scope whose root answers `root_info_for(url)`.
    ///
    /// An address no configured root owns is a routing miss, not a bad
    /// argument: `NoRoute` tells a caller that asks which stack serves an
    /// address to try elsewhere. The data operations keep refusing such an
    /// address through `checked_scope_for_root`. With no configured root, the
    /// unscoped scheme root owns every local path.
    fn root_info_scope(&self, url: &Url, roots: &[RootScope]) -> Result<RootScope> {
        if url.scheme() != "file" {
            return Err(Error::new(ErrorCode::NoRoute, "not a file address"));
        }
        #[cfg(windows)]
        if is_file_scheme_root(url)
            && let Some(scope) = self.scheme_root_scope(roots)
        {
            return Ok(scope);
        }
        let (_, _, selected_root) = Self::scope_for_root(url, roots)?
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no file root matches address"))?;
        Ok(selected_root.unwrap_or_else(|| file_scheme_root_scope(self.unscoped_case_insensitive)))
    }

    fn root_info(&self, scope: &RootScope, connections: &[Connection]) -> RootInfo {
        let connection_id = connections
            .iter()
            .find(|connection| connection.current_addresses.contains(&scope.url))
            .map(|connection| connection.id.clone());
        let capabilities = file_capabilities();
        let mut user_metadata = UserMetadata::new();
        if scope.unscoped {
            let marker = if cfg!(windows) || self.unscoped_case_configured {
                ovstorage_layer::UNSCOPED_FILE_ROOT_CONFIGURED_CASE
            } else {
                ovstorage_layer::UNSCOPED_FILE_ROOT_UNKNOWN_CASE
            };
            user_metadata.insert(
                ovstorage_layer::UNSCOPED_FILE_ROOT_METADATA_KEY.to_string(),
                marker.to_string(),
            );
        }
        RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            case_insensitive: scope.case_insensitive,
            // A whole-object read of a file root hands back the stored file
            // itself (a `LocalDelegate` on the resolved path, and `materialize`
            // answers the same path), so caching its bytes above this backend
            // would copy local content into the cache. Both the scheme root and
            // every scoped root of this backend read in place.
            reads_in_place: true,
            root: scope.url.clone(),
            display_name: None,
            layer_kind: FILE_BACKEND_KIND.to_string(),
            source: root_source(connection_id.clone()),
            // A connection-owned root is reached by this backend's instance
            // name; a static root has no owning connection.
            owning_target: connection_id.as_ref().map(|_| self.name().to_string()),
            connection_id,
            capabilities,
            range_read_strategy: RangeReadStrategy::Native,
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata,
        }
    }

    /// Per-path async mutex, created on first use. Held across a check-then-act
    /// sequence on `path` so in-process precondition races serialize:
    /// `write_atomic`/`delete`/`create_directory`/
    /// `delete_directory` take this single lock; `copy`/`rename` take a
    /// source+destination pair via [`FileBackend::lock_source_and_destination`].
    ///
    /// Known limitation: the map interns one mutex per distinct path ever
    /// touched by a mutating op and never evicts, so a long-lived backend over
    /// an unbounded stream of distinct paths grows memory slowly. Bounding it
    /// (evict when `Arc::strong_count` returns to 1 under the map lock, or a
    /// fixed sharded lock pool keyed by path hash) is a tracked follow-up,
    /// alongside the cross-process `renameat2(RENAME_NOREPLACE)` gap.
    fn target_lock(&self, path: &Path) -> Arc<Mutex<()>> {
        let mut map = self.target_locks.lock().expect("target_locks poisoned");
        map.entry(path.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Acquire the per-target locks for `source` and `destination` together, in
    /// a canonical (path-sorted) order, so two concurrent two-path operations —
    /// e.g. a `copy`/`rename` of A→B and a concurrent one of B→A — cannot
    /// deadlock by taking the same pair in opposite orders. When both resolve to
    /// the same path a single lock is taken once. The returned guards must be
    /// held for the whole operation.
    async fn lock_source_and_destination(
        &self,
        source: &Path,
        destination: &Path,
    ) -> Vec<tokio::sync::OwnedMutexGuard<()>> {
        if source == destination {
            return vec![self.target_lock(source).lock_owned().await];
        }
        let (first, second) = if source < destination {
            (source, destination)
        } else {
            (destination, source)
        };
        // Acquire low→high path order regardless of which is source vs. dest.
        let first = self.target_lock(first).lock_owned().await;
        let second = self.target_lock(second).lock_owned().await;
        vec![first, second]
    }

    /// Write via temp-sibling + fsync + rename so observers never see a partial
    /// file. The rename is the only commit, so `writes_are_atomic` covers the
    /// whole write.
    ///
    /// A non-empty `user_metadata` is refused before anything touches the
    /// filesystem: this backend stores none, and the contract requires a
    /// refusal rather than a write that silently drops the caller's map.
    /// `message` is a per-operation annotation the contract lets a backend
    /// drop, and this one does.
    ///
    /// In-process if-match / no-overwrite races are closed by a per-destination
    /// async mutex held across the precondition check and the rename. Cross-
    /// process races on the same filesystem still need
    /// `renameat2(RENAME_NOREPLACE)`, not implemented here.
    async fn write_atomic(
        &self,
        address: &Url,
        path: &Path,
        options: WriteOptions,
        body: Body,
        cancel: &Option<CancellationToken>,
    ) -> Result<WriteResult> {
        reject_user_metadata(&options)?;
        // A write creates its path: missing ancestors are created before the commit.
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(map_io)?;
        }
        // Fail-fast: reject a doomed conditional write (IfDestExists::Fail or an
        // etag mismatch) before draining the body, so a precondition that is
        // already unsatisfiable does not burn disk/IO staging bytes that will
        // only be discarded. This is a best-effort preflight; the authoritative
        // check happens again under the per-target lock below to close the
        // in-process race.
        apply_destination_precondition(path, &options.if_dest).await?;
        let (tmp, tmp_file) = create_new_temp_sibling(path).await?;
        let guard = TempFileGuard::arm(tmp.clone());
        // Write through the O_EXCL handle returned by create-new rather than
        // reopening by path, so a same-dir writer cannot swap the entry between
        // create and write and have us truncate through to whatever now sits
        // there.
        let staged = write_body(tmp_file, body, cancel).await?;
        let lock = self.target_lock(path);
        let _guard_lock = lock.lock().await;
        // A write cancelled while it staged or waited for the lock publishes
        // nothing; the armed guard removes the temp.
        bail_if_cancelled_during("write", cancel)?;
        apply_destination_precondition(path, &options.if_dest).await?;
        tokio::fs::rename(&tmp, path).await.map_err(map_io)?;
        // The handle, and the lock it carries, close once the rename has
        // published; the lock's range never overlaps content, so a reader that
        // already found the object is unaffected.
        drop(staged);
        guard.commit();
        sync_parent(path).await?;
        Ok(WriteResult {
            info: stat_path(address, path, true).await?,
        })
    }
}

/// `Cancelled` for a `verb` whose token fired after its entry check: while it
/// waited for a lock, or while it staged a body.
fn bail_if_cancelled_during(verb: &str, cancel: &Option<CancellationToken>) -> Result<()> {
    match cancel {
        Some(token) if token.is_cancelled() => Err(Error::new(
            ErrorCode::Cancelled,
            format!("{verb} cancelled by caller"),
        )),
        _ => Ok(()),
    }
}

/// Fill the open, O_EXCL temp-sibling handle (from [`create_new_temp_sibling`])
/// with `body` bytes and fsync them to disk so the subsequent rename commits
/// durable content. Writing through the handle the create-new call returned —
/// rather than reopening the temp by path — preserves the O_EXCL exclusivity:
/// there is no create-then-reopen window for a same-dir writer to slip a
/// different entry under the path. The handle is returned still open, carrying
/// the advisory lock that marks the write live to a directory removal probing
/// the name; the caller drops it once the rename has published the bytes.
/// Rust opens with `FILE_SHARE_DELETE` on Windows, so the rename does not
/// contend with the open handle. A streamed body checks `cancel` before each
/// chunk it pulls, so a token that has fired ends it with `Cancelled` without
/// waiting on the producer again.
async fn write_body(
    mut file: tokio::fs::File,
    body: Body,
    cancel: &Option<CancellationToken>,
) -> Result<tokio::fs::File> {
    match body {
        Body::Bytes(bytes) => {
            file.write_all(&bytes).await.map_err(map_io)?;
        }
        Body::LocalFile(source) => {
            let mut source = tokio::fs::File::open(source).await.map_err(map_io)?;
            tokio::io::copy(&mut source, &mut file)
                .await
                .map_err(map_io)?;
        }
        Body::Stream(mut stream) => loop {
            bail_if_cancelled_during("write", cancel)?;
            let Some(chunk) = stream.next_chunk() else {
                break;
            };
            file.write_all(&chunk?).await.map_err(map_io)?;
        },
    }
    file.sync_all().await.map_err(map_io)?;
    Ok(file)
}

/// Refuse a write that carries caller metadata this backend cannot keep. Keyed
/// on `user_metadata` alone: `message` is an annotation the contract lets a
/// backend drop, so a message-only write proceeds.
fn reject_user_metadata(options: &WriteOptions) -> Result<()> {
    if options
        .user_metadata
        .as_ref()
        .is_some_and(|metadata| !metadata.is_empty())
    {
        return Err(unsupported_user_metadata("write"));
    }
    Ok(())
}

/// The refusal every user-metadata entry point on this backend returns, worded
/// per verb so the remedy is one the caller can act on: a `write` can drop its
/// map, while `update_metadata` has no map to drop and can only go elsewhere.
/// The message text matches the C baseline's word for word.
fn unsupported_user_metadata(op: &str) -> Error {
    let (message, next_action) = match op {
        "write" => (
            "file write: backend stores no user metadata; drop user_metadata or target a \
             backend that supports it",
            "write the object without user_metadata, or route it to a backend whose kind \
             declares user-metadata support",
        ),
        _ => (
            "file update_metadata: backend stores no user metadata; target a backend that \
             supports it",
            "route the object to a backend whose kind declares user-metadata support",
        ),
    };
    Error::new(ErrorCode::Unsupported, message).with_next_action(next_action)
}

/// fsync the parent directory after a rename so the directory entry for the
/// renamed file is durable, not just the file's own data.
async fn sync_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        sync_directory(parent).await?;
    }
    Ok(())
}

#[cfg(not(windows))]
async fn sync_directory(path: &Path) -> Result<()> {
    let file = tokio::fs::File::open(path).await.map_err(map_io)?;
    file.sync_all().await.map_err(map_io)
}

#[cfg(windows)]
async fn sync_directory(path: &Path) -> Result<()> {
    // `tokio::fs::OpenOptions::custom_flags` is an inherent method on Windows,
    // so no `OpenOptionsExt` trait import is needed (importing it trips
    // `unused_imports` under `-D warnings`).
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .await
        .map_err(map_io)?;
    match file.sync_all().await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(map_io(error)),
    }
}

/// `map_io` folds EISDIR/ENOTDIR into `NotFound` (a mid-path component with
/// the wrong shape genuinely means the target does not exist), but when the
/// operation's own leaf exists with the other kind the caller used the wrong
/// operation: probe the leaf and surface `InvalidArgument` with guidance
/// instead. Probing metadata rather than matching errno also
/// covers platforms where the mismatch surfaces as a different error (macOS
/// unlink on a directory yields EPERM).
async fn leaf_type_mismatch(path: &Path, wants_directory: bool, guidance: &str) -> Option<Error> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    let mismatched = if wants_directory {
        meta.is_file()
    } else {
        meta.is_dir()
    };
    mismatched.then(|| Error::new(ErrorCode::InvalidArgument, guidance))
}

/// Refuse a directory leaf on the byte-oriented paths (`read`, `materialize`).
/// Both hand back a `LocalDelegate` the host opens itself, and opening a
/// directory yields `ErrorKind::IsADirectory` far from the call that asked for
/// it — so answer the type mismatch here, with the same `InvalidArgument` +
/// guidance shape as [`leaf_type_mismatch`]. Inspects the already-fetched
/// `Metadata` (the caller's single `stat`) rather than re-statting, matching
/// [`owner::reject_special_file`].
fn reject_directory_target(metadata: &std::fs::Metadata, guidance: &str) -> Result<()> {
    if metadata.is_dir() {
        return Err(Error::new(ErrorCode::InvalidArgument, guidance));
    }
    Ok(())
}

async fn apply_destination_precondition(path: &Path, if_dest: &IfDestExists) -> Result<()> {
    match if_dest {
        IfDestExists::Overwrite => Ok(()),
        IfDestExists::Fail => {
            if tokio::fs::try_exists(path).await.map_err(map_io)? {
                Err(Error::new(ErrorCode::AlreadyExists, "destination exists"))
            } else {
                Ok(())
            }
        }
        IfDestExists::MatchEtag(expected) => {
            let info = stat_path(&path_to_file_url(path)?, path, false).await?;
            if info.etag.as_ref() == Some(expected) {
                Ok(())
            } else {
                Err(etag_mismatch(info.etag))
            }
        }
    }
}

/// Pull the next visible path from a live directory DFS.
///
/// The stack contains directory cursors, not their remaining paths, so
/// residency grows with traversal depth rather than directory width. The
/// caller pushes a child cursor after yielding a directory entry.
async fn next_file_list_path(
    directories: &mut Vec<tokio::fs::ReadDir>,
    confine_root: Option<&Path>,
    cancel: &Option<CancellationToken>,
) -> Result<Option<PathBuf>> {
    loop {
        bail_if_cancelled(cancel)?;
        let Some(directory) = directories.last_mut() else {
            return Ok(None);
        };
        let Some(entry) = directory.next_entry().await.map_err(map_io)? else {
            directories.pop();
            continue;
        };
        bail_if_cancelled(cancel)?;
        let entry_path = entry.path();
        if is_atomic_write_temp_sibling(&entry_path) {
            continue;
        }
        if let Some(canonical_root) = confine_root
            && ensure_path_within_root(&entry_path, canonical_root).is_err()
        {
            continue;
        }
        return Ok(Some(entry_path));
    }
}

/// The refusal of a caller's etag precondition on any verb:
/// `PreconditionFailed` carrying `observed`, the current etag of the object the
/// precondition names.
fn etag_mismatch(observed: Option<String>) -> Error {
    Error::new(ErrorCode::PreconditionFailed, "etag mismatch")
        .with_context(ErrorContext::Identity { new_etag: observed })
}

/// Refuse a read-side `if_match` that names another state than the file's
/// `info`: `PreconditionFailed` carrying the file's current etag, as every
/// read path reports a stale read precondition.
fn check_read_precondition(if_match: Option<&str>, info: &ObjectInfo) -> Result<()> {
    if if_match
        .zip(info.etag.as_deref())
        .is_some_and(|(expected, actual)| expected != actual)
    {
        return Err(etag_mismatch(info.etag.clone()));
    }
    Ok(())
}

/// Open an [`AsyncRead`](tokio::io::AsyncRead) over only the bytes in `range`
/// and adapt it to a [`ReadStream`]. Seeks to `range.start` and `take`s the
/// window length, so peak memory is bounded by the stream chunk size — the
/// whole object is never materialized for a partial read. Ported from the
/// legacy `ovstorage-plugin-file` cdylib.
async fn open_ranged_stream(path: &Path, len: u64, range: ByteRange) -> Result<ReadStream> {
    use futures::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    if len == 0 || range.start >= len {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "byte range is outside the object",
        ));
    }
    if let Some(end) = range.end_inclusive
        && end < range.start
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "byte range end precedes start",
        ));
    }
    let end = range.end_inclusive.unwrap_or(len - 1).min(len - 1);
    let take = end - range.start + 1;
    let mut file = tokio::fs::File::open(path).await.map_err(map_io)?;
    file.seek(std::io::SeekFrom::Start(range.start))
        .await
        .map_err(map_io)?;
    let limited = file.take(take);
    let reader = tokio_util::io::ReaderStream::new(limited);
    let stream: ReadStream = Box::pin(reader.map(|chunk| chunk.map_err(map_io)));
    Ok(stream)
}

/// Stat and list request the platform owner lookup when their fields include
/// [`InfoFields::MODIFIED_BY`]. Internal precondition checks skip the lookup.
async fn stat_path(address: &Url, path: &Path, include_modified_by: bool) -> Result<ObjectInfo> {
    let metadata = tokio::fs::metadata(path).await.map_err(map_io)?;
    stat_path_with_meta(address, path, metadata, include_modified_by).await
}

/// Build an [`ObjectInfo`] from already-fetched `metadata`, so a caller that has
/// just stat'd the path (e.g. `read`'s special-file rejection) reuses that one
/// stat instead of taking a second. [`stat_path`] is the thin stat-then-delegate
/// wrapper for callers that hold only a path. See [`stat_path`] for
/// `include_modified_by`.
///
/// The synthesized `size:N,mtime:T` etag is a weak validator: a same-size
/// rewrite inside the filesystem clock granularity can retain the same value.
/// It remains meaningful for compare-and-swap preconditions, but does not
/// promise byte identity.
async fn stat_path_with_meta(
    address: &Url,
    path: &Path,
    metadata: std::fs::Metadata,
    include_modified_by: bool,
) -> Result<ObjectInfo> {
    let kind = if metadata.is_dir() {
        ObjectKind::Directory
    } else {
        ObjectKind::File
    };
    Ok(ObjectInfo {
        etag_strength: EtagStrength::Weak,
        address: address.clone(),
        kind,
        etag: Some(file_etag(&metadata)),
        version: None,
        size: kind.is_file().then_some(metadata.len()),
        mtime: metadata.modified().ok(),
        checksums: ChecksumSet::new(),
        effective_permissions: Some(effective_permissions_from_metadata(&metadata)),
        system_metadata: None,
        // This backend stores no user metadata, so every object reports an
        // empty map rather than `None`: the field is known, and known empty.
        user_metadata: Some(UserMetadata::new()),
        modified_by: if include_modified_by {
            owner::modified_by_for_path(path, &metadata)
        } else {
            None
        },
        versioned_address: None,
    })
}

/// Approximate effective permissions from the filesystem read-only flag. This
/// honors the descriptor's `populates_effective_permissions_on_stat = true`
/// rather than hardcoding the full set on every entry.
fn effective_permissions_from_metadata(metadata: &std::fs::Metadata) -> EffectivePermissions {
    effective_permissions_for(
        metadata.is_dir(),
        metadata.permissions().readonly(),
        cfg!(windows),
    )
}

/// The platform-explicit form of [`effective_permissions_from_metadata`]: an
/// entry whose read-only flag is clear advertises the full set, and a read-only
/// entry advertises `READ`. The exception is a directory on Windows, where the
/// flag does not deny writes (see [`readonly_flag_denies_writes`]): it
/// advertises everything except `DELETE`, because Windows does refuse to
/// remove the directory itself.
fn effective_permissions_for(is_dir: bool, readonly: bool, windows: bool) -> EffectivePermissions {
    if !readonly {
        EffectivePermissions::all()
    } else if readonly_flag_denies_writes(is_dir, readonly, windows) {
        EffectivePermissions::READ
    } else {
        EffectivePermissions::READ
            | EffectivePermissions::WRITE
            | EffectivePermissions::UPDATE_METADATA
    }
}

/// Whether `metadata`'s read-only flag denies writing the entry and, for a
/// directory, creating or deleting entries in it, on the host platform.
fn metadata_denies_writes(metadata: &std::fs::Metadata) -> bool {
    readonly_flag_denies_writes(
        metadata.is_dir(),
        metadata.permissions().readonly(),
        cfg!(windows),
    )
}

/// Whether the read-only flag `std::fs::Permissions::readonly()` reports denies
/// writes, given the platform it was read on.
///
/// On POSIX the flag means no write permission bit is set, which the kernel
/// enforces on files and directories alike. On Windows it is
/// `FILE_ATTRIBUTE_READONLY`, which Windows enforces on a file's contents but
/// not on a directory's entries: the shell sets it on special folders
/// (Documents, Desktop, Downloads) and on any folder customized with a
/// `desktop.ini`, and creating, writing and deleting entries in such a folder
/// succeeds. A Windows directory's write access is its ACL's to decide, and an
/// operation the ACL refuses fails with `PermissionDenied`.
fn readonly_flag_denies_writes(is_dir: bool, readonly: bool, windows: bool) -> bool {
    readonly && !(windows && is_dir)
}

fn file_etag(metadata: &std::fs::Metadata) -> String {
    ovstorage_layer::synthesize_file_etag(metadata.len(), metadata.modified().ok())
}

/// Canonical `size:N,mtime:nanos` etag synthesis, shared by `stat`'s
/// [`file_etag`] and the directory watcher's change events
/// (`watch::watch_etag`) so an etag observed on a change event round-trips
/// through `if_match` against a subsequent `stat`. Both call sites MUST go
/// through this one implementation; a divergence would silently break that
/// round-trip (asserted by `watch_directory_change_etag_matches_stat`).
pub(crate) fn synthesize_etag(size: u64, mtime: Option<SystemTime>) -> String {
    ovstorage_layer::synthesize_file_etag(size, mtime)
}

fn file_path(url: &Url) -> Result<PathBuf> {
    // Reject a non-empty/non-`localhost` authority before converting. The URL
    // parser silently retains the host on `file://server/share/...`, and
    // `to_file_path()` would either fabricate a UNC path (Windows) or drop the
    // authority (Unix), so a caller could smuggle a remote-share spelling past
    // the root scope. Applies to both configured roots and request addresses,
    // since every conversion funnels through here.
    if let Some(host) = url.host_str()
        && !host.is_empty()
        && !host.eq_ignore_ascii_case("localhost")
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "file:// URL must have an empty or 'localhost' authority, got '{host}' \
                 (UNC paths and remote shares are not supported)"
            ),
        ));
    }
    url.to_file_path()
        .map_err(|_| Error::new(ErrorCode::InvalidArgument, "URL is not a valid file path"))
}

fn file_scheme_root() -> Url {
    Url::parse("file:/").expect("the file scheme root is a valid URL")
}

fn file_scheme_root_scope(case_insensitive: bool) -> RootScope {
    RootScope {
        url: file_scheme_root(),
        confine_to_root: false,
        case_insensitive,
        unscoped: true,
    }
}

#[cfg(windows)]
fn is_file_scheme_root(url: &Url) -> bool {
    url.scheme().eq_ignore_ascii_case("file") && url.host_str().is_none() && url.path() == "/"
}

#[cfg(windows)]
fn synthetic_directory_info(address: Url) -> ObjectInfo {
    ObjectInfo {
        etag_strength: EtagStrength::Unspecified,
        address,
        kind: ObjectKind::Directory,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

/// Return the logical drive roots reported by Windows. This is intentionally a
/// directory listing, not a set of routes: publishing one route per drive would
/// make the visible address topology depend on an incidental machine state.
#[cfg(windows)]
fn windows_drive_roots() -> Result<Vec<ObjectInfo>> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return Err(map_io(io::Error::last_os_error()));
    }
    (0..26)
        .filter(|index| mask & (1 << index) != 0)
        .map(|index| {
            let letter = char::from(b'A' + index as u8);
            let address = Url::parse(&format!("file:///{letter}:/"))
                .expect("an ASCII drive root is a valid file URL");
            Ok(synthetic_directory_info(address))
        })
        .collect()
}

/// Canonicalize a configured filesystem root so containment checks compare
/// realpaths. Fails (rather than silently allowing) if the root is missing or
/// unreadable — an unresolvable scope must not degrade to a lexical-only jail.
fn canonicalize_scope_root(root: &Path) -> Result<PathBuf> {
    std::fs::canonicalize(root).map_err(|err| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "configured file root ({}) is not accessible: {err}",
                root.display()
            ),
        )
    })
}

/// Canonicalize the nearest EXISTING ancestor of `path`. Callers address
/// objects that may not exist yet (writes/creates), so we walk up until a
/// component resolves, then realpath that. Any symlink in the existing prefix
/// is followed here, which is exactly what lets [`ensure_path_within_root`]
/// detect an in-root symlink that escapes the scope.
fn canonical_existing_anchor(path: &Path) -> Result<PathBuf> {
    let mut candidate = path;
    loop {
        match std::fs::canonicalize(candidate) {
            Ok(canonical) => return Ok(canonical),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                candidate = candidate.parent().ok_or_else(|| map_io(err))?;
            }
            Err(err) => return Err(map_io(err)),
        }
    }
}

/// Enforce realpath containment: the canonicalized nearest-existing ancestor of
/// `path` must live under `canonical_root`. This is the guard the lexical
/// namespace check cannot provide — it rejects a caller spelling that stays
/// under the root textually but resolves elsewhere on disk through a symlink.
fn ensure_path_within_root(path: &Path, canonical_root: &Path) -> Result<()> {
    let anchor = canonical_existing_anchor(path)?;
    if anchor.starts_with(canonical_root) {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::PermissionDenied,
        "file address resolves outside the configured root",
    ))
}

/// The outcome of [`FileBackend::cached_jail_check`].
enum CachedJail {
    /// No jail encloses the address: resolving it needs no file-system work.
    NoneApplies,
    /// Every enclosing jail holds, and this root answers the address.
    Holds(RootScope),
    /// A jail encloses the address and only the file system can settle it.
    Unknown,
}

/// Whether `path` exists with no symbolic link on the way, judged from the
/// kernel's path cache alone. The kernel refuses a cache-only walk that
/// would need a revalidation (a network file system), an automount or a
/// cache fill, so this never waits on the file system; a kernel without the
/// call, or a sandbox that denies it, reads as "not known".
#[cfg(target_os = "linux")]
fn cached_without_symlinks(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    /// `struct open_how` of `openat2(2)`.
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_CACHED: u64 = 0x20;

    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_CACHED | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: `path` is a NUL-terminated string and `how` a live `open_how`
    // of the size passed; the kernel reads both and keeps neither.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is the descriptor the call above opened, owned here alone.
    unsafe { libc::close(fd as libc::c_int) };
    true
}

#[cfg(not(target_os = "linux"))]
fn cached_without_symlinks(_path: &Path) -> bool {
    false
}

/// Whether a `confine_to_root` root may enclose `url`, so that resolving it
/// would canonicalize that root. The comparison folds case, so it also covers
/// a path that a case-insensitive nested root respells before the jail check.
/// An address that names no local path is left to the scope resolver's error.
fn jail_may_enclose(url: &Url, roots: &[RootScope]) -> bool {
    let Ok(path) = file_path(url).map(|path| normalize_path(&path)) else {
        return false;
    };
    roots
        .iter()
        .filter(|root| root.confine_to_root)
        .any(|root| {
            file_path(&root.url)
                .map(|root_path| path_within_scope(&path, &normalize_path(&root_path), true))
                .unwrap_or(false)
        })
}

/// Compare lexical components to select a configured root for filesystem I/O.
/// The optional realpath jail compares canonical paths exactly, independently
/// of this root's matching rule, so folding cannot widen its containment check.
fn path_within_scope(path: &Path, root_path: &Path, case_insensitive: bool) -> bool {
    let mut components = path.components();
    root_path.components().all(|root_component| {
        components.next().is_some_and(|component| {
            if case_insensitive {
                component
                    .as_os_str()
                    .eq_ignore_ascii_case(root_component.as_os_str())
            } else {
                component == root_component
            }
        })
    })
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::Normal(_)
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

/// The address of a filesystem path, in the form every other layer compares
/// against.
///
/// `Url::from_file_path` applies the `url` crate's own path escape set, which is
/// not this project's: it leaves `|` bare, so a directory literally named `C|`
/// is emitted as `file:///C|/x` while the canonical spelling of that node is
/// `file:///C%7C/x`. An entry address that differs from the root's spelling is
/// an entry no comparison downstream — the router's prefix test, the metadata
/// cache's key, an authorization scope, or the backend's own scope selection —
/// will match, so the conversion ends in [`ovstorage_layer::canonicalize`]
/// rather than at the crate's escape set. A folded match resolves beneath the
/// configured root's native path; callers retain their address spelling in
/// metadata and in the prefixes of listing entries. The realpath jail stays
/// exact, comparing canonical filesystem paths independently of lexical case.
///
/// The remaining work canonicalization does is a no-op on the paths that reach
/// here: a `read_dir` entry carries no dot segment, no separator run and no
/// authority to lowercase, and the other caller
/// ([`apply_destination_precondition`]) holds a path already resolved from a
/// request address. It runs unconditionally rather than on the strength of
/// that, so a third caller cannot reintroduce the divergence.
fn path_to_file_url(path: &Path) -> Result<Url> {
    Url::from_file_path(path)
        .map(ovstorage_layer::canonicalize)
        .map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                "path is not representable as file://",
            )
        })
}

#[cfg(any(windows, test))]
/// Reject the one recursive-list request that the root-level capability cannot
/// describe precisely.
///
/// A Windows backend that serves the scheme root (with no root configured, or
/// with `file:///` as a root) publishes `file:/` as the container for drive
/// roots, while [`Layer::root_info_for`] returns that same owning root for real
/// drive descendants. Those descendants do support recursive listing, so the
/// root consistently advertises the backend capability; only a recursive walk
/// of the synthetic container itself is refused here.
fn reject_recursive_synthetic_root_list(options: &ListOptions) -> Result<()> {
    if options.recursive {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "recursive listing is not supported for the synthetic file root",
        ));
    }
    Ok(())
}

fn file_capabilities() -> Capabilities {
    Capabilities {
        supports_if_match_write: true,
        supports_no_overwrite_write: true,
        supports_native_metadata_patch: false,
        supports_metadata_rewrite_emulation: false,
        writes_are_atomic: true,
        supports_copy: true,
        supports_rename: true,
        supports_server_side_copy: true,
        supports_server_side_rename: true,
        supports_atomic_rename: true,
        has_real_directories: true,
        supports_write: true,
        supports_write_stream: true,
        supports_write_redirect: false,
        supports_delete: true,
        supports_if_match_delete: true,
        supports_list: true,
        wants_list_backed_stat: false,
        list_entry_fields: InfoFields::empty(),
        stat_fields: InfoFields::empty(),
        supports_recursive_list: true,
        populates_subdirectory_metadata: true,
        supports_create_directory: true,
        supports_delete_directory: true,
        supports_version_listing: false,
        version_list_order: None,
        populates_effective_permissions_on_stat: true,
        supports_access_check: true,
        supports_watch_directory: false,
        watch_directory_kinds: ChangeKindSet::empty(),
        watch_directory_max_lag: None,
        redirect_size_threshold: None,
    }
}

fn file_descriptor() -> LayerKindDescriptor {
    // The backend stores no user metadata, so it declines the host's stamp.
    // Broker and REST hosts compose a sanitize-only attribution layer over a
    // `file` branch to strip reserved keys without adding a stamp.
    let mut descriptor = descriptor(FILE_BACKEND_KIND, LayerType::Backend, true, false);
    descriptor.display_name = "Local files".to_string();
    descriptor.description = Some("Read and write local file:// URLs".to_string());
    descriptor.config_schema = vec![
        // A connection requires `root` (`add_connection` rejects a config
        // without it); it is the filesystem scope the backend serves.
        ConfigField {
            key: "root".to_string(),
            display_name: "Root".to_string(),
            kind: ConfigFieldKind::Url,
            required: true,
            default: None,
            help: Some("file:// root exposed by this connection".to_string()),
            example: Some("file:///tmp/ovstorage/".to_string()),
            group: None,
            advanced: false,
        },
        // Optional narrower route within `root` (`prefix` config):
        // when set, the connection exposes only this sub-path, not all of
        // `root`. Must resolve under `root`.
        ConfigField {
            key: "prefix".to_string(),
            display_name: "Prefix".to_string(),
            kind: ConfigFieldKind::Url,
            required: false,
            default: None,
            help: Some(
                "Optional file:// sub-path within root to expose as the route (must be under root)"
                    .to_string(),
            ),
            example: Some("file:///tmp/ovstorage/public/".to_string()),
            group: None,
            advanced: true,
        },
        ConfigField {
            key: "case_insensitive".to_string(),
            display_name: "Case insensitive".to_string(),
            kind: ConfigFieldKind::Bool,
            required: false,
            default: Some(ConfigValue::Bool(cfg!(windows))),
            help: Some(
                "Match requests to this root with an ASCII case fold of the path. \
                 Defaults on for Windows and off elsewhere. \
                 Turn off for a case-sensitive NTFS directory or WSL mount; turn on for a \
                 case-insensitive POSIX mount. The realpath jail is unaffected."
                    .to_string(),
            ),
            example: Some("true".to_string()),
            group: None,
            advanced: true,
        },
        // Opt-in realpath jail. Default (`false`) follows operator-configured
        // in-root symlinks that redirect outside `root` (the virtual-tree
        // model); `true` denies them with `PermissionDenied`. Only meaningful
        // for deployments that run the backend under a privileged service
        // account (brokered mode); direct mode runs under the app's own UID
        // where there is no privilege boundary to jail.
        ConfigField {
            key: "confine_to_root".to_string(),
            display_name: "Confine to root".to_string(),
            kind: ConfigFieldKind::Bool,
            required: false,
            default: Some(ConfigValue::Bool(false)),
            help: Some(
                "Deny in-root symlinks whose target resolves outside root (realpath jail). \
                 Off by default: operator-configured symlinks may form a virtual tree."
                    .to_string(),
            ),
            example: Some("true".to_string()),
            group: None,
            advanced: true,
        },
    ];
    descriptor
}

fn root_source(connection_id: Option<ConnectionId>) -> RouteSource {
    match connection_id {
        Some(connection_id) => RouteSource::ConnectionContributed { connection_id },
        None => RouteSource::Static {
            layer: ConfigLayer::Programmatic,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `Layer` contract makes `Cancelled` the answer when the caller's
    /// token fired before the operation completed. These three slots are
    /// short, but "short" is not "free" — an already-cancelled caller must not
    /// receive a successful snapshot, and both hosts must agree on that.
    #[tokio::test]
    async fn introspection_slots_report_cancelled_on_an_already_fired_token() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let cancel = CancellationToken::new();
        cancel.cancel();

        assert_eq!(
            backend
                .root_info_for(&root, &Extensions::new(), Some(cancel.clone()))
                .await
                .expect_err("root_info_for must refuse an already-cancelled caller")
                .code(),
            ErrorCode::Cancelled,
        );
        assert!(
            backend
                .list_address_roots(&Extensions::new(), Some(cancel.clone()))
                .await
                .is_err(),
            "list_address_roots must refuse an already-cancelled caller",
        );
        assert!(
            backend
                .list_connections(&Extensions::new(), Some(cancel))
                .await
                .is_err(),
            "list_connections must refuse an already-cancelled caller",
        );

        // An absent token still succeeds — the check is on a FIRED token, not
        // on the presence of one.
        assert!(
            backend
                .list_address_roots(&Extensions::new(), None)
                .await
                .is_ok(),
        );
    }

    #[tokio::test]
    async fn file_backend_reads_and_writes_file_urls() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("hello.txt").unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        backend
            .write(
                Request::new(WriteRequest {
                    address: file.clone(),
                    body: Body::Bytes(b"hello".to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();

        let stat = backend
            .stat(
                Request::new(StatRequest {
                    address: file.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert!(stat.etag.is_some());
        assert_eq!(stat.etag_strength, EtagStrength::Weak);

        let read = backend
            .read(
                Request::new(ReadRequest {
                    address: file,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let (bytes, info) = read_content(read).await;
        assert_eq!(bytes, b"hello");
        assert_eq!(info.size, Some(5));
    }

    /// Route discovery reports an address no configured root owns as a
    /// routing miss, so a caller can try another provider; the data operations
    /// still refuse it as a bad argument. The refusals that are about the
    /// address itself keep their codes on `root_info_for`.
    #[tokio::test]
    async fn root_info_for_answers_no_route_outside_configured_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        std::fs::create_dir_all(&root_dir).unwrap();
        let root = Url::from_directory_path(&root_dir).unwrap();
        let outside = Url::from_file_path(tmp.path().join("outside.mdl")).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();
        let root_info_for = |url: Url| {
            let backend = backend.clone();
            async move {
                let cx = Extensions::new();
                let answer = backend.root_info_for(&url, &cx, None).await;
                assert_eq!(backend.root_info_for_cached(&url, &cx).unwrap(), answer);
                answer
            }
        };

        assert_eq!(root_info_for(root.clone()).await.unwrap().root, root);
        let inside = root_info_for(root.join("inside.mdl").unwrap())
            .await
            .unwrap();
        assert_eq!(inside.root, root);

        let err = root_info_for(outside.clone()).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoRoute);
        assert_eq!(err.message(), "no file root matches address");

        let err = backend
            .stat(
                Request::new(StatRequest {
                    address: outside,
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("outside the configured roots"));

        let remote = Url::parse("file://server/share/outside.mdl").unwrap();
        let err = root_info_for(remote).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("authority"));

        // A staging name is refused before the roots are consulted, so it is
        // never a routing miss, outside the configured roots included.
        let staging = Url::from_file_path(tmp.path().join(".asset.1.2.3.tmp")).unwrap();
        assert!(is_atomic_write_temp_sibling(
            &staging.to_file_path().unwrap()
        ));
        let err = root_info_for(staging).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("backend-internal storage"));
    }

    #[tokio::test]
    async fn root_info_for_cached_declines_only_where_a_jail_may_enclose() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("jailed")).unwrap();
        let backend = file_backend_over_tempdir(&tmp);
        let root = Url::from_directory_path(tmp.path()).unwrap();
        backend.roots.write().push(RootScope {
            url: root.join("jailed/").unwrap(),
            confine_to_root: true,
            case_insensitive: cfg!(windows),
            unscoped: false,
        });
        let cx = Extensions::new();
        // An address the jail encloses needs `canonicalize` unless the
        // kernel's path cache shows it exists with no link on the way: a
        // missing entry declines.
        let missing = root.join("jailed/child").unwrap();
        assert!(backend.root_info_for_cached(&missing, &cx).is_none());
        // A spelling in another case is inside a case-insensitive jail, and
        // beside a case-sensitive one, where it needs no check at all.
        let recased = root.join("JAILED/child").unwrap();
        let sync = backend.root_info_for_cached(&recased, &cx);
        if cfg!(windows) {
            assert!(sync.is_none());
        } else {
            let settled = backend.root_info_for(&recased, &cx, None).await;
            assert_eq!(sync.unwrap(), settled);
            assert_eq!(settled.unwrap().root, root);
        }
        // A sibling the jail cannot enclose answers synchronously, the same as
        // the async lookup.
        for address in ["plain", "jailed-sibling/child"] {
            let url = root.join(address).unwrap();
            let sync = backend
                .root_info_for_cached(&url, &cx)
                .unwrap_or_else(|| panic!("{address} answers synchronously"));
            assert_eq!(
                sync,
                backend.root_info_for(&url, &cx, None).await,
                "{address}"
            );
            assert_eq!(sync.unwrap().root, root);
        }
    }

    /// Inside a `confine_to_root` root, the cached lookup answers an entry
    /// the kernel has cached with no symbolic link on the way, as the async
    /// lookup does, and leaves a link and a missing entry to the async
    /// lookup, which follows the link to decide.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn root_info_for_cached_answers_a_cached_linkless_path_in_a_jail() {
        let tmp = tempfile::tempdir().unwrap();
        // The jail check compares canonical paths, so the fixture names its
        // directory by one.
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(base.join("jailed/dir")).unwrap();
        std::fs::write(base.join("jailed/dir/scene.usd"), b"scene").unwrap();
        std::fs::write(base.join("outside.usd"), b"outside").unwrap();
        std::os::unix::fs::symlink(base.join("outside.usd"), base.join("jailed/escape.usd"))
            .unwrap();
        std::os::unix::fs::symlink(base.join("jailed/dir"), base.join("jailed/inner")).unwrap();
        let backend = file_backend_over_tempdir(&tmp);
        let root = Url::from_directory_path(&base).unwrap();
        let jail = root.join("jailed/").unwrap();
        backend.roots.write().push(RootScope {
            url: jail.clone(),
            confine_to_root: true,
            case_insensitive: false,
            unscoped: false,
        });
        let cx = Extensions::new();
        // A kernel without the cache-only walk, or a sandbox that denies it,
        // leaves every jailed address to the async lookup.
        let walk_available = cached_without_symlinks(&base);
        for address in [
            "jailed/",
            "jailed/dir/scene.usd",
            "jailed/dir/../dir/scene.usd",
        ] {
            let url = root.join(address).unwrap();
            // The async lookup stats the path, which leaves it in the cache.
            let settled = backend.root_info_for(&url, &cx, None).await;
            assert_eq!(settled.as_ref().unwrap().root, jail, "{address}");
            match backend.root_info_for_cached(&url, &cx) {
                Some(cached) => assert_eq!(cached, settled, "{address}"),
                None => assert!(!walk_available, "{address} answers from the path cache"),
            }
        }
        for address in [
            "jailed/escape.usd",
            "jailed/inner/scene.usd",
            "jailed/missing.usd",
        ] {
            let url = root.join(address).unwrap();
            assert!(
                backend.root_info_for_cached(&url, &cx).is_none(),
                "{address}"
            );
        }
        let escape = root.join("jailed/escape.usd").unwrap();
        let refused = backend.root_info_for(&escape, &cx, None).await.unwrap_err();
        assert_eq!(refused.code(), ErrorCode::PermissionDenied);

        // An address of another scheme can name the same local path; it is
        // no file address, cached or not.
        let mut foreign = root.join("jailed/dir/scene.usd").unwrap();
        foreign.set_host(Some("localhost")).unwrap();
        foreign.set_scheme("https").unwrap();
        assert!(foreign.to_file_path().is_ok());
        let settled = backend.root_info_for(&foreign, &cx, None).await;
        assert_eq!(settled.as_ref().unwrap_err().code(), ErrorCode::NoRoute);
        assert_eq!(backend.root_info_for_cached(&foreign, &cx), Some(settled));
    }

    #[test]
    fn root_info_for_cached_declines_under_lock_contention() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = file_backend_over_tempdir(&tmp);
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let cx = Extensions::new();
        {
            let _held = backend.roots.write();
            assert!(backend.root_info_for_cached(&root, &cx).is_none());
        }
        let _held = backend.connections.write();
        assert!(backend.root_info_for_cached(&root, &cx).is_none());
    }

    #[tokio::test]
    async fn file_backend_rejects_urls_outside_configured_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        std::fs::create_dir_all(&root_dir).unwrap();
        let root = Url::from_directory_path(&root_dir).unwrap();
        let outside = Url::from_file_path(tmp.path().join("outside.txt")).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let err = backend
            .write(
                Request::new(WriteRequest {
                    address: outside,
                    body: Body::Bytes(b"escape".to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("outside the configured roots"));
        assert!(!tmp.path().join("outside.txt").exists());
    }

    // Regression: delete on a directory is a type mismatch with
    // guidance, not a misleading NotFound. The directory must survive.
    #[tokio::test]
    async fn file_backend_delete_on_directory_surfaces_type_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::create_dir_all(tmp.path().join("subdir")).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let err = backend
            .delete(
                Request::new(DeleteRequest {
                    address: root.join("subdir").unwrap(),
                    options: DeleteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("use delete_directory"), "{err}");
        assert!(tmp.path().join("subdir").is_dir());
    }

    // Regression: delete_directory on a file is the symmetric type
    // mismatch. The file must survive.
    #[tokio::test]
    async fn file_backend_delete_directory_on_file_surfaces_type_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::write(tmp.path().join("plain.txt"), b"bytes").unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let err = backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: root.join("plain.txt").unwrap(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("use delete()"), "{err}");
        assert!(tmp.path().join("plain.txt").is_file());
    }

    // Regression: list with a file as the prefix is a type mismatch,
    // not NotFound.
    #[tokio::test]
    async fn file_backend_list_on_file_surfaces_type_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::write(tmp.path().join("plain.txt"), b"bytes").unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let err = list_stream_items(
            &backend,
            &root.join("plain.txt").unwrap(),
            ListOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("not a directory"), "{err}");
    }

    // The Windows-only drive-case tests below run in the Windows CI leg, which
    // runs this crate's whole lib suite; the case_insensitive override tests
    // exercise folding on the other platforms.
    #[cfg(windows)]
    fn lowercase_drive_address(address: &Url) -> Url {
        let path = address.path();
        assert!(path.as_bytes()[1].is_ascii_uppercase());
        assert_eq!(&path[2..3], ":");
        let mut lowercase = address.clone();
        lowercase.set_path(&format!(
            "/{}{}",
            path[1..2].to_ascii_lowercase(),
            &path[2..]
        ));
        assert_ne!(&lowercase, address);
        lowercase
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn file_scheme_root_lowercase_drive_stat_hits_uppercase_enumerated_drive() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let drives = windows_drive_roots().unwrap();
        assert!(
            drives
                .iter()
                .any(|drive| root.path().starts_with(drive.address.path()))
        );
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();
        let uppercase = root.join("hello.txt").unwrap();
        let lowercase = lowercase_drive_address(&uppercase);
        backend
            .write(
                Request::new(WriteRequest {
                    address: uppercase.clone(),
                    body: Body::Bytes(b"hello".to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let upper_stat = backend
            .stat(
                Request::new(StatRequest {
                    address: uppercase,
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let lower_stat = backend
            .stat(
                Request::new(StatRequest {
                    address: lowercase.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert!(upper_stat.etag.is_some());
        assert_eq!(upper_stat.size, Some(5));
        assert_eq!(lower_stat.etag, upper_stat.etag);
        assert_eq!(lower_stat.size, upper_stat.size);
        assert_eq!(lower_stat.address, lowercase);
        let read = backend
            .read(
                Request::new(ReadRequest {
                    address: lowercase.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let (bytes, info) = read_content(read).await;
        assert_eq!(bytes, b"hello");
        assert_eq!(info.etag, upper_stat.etag);
        assert_eq!(info.size, upper_stat.size);
        assert_eq!(info.address, lowercase);
        let info = backend
            .root_info_for(&lowercase, &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(info.root, root);
        assert!(info.case_insensitive);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn file_scheme_root_lowercase_drive_request_routes_to_uppercase_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let lowercase = lowercase_drive_address(&root.join("hello.txt").unwrap());
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();
        let published = backend
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap()
            .0
            .roots;
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].root, root);
        assert!(published[0].case_insensitive);
        let routes = ovstorage_plugin::routing::RouteTable::build(vec![(published[0].clone(), ())]);
        let (matched, ()) = routes.lookup(&lowercase).unwrap();
        assert_eq!(matched, &published[0]);
        assert_eq!(
            ovstorage_plugin::address::root_relative_suffix(&lowercase, matched),
            Some("hello.txt")
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn unscoped_file_scheme_root_answers_lowercase_drive_root_info() {
        let tmp = tempfile::tempdir().unwrap();
        let temp_root = Url::from_directory_path(tmp.path()).unwrap();
        // Select the temp directory's drive: another enumerated drive may be
        // removable media without a mounted filesystem to stat.
        let drive = windows_drive_roots()
            .unwrap()
            .into_iter()
            .find(|drive| temp_root.path().starts_with(drive.address.path()))
            .unwrap();
        let lowercase = lowercase_drive_address(&drive.address);
        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let info = backend
            .root_info_for(&lowercase, &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(info.root, file_scheme_root());
        assert!(info.case_insensitive);
        let stat = backend
            .stat(
                Request::new(StatRequest {
                    address: lowercase.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(stat.address, lowercase);
        assert_eq!(stat.kind, ObjectKind::Directory);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn unscoped_file_scheme_root_exact_override_keeps_separate_cache_rows() {
        use ovstorage_cache::{MetadataCache, MetadataCacheConfig};
        use ovstorage_plugin_cache::MetadataCacheWrapperFactory;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cached.txt");
        std::fs::write(&path, b"one").unwrap();
        let uppercase = Url::from_file_path(&path).unwrap();
        let lowercase = lowercase_drive_address(&uppercase);
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let mut file = LayerSpec::backend("files", "file");
        file.config
            .insert("case_insensitive".into(), ConfigValue::Bool(false));
        let stack = Stack::builder("cache")
            .backend_factory(Arc::new(FileBackendFactory))
            .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::with_cache(
                cache.clone(),
            )))
            .layer(LayerSpec::wrapper(
                "cache",
                crate::layers::METADATA_CACHE_KIND,
                "files",
            ))
            .layer(file)
            .build()
            .await
            .unwrap();
        let published = stack
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap()
            .0
            .roots;
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].root, file_scheme_root());
        assert!(!published[0].case_insensitive);
        for address in [&file_scheme_root(), &uppercase, &lowercase] {
            let root = stack
                .root_info_for(address, &Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(root, published[0]);
        }

        for (address, expected_size, expected_rows) in
            [(&uppercase, 3, 1), (&lowercase, 8, 2), (&uppercase, 3, 2)]
        {
            let info = stack
                .stat(
                    Request::new(StatRequest {
                        address: address.clone(),
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(&info.address, address);
            assert_eq!(info.size, Some(expected_size));
            assert_eq!(cache.len(), expected_rows);
            // A differently spelled exact key must observe the changed file,
            // while the first spelling keeps its own cached metadata.
            std::fs::write(&path, b"two-more").unwrap();
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn unscoped_file_scheme_root_lists_available_drive_roots() {
        use futures::TryStreamExt as _;

        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let scheme_root = file_scheme_root();

        let roots = backend
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap()
            .0
            .roots;
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].root, scheme_root);

        let items: Vec<_> = backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: scheme_root,
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        let expected: Vec<_> = windows_drive_roots()
            .unwrap()
            .into_iter()
            .map(|info| info.address)
            .collect();
        let actual: Vec<_> = items.into_iter().map(|info| info.address).collect();
        assert_eq!(actual, expected);
        assert!(actual.iter().all(|address| {
            let path = address.path().as_bytes();
            path.len() == 4
                && path[0] == b'/'
                && path[1].is_ascii_uppercase()
                && path[2] == b':'
                && path[3] == b'/'
        }));

        let drive = actual.first().expect("Windows reports at least one drive");
        let drive_info = backend
            .root_info_for(drive, &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(drive_info.root, file_scheme_root());
        let child_info = backend
            .root_info_for(&drive.join("child.txt").unwrap(), &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(child_info.root, file_scheme_root());

        let root_stat = backend
            .stat(
                Request::new(StatRequest {
                    address: file_scheme_root(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(root_stat.address, file_scheme_root());
        assert_eq!(root_stat.kind, ObjectKind::Directory);
        assert_eq!(root_stat.size, None);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn file_scheme_root_is_refused_by_a_narrower_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let result = backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: file_scheme_root(),
                    options: ListOptions::default(),
                }),
                None,
            )
            .await;
        let error = match result {
            Ok(_) => panic!("a narrower root must refuse the scheme root"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(error.message().contains("URL is not a valid file path"));
    }

    /// The three spellings of the file scheme root, as a connection root and
    /// as an address.
    const FILE_SCHEME_ROOT_SPELLINGS: [&str; 3] = ["file:", "file:/", "file:///"];

    /// Every spelling of the scheme root loads as one connection root, on
    /// every platform: on POSIX that root is `/`, on Windows the synthetic
    /// drive container.
    #[test]
    fn file_scheme_root_config_spellings_name_one_root() {
        let expected = Url::parse("file:///").unwrap();
        for spelling in FILE_SCHEME_ROOT_SPELLINGS {
            assert_eq!(
                root_url_from_config(spelling).unwrap(),
                expected,
                "{spelling}"
            );
            assert_eq!(Url::parse(spelling).unwrap(), expected, "{spelling}");
        }
    }

    /// A Windows layer whose root is the scheme root, contributed either by
    /// static config or by `add_connection`, with the connection's id when it
    /// has one.
    #[cfg(windows)]
    async fn file_scheme_root_backend(
        spelling: &str,
        via_connection: bool,
    ) -> (LayerHandle, Option<ConnectionId>) {
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(spelling.to_string()));
        if !via_connection {
            let backend = FileBackendFactory
                .create_backend("files", &config, None)
                .await
                .unwrap();
            return (backend, None);
        }
        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let connection = backend
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "files".to_string(),
                    connection: ConnectionRequest {
                        backend_kind: FILE_BACKEND_KIND.to_string(),
                        config,
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(connection.current_addresses, vec![file_scheme_root()]);
        (backend, Some(connection.id))
    }

    /// A layer whose root is `file:///` answers as the connection-less layer
    /// does at the scheme root: the drive listing, the synthetic directory,
    /// and the scheme-root scope, now owned by the connection. Drive paths
    /// resolve through it, and operations that need a native path at the root
    /// itself are refused.
    #[cfg(windows)]
    #[tokio::test]
    async fn configured_file_scheme_root_serves_drive_listing_for_every_spelling() {
        let tmp = tempfile::tempdir().unwrap();
        let child = Url::from_file_path(tmp.path().join("configured.txt")).unwrap();
        let drives: Vec<_> = windows_drive_roots()
            .unwrap()
            .into_iter()
            .map(|info| info.address)
            .collect();
        let temp_drive = drives
            .iter()
            .find(|drive| child.path().starts_with(drive.path()))
            .unwrap()
            .clone();
        for spelling in FILE_SCHEME_ROOT_SPELLINGS {
            for via_connection in [false, true] {
                let context = format!("root {spelling}, via_connection {via_connection}");
                let (backend, connection_id) =
                    file_scheme_root_backend(spelling, via_connection).await;
                let published = backend
                    .list_address_roots(&Extensions::new(), None)
                    .await
                    .unwrap()
                    .0
                    .roots;
                assert_eq!(published.len(), 1, "{context}");
                assert_eq!(published[0].root, file_scheme_root(), "{context}");
                assert_eq!(published[0].connection_id, connection_id, "{context}");
                assert!(published[0].capabilities.supports_recursive_list);

                for address in FILE_SCHEME_ROOT_SPELLINGS {
                    let address = Url::parse(address).unwrap();
                    let listed: Vec<_> =
                        list_stream_items(&backend, &address, ListOptions::default(), None)
                            .await
                            .unwrap()
                            .into_iter()
                            .map(|info| info.address)
                            .collect();
                    assert_eq!(listed, drives, "{context}");
                    let root_stat = stat(&backend, &address).await;
                    assert_eq!(root_stat.address, file_scheme_root(), "{context}");
                    assert_eq!(root_stat.kind, ObjectKind::Directory, "{context}");
                    assert_eq!(root_stat.size, None, "{context}");
                    let info = backend
                        .root_info_for(&address, &Extensions::new(), None)
                        .await
                        .unwrap();
                    assert_eq!(info, published[0], "{context}");
                }

                for address in [&temp_drive, &child] {
                    let info = backend
                        .root_info_for(address, &Extensions::new(), None)
                        .await
                        .unwrap();
                    assert_eq!(info, published[0], "{context}: {address}");
                }
                write_file(&backend, &child, b"configured").await;
                assert_eq!(stat(&backend, &child).await.size, Some(10), "{context}");
                let read = backend
                    .read(
                        Request::new(ReadRequest {
                            address: child.clone(),
                            options: ReadOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(read_content(read).await.0, b"configured", "{context}");
                std::fs::remove_file(tmp.path().join("configured.txt")).unwrap();

                let error = list_stream_items(
                    &backend,
                    &file_scheme_root(),
                    ListOptions {
                        recursive: true,
                        ..ListOptions::default()
                    },
                    None,
                )
                .await
                .unwrap_err();
                assert_eq!(error.code(), ErrorCode::Unsupported, "{context}");

                assert_file_scheme_root_refuses_native_operations(&backend, &context).await;
            }
        }
    }

    /// `read`, `write`, `delete`, `create_directory` and `watch_directory` at
    /// the scheme root need a native path it does not name.
    #[cfg(windows)]
    async fn assert_file_scheme_root_refuses_native_operations(
        backend: &LayerHandle,
        context: &str,
    ) {
        for spelling in FILE_SCHEME_ROOT_SPELLINGS {
            let address = Url::parse(spelling).unwrap();
            let errors = [
                (
                    "read",
                    backend
                        .read(
                            Request::new(ReadRequest {
                                address: address.clone(),
                                options: ReadOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .err(),
                ),
                (
                    "write",
                    backend
                        .write(
                            Request::new(WriteRequest {
                                address: address.clone(),
                                body: Body::Bytes(b"x".to_vec()),
                                options: WriteOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .err(),
                ),
                (
                    "delete",
                    backend
                        .delete(
                            Request::new(DeleteRequest {
                                address: address.clone(),
                                options: DeleteOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .err(),
                ),
                (
                    "create_directory",
                    backend
                        .create_directory(
                            Request::new(CreateDirectoryRequest {
                                address: address.clone(),
                                options: CreateDirectoryOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .err(),
                ),
                (
                    "watch_directory",
                    backend
                        .watch_directory(
                            Request::new(WatchDirectoryRequest {
                                prefix: address.clone(),
                                options: WatchDirectoryOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .err(),
                ),
            ];
            for (operation, error) in errors {
                let error = error.unwrap_or_else(|| {
                    panic!("{context}: {operation} at {spelling} must be refused")
                });
                assert_eq!(
                    error.code(),
                    ErrorCode::InvalidArgument,
                    "{context}: {operation} at {spelling}: {error}"
                );
                assert!(
                    error.message().contains("URL is not a valid file path"),
                    "{context}: {operation} at {spelling}: {error}"
                );
            }
        }
    }

    /// The connection-less layer refuses the same operations at the scheme
    /// root, with the same answer.
    #[cfg(windows)]
    #[tokio::test]
    async fn unscoped_file_scheme_root_refuses_native_operations() {
        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        assert_file_scheme_root_refuses_native_operations(&backend, "unscoped").await;
    }

    /// A narrower root beside a `file:///` root keeps its own scope; the
    /// scheme root owns what no narrower root claims.
    #[cfg(windows)]
    #[tokio::test]
    async fn configured_file_scheme_root_yields_to_a_narrower_root() {
        let tmp = tempfile::tempdir().unwrap();
        let narrower = Url::from_directory_path(tmp.path()).unwrap();
        let (backend, scheme_connection) = file_scheme_root_backend("file:///", true).await;
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(narrower.to_string()));
        let narrower_connection = backend
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "files".to_string(),
                    connection: ConnectionRequest {
                        backend_kind: FILE_BACKEND_KIND.to_string(),
                        config,
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .unwrap();
        let inside = backend
            .root_info_for(&narrower.join("a.txt").unwrap(), &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(inside.root, narrower);
        assert_eq!(inside.connection_id, Some(narrower_connection.id));
        let parent = Url::from_directory_path(tmp.path().parent().unwrap()).unwrap();
        let outside = backend
            .root_info_for(&parent, &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(outside.root, file_scheme_root());
        assert_eq!(outside.connection_id, scheme_connection);
        let root = backend
            .root_info_for(&file_scheme_root(), &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(root, outside);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn unscoped_file_scheme_root_streams_available_drive_roots_without_pagination() {
        use futures::{StreamExt as _, TryStreamExt as _};

        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let scheme_root = file_scheme_root();
        let streamed: Vec<_> = backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: scheme_root.clone(),
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        assert_eq!(
            streamed
                .into_iter()
                .map(|item| item.address)
                .collect::<Vec<_>>(),
            windows_drive_roots()
                .unwrap()
                .into_iter()
                .map(|item| item.address)
                .collect::<Vec<_>>(),
        );

        let cancel = CancellationToken::new();
        let mut cancelled_stream = backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: scheme_root.clone(),
                    options: ListOptions::default(),
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();
        cancel.cancel();
        let error = cancelled_stream
            .next()
            .await
            .expect("cancelled list stream must report cancellation")
            .expect_err("cancelled list stream must not yield a drive");
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(cancelled_stream.next().await.is_none());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn unscoped_file_scheme_root_rejects_recursive_lists() {
        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let scheme_root = file_scheme_root();
        let options = ListOptions {
            recursive: true,
            ..ListOptions::default()
        };

        let root_info = backend
            .root_info_for(&scheme_root, &Extensions::new(), None)
            .await
            .unwrap();
        assert!(root_info.capabilities.supports_recursive_list);
        let (snapshot, _) = backend
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.roots.len(), 1);
        assert_eq!(snapshot.roots[0].capabilities, root_info.capabilities);

        let result = backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: scheme_root,
                    options,
                }),
                None,
            )
            .await;
        let error = match result {
            Ok(_) => panic!("the synthetic drive root must reject recursive streaming lists"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::Unsupported);
    }

    #[test]
    fn synthetic_root_recursive_list_option_is_unsupported() {
        let error = reject_recursive_synthetic_root_list(&ListOptions {
            recursive: true,
            ..ListOptions::default()
        })
        .expect_err("synthetic root recursion must be unsupported");
        assert_eq!(error.code(), ErrorCode::Unsupported);
    }

    #[tokio::test]
    async fn file_backend_list_stream_matches_buffered_entry_set_with_depth_first_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::create_dir(tmp.path().join("a")).unwrap();
        std::fs::write(tmp.path().join("a").join("z.txt"), b"nested").unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"sibling").unwrap();
        std::fs::write(tmp.path().join("b.txt"), b"sibling").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let options = ListOptions {
            recursive: true,
            ..ListOptions::default()
        };
        let buffered = list_stream_items(&backend, &root, options.clone(), None)
            .await
            .unwrap();
        let streamed = list_stream_items(&backend, &root, options, None)
            .await
            .unwrap();

        let address_set = |items: &[ObjectInfo]| {
            items
                .iter()
                .map(|item| item.address.as_str().to_string())
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(address_set(&streamed), address_set(&buffered));

        // Sibling order follows the filesystem, but once a directory is
        // yielded its subtree is consumed before traversal resumes at the
        // parent level.
        let streamed_addresses: Vec<_> = streamed.iter().map(|item| &item.address).collect();
        let directory = root.join("a").unwrap();
        let nested = root.join("a/z.txt").unwrap();
        let directory_index = streamed_addresses
            .iter()
            .position(|address| *address == &directory)
            .unwrap();
        let nested_index = streamed_addresses
            .iter()
            .position(|address| *address == &nested)
            .unwrap();
        assert_eq!(
            nested_index,
            directory_index + 1,
            "a directory's first child must be the next DFS entry"
        );
    }

    #[tokio::test]
    async fn file_backend_list_stream_pulls_a_wide_directory_one_entry_at_a_time() {
        let tmp = tempfile::tempdir().unwrap();
        for index in 0..2_048 {
            std::fs::write(tmp.path().join(format!("{index:04}.txt")), b"entry").unwrap();
        }

        let mut directories = vec![tokio::fs::read_dir(tmp.path()).await.unwrap()];
        let first = next_file_list_path(&mut directories, None, &None)
            .await
            .unwrap()
            .expect("wide directory must have a first entry");

        assert!(first.parent().is_some_and(|parent| parent == tmp.path()));
        assert_eq!(
            directories.len(),
            1,
            "the cursor retains one directory handle, not its remaining paths"
        );
    }

    #[tokio::test]
    async fn file_backend_list_stream_one_level_and_recursive_match_buffered_sets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::create_dir(tmp.path().join("nested")).unwrap();
        std::fs::write(tmp.path().join("direct.txt"), b"direct").unwrap();
        std::fs::write(tmp.path().join("nested").join("leaf.txt"), b"leaf").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        for recursive in [false, true] {
            let options = ListOptions {
                recursive,
                ..ListOptions::default()
            };
            let buffered = list_stream_items(&backend, &root, options.clone(), None)
                .await
                .unwrap();
            let streamed = list_stream_items(&backend, &root, options, None)
                .await
                .unwrap();
            let buffered_addresses: std::collections::BTreeSet<_> =
                buffered.iter().map(|item| item.address.as_str()).collect();
            let streamed_addresses: std::collections::BTreeSet<_> =
                streamed.iter().map(|item| item.address.as_str()).collect();
            assert_eq!(
                streamed_addresses, buffered_addresses,
                "recursive={recursive}"
            );
            assert_eq!(
                streamed_addresses.contains(root.join("nested/leaf.txt").unwrap().as_str()),
                recursive,
                "nested leaf presence must follow the recursive option"
            );
        }
    }

    #[tokio::test]
    async fn file_backend_list_stream_cancellation_stops_mid_walk() {
        use futures::StreamExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        for index in 0..32 {
            std::fs::write(tmp.path().join(format!("{index:02}.txt")), b"entry").unwrap();
        }
        let backend = backend_over_tempdir(&tmp).await;
        let cancel = CancellationToken::new();
        let mut stream = backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: root,
                    options: ListOptions::default(),
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();

        stream
            .next()
            .await
            .expect("stream must yield its first entry")
            .unwrap();
        cancel.cancel();
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .expect("cancelled list stream did not stop promptly")
            .expect("cancelled list stream must report cancellation")
            .expect_err("cancelled list stream yielded another entry");
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            stream.next().await.is_none(),
            "cancellation must terminate the stream"
        );
    }

    #[tokio::test]
    async fn file_backend_list_stream_cancellation_after_final_entry_is_terminal() {
        use futures::StreamExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::write(tmp.path().join("only.txt"), b"entry").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let cancel = CancellationToken::new();
        let mut stream = backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: root,
                    options: ListOptions::default(),
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();

        stream
            .next()
            .await
            .expect("stream must yield its only entry")
            .unwrap();
        cancel.cancel();

        let error = stream
            .next()
            .await
            .expect("cancellation after the final entry must be observable")
            .expect_err("cancellation must preempt normal completion");
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(stream.next().await.is_none(), "cancellation is terminal");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_list_stream_propagates_per_entry_stat_errors() {
        use futures::StreamExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("missing"), tmp.path().join("broken")).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let expected_error = backend
            .stat(
                Request::new(StatRequest {
                    address: root.join("broken").unwrap(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .expect_err("stat must reject the broken entry");
        let mut stream = backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: root,
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let streamed_error = stream
            .next()
            .await
            .expect("stream must surface the stat failure")
            .expect_err("broken entry must not produce ObjectInfo");

        assert_eq!(streamed_error.code(), expected_error.code());
        assert!(
            stream.next().await.is_none(),
            "an entry error must terminate the stream"
        );
    }

    // Regression: read on a directory is a type mismatch with guidance, not a
    // `LocalDelegate` whose host-side open fails with IsADirectory.
    #[tokio::test]
    async fn file_backend_read_on_directory_surfaces_type_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::create_dir_all(tmp.path().join("subdir")).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let err = backend
            .read(
                Request::new(ReadRequest {
                    address: root.join("subdir").unwrap(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("list()"), "{err}");
    }

    // The guard sits ahead of the range branch, so a ranged read of a directory
    // reports the type mismatch at the call. Without it the range arm opens the
    // directory successfully — Linux allows a read-only `open(2)` of one — and
    // hands back a stream whose first chunk poll fails with EISDIR.
    #[tokio::test]
    async fn file_backend_ranged_read_on_directory_surfaces_type_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::create_dir_all(tmp.path().join("subdir")).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let err = backend
            .read(
                Request::new(ReadRequest {
                    address: root.join("subdir").unwrap(),
                    options: ReadOptions {
                        range: Some(ByteRange {
                            start: 0,
                            end_inclusive: Some(9),
                        }),
                        ..ReadOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
        assert!(err.message().contains("list()"), "{err}");
    }

    // Regression: materialize on a directory is the same type mismatch — the
    // delegate it would otherwise hand back is unopenable.
    #[tokio::test]
    async fn file_backend_materialize_on_directory_surfaces_type_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::create_dir_all(tmp.path().join("subdir")).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let err = backend
            .materialize(
                Request::new(ReadRequest {
                    address: root.join("subdir").unwrap(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("list()"), "{err}");
    }

    // The read-side leaf guard leaves the mid-path rule alone: a wrong-shaped
    // component MID-path still means the target does not exist.
    #[tokio::test]
    async fn file_backend_read_mid_path_file_component_stays_not_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::write(tmp.path().join("plain.txt"), b"bytes").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let err = backend
            .read(
                Request::new(ReadRequest {
                    address: root.join("plain.txt/child").unwrap(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound, "{err}");
    }

    // Companion to the type-mismatch fixes: a wrong-shaped component MID-path
    // means the target genuinely does not exist — that stays NotFound (only
    // the operation's own leaf is probed for a kind mismatch).
    #[tokio::test]
    async fn file_backend_mid_path_file_component_stays_not_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::write(tmp.path().join("plain.txt"), b"bytes").unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let err = list_stream_items(
            &backend,
            &root.join("plain.txt/child").unwrap(),
            ListOptions::default(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound, "{err}");
    }

    // By DEFAULT an in-root symlink pointing at a file OUTSIDE the root
    // is FOLLOWED on the read side — the operator-configured "virtual tree"
    // model. There is no client-facing SPI to create symlinks, so the only
    // links in a served tree are ones the operator wired up by explicit intent;
    // following them is indirection, not a client-reachable escape.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_default_follows_in_root_symlink_escaping_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        let outside = tmp.path().join("outside.txt");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::write(&outside, b"linked").unwrap();
        std::os::unix::fs::symlink(&outside, root_dir.join("linked.txt")).unwrap();

        let root = Url::from_directory_path(&root_dir).unwrap();
        let linked = Url::from_file_path(root_dir.join("linked.txt")).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let read = backend
            .read(
                Request::new(ReadRequest {
                    address: linked,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .expect("default virtual-tree follow reads the linked target");
        let (bytes, _) = read_content(read).await;
        assert_eq!(bytes, b"linked");
    }

    // With `confine_to_root = true` the realpath jail is re-armed, so an
    // in-root symlink whose target resolves OUTSIDE the root is denied
    // (`PermissionDenied`) — the opt-in posture for brokered deployments that
    // run under a privileged service account. This is the guard the deleted
    // file cdylib enforced, kept available behind the knob.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_confine_to_root_denies_in_root_symlink_escaping_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        let outside = tmp.path().join("outside.txt");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::write(&outside, b"linked").unwrap();
        std::os::unix::fs::symlink(&outside, root_dir.join("linked.txt")).unwrap();

        let root = Url::from_directory_path(&root_dir).unwrap();
        let linked = Url::from_file_path(root_dir.join("linked.txt")).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        config.insert("confine_to_root".into(), ConfigValue::Bool(true));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let err = backend
            .read(
                Request::new(ReadRequest {
                    address: linked,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(err.message().contains("outside the configured root"));
    }

    // By DEFAULT a directory symlink inside the root that redirects
    // outside (`escape -> /outside`) is followed for writes too — writing
    // `escape/new.txt` lands the bytes in the operator's real data location.
    // Only the FINAL path component is protected (write commits via temp+rename
    // and never writes through a final-component symlink); a directory symlink
    // earlier in the path is the intended virtual tree.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_default_follows_write_through_escaping_symlink_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        let outside_dir = tmp.path().join("outside");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, root_dir.join("escape")).unwrap();

        let root = Url::from_directory_path(&root_dir).unwrap();
        let target = Url::from_file_path(root_dir.join("escape").join("new.txt")).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        backend
            .write(
                Request::new(WriteRequest {
                    address: target,
                    body: Body::Bytes(b"escape".to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .expect("default virtual-tree follow writes through the directory symlink");
        assert_eq!(
            std::fs::read(outside_dir.join("new.txt")).unwrap(),
            b"escape"
        );
    }

    // With `confine_to_root = true` a symlinked DIRECTORY inside the root
    // that escapes is denied, including for a not-yet-existing child path (the
    // write creates `escape/new.txt` whose nearest existing ancestor resolves
    // out).
    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_confine_to_root_denies_write_through_escaping_symlink_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        let outside_dir = tmp.path().join("outside");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, root_dir.join("escape")).unwrap();

        let root = Url::from_directory_path(&root_dir).unwrap();
        let target = Url::from_file_path(root_dir.join("escape").join("new.txt")).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        config.insert("confine_to_root".into(), ConfigValue::Bool(true));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let err = backend
            .write(
                Request::new(WriteRequest {
                    address: target,
                    body: Body::Bytes(b"escape".to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(!outside_dir.join("new.txt").exists());
    }

    // An in-root symlink whose target is ALSO inside the root stays
    // readable in BOTH modes — the default follows all in-root symlinks, and the
    // `confine_to_root` realpath jail rejects only escapes, not legitimate
    // in-scope indirection (target resolves under root). Exercising the knob-on
    // mode too guards against an over-restrictive jail that would reject every
    // symlink (which would still pass all the escape-denial tests).
    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_allows_in_root_symlink_to_in_root_target() {
        for confine in [None, Some(true)] {
            let tmp = tempfile::tempdir().unwrap();
            let root_dir = tmp.path().join("root");
            std::fs::create_dir_all(&root_dir).unwrap();
            let real = root_dir.join("real.txt");
            std::fs::write(&real, b"inside").unwrap();
            std::os::unix::fs::symlink(&real, root_dir.join("alias.txt")).unwrap();

            let root = Url::from_directory_path(&root_dir).unwrap();
            let alias = Url::from_file_path(root_dir.join("alias.txt")).unwrap();
            let mut config = LayerConfig::new();
            config.insert("root".into(), ConfigValue::String(root.to_string()));
            if let Some(value) = confine {
                config.insert("confine_to_root".into(), ConfigValue::Bool(value));
            }
            let backend = FileBackendFactory
                .create_backend("files", &config, None)
                .await
                .unwrap();

            let read = backend
                .read(
                    Request::new(ReadRequest {
                        address: alias,
                        options: ReadOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap_or_else(|e| panic!("confine={confine:?} in-root alias must read: {e}"));
            let (bytes, _) = read_content(read).await;
            assert_eq!(bytes, b"inside", "confine={confine:?}");
        }
    }

    // `confine_to_root` must be honored on the CONNECTION path,
    // not just static `create_backend` config. Every runtime/brokered
    // composition builds the backend with an empty config and then contributes
    // the root + its policy through `add_connection`, so a knob parsed only in
    // `create_backend` would silently no-op for exactly the brokered audience it
    // exists to serve. Here the backend starts empty and the connection arms the
    // jail; an escaping in-root symlink must be denied.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_add_connection_confine_to_root_denies_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        let outside = tmp.path().join("outside.txt");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::write(&outside, b"linked").unwrap();
        std::os::unix::fs::symlink(&outside, root_dir.join("linked.txt")).unwrap();
        let root = Url::from_directory_path(&root_dir).unwrap();
        let linked = Url::from_file_path(root_dir.join("linked.txt")).unwrap();

        // Confine ON via the connection: escaping symlink denied.
        let backend = backend_via_connection(&root, Some(true)).await;
        let err = backend
            .read(
                Request::new(ReadRequest {
                    address: linked.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied);

        // Default (key absent) via the connection: virtual-tree follow.
        let backend = backend_via_connection(&root, None).await;
        let read = backend
            .read(
                Request::new(ReadRequest {
                    address: linked,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .expect("default connection follows the in-root symlink");
        let (bytes, _) = read_content(read).await;
        assert_eq!(bytes, b"linked");
    }

    // A wrong-typed `confine_to_root` fails the build rather than
    // silently disabling a requested jail — on both the static and connection
    // paths (shared `confine_to_root_from_config`).
    #[tokio::test]
    async fn file_backend_confine_to_root_rejects_non_bool() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        config.insert("confine_to_root".into(), ConfigValue::String("yes".into()));
        let err = match FileBackendFactory
            .create_backend("files", &config, None)
            .await
        {
            Ok(_) => panic!("wrong-typed confine_to_root must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("confine_to_root"));
    }

    // Both construction paths must publish the same per-root matching rule.
    // Keeping the config intact also exercises type rejection at each boundary.
    async fn case_matching_backend(
        config: &LayerConfig,
        via_connection: bool,
    ) -> Result<LayerHandle> {
        if !via_connection {
            return FileBackendFactory
                .create_backend("files", config, None)
                .await;
        }
        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await?;
        backend
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "files".into(),
                    connection: ConnectionRequest {
                        backend_kind: FILE_BACKEND_KIND.into(),
                        config: config.clone(),
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await?;
        Ok(backend)
    }

    #[tokio::test]
    async fn file_backend_file_prefix_preserves_native_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let prefix = root.join("Single.txt").unwrap();
        std::fs::write(prefix.to_file_path().unwrap(), b"single file").unwrap();
        for via_connection in [false, true] {
            for case_insensitive in [None, Some(false), Some(true)] {
                for confine_to_root in [false, true] {
                    let mut config = LayerConfig::new();
                    config.insert("root".into(), ConfigValue::String(root.to_string()));
                    config.insert("prefix".into(), ConfigValue::String(prefix.to_string()));
                    config.insert("confine_to_root".into(), ConfigValue::Bool(confine_to_root));
                    if let Some(fold) = case_insensitive {
                        config.insert("case_insensitive".into(), ConfigValue::Bool(fold));
                    }
                    let backend = case_matching_backend(&config, via_connection)
                        .await
                        .unwrap();
                    let mut addresses = vec![prefix.clone()];
                    if case_insensitive.unwrap_or(cfg!(windows)) {
                        addresses.push(root.join("single.txt").unwrap());
                    }
                    for address in addresses {
                        let stat = backend
                            .stat(
                                Request::new(StatRequest {
                                    address: address.clone(),
                                    options: StatOptions::default(),
                                }),
                                None,
                            )
                            .await
                            .unwrap();
                        assert_eq!(stat.address, address);
                        assert_eq!(stat.size, Some(11));
                        let read = backend
                            .read(
                                Request::new(ReadRequest {
                                    address: address.clone(),
                                    options: ReadOptions::default(),
                                }),
                                None,
                            )
                            .await
                            .unwrap();
                        let (bytes, info) = read_content(read).await;
                        assert_eq!(bytes, b"single file");
                        assert_eq!(info.address, address);
                    }
                }
            }
        }
    }

    // Distinct siblings on a case-sensitive filesystem prove that a folded
    // request accesses the configured root rather than the requested sibling.
    fn case_variant_file_fixture() -> (tempfile::TempDir, Url, Url, LayerConfig) {
        let tmp = tempfile::tempdir().unwrap();
        let upper = tmp.path().join("Data");
        let lower = tmp.path().join("data");
        std::fs::create_dir_all(&upper).unwrap();
        std::fs::create_dir_all(&lower).unwrap();
        std::fs::write(lower.join("x.txt"), b"sibling").unwrap();
        std::fs::write(upper.join("x.txt"), b"configured").unwrap();
        let root = Url::from_directory_path(upper).unwrap();
        let prefix = Url::from_directory_path(lower).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        (tmp, root, prefix, config)
    }

    #[test]
    fn file_backend_case_insensitive_from_config_values() {
        let mut config = LayerConfig::new();
        assert_eq!(
            case_insensitive_from_config(&config).unwrap(),
            cfg!(windows)
        );
        for value in [true, false] {
            config.insert("case_insensitive".into(), ConfigValue::Bool(value));
            assert_eq!(case_insensitive_from_config(&config).unwrap(), value);
        }
        config.insert("case_insensitive".into(), ConfigValue::String("yes".into()));
        let err = case_insensitive_from_config(&config).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("case_insensitive"));
    }

    #[tokio::test]
    async fn file_backend_case_insensitive_defaults_to_platform() {
        let (_tmp, root, prefix, config) = case_variant_file_fixture();
        for via_connection in [false, true] {
            let backend = case_matching_backend(&config, via_connection)
                .await
                .unwrap();
            let published = backend
                .list_address_roots(&Extensions::new(), None)
                .await
                .unwrap()
                .0
                .roots;
            assert_eq!(published.len(), 1);
            assert_eq!(published[0].root, root);
            assert_eq!(published[0].case_insensitive, cfg!(windows));
            let info = backend
                .root_info_for(&root.join("x.txt").unwrap(), &Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(info, published[0]);
            let request = prefix.join("x.txt").unwrap();
            let result = backend
                .root_info_for(&request, &Extensions::new(), None)
                .await;
            if cfg!(windows) {
                assert_eq!(result.unwrap(), published[0]);
            } else {
                assert_eq!(result.unwrap_err().code(), ErrorCode::NoRoute);
                let err = backend
                    .stat(
                        Request::new(StatRequest {
                            address: request,
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(err.code(), ErrorCode::InvalidArgument);
                assert!(err.message().contains("outside the configured roots"));
            }
        }
    }

    #[tokio::test]
    async fn file_root_bypasses_byte_cache_from_the_first_access() {
        use ovstorage_layer::WrapperFactory;
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[derive(Default)]
        struct Observer(AtomicUsize);
        impl ovstorage_cache::Observer for Observer {
            fn on_lookup(&self, _: ovstorage_cache::LookupOutcome) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        struct CountStats {
            inner: LayerHandle,
            stats: AtomicUsize,
        }
        #[async_trait]
        impl Layer for CountStats {
            fn name(&self) -> &str {
                "count-file-stats"
            }
            fn descriptor(&self) -> LayerKindDescriptor {
                self.inner.descriptor()
            }
            fn inner_layer(&self) -> Option<&LayerHandle> {
                Some(&self.inner)
            }
            async fn stat(
                &self,
                request: Request<StatRequest>,
                cancel: Option<CancellationToken>,
            ) -> Result<ObjectInfo> {
                self.stats.fetch_add(1, Ordering::SeqCst);
                self.inner.stat(request, cancel).await
            }
        }
        let (tmp, root, _, config) = case_variant_file_fixture();
        for config in [config, LayerConfig::new()] {
            let backend = FileBackendFactory
                .create_backend("files", &config, None)
                .await
                .unwrap();
            let counted = Arc::new(CountStats {
                inner: backend,
                stats: AtomicUsize::new(0),
            });
            let observer = Arc::new(Observer::default());
            let cache = Arc::new(
                ovstorage_cache::Cache::open_with_options(
                    ovstorage_cache::CacheConfig {
                        cache_root: tmp.path().join("cache"),
                    },
                    ovstorage_cache::CacheOptions {
                        observer: Some(observer.clone()),
                        ..Default::default()
                    },
                )
                .unwrap(),
            );
            let wrapper =
                ovstorage_plugin_cache::ByteCacheWrapperFactory::with_cache(cache.clone())
                    .create_wrapper("bytes", &LayerConfig::new(), counted.clone(), None)
                    .await
                    .unwrap();
            let index_before = cache.index_acquisitions();
            for _ in 0..2 {
                let request = Request::new(ReadRequest {
                    address: root.join("x.txt").unwrap(),
                    options: ReadOptions::default(),
                });
                let ReadResult::LocalDelegate(read) =
                    wrapper.read(request.clone(), None).await.unwrap()
                else {
                    panic!("file delegate")
                };
                let local = wrapper.materialize(request, None).await.unwrap();
                assert_eq!(local.path, read.path);
                assert_eq!(local.path, tmp.path().join("Data/x.txt"));
                assert!(read.guard.is_none() && local.guard.is_none());
            }
            assert_eq!(counted.stats.load(Ordering::SeqCst), 0);
            assert_eq!(observer.0.load(Ordering::SeqCst), 0);
            assert_eq!(cache.index_acquisitions() - index_before, 0);
            assert_eq!(cache.status().unwrap().entries, 0);
            // Control: index probes (`has_any_with_prefix`, `entry`) bypass
            // `Observer::on_lookup` while incrementing `index_acquisitions`.
            let probe_before = cache.index_acquisitions();
            assert!(!cache.has_any_with_prefix("file:").unwrap());
            assert!(cache.entry("file:///x").unwrap().is_none());
            assert_eq!(cache.index_acquisitions() - probe_before, 2);
            assert_eq!(observer.0.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn unscoped_file_stat_does_not_outlive_first_connection_scope() {
        use ovstorage_cache::{MetadataCache, MetadataCacheConfig};
        use ovstorage_plugin_cache::MetadataCacheWrapperFactory;

        let tmp = tempfile::tempdir().unwrap();
        let outside_dir = tmp.path().join("outside");
        let inside_dir = tmp.path().join("inside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::create_dir_all(&inside_dir).unwrap();
        let outside_file = outside_dir.join("a");
        let inside_file = inside_dir.join("b");
        std::fs::write(&outside_file, b"outside").unwrap();
        std::fs::write(&inside_file, b"inside").unwrap();
        let outside_url = Url::from_file_path(&outside_file).unwrap();
        let inside_url = Url::from_file_path(&inside_file).unwrap();
        let alias_to = Url::from_directory_path(tmp.path()).unwrap();
        let aliased_outside_url = Url::parse("omni://mount/outside/a").unwrap();
        let aliased_inside_url = Url::parse("omni://mount/inside/b").unwrap();

        for via_alias in [false, true] {
            for configured_case in [None, Some(false), Some(true)] {
                let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
                let mut file_spec = LayerSpec::backend("files", "file");
                if let Some(fold) = configured_case {
                    file_spec
                        .config
                        .insert("case_insensitive".into(), ConfigValue::Bool(fold));
                }
                let stack = if via_alias {
                    let stack = Stack::builder("cache")
                        .backend_factory(Arc::new(FileBackendFactory))
                        .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::with_cache(
                            cache.clone(),
                        )))
                        .wrapper_factory(Arc::new(
                            ovstorage_plugin_core::AliasWrapperFactory::default(),
                        ))
                        .layer(LayerSpec::wrapper(
                            "cache",
                            crate::layers::METADATA_CACHE_KIND,
                            "alias",
                        ))
                        .layer(LayerSpec::wrapper(
                            "alias",
                            crate::layers::ALIAS_KIND,
                            "files",
                        ))
                        .layer(file_spec)
                        .build()
                        .await
                        .unwrap();
                    let mut alias_config = LayerConfig::new();
                    alias_config.insert(
                        "from".into(),
                        ConfigValue::String("omni://mount/".to_string()),
                    );
                    alias_config.insert(
                        "to".into(),
                        ConfigValue::String(alias_to.as_str().to_string()),
                    );
                    stack
                        .add_connection(
                            Request::new(LayerConnectionRequest {
                                target: "alias".into(),
                                connection: ConnectionRequest {
                                    backend_kind: crate::layers::ALIAS_KIND.into(),
                                    config: alias_config,
                                    credentials: SecretBundle::default(),
                                    persist: false,
                                    display_name: None,
                                },
                            }),
                            None,
                        )
                        .await
                        .unwrap();
                    stack
                } else {
                    Stack::builder("cache")
                        .backend_factory(Arc::new(FileBackendFactory))
                        .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::with_cache(
                            cache.clone(),
                        )))
                        .layer(LayerSpec::wrapper(
                            "cache",
                            crate::layers::METADATA_CACHE_KIND,
                            "files",
                        ))
                        .layer(file_spec)
                        .build()
                        .await
                        .unwrap()
                };

                let (probe_outside, probe_inside) = if via_alias {
                    (&aliased_outside_url, &aliased_inside_url)
                } else {
                    (&outside_url, &inside_url)
                };

                let before = stack
                    .stat(
                        Request::new(StatRequest {
                            address: probe_outside.clone(),
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(before.size, Some(7));
                if !via_alias && (cfg!(windows) || configured_case.is_some()) {
                    assert_eq!(cache.len(), 1);
                } else {
                    assert_eq!(cache.len(), 0);
                }

                let mut conn_config = LayerConfig::new();
                conn_config.insert(
                    "root".into(),
                    ConfigValue::String(inside_dir.to_string_lossy().into_owned()),
                );
                stack
                    .add_connection(
                        Request::new(LayerConnectionRequest {
                            target: "files".into(),
                            connection: ConnectionRequest {
                                backend_kind: FILE_BACKEND_KIND.into(),
                                config: conn_config,
                                credentials: SecretBundle::default(),
                                persist: false,
                                display_name: None,
                            },
                        }),
                        None,
                    )
                    .await
                    .unwrap();

                let err = stack
                    .stat(
                        Request::new(StatRequest {
                            address: probe_outside.clone(),
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(err.code(), ErrorCode::InvalidArgument);

                let inside = stack
                    .stat(
                        Request::new(StatRequest {
                            address: probe_inside.clone(),
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(inside.size, Some(6));
            }
        }
    }

    #[tokio::test]
    async fn aliased_unscoped_metadata_does_not_survive_retargeting_the_same_prefix() {
        use futures::TryStreamExt as _;
        use ovstorage_cache::{MetadataCache, MetadataCacheConfig};
        use ovstorage_plugin_cache::MetadataCacheWrapperFactory;

        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        std::fs::write(first.join("changed"), b"old").unwrap();
        std::fs::write(first.join("removed"), b"only old").unwrap();
        std::fs::write(second.join("changed"), b"new bytes").unwrap();
        std::fs::write(second.join("added"), b"new").unwrap();
        let prefix = Url::parse("omni://retarget/").unwrap();
        for folded in [false, true] {
            for from_listing in [false, true] {
                let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
                let mut files = LayerSpec::backend("files", "file");
                files
                    .config
                    .insert("case_insensitive".into(), ConfigValue::Bool(folded));
                let mut caching =
                    LayerSpec::wrapper("cache", crate::layers::METADATA_CACHE_KIND, "alias");
                caching
                    .config
                    .insert("watch_invalidation".into(), ConfigValue::Bool(false));
                let stack = Stack::builder("cache")
                    .backend_factory(Arc::new(FileBackendFactory))
                    .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::with_cache(
                        cache.clone(),
                    )))
                    .wrapper_factory(Arc::new(
                        ovstorage_plugin_core::AliasWrapperFactory::default(),
                    ))
                    .layer(caching)
                    .layer(LayerSpec::wrapper(
                        "alias",
                        crate::layers::ALIAS_KIND,
                        "files",
                    ))
                    .layer(files)
                    .build()
                    .await
                    .unwrap();
                let connection = |target: &std::path::Path| {
                    Request::new(LayerConnectionRequest {
                        target: "alias".into(),
                        connection: ConnectionRequest {
                            backend_kind: crate::layers::ALIAS_KIND.into(),
                            config: LayerConfig::from([
                                ("from".into(), ConfigValue::String(prefix.to_string())),
                                (
                                    "to".into(),
                                    ConfigValue::String(
                                        Url::from_directory_path(target).unwrap().to_string(),
                                    ),
                                ),
                            ]),
                            credentials: SecretBundle::default(),
                            persist: false,
                            display_name: None,
                        },
                    })
                };
                let old = stack
                    .add_connection(connection(&first), None)
                    .await
                    .unwrap();
                let stat = |name: &str| {
                    Request::new(StatRequest {
                        address: prefix.join(name).unwrap(),
                        options: StatOptions::default(),
                    })
                };
                if from_listing {
                    let listed = stack
                        .list_stream(
                            Request::new(ListRequest {
                                prefix: prefix.clone(),
                                options: ListOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .unwrap()
                        .try_collect::<Vec<_>>()
                        .await
                        .unwrap();
                    assert_eq!(listed.len(), 2);
                } else {
                    assert_eq!(
                        stack.stat(stat("changed"), None).await.unwrap().size,
                        Some(3)
                    );
                    stack.stat(stat("removed"), None).await.unwrap();
                }
                assert_eq!(
                    cache.len(),
                    0,
                    "aliased unscoped stats and listings are not retained"
                );
                stack
                    .remove_connection(
                        Request::new(ConnectionKey {
                            target: "alias".into(),
                            id: old.id,
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                stack
                    .add_connection(connection(&second), None)
                    .await
                    .unwrap();
                assert_eq!(
                    stack.stat(stat("changed"), None).await.unwrap().size,
                    Some(9)
                );
                assert_eq!(
                    stack.stat(stat("removed"), None).await.unwrap_err().code(),
                    ErrorCode::NotFound
                );
                assert_eq!(stack.stat(stat("added"), None).await.unwrap().size, Some(3));
                assert_eq!(cache.len(), 0);
            }
        }
    }

    // Scoped roots and runtime connections share the in-place property.
    #[tokio::test]
    async fn file_backend_roots_read_in_place() {
        let (_tmp, root, _prefix, config) = case_variant_file_fixture();
        for via_connection in [false, true] {
            let backend = case_matching_backend(&config, via_connection)
                .await
                .unwrap();
            let published = backend
                .list_address_roots(&Extensions::new(), None)
                .await
                .unwrap()
                .0
                .roots;
            assert_eq!(published.len(), 1);
            assert!(
                published[0].reads_in_place,
                "via_connection={via_connection}: a whole-object read of a file root \
                 hands back the stored file itself, so the root must say so"
            );
            let info = backend
                .root_info_for(&root.join("x.txt").unwrap(), &Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(info, published[0]);
            assert!(info.reads_in_place);
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn file_backend_scheme_root_reads_in_place() {
        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let scheme_root = file_scheme_root();
        let roots = backend
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap()
            .0
            .roots;
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].root, scheme_root);
        assert!(roots[0].reads_in_place);
        let temp = tempfile::tempdir().unwrap();
        let address = Url::from_file_path(temp.path().join("object")).unwrap();
        let drive_info = backend
            .root_info_for(&address, &Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(drive_info.root, scheme_root);
        assert!(drive_info.reads_in_place);
    }

    async fn assert_case_insensitive_overrides(via_connection: bool) {
        let (_tmp, root, prefix, mut config) = case_variant_file_fixture();
        let request = prefix.join("x.txt").unwrap();
        for fold in [true, false] {
            config.insert("case_insensitive".into(), ConfigValue::Bool(fold));
            let backend = case_matching_backend(&config, via_connection)
                .await
                .unwrap();
            let published = backend
                .list_address_roots(&Extensions::new(), None)
                .await
                .unwrap()
                .0
                .roots;
            assert_eq!(published.len(), 1);
            assert_eq!(published[0].root, root);
            assert_eq!(published[0].case_insensitive, fold);
            assert_eq!(
                backend
                    .root_info_for(&root, &Extensions::new(), None)
                    .await
                    .unwrap(),
                published[0]
            );
            let routes =
                ovstorage_plugin::routing::RouteTable::build(vec![(published[0].clone(), ())]);
            let info = backend
                .root_info_for(&request, &Extensions::new(), None)
                .await;
            let stat = backend
                .stat(
                    Request::new(StatRequest {
                        address: request.clone(),
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await;
            if !fold {
                assert_eq!(info.unwrap_err().code(), ErrorCode::NoRoute);
                assert_eq!(stat.unwrap_err().code(), ErrorCode::InvalidArgument);
                assert!(routes.lookup(&request).is_none());
                continue;
            }
            assert_eq!(info.unwrap(), published[0]);
            let (routed_root, ()) = routes.lookup(&request).unwrap();
            assert_eq!(routed_root, &published[0]);
            assert_eq!(
                ovstorage_plugin::address::root_relative_suffix(&request, routed_root),
                Some("x.txt")
            );
            let stat = stat.unwrap();
            assert_eq!(stat.address, request);
            assert_eq!(stat.size, Some(10));
            let read = backend
                .read(
                    Request::new(ReadRequest {
                        address: request.clone(),
                        options: ReadOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            let (bytes, info) = read_content(read).await;
            assert_eq!(bytes, b"configured");
            assert_eq!(info.address, request);
            let entries = list_stream_items(&backend, &prefix, ListOptions::default(), None)
                .await
                .unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].address, request);
            assert_eq!(entries[0].size, Some(10));

            let root_path = root.to_file_path().unwrap();
            let sibling_path = prefix.to_file_path().unwrap();
            let distinct = std::fs::canonicalize(&root_path).unwrap()
                != std::fs::canonicalize(&sibling_path).unwrap();
            let written = backend
                .write(
                    Request::new(WriteRequest {
                        address: request.clone(),
                        body: Body::Bytes(b"updated".to_vec()),
                        options: WriteOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(written.info.address, request);
            assert_eq!(std::fs::read(root_path.join("x.txt")).unwrap(), b"updated");
            if distinct {
                assert_eq!(
                    std::fs::read(sibling_path.join("x.txt")).unwrap(),
                    b"sibling"
                );
            }
            let created = prefix.join("created.txt").unwrap();
            let written = backend
                .write(
                    Request::new(WriteRequest {
                        address: created.clone(),
                        body: Body::Bytes(b"new".to_vec()),
                        options: WriteOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(written.info.address, created);
            assert_eq!(
                std::fs::read(root_path.join("created.txt")).unwrap(),
                b"new"
            );
            if distinct {
                assert!(!sibling_path.join("created.txt").exists());
            }
            backend
                .delete(
                    Request::new(DeleteRequest {
                        address: request.clone(),
                        options: DeleteOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert!(!root_path.join("x.txt").exists());
            if distinct {
                assert_eq!(
                    std::fs::read(sibling_path.join("x.txt")).unwrap(),
                    b"sibling"
                );
            }
        }
    }

    #[tokio::test]
    async fn file_backend_case_insensitive_static_overrides_preserve_spelling() {
        assert_case_insensitive_overrides(false).await;
    }

    #[tokio::test]
    async fn file_backend_case_insensitive_add_connection_overrides_preserve_spelling() {
        assert_case_insensitive_overrides(true).await;
    }

    #[tokio::test]
    async fn file_backend_case_insensitive_rejects_non_bool() {
        let (_tmp, _root, _prefix, mut config) = case_variant_file_fixture();
        config.insert("case_insensitive".into(), ConfigValue::String("yes".into()));
        for via_connection in [false, true] {
            let err = match case_matching_backend(&config, via_connection).await {
                Ok(_) => panic!("wrong-typed case_insensitive must be rejected"),
                Err(err) => err,
            };
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert!(err.message().contains("case_insensitive"));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_case_insensitive_confine_to_root_stays_exact() {
        let (_tmp, root, prefix, mut config) = case_variant_file_fixture();
        // A case-insensitive mount has only one directory here; the escape
        // exists only when the two spellings resolve to distinct directories.
        if std::fs::canonicalize(root.to_file_path().unwrap()).unwrap()
            == std::fs::canonicalize(prefix.to_file_path().unwrap()).unwrap()
        {
            return;
        }
        config.insert("case_insensitive".into(), ConfigValue::Bool(true));
        config.insert("confine_to_root".into(), ConfigValue::Bool(true));
        std::os::unix::fs::symlink(
            prefix.to_file_path().unwrap(),
            root.to_file_path().unwrap().join("escape"),
        )
        .unwrap();
        let request = prefix.join("x.txt").unwrap();
        for via_connection in [false, true] {
            let backend = case_matching_backend(&config, via_connection)
                .await
                .unwrap();
            let info = backend
                .root_info_for(&request, &Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(info.root, root);
            let info = backend
                .stat(
                    Request::new(StatRequest {
                        address: request.clone(),
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(info.address, request);
            assert_eq!(info.size, Some(10));
            let escaped = prefix.join("escape/x.txt").unwrap();
            assert_eq!(
                backend
                    .root_info_for(&escaped, &Extensions::new(), None)
                    .await
                    .unwrap_err()
                    .code(),
                ErrorCode::PermissionDenied,
            );
            let err = backend
                .stat(
                    Request::new(StatRequest {
                        address: escaped,
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::PermissionDenied);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_case_insensitive_projection_honors_exact_enclosing_jail() {
        let (tmp, root, prefix, mut config) = case_variant_file_fixture();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"private").unwrap();
        std::os::unix::fs::symlink(&outside, root.to_file_path().unwrap().join("escape")).unwrap();
        config.insert("case_insensitive".into(), ConfigValue::Bool(true));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();
        config.insert("case_insensitive".into(), ConfigValue::Bool(false));
        config.insert("confine_to_root".into(), ConfigValue::Bool(true));
        backend
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "files".into(),
                    connection: ConnectionRequest {
                        backend_kind: "file".into(),
                        display_name: None,
                        config,
                        credentials: SecretBundle::default(),
                        persist: false,
                    },
                }),
                None,
            )
            .await
            .unwrap();
        let err = backend
            .stat(
                Request::new(StatRequest {
                    address: prefix.join("escape/secret").unwrap(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
    }

    #[tokio::test]
    async fn file_backend_case_insensitive_watch_uses_configured_root_and_request_spelling() {
        for via_connection in [false, true] {
            let (_tmp, root, prefix, mut config) = case_variant_file_fixture();
            config.insert("case_insensitive".into(), ConfigValue::Bool(true));
            let backend = case_matching_backend(&config, via_connection)
                .await
                .unwrap();
            let cancel = CancellationToken::new();
            let stream = start_watch(&backend, &prefix, true, Some(cancel.clone())).await;
            let (event, stream) = next_change(stream).await;
            assert_eq!(event, ChangeEvent::Opened);
            let root_path = root.to_file_path().unwrap();
            let sibling_path = prefix.to_file_path().unwrap();
            if std::fs::canonicalize(&root_path).unwrap()
                != std::fs::canonicalize(&sibling_path).unwrap()
            {
                std::fs::write(sibling_path.join("outside.txt"), b"outside").unwrap();
            }
            std::fs::create_dir(root_path.join("nested")).unwrap();
            std::fs::write(root_path.join("nested/created.txt"), b"new").unwrap();
            let (event, _stream) = next_change(stream).await;
            cancel.cancel();
            assert_eq!(change_kind(&event), ChangeKind::Created);
            let created = prefix.join("nested/created.txt").unwrap();
            assert_eq!(change_address(&event), &created);
            let entries = list_stream_items(
                &backend,
                &prefix,
                ListOptions {
                    recursive: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.address == created && entry.size == Some(3))
            );
            assert!(
                !entries
                    .iter()
                    .any(|entry| entry.address.path().ends_with("/outside.txt"))
            );
        }
    }

    // Recursive `list` must honor `confine_to_root` during
    // TRAVERSAL, not just for the addressed prefix — otherwise a walk through an
    // escaping directory symlink (`root/escape -> /outside`) enumerates the
    // outside tree's entry metadata even with the jail armed. Default follows
    // (virtual tree); confine omits the escaping subtree.
    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_list_traversal_honors_confine_to_root() {
        for confine in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let root_dir = tmp.path().join("root");
            let outside_dir = tmp.path().join("outside");
            std::fs::create_dir_all(&root_dir).unwrap();
            std::fs::create_dir_all(&outside_dir).unwrap();
            std::fs::write(outside_dir.join("secret.txt"), b"secret").unwrap();
            std::os::unix::fs::symlink(&outside_dir, root_dir.join("escape")).unwrap();
            // An ordinary in-root file so the listing is never empty.
            std::fs::write(root_dir.join("plain.txt"), b"ok").unwrap();

            let root = Url::from_directory_path(&root_dir).unwrap();
            let mut config = LayerConfig::new();
            config.insert("root".into(), ConfigValue::String(root.to_string()));
            if confine {
                config.insert("confine_to_root".into(), ConfigValue::Bool(true));
            }
            let backend = FileBackendFactory
                .create_backend("files", &config, None)
                .await
                .unwrap();

            let page = list_stream_items(
                &backend,
                &root,
                ListOptions {
                    recursive: true,
                    ..ListOptions::default()
                },
                None,
            )
            .await
            .unwrap();
            let leaked = page
                .iter()
                .any(|info| info.address.as_str().contains("secret.txt"));
            if confine {
                assert!(
                    !leaked,
                    "confine=true must NOT enumerate the escaping symlink's target"
                );
            } else {
                assert!(
                    leaked,
                    "default (virtual tree) follows the escaping directory symlink"
                );
            }
        }
    }

    // N11 regression: a `file://` URL with a non-empty, non-`localhost`
    // authority (UNC/remote-share spelling) is rejected at path conversion, so
    // it can neither configure a root nor address an object.
    #[test]
    fn file_path_rejects_non_local_authority() {
        let unc = Url::parse("file://server/share/x.txt").unwrap();
        let err = file_path(&unc).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("authority"));

        // Empty and localhost authorities remain valid. A local path needs a
        // drive on Windows, where a driveless one names no native path.
        let local = if cfg!(windows) {
            "/C:/tmp/ok.txt"
        } else {
            "/tmp/ok.txt"
        };
        assert!(file_path(&Url::parse(&format!("file://{local}")).unwrap()).is_ok());
        assert!(file_path(&Url::parse(&format!("file://localhost{local}")).unwrap()).is_ok());
    }

    // N12 regression: copying from a special filesystem object (here a unix
    // socket; a fifo/device hits the identical `owner::reject_special_file`
    // branch) is rejected before `tokio::fs::copy` would open and block on it.
    // Bounded by a timeout so a regression that reintroduces the blocking open
    // fails loudly instead of hanging the suite.
    /// Read-side etag preconditions refuse before returning content and report
    /// `PreconditionFailed` with the observed identity for whole and ranged reads.
    #[tokio::test]
    async fn read_side_precondition_mismatch_reports_precondition_failed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let address = root.join("object").unwrap();
        write_file(&backend, &address, b"original").await;
        let info = backend
            .stat(
                Request::new(StatRequest {
                    address: address.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let etag = info.etag.expect("file has an etag");

        for range in [
            None,
            Some(ByteRange {
                start: 1,
                end_inclusive: Some(3),
            }),
        ] {
            let error = backend
                .read(
                    Request::new(ReadRequest {
                        address: address.clone(),
                        options: ReadOptions {
                            if_match: Some(format!("stale-{etag}")),
                            range: range.clone(),
                            ..ReadOptions::default()
                        },
                    }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::PreconditionFailed);
            assert_eq!(
                error.context(),
                Some(&ErrorContext::Identity {
                    new_etag: Some(etag.clone()),
                })
            );

            let read = backend
                .read(
                    Request::new(ReadRequest {
                        address: address.clone(),
                        options: ReadOptions {
                            if_match: Some(etag.clone()),
                            range: range.clone(),
                            ..ReadOptions::default()
                        },
                    }),
                    None,
                )
                .await
                .unwrap();
            let (bytes, info) = read_content(read).await;
            let expected: &[u8] = if range.is_some() { b"rig" } else { b"original" };
            assert_eq!(bytes, expected);
            assert_eq!(info.etag.as_ref(), Some(&etag));
        }
    }

    /// `materialize` hands out the file itself, so it checks `if_match` as
    /// `read` does: a file changed since the caller's etag is
    /// `PreconditionFailed` with the current etag, never the changed file.
    #[tokio::test]
    async fn materialize_checks_if_match_like_read() {
        async fn current_etag(backend: &LayerHandle, address: &Url) -> String {
            backend
                .stat(
                    Request::new(StatRequest {
                        address: address.clone(),
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap()
                .etag
                .expect("file has an etag")
        }
        async fn materialize(
            backend: &LayerHandle,
            address: &Url,
            if_match: Option<String>,
        ) -> Result<LocalDelegate> {
            backend
                .materialize(
                    Request::new(ReadRequest {
                        address: address.clone(),
                        options: ReadOptions {
                            if_match,
                            ..ReadOptions::default()
                        },
                    }),
                    None,
                )
                .await
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let address = root.join("object").unwrap();
        write_file(&backend, &address, b"original").await;
        let etag = current_etag(&backend, &address).await;
        let delegate = materialize(&backend, &address, Some(etag.clone()))
            .await
            .unwrap();
        assert_eq!(std::fs::read(&delegate.path).unwrap(), b"original");
        assert_eq!(delegate.info.etag.as_ref(), Some(&etag));

        write_file(&backend, &address, b"changed behind the back").await;
        let changed = current_etag(&backend, &address).await;
        assert_ne!(changed, etag);
        let error = materialize(&backend, &address, Some(etag.clone()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed, "{error}");
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some(changed.clone()),
            })
        );
        // Without a precondition, or with the current etag, it materializes.
        assert!(materialize(&backend, &address, None).await.is_ok());
        assert!(materialize(&backend, &address, Some(changed)).await.is_ok());
    }

    /// The delegate is the whole file, so `materialize` refuses a byte range
    /// with `InvalidArgument` before it resolves the address or stats the
    /// file: a missing file, an address outside the root and a stale
    /// `if_match` all report the range. Without a range it hands out the file.
    #[tokio::test]
    async fn materialize_refuses_a_byte_range() {
        async fn materialize(
            backend: &LayerHandle,
            address: &Url,
            options: ReadOptions,
        ) -> Result<LocalDelegate> {
            backend
                .materialize(
                    Request::new(ReadRequest {
                        address: address.clone(),
                        options,
                    }),
                    None,
                )
                .await
        }
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let address = root.join("object").unwrap();
        write_file(&backend, &address, b"original").await;
        let missing = root.join("missing").unwrap();
        let unrouted = Url::from_file_path(outside.path().join("object")).unwrap();

        let window = ByteRange {
            start: 1,
            end_inclusive: Some(3),
        };
        let open_ended = ByteRange {
            start: 0,
            end_inclusive: None,
        };
        for (target, range, if_match) in [
            (&address, window.clone(), None),
            (&address, open_ended, None),
            (&address, window.clone(), Some("stale".to_string())),
            (&missing, window.clone(), None),
            (&unrouted, window, None),
        ] {
            let error = materialize(
                &backend,
                target,
                ReadOptions {
                    if_match,
                    range: Some(range),
                    ..ReadOptions::default()
                },
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.code(),
                ErrorCode::InvalidArgument,
                "{target}: {error}"
            );
            assert_eq!(
                error.message(),
                "materialize does not accept a byte range",
                "{target}"
            );
        }

        // The refusals above are the range's: unranged, each address answers
        // for itself.
        let delegate = materialize(&backend, &address, ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&delegate.path).unwrap(), b"original");
        let error = materialize(&backend, &missing, ReadOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound, "{error}");
        let error = materialize(&backend, &unrouted, ReadOptions::default())
            .await
            .unwrap_err();
        assert!(!error.message().contains("byte range"), "{error}");
    }

    /// `get_latest_version` answers with the live file, the only version a
    /// filesystem has, so it checks `if_match` as `read` does: a file changed
    /// since the caller's etag is `PreconditionFailed` with the current etag.
    /// An empty `if_match` is a precondition no etag satisfies, and a missing
    /// file is `NotFound` whatever `if_match` says.
    #[tokio::test]
    async fn get_latest_version_checks_if_match_like_read() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let address = root.join("object").unwrap();
        write_file(&backend, &address, b"original").await;
        let etag = stat(&backend, &address).await.etag.expect("an etag");
        let info = latest_version(&backend, &address, Some(etag.clone()))
            .await
            .unwrap();
        assert_eq!(info.etag.as_ref(), Some(&etag));
        assert_eq!(info.size, Some(8));

        write_file(&backend, &address, b"changed behind the back").await;
        let changed = stat(&backend, &address).await.etag.expect("an etag");
        assert_ne!(changed, etag);
        let error = latest_version(&backend, &address, Some(etag))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed, "{error}");
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some(changed.clone()),
            })
        );
        // Without a precondition, or with the current etag, it answers.
        for if_match in [None, Some(changed.clone())] {
            let info = latest_version(&backend, &address, if_match).await.unwrap();
            assert_eq!(info.etag.as_ref(), Some(&changed));
            assert_eq!(info.size, Some(23));
        }

        // An empty etag is compared like any other, not read as "no
        // precondition".
        let error = latest_version(&backend, &address, Some(String::new()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed, "{error}");
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some(changed),
            })
        );
        // The stat comes first, so there is no etag to compare for a missing
        // file.
        let missing = root.join("missing").unwrap();
        let error = latest_version(&backend, &missing, Some("stale".into()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound, "{error}");
    }

    /// A directory is answered like a file: `get_latest_version` returns its
    /// info and checks `if_match` against the directory's own etag.
    #[tokio::test]
    async fn get_latest_version_checks_if_match_on_a_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        std::fs::create_dir_all(tmp.path().join("subdir")).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let address = root.join("subdir").unwrap();

        let info = latest_version(&backend, &address, None).await.unwrap();
        assert!(info.kind.is_directory());
        let etag = info.etag.expect("an etag");
        let error = latest_version(&backend, &address, Some(format!("stale-{etag}")))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed, "{error}");
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some(etag.clone()),
            })
        );
        let matched = latest_version(&backend, &address, Some(etag.clone()))
            .await
            .unwrap();
        assert!(matched.kind.is_directory());
        assert_eq!(matched.etag, Some(etag));
    }

    /// Write-side etag preconditions report `PreconditionFailed` when refused
    /// before committing anything, the same code as a stale read precondition.
    /// The refusal carries the current etag of the object the precondition
    /// names: the target or source for `if_match` and `if_source`, the
    /// destination for `IfDestExists::MatchEtag`. Pins write, delete, copy,
    /// and rename refusals, and that each verb honours the current etag.
    #[tokio::test]
    async fn write_side_precondition_mismatches_report_precondition_failed() {
        fn assert_refused(error: &Error, current: &str, verb: &str) {
            assert_eq!(
                error.code(),
                ErrorCode::PreconditionFailed,
                "{verb}: {error}"
            );
            assert_eq!(
                error.context(),
                Some(&ErrorContext::Identity {
                    new_etag: Some(current.to_string()),
                }),
                "{verb}: {error}"
            );
        }
        async fn etag(backend: &LayerHandle, address: &Url) -> String {
            stat(backend, address).await.etag.expect("file has an etag")
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let address = root.join("object").unwrap();
        // An existing destination of another size: its etag differs from the
        // source's, so a refusal shows which of the two objects it reports.
        let occupied = root.join("occupied").unwrap();

        backend
            .write(
                Request::new(WriteRequest {
                    address: address.clone(),
                    body: Body::Bytes(b"original".to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        write_file(&backend, &occupied, b"occupied destination").await;
        let current = etag(&backend, &address).await;
        let occupied_etag = etag(&backend, &occupied).await;
        assert_ne!(current, occupied_etag);
        let stale = "size:0,mtime:0";

        // write, via the destination precondition
        let error = backend
            .write(
                Request::new(WriteRequest {
                    address: address.clone(),
                    body: Body::Bytes(b"clobber".to_vec()),
                    options: WriteOptions {
                        if_dest: IfDestExists::MatchEtag(stale.to_string()),
                        ..WriteOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_refused(&error, &current, "write");

        // delete
        let error = backend
            .delete(
                Request::new(DeleteRequest {
                    address: address.clone(),
                    options: DeleteOptions {
                        if_match: Some(stale.to_string()),
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_refused(&error, &current, "delete");

        // copy, on the pre-read check
        let error = backend
            .copy(
                Request::new(CopyRequest {
                    source: address.clone(),
                    destination: root.join("copied").unwrap(),
                    options: CopyOptions {
                        if_source: Some(stale.to_string()),
                        ..CopyOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_refused(&error, &current, "copy");

        // rename
        let error = backend
            .rename(
                Request::new(RenameRequest {
                    source: address.clone(),
                    destination: root.join("renamed").unwrap(),
                    options: RenameOptions {
                        if_source: Some(stale.to_string()),
                        ..RenameOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_refused(&error, &current, "rename");

        // copy and rename, via the destination precondition
        let error = backend
            .copy(
                Request::new(CopyRequest {
                    source: address.clone(),
                    destination: occupied.clone(),
                    options: CopyOptions {
                        if_dest: IfDestExists::MatchEtag(stale.to_string()),
                        ..CopyOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_refused(&error, &occupied_etag, "copy onto a destination");
        let error = backend
            .rename(
                Request::new(RenameRequest {
                    source: address.clone(),
                    destination: occupied.clone(),
                    options: RenameOptions {
                        if_dest: IfDestExists::MatchEtag(stale.to_string()),
                        ..RenameOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_refused(&error, &occupied_etag, "rename onto a destination");

        // `MatchEtag` against a missing destination is `NotFound`, not a
        // refused precondition: no object is there to report an etag for.
        let error = backend
            .write(
                Request::new(WriteRequest {
                    address: root.join("missing").unwrap(),
                    body: Body::Bytes(b"clobber".to_vec()),
                    options: WriteOptions {
                        if_dest: IfDestExists::MatchEtag(stale.to_string()),
                        ..WriteOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound, "{error}");
        assert_eq!(error.context(), None);

        // Nothing was committed by any of them.
        assert!(!tmp.path().join("copied").exists());
        assert!(!tmp.path().join("renamed").exists());
        assert!(!tmp.path().join("missing").exists());
        let info = backend
            .stat(
                Request::new(StatRequest {
                    address: address.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(info.size, Some(8), "the original object is untouched");
        assert_eq!(
            std::fs::read(tmp.path().join("occupied")).unwrap(),
            b"occupied destination",
            "the occupied destination is untouched"
        );

        // Each verb honours a precondition that names the current etag.
        backend
            .copy(
                Request::new(CopyRequest {
                    source: address.clone(),
                    destination: occupied.clone(),
                    options: CopyOptions {
                        if_source: Some(current.clone()),
                        if_dest: IfDestExists::MatchEtag(occupied_etag),
                        ..CopyOptions::default()
                    },
                }),
                None,
            )
            .await
            .expect("copy with current etags");
        assert_eq!(
            std::fs::read(tmp.path().join("occupied")).unwrap(),
            b"original"
        );
        backend
            .write(
                Request::new(WriteRequest {
                    address: address.clone(),
                    body: Body::Bytes(b"rewritten!".to_vec()),
                    options: WriteOptions {
                        if_dest: IfDestExists::MatchEtag(current),
                        ..WriteOptions::default()
                    },
                }),
                None,
            )
            .await
            .expect("write with the current etag");
        backend
            .rename(
                Request::new(RenameRequest {
                    source: address.clone(),
                    destination: occupied.clone(),
                    options: RenameOptions {
                        if_source: Some(etag(&backend, &address).await),
                        if_dest: IfDestExists::MatchEtag(etag(&backend, &occupied).await),
                        ..RenameOptions::default()
                    },
                }),
                None,
            )
            .await
            .expect("rename with current etags");
        assert!(!tmp.path().join("object").exists());
        assert_eq!(
            std::fs::read(tmp.path().join("occupied")).unwrap(),
            b"rewritten!"
        );
        backend
            .delete(
                Request::new(DeleteRequest {
                    address: occupied.clone(),
                    options: DeleteOptions {
                        if_match: Some(etag(&backend, &occupied).await),
                    },
                }),
                None,
            )
            .await
            .expect("delete with the current etag");
        assert!(!tmp.path().join("occupied").exists());
    }

    /// The order `copy` answers its preconditions in, which the C host's file
    /// backend follows (`ovc_file_copy_regular_staged`). A set `if_source`
    /// answers first: a missing source is `NotFound` and a stale etag
    /// `PreconditionFailed` carrying the source's etag, whatever the
    /// destination holds. The destination precondition answers only once
    /// `if_source` passes, and is the first check of a copy without one. The
    /// first three refused calls fail both checks, so each error names the one
    /// that ran first.
    #[tokio::test]
    async fn copy_answers_if_source_before_the_destination_precondition() {
        async fn copy(
            backend: &LayerHandle,
            source: &Url,
            destination: &Url,
            if_source: Option<&str>,
            if_dest: IfDestExists,
        ) -> Result<WriteStep> {
            backend
                .copy(
                    Request::new(CopyRequest {
                        source: source.clone(),
                        destination: destination.clone(),
                        options: CopyOptions {
                            if_source: if_source.map(str::to_string),
                            if_dest,
                            ..CopyOptions::default()
                        },
                    }),
                    None,
                )
                .await
        }
        fn assert_etag_refusal(error: &Error, current: &str, call: &str) {
            assert_eq!(
                error.code(),
                ErrorCode::PreconditionFailed,
                "{call}: {error}"
            );
            assert_eq!(
                error.context(),
                Some(&ErrorContext::Identity {
                    new_etag: Some(current.to_string()),
                }),
                "{call}: {error}"
            );
        }
        fn assert_plain_refusal(error: &Error, code: ErrorCode, call: &str) {
            assert_eq!(error.code(), code, "{call}: {error}");
            assert_eq!(error.context(), None, "{call}: {error}");
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let source = root.join("source").unwrap();
        let missing = root.join("missing").unwrap();
        // An existing destination of another size: its etag differs from the
        // source's, so a refusal shows which of the two objects it reports.
        let occupied = root.join("occupied").unwrap();
        write_file(&backend, &source, b"source").await;
        write_file(&backend, &occupied, b"occupied destination").await;
        let source_etag = stat(&backend, &source).await.etag.expect("file etag");
        let occupied_etag = stat(&backend, &occupied).await.etag.expect("file etag");
        assert_ne!(source_etag, occupied_etag);
        let stale = "size:0,mtime:0";

        // A stale `if_source` answers before `Fail` finds the destination.
        let error = copy(
            &backend,
            &source,
            &occupied,
            Some(stale),
            IfDestExists::Fail,
        )
        .await
        .unwrap_err();
        assert_etag_refusal(&error, &source_etag, "stale if_source, Fail");

        // So does a missing source, once `if_source` is set.
        let error = copy(
            &backend,
            &missing,
            &occupied,
            Some(stale),
            IfDestExists::Fail,
        )
        .await
        .unwrap_err();
        assert_plain_refusal(&error, ErrorCode::NotFound, "missing source, Fail");

        // With both etags stale the refusal is the source's and carries the
        // source's etag, not the destination's.
        let error = copy(
            &backend,
            &source,
            &occupied,
            Some(stale),
            IfDestExists::MatchEtag(stale.to_string()),
        )
        .await
        .unwrap_err();
        assert_etag_refusal(&error, &source_etag, "stale if_source, stale MatchEtag");

        // A satisfied `if_source` leaves the destination precondition to answer.
        let error = copy(
            &backend,
            &source,
            &occupied,
            Some(&source_etag),
            IfDestExists::Fail,
        )
        .await
        .unwrap_err();
        assert_plain_refusal(&error, ErrorCode::AlreadyExists, "current if_source, Fail");
        let error = copy(
            &backend,
            &source,
            &occupied,
            Some(&source_etag),
            IfDestExists::MatchEtag(stale.to_string()),
        )
        .await
        .unwrap_err();
        assert_etag_refusal(&error, &occupied_etag, "current if_source, stale MatchEtag");

        // Both preconditions answer ahead of the refusal of a source that
        // cannot be copied. A directory, here the root, is such a source on
        // every platform.
        let root_etag = stat(&backend, &root).await.etag.expect("directory etag");
        let error = copy(&backend, &root, &occupied, Some(stale), IfDestExists::Fail)
            .await
            .unwrap_err();
        assert_etag_refusal(
            &error,
            &root_etag,
            "directory source, stale if_source, Fail",
        );
        let error = copy(
            &backend,
            &root,
            &occupied,
            Some(&root_etag),
            IfDestExists::Fail,
        )
        .await
        .unwrap_err();
        assert_plain_refusal(
            &error,
            ErrorCode::AlreadyExists,
            "directory source, current if_source, Fail",
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // `if_source` is answered from the source's name, without opening
            // it. A source that cannot be opened gets both answers above, and
            // neither is the `PermissionDenied` its open reports. Root can open
            // anything, so the premise is checked rather than assumed, and a
            // run that cannot hold it says the rows did not run. A mode change
            // leaves the size and mtime the etag is made of.
            let sealed = tmp.path().join("source");
            let readable = std::fs::metadata(&sealed).unwrap().permissions();
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::File::open(&sealed).is_err() {
                let error = copy(
                    &backend,
                    &source,
                    &occupied,
                    Some(stale),
                    IfDestExists::Fail,
                )
                .await
                .unwrap_err();
                assert_etag_refusal(
                    &error,
                    &source_etag,
                    "unopenable source, stale if_source, Fail",
                );
                let error = copy(
                    &backend,
                    &source,
                    &occupied,
                    Some(&source_etag),
                    IfDestExists::Fail,
                )
                .await
                .unwrap_err();
                assert_plain_refusal(
                    &error,
                    ErrorCode::AlreadyExists,
                    "unopenable source, current if_source, Fail",
                );
            } else {
                eprintln!("skipping the unopenable-source rows: this process opens a mode-0 file");
            }
            std::fs::set_permissions(&sealed, readable).unwrap();

            // The name is followed, as a read follows it: a link to nothing
            // is a missing source, not an object with an etag of its own.
            let link = tmp.path().join("dangling");
            std::os::unix::fs::symlink("nowhere", &link).unwrap();
            let dangling = root.join("dangling").unwrap();
            let error = copy(
                &backend,
                &dangling,
                &occupied,
                Some(stale),
                IfDestExists::Fail,
            )
            .await
            .unwrap_err();
            assert_plain_refusal(
                &error,
                ErrorCode::NotFound,
                "dangling link source, stale if_source, Fail",
            );
            std::fs::remove_file(&link).unwrap();

            // A link to the source answers with the source's etag, not with
            // one made of the link's own size and mtime.
            let link = tmp.path().join("linked");
            std::os::unix::fs::symlink("source", &link).unwrap();
            let linked = root.join("linked").unwrap();
            let error = copy(
                &backend,
                &linked,
                &occupied,
                Some(stale),
                IfDestExists::Fail,
            )
            .await
            .unwrap_err();
            assert_etag_refusal(
                &error,
                &source_etag,
                "link to the source, stale if_source, Fail",
            );
            let error = copy(
                &backend,
                &linked,
                &occupied,
                Some(&source_etag),
                IfDestExists::Fail,
            )
            .await
            .unwrap_err();
            assert_plain_refusal(
                &error,
                ErrorCode::AlreadyExists,
                "link to the source, current if_source, Fail",
            );
            std::fs::remove_file(&link).unwrap();
        }

        // Without `if_source` the destination precondition is the first check:
        // it answers even though the source is missing.
        let error = copy(&backend, &missing, &occupied, None, IfDestExists::Fail)
            .await
            .unwrap_err();
        assert_plain_refusal(
            &error,
            ErrorCode::AlreadyExists,
            "no if_source, missing source, Fail",
        );
        let error = copy(
            &backend,
            &missing,
            &occupied,
            None,
            IfDestExists::MatchEtag(stale.to_string()),
        )
        .await
        .unwrap_err();
        assert_etag_refusal(
            &error,
            &occupied_etag,
            "no if_source, missing source, stale MatchEtag",
        );

        // Nothing was committed by any of them.
        assert!(!tmp.path().join("missing").exists());
        assert_eq!(
            std::fs::read(tmp.path().join("occupied")).unwrap(),
            b"occupied destination",
            "the occupied destination is untouched"
        );

        // Naming both current etags copies.
        copy(
            &backend,
            &source,
            &occupied,
            Some(&source_etag),
            IfDestExists::MatchEtag(occupied_etag),
        )
        .await
        .expect("copy with current etags");
        assert_eq!(
            std::fs::read(tmp.path().join("occupied")).unwrap(),
            b"source"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn copy_rejects_special_file_source() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        // A bound unix socket is a special file inside the root.
        let socket_path = tmp.path().join("special.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let source = Url::from_file_path(&socket_path).unwrap();
        let destination = root.join("copy.out").unwrap();

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            backend.copy(
                Request::new(CopyRequest {
                    source,
                    destination,
                    options: CopyOptions::default(),
                }),
                None,
            ),
        )
        .await
        .expect("copy must return promptly, never block on the special file");
        let err = result.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }

    // A `copy` destination that is a DANGLING in-root symlink pointing outside
    // the root must not follow the link: `tokio::fs::copy` would open the dest
    // O_CREAT|O_TRUNC through the link and land the bytes outside (containment
    // passes because the link's nearest existing ancestor is the root). The
    // temp-sibling + rename commit REPLACES the link entry, so the object
    // materializes in-root and nothing is created at the link's target.
    #[cfg(unix)]
    #[tokio::test]
    async fn copy_replaces_dangling_escaping_symlink_dest_instead_of_following() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        let outside_dir = tmp.path().join("outside");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(root_dir.join("src.txt"), b"copied-bytes").unwrap();
        // Dangling: the target does not exist, so realpath containment anchors
        // on the root and passes.
        let escape_target = outside_dir.join("new.txt");
        std::os::unix::fs::symlink(&escape_target, root_dir.join("dlink.txt")).unwrap();

        let root = Url::from_directory_path(&root_dir).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        let source = Url::from_file_path(root_dir.join("src.txt")).unwrap();
        let destination = Url::from_file_path(root_dir.join("dlink.txt")).unwrap();
        backend
            .copy(
                Request::new(CopyRequest {
                    source,
                    destination: destination.clone(),
                    options: CopyOptions::default(),
                }),
                None,
            )
            .await
            .expect("copy commits in-root by replacing the link entry");

        // Nothing escaped the root...
        assert!(
            !escape_target.exists(),
            "copy must not write through the escaping symlink"
        );
        // ...and the destination is now a regular in-root file with the bytes.
        let dest_path = root_dir.join("dlink.txt");
        let meta = std::fs::symlink_metadata(&dest_path).unwrap();
        assert!(
            meta.file_type().is_file(),
            "the symlink entry is replaced by a regular file"
        );
        assert_eq!(std::fs::read(&dest_path).unwrap(), b"copied-bytes");
    }

    // A plain copy (no symlinks involved) still round-trips through the
    // temp-sibling + rename commit.
    // Regression: copy(src, src) must not zero the file out — a naive
    // destination open would truncate the source before its bytes were read.
    // The temp-sibling staging (write_body reads the source AFTER the
    // destination commit moved to a rename) plus the same-path lock
    // dedupe in `lock_source_and_destination` closed it; pin the
    // no-data-loss outcome so a staging refactor cannot reopen it.
    #[tokio::test]
    async fn copy_to_self_preserves_content() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        std::fs::write(tmp.path().join("self.txt"), b"important data").unwrap();
        let result = backend
            .copy(
                Request::new(CopyRequest {
                    source: root.join("self.txt").unwrap(),
                    destination: root.join("self.txt").unwrap(),
                    options: CopyOptions::default(),
                }),
                None,
            )
            .await
            .expect("copy-to-self must not fail");
        match result {
            WriteStep::Done(done) => assert_eq!(done.info.size, Some(14)),
            other => panic!("expected Done, got {other:?}"),
        }
        assert_eq!(
            std::fs::read(tmp.path().join("self.txt")).unwrap(),
            b"important data",
            "copy-to-self must preserve the object bytes"
        );
    }

    // Regression: `RenameOptions.if_dest` is the opt-in no-overwrite
    // control (default stays POSIX overwrite). `IfDestExists::Fail`
    // against an existing destination refuses with `AlreadyExists` and
    // leaves the destination bytes intact.
    #[tokio::test]
    async fn rename_no_overwrite_refuses_existing_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        std::fs::write(tmp.path().join("src.txt"), b"source").unwrap();
        std::fs::write(tmp.path().join("dst.txt"), b"precious").unwrap();
        let err = backend
            .rename(
                Request::new(RenameRequest {
                    source: root.join("src.txt").unwrap(),
                    destination: root.join("dst.txt").unwrap(),
                    options: RenameOptions {
                        if_dest: IfDestExists::Fail,
                        ..RenameOptions::default()
                    },
                }),
                None,
            )
            .await
            .expect_err("no-overwrite rename against an existing destination must refuse");
        assert_eq!(err.code(), ErrorCode::AlreadyExists);
        assert_eq!(
            std::fs::read(tmp.path().join("dst.txt")).unwrap(),
            b"precious",
            "the refused rename must leave the destination intact"
        );
        // The POSIX default is pinned deliberately: rename with
        // `IfDestExists::Overwrite` (the default) replaces the destination.
        backend
            .rename(
                Request::new(RenameRequest {
                    source: root.join("src.txt").unwrap(),
                    destination: root.join("dst.txt").unwrap(),
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await
            .expect("default rename overwrites");
        assert_eq!(
            std::fs::read(tmp.path().join("dst.txt")).unwrap(),
            b"source"
        );
    }

    #[tokio::test]
    async fn copy_round_trips_regular_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        std::fs::write(tmp.path().join("src.txt"), b"plain").unwrap();
        backend
            .copy(
                Request::new(CopyRequest {
                    source: root.join("src.txt").unwrap(),
                    destination: root.join("dst.txt").unwrap(),
                    options: CopyOptions::default(),
                }),
                None,
            )
            .await
            .expect("plain copy");
        assert_eq!(std::fs::read(tmp.path().join("dst.txt")).unwrap(), b"plain");
    }

    // The static `[ovstorage.root]` / config-as-Stack path honors the same
    // `prefix` contract as `add_connection`: the exposed route narrows to the
    // prefix instead of silently widening to all of `root`.
    #[tokio::test]
    async fn create_backend_static_prefix_narrows_route() {
        let tmp = tempfile::tempdir().unwrap();
        let public = tmp.path().join("public");
        std::fs::create_dir_all(&public).unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let prefix = Url::from_directory_path(&public).unwrap();

        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        config.insert("prefix".into(), ConfigValue::String(prefix.to_string()));
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();

        // Only the prefix is exposed as a root...
        let (snapshot, _) = backend
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        let roots: Vec<&Url> = snapshot.roots.iter().map(|info| &info.root).collect();
        assert_eq!(roots, vec![&prefix], "the static route is the prefix");
        // ...an object under it routes, a root-level sibling does not.
        assert!(
            backend
                .root_info_for(&prefix.join("ok.txt").unwrap(), &Extensions::new(), None)
                .await
                .is_ok()
        );
        assert!(
            backend
                .root_info_for(&root.join("secret.txt").unwrap(), &Extensions::new(), None)
                .await
                .is_err()
        );
    }

    // A static `prefix` without a `root` to scope it is rejected loudly.
    #[tokio::test]
    async fn create_backend_rejects_prefix_without_root() {
        let mut config = LayerConfig::new();
        config.insert(
            "prefix".into(),
            ConfigValue::String("file:///srv/public/".into()),
        );
        let err = match FileBackendFactory
            .create_backend("files", &config, None)
            .await
        {
            Ok(_) => panic!("a static 'prefix' without a 'root' must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("prefix"));
    }

    // N12 regression: an already-cancelled token aborts the copy with
    // `Cancelled` rather than running it to completion.
    #[tokio::test]
    async fn copy_honors_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let source = root.join("src.bin").unwrap();
        let destination = root.join("dst.bin").unwrap();
        write_file(&backend, &source, b"payload").await;

        let cancel = CancellationToken::new();
        cancel.cancel();
        let err = backend
            .copy(
                Request::new(CopyRequest {
                    source,
                    destination: destination.clone(),
                    options: CopyOptions::default(),
                }),
                Some(cancel),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }

    /// A token that fired before the call was made.
    fn fired_token() -> CancellationToken {
        let cancel = CancellationToken::new();
        cancel.cancel();
        cancel
    }

    /// The concrete backend over `tmp`, so a test can hold a per-path lock
    /// that a verb waits for.
    fn file_backend_over_tempdir(tmp: &tempfile::TempDir) -> FileBackend {
        FileBackend {
            name: "files".to_string(),
            roots: RwLock::new(vec![RootScope {
                url: Url::from_directory_path(tmp.path()).unwrap(),
                confine_to_root: false,
                case_insensitive: cfg!(windows),
                unscoped: false,
            }]),
            unscoped_case_insensitive: cfg!(windows),
            unscoped_case_configured: false,
            connections: RwLock::new(Vec::new()),
            target_locks: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// The answer `call` gives while the test holds the per-path lock on
    /// `locked`: a pre-cancelled call must not queue behind a busy path.
    async fn answer_under_held_lock<T>(
        backend: &FileBackend,
        locked: &Url,
        call: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let lock = backend.target_lock(&backend.checked_path_for(locked).unwrap());
        let _held = lock.lock().await;
        match futures::poll!(std::pin::pin!(call)) {
            std::task::Poll::Ready(answer) => answer,
            std::task::Poll::Pending => panic!("the call must not wait for the lock"),
        }
    }

    /// Hold the per-path lock on `locked`, drive `call` until it waits for
    /// that lock, fire `cancel`, release the lock and return the call's answer.
    async fn cancelled_while_waiting_for_lock<T>(
        backend: &FileBackend,
        locked: &Url,
        cancel: &CancellationToken,
        call: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let lock = backend.target_lock(&backend.checked_path_for(locked).unwrap());
        let held = lock.lock().await;
        let mut call = std::pin::pin!(call);
        assert!(
            futures::poll!(call.as_mut()).is_pending(),
            "the call must wait for the lock the test holds"
        );
        cancel.cancel();
        drop(held);
        call.await
    }

    /// The token is checked before the filesystem is consulted: a missing
    /// object answers `Cancelled`, not `NotFound`.
    #[tokio::test]
    async fn materialize_honors_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let file = root.join("local.bin").unwrap();
        write_file(&backend, &file, b"payload").await;
        let request = |address: &Url| {
            Request::new(ReadRequest {
                address: address.clone(),
                options: ReadOptions::default(),
            })
        };

        for address in [&file, &root.join("missing.bin").unwrap()] {
            let err = backend
                .materialize(request(address), Some(fired_token()))
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Cancelled, "{address}");
        }
        assert_eq!(
            std::fs::read(tmp.path().join("local.bin")).unwrap(),
            b"payload"
        );

        let delegate = backend
            .materialize(request(&file), Some(CancellationToken::new()))
            .await
            .expect("a live token materializes");
        assert_eq!(std::fs::read(&delegate.path).unwrap(), b"payload");
    }

    #[tokio::test]
    async fn write_honors_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let file = root.join("fresh/out.bin").unwrap();
        let request = || {
            Request::new(WriteRequest {
                address: file.clone(),
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions::default(),
            })
        };

        let err = backend
            .write(request(), Some(fired_token()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            !tmp.path().join("fresh").exists(),
            "a pre-cancelled write must create nothing, ancestors included"
        );

        backend
            .write(request(), Some(CancellationToken::new()))
            .await
            .expect("a live token writes");
        assert_eq!(
            std::fs::read(tmp.path().join("fresh/out.bin")).unwrap(),
            b"payload"
        );
    }

    /// A streamed write whose token fires while a chunk is produced stops
    /// there: no later chunk is pulled and nothing is published.
    #[tokio::test]
    async fn write_stream_stops_staging_at_the_chunk_where_its_token_fires() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let cancel = CancellationToken::new();
        let pulls = Arc::new(AtomicUsize::new(0));
        let (token, pulled) = (cancel.clone(), pulls.clone());
        let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
            let index = pulled.fetch_add(1, Ordering::SeqCst);
            if index == 0 {
                token.cancel();
            }
            (index < 3).then(|| Ok(b"chunk".to_vec()))
        })));

        let err = backend
            .write_stream(
                Request::new(WriteRequest {
                    address: root.join("stream.bin").unwrap(),
                    body,
                    options: WriteOptions::default(),
                }),
                Some(cancel),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            1,
            "no chunk is pulled after the token fires"
        );
        assert!(!tmp.path().join("stream.bin").exists());
        assert_eq!(temp_sibling_count(tmp.path()), 0);
    }

    /// A token that fires between `write`'s entry check and staging is seen
    /// before the first chunk is pulled: the producer is never asked for one.
    #[tokio::test]
    async fn write_body_pulls_no_chunk_once_its_token_has_fired() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let staged = tmp.path().join("staged.tmp");
        let file = tokio::fs::File::create(&staged).await.unwrap();
        let pulls = Arc::new(AtomicUsize::new(0));
        let pulled = pulls.clone();
        let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
            let index = pulled.fetch_add(1, Ordering::SeqCst);
            (index < 3).then(|| Ok(b"chunk".to_vec()))
        })));

        let err = write_body(file, body, &Some(fired_token()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            0,
            "a fired token must not pull a chunk"
        );
        assert_eq!(std::fs::metadata(&staged).unwrap().len(), 0);
    }

    /// A write whose token fires after its last chunk is staged publishes
    /// nothing: the destination keeps its bytes and the temp is removed.
    #[tokio::test]
    async fn write_cancelled_after_staging_publishes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let path = tmp.path().join("kept.bin");
        std::fs::write(&path, b"old").unwrap();
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let mut chunks = vec![b"new".to_vec()].into_iter();
        let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
            let chunk = chunks.next();
            if chunk.is_none() {
                token.cancel();
            }
            chunk.map(Ok)
        })));

        let err = backend
            .write(
                Request::new(WriteRequest {
                    address: root.join("kept.bin").unwrap(),
                    body,
                    options: WriteOptions::default(),
                }),
                Some(cancel),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(err.message().contains("write cancelled by caller"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert_eq!(temp_sibling_count(tmp.path()), 0);
    }

    #[tokio::test]
    async fn delete_honors_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = file_backend_over_tempdir(&tmp);
        let address = root.join("keep.bin").unwrap();
        let path = tmp.path().join("keep.bin");
        std::fs::write(&path, b"payload").unwrap();
        let request = || {
            Request::new(DeleteRequest {
                address: address.clone(),
                options: DeleteOptions::default(),
            })
        };

        let err = answer_under_held_lock(
            &backend,
            &address,
            backend.delete(request(), Some(fired_token())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(path.exists(), "a pre-cancelled delete must remove nothing");

        let cancel = CancellationToken::new();
        let err = cancelled_while_waiting_for_lock(
            &backend,
            &address,
            &cancel,
            backend.delete(request(), Some(cancel.clone())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            err.message().contains("delete cancelled by caller"),
            "{err}"
        );
        assert!(
            path.exists(),
            "a delete cancelled at the lock must remove nothing"
        );

        backend
            .delete(request(), Some(CancellationToken::new()))
            .await
            .expect("a live token deletes");
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn create_directory_honors_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = file_backend_over_tempdir(&tmp);
        let address = root.join("made/nested/").unwrap();
        let path = tmp.path().join("made");
        let request = || {
            Request::new(CreateDirectoryRequest {
                address: address.clone(),
                options: CreateDirectoryOptions::default(),
            })
        };

        let err = answer_under_held_lock(
            &backend,
            &address,
            backend.create_directory(request(), Some(fired_token())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            !path.exists(),
            "a pre-cancelled create_directory must create nothing"
        );

        let cancel = CancellationToken::new();
        let err = cancelled_while_waiting_for_lock(
            &backend,
            &address,
            &cancel,
            backend.create_directory(request(), Some(cancel.clone())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            err.message()
                .contains("create_directory cancelled by caller"),
            "{err}"
        );
        assert!(
            !path.exists(),
            "a create_directory cancelled at the lock must create nothing"
        );

        backend
            .create_directory(request(), Some(CancellationToken::new()))
            .await
            .expect("a live token creates the directory");
        assert!(path.join("nested").is_dir());
    }

    #[tokio::test]
    async fn delete_directory_honors_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = file_backend_over_tempdir(&tmp);
        let address = root.join("empty/").unwrap();
        let path = tmp.path().join("empty");
        std::fs::create_dir(&path).unwrap();
        let request = || {
            Request::new(DeleteDirectoryRequest {
                address: address.clone(),
                options: DeleteDirectoryOptions,
            })
        };

        let err = answer_under_held_lock(
            &backend,
            &address,
            backend.delete_directory(request(), Some(fired_token())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            path.is_dir(),
            "a pre-cancelled delete_directory must remove nothing"
        );

        let cancel = CancellationToken::new();
        let err = cancelled_while_waiting_for_lock(
            &backend,
            &address,
            &cancel,
            backend.delete_directory(request(), Some(cancel.clone())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            err.message()
                .contains("delete_directory cancelled by caller"),
            "{err}"
        );
        assert!(
            path.is_dir(),
            "a delete_directory cancelled at the lock must remove nothing"
        );

        backend
            .delete_directory(request(), Some(CancellationToken::new()))
            .await
            .expect("a live token removes the directory");
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn rename_honors_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = file_backend_over_tempdir(&tmp);
        let source = root.join("src.bin").unwrap();
        let source_path = tmp.path().join("src.bin");
        std::fs::write(&source_path, b"payload").unwrap();
        let request = || {
            Request::new(RenameRequest {
                source: source.clone(),
                destination: root.join("moved/dst.bin").unwrap(),
                options: RenameOptions::default(),
            })
        };

        let err = answer_under_held_lock(
            &backend,
            &source,
            backend.rename(request(), Some(fired_token())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            source_path.exists() && !tmp.path().join("moved").exists(),
            "a pre-cancelled rename must move and create nothing"
        );

        let cancel = CancellationToken::new();
        let err = cancelled_while_waiting_for_lock(
            &backend,
            &source,
            &cancel,
            backend.rename(request(), Some(cancel.clone())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(
            err.message().contains("rename cancelled by caller"),
            "{err}"
        );
        assert!(
            source_path.exists() && !tmp.path().join("moved").exists(),
            "a rename cancelled at the lock must move and create nothing"
        );

        backend
            .rename(request(), Some(CancellationToken::new()))
            .await
            .expect("a live token renames");
        assert!(!source_path.exists());
        assert_eq!(
            std::fs::read(tmp.path().join("moved/dst.bin")).unwrap(),
            b"payload"
        );
    }

    /// The error code `materialize`, `write`, `delete` and `rename` give for
    /// `object`, and `create_directory` and `delete_directory` for `directory`,
    /// each under a token `cancel` builds for that call.
    async fn refusal_codes(
        backend: &LayerHandle,
        object: &Url,
        directory: &Url,
        cancel: impl Fn() -> CancellationToken,
    ) -> Vec<(&'static str, ErrorCode)> {
        let materialize = backend
            .materialize(
                Request::new(ReadRequest {
                    address: object.clone(),
                    options: ReadOptions::default(),
                }),
                Some(cancel()),
            )
            .await
            .unwrap_err();
        let write = backend
            .write(
                Request::new(WriteRequest {
                    address: object.clone(),
                    body: Body::Bytes(b"payload".to_vec()),
                    options: WriteOptions::default(),
                }),
                Some(cancel()),
            )
            .await
            .unwrap_err();
        let delete = backend
            .delete(
                Request::new(DeleteRequest {
                    address: object.clone(),
                    options: DeleteOptions::default(),
                }),
                Some(cancel()),
            )
            .await
            .unwrap_err();
        let create_directory = backend
            .create_directory(
                Request::new(CreateDirectoryRequest {
                    address: directory.clone(),
                    options: CreateDirectoryOptions::default(),
                }),
                Some(cancel()),
            )
            .await
            .unwrap_err();
        let delete_directory = backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: directory.clone(),
                    options: DeleteDirectoryOptions,
                }),
                Some(cancel()),
            )
            .await
            .unwrap_err();
        let rename = backend
            .rename(
                Request::new(RenameRequest {
                    source: object.clone(),
                    destination: directory.join("moved.bin").unwrap(),
                    options: RenameOptions::default(),
                }),
                Some(cancel()),
            )
            .await
            .unwrap_err();
        vec![
            ("materialize", materialize.code()),
            ("write", write.code()),
            ("delete", delete.code()),
            ("create_directory", create_directory.code()),
            ("delete_directory", delete_directory.code()),
            ("rename", rename.code()),
        ]
    }

    /// The entry check runs ahead of address resolution, which consults the
    /// filesystem for a confined root: an address outside the root answers
    /// `Cancelled` under a fired token, and the routing refusal under a live one.
    #[tokio::test]
    async fn cancellation_is_checked_before_the_address_is_resolved() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let outside = Url::from_directory_path(elsewhere.path()).unwrap();
        let object = outside.join("x.bin").unwrap();
        let directory = outside.join("d/").unwrap();

        for (verb, code) in
            refusal_codes(&backend, &object, &directory, CancellationToken::new).await
        {
            assert_eq!(code, ErrorCode::InvalidArgument, "{verb}, live token");
        }
        for (verb, code) in refusal_codes(&backend, &object, &directory, fired_token).await {
            assert_eq!(code, ErrorCode::Cancelled, "{verb}, fired token");
        }
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }

    // N2 regression: `root=<tmp>, prefix=<tmp>/public/` exposes ONLY the
    // prefix as the route — an object under the prefix is reachable while a
    // sibling directly under root (outside the prefix) is not routable.
    #[tokio::test]
    async fn add_connection_prefix_narrows_route_to_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let public = tmp.path().join("public");
        std::fs::create_dir_all(&public).unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let prefix = Url::from_directory_path(&public).unwrap();

        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        config.insert("prefix".into(), ConfigValue::String(prefix.to_string()));
        let connection = backend
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "files".into(),
                    connection: ConnectionRequest {
                        backend_kind: FILE_BACKEND_KIND.into(),
                        config,
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .unwrap();
        // The route is the prefix, not the broader root.
        assert_eq!(connection.current_addresses, vec![prefix.clone()]);

        // An object under the prefix routes here; a sibling under root but
        // outside the prefix does not.
        let inside = prefix.join("ok.txt").unwrap();
        assert!(
            backend
                .root_info_for(&inside, &Extensions::new(), None)
                .await
                .is_ok()
        );
        let outside_prefix = root.join("secret.txt").unwrap();
        assert!(
            backend
                .root_info_for(&outside_prefix, &Extensions::new(), None)
                .await
                .is_err()
        );
    }

    // N2 regression: a `prefix` that escapes `root` is rejected, not silently
    // widened.
    #[tokio::test]
    async fn add_connection_prefix_outside_root_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("root");
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        let root = Url::from_directory_path(&root_dir).unwrap();
        let prefix = Url::from_directory_path(&elsewhere).unwrap();

        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        config.insert("prefix".into(), ConfigValue::String(prefix.to_string()));
        let err = backend
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "files".into(),
                    connection: ConnectionRequest {
                        backend_kind: FILE_BACKEND_KIND.into(),
                        config,
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("prefix"));
    }

    /// Load a static file backend from `root` and `prefix`.
    async fn backend_with_root_and_prefix(root: &str, prefix: &str) -> Result<LayerHandle> {
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        config.insert("prefix".into(), ConfigValue::String(prefix.to_string()));
        FileBackendFactory
            .create_backend("files", &config, None)
            .await
    }

    async fn published_roots(backend: &LayerHandle) -> Vec<Url> {
        backend
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap()
            .0
            .roots
            .into_iter()
            .map(|info| info.root)
            .collect()
    }

    /// The scheme root contains every local path, so under a scheme-root
    /// `root` the `prefix` containment check accepts the scheme root itself
    /// and any native path, which becomes the route, and still refuses a
    /// prefix that names no local path. On POSIX the scheme root is `/` and
    /// the ordinary containment check gives the same answers.
    #[tokio::test]
    async fn file_scheme_root_accepts_a_prefix_under_it() {
        let tmp = tempfile::tempdir().unwrap();
        let native = Url::from_directory_path(tmp.path()).unwrap();
        let scheme_root = Url::parse("file:///").unwrap();
        for root in FILE_SCHEME_ROOT_SPELLINGS {
            for prefix in FILE_SCHEME_ROOT_SPELLINGS {
                let context = format!("root {root}, prefix {prefix}");
                let backend = backend_with_root_and_prefix(root, prefix)
                    .await
                    .unwrap_or_else(|error| panic!("{context}: {}", error.message()));
                assert_eq!(
                    published_roots(&backend).await,
                    vec![scheme_root.clone()],
                    "{context}"
                );
            }

            let backend = backend_with_root_and_prefix(root, native.as_str())
                .await
                .unwrap_or_else(|error| panic!("root {root}: {}", error.message()));
            assert_eq!(
                published_roots(&backend).await,
                vec![native.clone()],
                "root {root}"
            );
            assert!(
                backend
                    .root_info_for(&native.join("ok.txt").unwrap(), &Extensions::new(), None)
                    .await
                    .is_ok(),
                "root {root}: an object under the prefix routes"
            );

            let mut not_paths = vec!["file://server/share/"];
            // A driveless path names no native path on Windows.
            if cfg!(windows) {
                not_paths.push("file:///no-drive/");
            }
            for prefix in not_paths {
                let context = format!("root {root}, prefix {prefix}");
                let Err(error) = backend_with_root_and_prefix(root, prefix).await else {
                    panic!("{context}: a prefix that names no local path must be refused");
                };
                assert_eq!(error.code(), ErrorCode::InvalidArgument, "{context}");
                assert!(
                    error.message().contains("URL is not a valid file path")
                        || error.message().contains("UNC paths"),
                    "{context}: {}",
                    error.message()
                );
            }
        }
    }

    /// A narrower root does not contain the scheme root, so it refuses it as
    /// a `prefix` in every spelling.
    #[tokio::test]
    async fn file_scheme_root_is_refused_as_prefix_of_a_narrower_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        for prefix in FILE_SCHEME_ROOT_SPELLINGS {
            let Err(error) = backend_with_root_and_prefix(root.as_str(), prefix).await else {
                panic!("prefix {prefix} must be refused under {root}");
            };
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "prefix {prefix}");
            assert!(
                error
                    .message()
                    .contains("must resolve under the configured root"),
                "prefix {prefix}: {}",
                error.message()
            );
        }
    }

    // N9: the projected descriptor matches the connection contract — `root`
    // required, `prefix` advertised.
    #[test]
    fn file_descriptor_marks_root_required_and_advertises_prefix() {
        let descriptor = file_descriptor();
        let root = descriptor
            .config_schema
            .iter()
            .find(|field| field.key == "root")
            .expect("root field present");
        assert!(
            root.required,
            "root must be required by the connection contract"
        );
        assert!(
            descriptor
                .config_schema
                .iter()
                .any(|field| field.key == "prefix"),
            "prefix field must be advertised"
        );
        let confine = descriptor
            .config_schema
            .iter()
            .find(|field| field.key == "confine_to_root")
            .expect("confine_to_root field advertised");
        assert!(
            !confine.required,
            "confine_to_root must be optional (default off)"
        );
        assert!(
            matches!(confine.default, Some(ConfigValue::Bool(false))),
            "confine_to_root default must be false (virtual-tree model)"
        );
    }

    async fn backend_over_tempdir(tmp: &tempfile::TempDir) -> LayerHandle {
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let mut config = LayerConfig::new();
        config.insert("root".into(), ConfigValue::String(root.to_string()));
        FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap()
    }

    async fn list_stream_items(
        backend: &LayerHandle,
        prefix: &Url,
        options: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<Vec<ObjectInfo>> {
        use futures::TryStreamExt as _;

        backend
            .list_stream(
                Request::new(ListRequest {
                    prefix: prefix.clone(),
                    options,
                }),
                cancel,
            )
            .await?
            .try_collect()
            .await
    }

    /// Build a backend the way runtime/brokered compositions do: an empty
    /// `create_backend`, then contribute `root` (+ optional `confine_to_root`)
    /// through `add_connection` — the path a static-config test would bypass.
    #[cfg(unix)]
    async fn backend_via_connection(root: &Url, confine: Option<bool>) -> LayerHandle {
        let backend = FileBackendFactory
            .create_backend("files", &LayerConfig::new(), None)
            .await
            .unwrap();
        let mut config = HashMap::new();
        config.insert("root".to_string(), ConfigValue::String(root.to_string()));
        if let Some(value) = confine {
            config.insert("confine_to_root".to_string(), ConfigValue::Bool(value));
        }
        let request = LayerConnectionRequest {
            target: "files".to_string(),
            connection: ConnectionRequest {
                backend_kind: FILE_BACKEND_KIND.to_string(),
                config,
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            },
        };
        backend
            .add_connection(Request::new(request), None)
            .await
            .unwrap();
        backend
    }

    /// Buffer a `ReadResult`'s content: whole-object file reads return a
    /// `LocalDelegate`, ranged reads a `Stream`.
    async fn read_content(read: ReadResult) -> (Vec<u8>, ObjectInfo) {
        match read {
            ReadResult::Bytes { bytes, info } => (bytes, info),
            ReadResult::LocalDelegate(local) => {
                (tokio::fs::read(&local.path).await.unwrap(), local.info)
            }
            ReadResult::Stream { mut stream, info } => {
                use futures::StreamExt;
                let mut bytes = Vec::new();
                while let Some(chunk) = stream.next().await {
                    bytes.extend_from_slice(&chunk.unwrap());
                }
                (bytes, info)
            }
            other => panic!("unexpected read result: {other:?}"),
        }
    }

    async fn write_file(backend: &LayerHandle, address: &Url, bytes: &[u8]) {
        backend
            .write(
                Request::new(WriteRequest {
                    address: address.clone(),
                    body: Body::Bytes(bytes.to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
    }

    async fn stat(backend: &LayerHandle, address: &Url) -> ObjectInfo {
        backend
            .stat(
                Request::new(StatRequest {
                    address: address.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap()
    }

    async fn latest_version(
        backend: &LayerHandle,
        address: &Url,
        if_match: Option<String>,
    ) -> Result<ObjectInfo> {
        backend
            .get_latest_version(
                Request::new(ReadRequest {
                    address: address.clone(),
                    options: ReadOptions {
                        if_match,
                        ..ReadOptions::default()
                    },
                }),
                None,
            )
            .await
    }

    fn set_one(key: &str, value: &str) -> UpdateMetadataOptions {
        let mut set = std::collections::HashMap::new();
        set.insert(key.to_string(), value.to_string());
        UpdateMetadataOptions {
            user_metadata_set: set,
            ..UpdateMetadataOptions::default()
        }
    }

    /// The refusal the contract asks for: a write carrying caller metadata this
    /// backend cannot keep fails with `Unsupported` before anything touches the
    /// filesystem — no object, no staging temp, not even the parent directory.
    /// `write_stream` shares the path, so both slots are driven.
    #[tokio::test]
    async fn write_refuses_user_metadata_it_cannot_store() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("nested/withmeta.txt").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let mut user_metadata = UserMetadata::new();
        user_metadata.insert("origin".into(), "write".into());
        assert!(!user_metadata.is_empty(), "the fixture must carry a key");

        for streamed in [false, true] {
            let request = Request::new(WriteRequest {
                address: file.clone(),
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions {
                    user_metadata: Some(user_metadata.clone()),
                    ..WriteOptions::default()
                },
            });
            let result = if streamed {
                backend.write_stream(request, None).await
            } else {
                backend.write(request, None).await
            };
            let err = result.expect_err("a write carrying user metadata must be refused");
            assert_eq!(err.code(), ErrorCode::Unsupported, "{err:?}");
            assert!(err.message().contains("drop user_metadata"), "{err}");
            assert!(err.next_action().is_some(), "{err}");
        }
        assert!(
            !file.to_file_path().unwrap().exists(),
            "the object must not commit"
        );
        assert!(
            !tmp.path().join("nested").exists(),
            "the refusal must precede any directory creation"
        );
        assert_eq!(temp_sibling_count(tmp.path()), 0, "staging temp leaked");
    }

    /// The refusal is keyed on `user_metadata` alone. An absent map, an empty
    /// map and a `message` are not metadata this backend has to keep, so those
    /// writes proceed, and every object reports an empty map.
    #[tokio::test]
    async fn write_accepts_an_absent_or_empty_map_and_a_message() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let cases = [
            ("absent", WriteOptions::default()),
            (
                "empty",
                WriteOptions {
                    user_metadata: Some(UserMetadata::new()),
                    ..WriteOptions::default()
                },
            ),
            (
                "message",
                WriteOptions {
                    message: Some("annotated".into()),
                    ..WriteOptions::default()
                },
            ),
        ];
        for (name, options) in cases {
            let file = root.join(&format!("{name}.txt")).unwrap();
            write_with_options(&backend, &file, b"payload", options)
                .await
                .unwrap_or_else(|err| panic!("{name}: {err:?}"));
            let info = stat(&backend, &file).await;
            assert_eq!(info.size, Some(b"payload".len() as u64), "{name}");
            assert_eq!(info.user_metadata, Some(UserMetadata::new()), "{name}");
        }
    }

    /// `copy` and `rename` carry no `user_metadata`, and their `message` is an
    /// annotation the backend drops, so both proceed and the destination
    /// reports an empty map.
    #[tokio::test]
    async fn copy_and_rename_accept_a_message() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let source = root.join("source.txt").unwrap();
        let copied = root.join("copied.txt").unwrap();
        let renamed = root.join("renamed.txt").unwrap();
        write_file(&backend, &source, b"body").await;

        backend
            .copy(
                Request::new(CopyRequest {
                    source: source.clone(),
                    destination: copied.clone(),
                    options: CopyOptions {
                        message: Some("copied".into()),
                        ..CopyOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        backend
            .rename(
                Request::new(RenameRequest {
                    source: copied.clone(),
                    destination: renamed.clone(),
                    options: RenameOptions {
                        message: Some("renamed".into()),
                        ..RenameOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();

        let info = stat(&backend, &renamed).await;
        assert_eq!(info.size, Some(b"body".len() as u64));
        assert_eq!(info.user_metadata, Some(UserMetadata::new()));
        assert!(!copied.to_file_path().unwrap().exists());
    }

    /// `update_metadata` has nothing to patch on this backend, so it is
    /// `Unsupported` whether or not the target exists; only an address the
    /// backend cannot serve at all reports its own error first.
    #[tokio::test]
    async fn update_metadata_is_unsupported_whether_or_not_the_target_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let file = root.join("present.txt").unwrap();
        let missing = root.join("ghost.txt").unwrap();
        write_file(&backend, &file, b"body").await;

        for address in [&file, &missing] {
            let err = backend
                .update_metadata(
                    Request::new(UpdateMetadataRequest {
                        address: address.clone(),
                        options: set_one("color", "red"),
                    }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported, "{address}: {err:?}");
            assert!(err.message().contains("update_metadata"), "{err}");
            // `UpdateMetadataOptions` has no map to drop, so the write verb's
            // remedy must not leak into this one.
            assert!(!err.message().contains("drop user_metadata"), "{err}");
            assert!(
                err.next_action()
                    .is_some_and(|a| !a.contains("write the object")),
                "{err}"
            );
        }
        assert_eq!(
            stat(&backend, &file).await.user_metadata,
            Some(UserMetadata::new())
        );

        let outside = tempfile::tempdir().unwrap();
        let escaped = Url::from_directory_path(outside.path())
            .unwrap()
            .join("elsewhere.txt")
            .unwrap();
        let err = backend
            .update_metadata(
                Request::new(UpdateMetadataRequest {
                    address: escaped,
                    options: set_one("color", "red"),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_ne!(
            err.code(),
            ErrorCode::Unsupported,
            "an address outside the root reports its own error: {err:?}"
        );
    }

    /// The capability surface says what the verbs do: no native patch and no
    /// rewrite emulation, while the single-rename write stays atomic.
    #[test]
    fn file_capabilities_declare_no_metadata_patch() {
        let capabilities = file_capabilities();
        assert!(!capabilities.supports_native_metadata_patch);
        assert!(!capabilities.supports_metadata_rewrite_emulation);
        assert!(capabilities.writes_are_atomic);
        assert!(
            !file_descriptor().supports_user_metadata,
            "a kind that refuses user metadata must not invite an attribution layer"
        );
    }

    /// A `.ovstorage-meta` directory an earlier installation left on disk is
    /// ordinary content: `list` shows it, its entries are addressable, it
    /// blocks `delete_directory` like any other entry, and the name is writable.
    #[tokio::test]
    async fn a_metadata_directory_left_on_disk_is_ordinary_content() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let dir = root.join("legacy/").unwrap();
        let dir_path = dir.to_file_path().unwrap();
        let leftover = dir_path.join(".ovstorage-meta");
        std::fs::create_dir_all(&leftover).unwrap();
        std::fs::write(leftover.join("deadbeef.meta"), b"6b=76\n").unwrap();

        let page = list_stream_items(&backend, &dir, ListOptions::default(), None)
            .await
            .unwrap();
        let addresses: Vec<_> = page
            .iter()
            .map(|item| item.address.as_str().to_owned())
            .collect();
        assert!(
            addresses
                .iter()
                .any(|address| address.contains(".ovstorage-meta")),
            "list must show the directory as ordinary content: {addresses:?}"
        );

        let entry = dir.join(".ovstorage-meta/deadbeef.meta").unwrap();
        let info = stat(&backend, &entry).await;
        assert_eq!(info.size, Some(6));
        assert_eq!(info.user_metadata, Some(UserMetadata::new()));

        let err = backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: dir.clone(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DirectoryNotEmpty, "{err:?}");
        assert!(leftover.is_dir(), "a refused removal must leave the entry");

        let fresh = dir.join(".ovstorage-meta/new.txt").unwrap();
        write_file(&backend, &fresh, b"ok").await;
        assert_eq!(stat(&backend, &fresh).await.size, Some(2));
    }

    #[tokio::test]
    async fn list_does_not_surface_internal_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("visible.txt").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        write_file(&backend, &file, b"body").await;
        // An in-flight atomic-write staging temp is the one entry the backend
        // hides from enumeration; seed one in the staging shape.
        let staged = tmp.path().join(".visible.txt.123456789.4242.7.tmp");
        std::fs::write(&staged, b"partial").unwrap();
        assert!(is_atomic_write_temp_sibling(&staged));

        let page = list_stream_items(&backend, &root, ListOptions::default(), None)
            .await
            .unwrap();

        let addresses: Vec<_> = page.iter().map(|item| item.address.as_str()).collect();
        assert!(
            addresses.contains(&file.as_str()),
            "expected the user file in {addresses:?}"
        );
        assert!(
            !addresses.iter().any(|address| address.ends_with(".tmp")),
            "list surfaced an in-flight staging temp: {addresses:?}"
        );
        // Every listed object reports an empty user-metadata map.
        let listed = page
            .iter()
            .find(|item| item.address == file)
            .expect("listed file");
        assert_eq!(listed.user_metadata, Some(UserMetadata::new()));
    }

    /// Count `.<name>.<...>.tmp` atomic-write temp siblings directly under `dir`
    /// (non-recursive). Asserts the temp sibling never leaks.
    fn temp_sibling_count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| is_atomic_write_temp_sibling(&entry.path()))
            .count()
    }

    async fn write_with_options(
        backend: &LayerHandle,
        address: &Url,
        bytes: &[u8],
        options: WriteOptions,
    ) -> Result<WriteResult> {
        backend
            .write(
                Request::new(WriteRequest {
                    address: address.clone(),
                    body: Body::Bytes(bytes.to_vec()),
                    options,
                }),
                None,
            )
            .await
    }

    #[tokio::test]
    async fn write_leaves_no_temp_sibling_orphan_on_success() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("clean.txt").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        write_file(&backend, &file, b"payload").await;

        assert_eq!(
            temp_sibling_count(tmp.path()),
            0,
            "a successful write must not leave an atomic-write temp sibling"
        );
        // The only directory entry should be the written object itself.
        let names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            vec!["clean.txt".to_string()],
            "unexpected entries: {names:?}"
        );
    }

    #[tokio::test]
    async fn write_into_fresh_nested_path_creates_missing_ancestors() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let leaf = root.join("a/b/c/leaf.txt").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let result = backend
            .write(
                Request::new(WriteRequest {
                    address: leaf,
                    body: Body::Bytes(b"deep".to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await;
        assert!(result.is_ok(), "write must create its path: {result:?}");

        let on_disk = tmp.path().join("a").join("b").join("c").join("leaf.txt");
        assert!(
            on_disk.is_file(),
            "leaf must exist under freshly created ancestors"
        );
        assert_eq!(std::fs::read(&on_disk).unwrap(), b"deep");
    }

    #[tokio::test]
    async fn write_failure_leaves_no_orphan_and_preserves_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("guarded.txt").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        // Seed the destination so an IfDestExists::Fail write must error. The
        // fail-fast preflight rejects before any temp sibling is staged; the
        // assertions below still hold (no orphan, destination preserved)
        // regardless of where in the write the precondition trips.
        write_file(&backend, &file, b"original").await;

        let err = write_with_options(
            &backend,
            &file,
            b"replacement",
            WriteOptions {
                if_dest: IfDestExists::Fail,
                ..WriteOptions::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AlreadyExists);

        // The TempFileGuard cleaned up: no orphaned temp sibling remains.
        assert_eq!(
            temp_sibling_count(tmp.path()),
            0,
            "failed write must not leave a temp sibling orphan"
        );
        // The original destination is intact and unmodified.
        let read = backend
            .read(
                Request::new(ReadRequest {
                    address: file.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let (bytes, _) = read_content(read).await;
        assert_eq!(bytes, b"original");
    }

    #[tokio::test]
    async fn no_overwrite_concurrent_writers_only_one_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let object = root.join("race.txt").unwrap();
        // Shared across tasks: the per-target lock lives in this single backend.
        // LayerHandle is already Arc<dyn Layer>, so clones share one FileBackend.
        let backend = backend_over_tempdir(&tmp).await;

        let mut handles = Vec::new();
        for tag in ["one", "two", "three", "four"] {
            let backend = backend.clone();
            let address = object.clone();
            handles.push(tokio::spawn(async move {
                backend
                    .write(
                        Request::new(WriteRequest {
                            address,
                            body: Body::Bytes(tag.as_bytes().to_vec()),
                            options: WriteOptions {
                                if_dest: IfDestExists::Fail,
                                ..WriteOptions::default()
                            },
                        }),
                        None,
                    )
                    .await
            }));
        }
        let mut successes = 0;
        let mut conflicts = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(_) => successes += 1,
                Err(err) if err.code() == ErrorCode::AlreadyExists => conflicts += 1,
                Err(err) => panic!("unexpected error: {err:?}"),
            }
        }
        assert_eq!(
            successes, 1,
            "exactly one IfDestExists::Fail writer must commit"
        );
        assert_eq!(conflicts, 3, "three peers must observe AlreadyExists");
        assert_eq!(
            temp_sibling_count(tmp.path()),
            0,
            "no temp sibling orphan after a concurrent write race"
        );
    }

    /// A writer parked while streaming holds its staging lock, so a directory
    /// removal must leave the live temp in place and refuse. The refusal must
    /// be reported as `DirectoryNotEmpty` — a retryable code would have a
    /// caller spin for the whole duration of the upload.
    ///
    /// The multi-threaded flavour is a correctness requirement, not a taste
    /// choice. Parking the body means blocking on a `std::sync::mpsc` receive
    /// inside `BodyStream::next_chunk`, which `BodyStream` gives no async
    /// equivalent for, so that blocking call occupies a runtime worker for as
    /// long as the write is parked. A single-worker runtime has no thread left
    /// to drive `delete_directory` and the test deadlocks instead of failing.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn delete_directory_refuses_a_directory_holding_an_in_flight_write() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        // Trailing slash marks this as a directory address.
        let dir = root.join("staging/").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        std::fs::create_dir_all(dir.to_file_path().unwrap()).unwrap();

        // The body yields one chunk, then parks until the test releases it, so
        // the staging temp sits in the directory for a window the test controls.
        let (release, parked) = std::sync::mpsc::channel::<()>();
        let (ready, writer_ready) = tokio::sync::oneshot::channel();
        let mut ready = Some(ready);
        let mut chunk = 0;
        let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
            chunk += 1;
            match chunk {
                1 => Some(Ok(b"first-".to_vec())),
                2 => {
                    ready.take().unwrap().send(()).unwrap();
                    parked.recv().expect("release channel");
                    Some(Ok(b"last".to_vec()))
                }
                _ => None,
            }
        })));
        let child = dir.join("child.bin").unwrap();
        let writer = tokio::spawn({
            let backend = backend.clone();
            let address = child.clone();
            async move {
                backend
                    .write(
                        Request::new(WriteRequest {
                            address,
                            body,
                            options: WriteOptions::default(),
                        }),
                        None,
                    )
                    .await
            }
        });

        let dir_path = dir.to_file_path().unwrap();
        // The name is visible before the writer takes its staging lock. The
        // second body chunk proves the locked handle is held until release.
        tokio::time::timeout(std::time::Duration::from_secs(30), writer_ready)
            .await
            .expect("timed out waiting for the writer to hold its staging lock")
            .expect("writer ended before polling its second chunk");

        let err = backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: dir.clone(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .expect_err("a directory holding a staging temp cannot be removed");
        assert_eq!(
            err.code(),
            ErrorCode::DirectoryNotEmpty,
            "a removal refused because the directory holds something must not be retryable: {err:?}"
        );
        // The writer holds the staging lock, so the refusal classified its temp
        // as live and left it alone; with the writer-side lock removed the
        // removal would clear the temp and the writer's rename would fail.
        assert_eq!(
            temp_sibling_count(&dir_path),
            1,
            "a refused removal must leave the live writer's staging temp in place"
        );

        release.send(()).unwrap();
        let committed = writer
            .await
            .unwrap()
            .expect("the refused removal must not damage the concurrent writer");
        assert_eq!(committed.info.size, Some(b"first-last".len() as u64));
        // The writer's handle, and the lock it carried, are gone with the
        // write: the published bytes read plainly through the filesystem.
        assert_eq!(
            std::fs::read(child.to_file_path().unwrap()).unwrap(),
            b"first-last",
            "the published object must be readable once the writer returns"
        );
        assert_eq!(temp_sibling_count(&dir_path), 0);
        let (bytes, _) = read_content(
            backend
                .read(
                    Request::new(ReadRequest {
                        address: child.clone(),
                        options: ReadOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(bytes, b"first-last");
    }

    /// Create `dir` empty through the API and return its on-disk path, so the
    /// staging-temp cases start from a directory the removal would otherwise
    /// delete outright.
    async fn seed_empty_dir(backend: &LayerHandle, dir: &Url) -> std::path::PathBuf {
        backend
            .create_directory(
                Request::new(CreateDirectoryRequest {
                    address: dir.clone(),
                    options: CreateDirectoryOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        dir.to_file_path().unwrap()
    }

    /// A staging temp left by a writer that died without unwinding wears the
    /// production name but holds no lock, so the removal clears it and the
    /// directory deletes, where a verdict on the name alone would hold the
    /// directory for good.
    #[tokio::test]
    async fn delete_directory_clears_a_staging_temp_whose_writer_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let dir = root.join("staging/").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();

        // A handle created and dropped is exactly what a killed writer leaves:
        // the name on disk and no lock on it.
        let orphan = temp::temp_sibling(&dir_path.join("child.bin"));
        drop(std::fs::File::create_new(&orphan).unwrap());
        assert_eq!(temp_sibling_count(&dir_path), 1);

        backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: dir.clone(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .expect("a staging temp with no live writer must not hold the directory");
        assert!(
            !orphan.exists(),
            "the orphaned staging temp must be cleared at {orphan:?}"
        );
        assert!(
            !dir_path.exists(),
            "the directory must be removed once its only occupant was an orphan"
        );
    }

    /// The lock, not the name, decides: a staging temp whose lock another
    /// handle holds is a live write, and the removal refuses it without
    /// touching the temp. Releasing the lock is the writer
    /// going away, after which the same removal succeeds.
    #[tokio::test]
    async fn delete_directory_refuses_a_staging_temp_held_by_a_live_writer_handle() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let dir = root.join("staging/").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let dir_on_disk = seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();

        let temp = temp::temp_sibling(&dir_path.join("child.bin"));
        let holder = std::fs::File::create_new(&temp).unwrap();
        assert!(
            matches!(
                temp::lock_staging_temp(&holder).unwrap(),
                temp::StagingLock::Held
            ),
            "the fresh temp's lock is free"
        );

        let request = || {
            Request::new(DeleteDirectoryRequest {
                address: dir.clone(),
                options: DeleteDirectoryOptions,
            })
        };
        let err = backend
            .delete_directory(request(), None)
            .await
            .expect_err("a locked staging temp is a live write and holds the directory");
        assert_eq!(err.code(), ErrorCode::DirectoryNotEmpty, "{err:?}");
        assert!(
            err.message().contains("in-flight write"),
            "the refusal must name the in-flight write: {err:?}"
        );
        assert!(
            temp.exists(),
            "a refused removal must leave the live staging temp at {temp:?}"
        );
        assert!(
            dir_on_disk.is_dir(),
            "a refused removal must leave the directory in place at {dir_on_disk:?}"
        );

        drop(holder);
        backend
            .delete_directory(request(), None)
            .await
            .expect("once the lock is released the temp is an orphan and the directory deletes");
        assert!(!temp.exists());
        assert!(!dir_path.exists());
    }

    /// A name with three digit groups and nothing before them is hidden by the
    /// Rust matcher but is an ordinary object to the C host over the same
    /// on-disk format. The removal must not destroy it: it keeps the honest
    /// `DirectoryNotEmpty` that every entry the removal cannot positively call
    /// its own gets.
    #[cfg(unix)]
    #[tokio::test]
    async fn delete_directory_keeps_a_name_the_c_host_serves_as_an_object() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let dir = root.join("staging/").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let dir_on_disk = seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();

        let object = dir_path.join(".2024.01.15.tmp");
        std::fs::write(&object, b"dated report").unwrap();
        assert!(temp::is_atomic_write_temp_sibling(&object));
        assert!(!temp::is_clearable_staging_temp(&object));

        let err = backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: dir.clone(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .expect_err(
                "an entry the removal cannot call its own staging temp holds the directory",
            );
        assert_eq!(err.code(), ErrorCode::DirectoryNotEmpty, "{err:?}");
        assert_eq!(
            std::fs::read(&object).unwrap(),
            b"dated report",
            "the entry must survive untouched at {object:?}"
        );
        assert!(
            dir_on_disk.is_dir(),
            "a refused removal must leave the directory"
        );
    }

    /// An entry wearing the exact staging shape but of the wrong kind is not
    /// the backend's temp. It is refused as `DirectoryNotEmpty`, not surfaced
    /// as the raw errno its open or unlink would produce, and it survives.
    #[cfg(unix)]
    #[tokio::test]
    async fn delete_directory_refuses_an_entry_of_the_wrong_kind_wearing_a_staging_name() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let refused = |dir: Url| {
            let backend = backend.clone();
            async move {
                let err = backend
                    .delete_directory(
                        Request::new(DeleteDirectoryRequest {
                            address: dir,
                            options: DeleteDirectoryOptions,
                        }),
                        None,
                    )
                    .await
                    .expect_err("an entry of the wrong kind holds the directory");
                assert_eq!(err.code(), ErrorCode::DirectoryNotEmpty, "{err:?}");
                assert!(
                    !err.message().contains("in-flight"),
                    "the refusal must not claim a live write: {err:?}"
                );
                err
            }
        };

        // A directory wearing the name.
        let dir = root.join("as-dir/").unwrap();
        let dir_on_disk = seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();
        let impostor = temp::temp_sibling(&dir_path.join("child.bin"));
        assert!(temp::is_clearable_staging_temp(&impostor));
        std::fs::create_dir(&impostor).unwrap();
        refused(dir.clone()).await;
        assert!(
            impostor.is_dir(),
            "the directory must survive at {impostor:?}"
        );
        assert!(
            dir_on_disk.is_dir(),
            "a refused removal must leave the directory"
        );

        // A regular file wearing the name that cannot be opened. Root can open
        // anything, so the premise is checked rather than assumed.
        let dir = root.join("as-unreadable/").unwrap();
        let dir_on_disk = seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();
        let impostor = temp::temp_sibling(&dir_path.join("child.bin"));
        std::fs::write(&impostor, b"sealed").unwrap();
        std::fs::set_permissions(&impostor, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&impostor).is_err() {
            refused(dir.clone()).await;
            assert!(
                impostor.exists(),
                "the sealed entry must survive at {impostor:?}"
            );
            assert!(
                dir_on_disk.is_dir(),
                "a refused removal must leave the directory"
            );
        }
        std::fs::set_permissions(&impostor, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// The sweep holds one descriptor at a time, so the number of orphans a
    /// removal can clear is not bounded by the descriptor limit. The count is
    /// pushed past the soft limit where that limit is small enough to reach;
    /// under a larger limit the case still exercises the many-orphan path, and
    /// `ulimit -n 256` makes it discriminating.
    #[cfg(unix)]
    #[tokio::test]
    async fn delete_directory_clears_more_orphans_than_the_descriptor_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let dir = root.join("staging/").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();

        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid, writable rlimit for the duration of the call.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        let count = usize::try_from(limit.rlim_cur)
            .unwrap_or(usize::MAX)
            .saturating_add(64)
            .min(8192);
        for index in 0..count {
            let orphan = temp::temp_sibling(&dir_path.join(format!("child-{index}.bin")));
            drop(std::fs::File::create_new(&orphan).unwrap());
        }
        assert_eq!(temp_sibling_count(&dir_path), count);

        backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: dir.clone(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .unwrap_or_else(|err| panic!("{count} orphans must not exhaust the removal: {err:?}"));
        assert!(!dir_path.exists());
    }

    /// A temp the scan saw but the probe no longer finds means the directory
    /// changed under the removal: the way a temp vanishes is its writer's
    /// rename publishing it as a child, so the directory is not the one the
    /// scan judged. The sweep refuses with a retry hint rather than carry the
    /// scan's verdict forward.
    #[tokio::test]
    async fn sweep_refuses_when_a_scanned_temp_has_vanished() {
        let tmp = tempfile::tempdir().unwrap();
        let vanished = temp::temp_sibling(&tmp.path().join("child.bin"));
        let orphan = temp::temp_sibling(&tmp.path().join("other.bin"));
        drop(std::fs::File::create_new(&orphan).unwrap());

        let err = temp::clear_orphaned_staging_temps(&[orphan.clone(), vanished])
            .await
            .expect_err("a vanished temp is a changed directory");
        assert_eq!(err.code(), ErrorCode::DirectoryNotEmpty, "{err:?}");
        assert!(err.message().contains("changed"), "{err:?}");
        assert!(
            orphan.exists(),
            "a refused sweep must clear nothing, even an orphan probed earlier"
        );
    }

    /// Every temp is probed before any is removed: an unlocked orphan listed
    /// before a live temp survives the refusal, in either order, where an
    /// eager loop would have unlinked it on the way to the live one.
    #[tokio::test]
    async fn sweep_probes_every_temp_before_removing_any() {
        let tmp = tempfile::tempdir().unwrap();
        let orphan = temp::temp_sibling(&tmp.path().join("orphan.bin"));
        drop(std::fs::File::create_new(&orphan).unwrap());
        let live = temp::temp_sibling(&tmp.path().join("live.bin"));
        let holder = std::fs::File::create_new(&live).unwrap();
        assert!(matches!(
            temp::lock_staging_temp(&holder).unwrap(),
            temp::StagingLock::Held
        ));

        for order in [[&orphan, &live], [&live, &orphan]] {
            let temps: Vec<_> = order.iter().map(|p| (*p).clone()).collect();
            let err = temp::clear_orphaned_staging_temps(&temps)
                .await
                .expect_err("a live temp refuses the sweep");
            assert_eq!(err.code(), ErrorCode::DirectoryNotEmpty, "{err:?}");
            assert!(err.message().contains("in-flight write"), "{err:?}");
            assert!(
                orphan.exists(),
                "the orphan must survive a refused sweep in order {order:?}"
            );
            assert!(live.exists());
        }

        drop(holder);
        temp::clear_orphaned_staging_temps(&[orphan.clone(), live.clone()])
            .await
            .expect("with the lock released both are orphans");
        assert!(!orphan.exists());
        assert!(!live.exists());
    }

    /// A link or a fifo wearing the staging name is classified without being
    /// followed or opened for reading: the link's target is neither locked
    /// nor removed, the fifo never holds the probe, and both refuse the
    /// removal as `DirectoryNotEmpty`.
    #[cfg(unix)]
    #[tokio::test]
    async fn delete_directory_refuses_a_link_or_fifo_wearing_a_staging_name() {
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let refused = |dir: Url| {
            let backend = backend.clone();
            async move {
                let err = backend
                    .delete_directory(
                        Request::new(DeleteDirectoryRequest {
                            address: dir,
                            options: DeleteDirectoryOptions,
                        }),
                        None,
                    )
                    .await
                    .expect_err("an entry that is not a regular file holds the directory");
                assert_eq!(err.code(), ErrorCode::DirectoryNotEmpty, "{err:?}");
                assert!(!err.message().contains("in-flight"), "{err:?}");
            }
        };

        // A symlink to a regular file elsewhere in the root.
        let target = tmp.path().join("target.bin");
        std::fs::write(&target, b"linked").unwrap();
        let dir = root.join("as-link/").unwrap();
        let dir_on_disk = seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();
        let link = temp::temp_sibling(&dir_path.join("child.bin"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        refused(dir.clone()).await;
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link must survive at {link:?}"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"linked");
        assert!(
            dir_on_disk.is_dir(),
            "a refused removal must leave the directory"
        );

        // A fifo with no writer: a following, blocking open would never return.
        let dir = root.join("as-fifo/").unwrap();
        let dir_on_disk = seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();
        let fifo = temp::temp_sibling(&dir_path.join("child.bin"));
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path for the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        tokio::time::timeout(std::time::Duration::from_secs(10), refused(dir.clone()))
            .await
            .expect("the probe must not block on a fifo");
        assert!(fifo.exists(), "the fifo must survive at {fifo:?}");
        assert!(
            dir_on_disk.is_dir(),
            "a refused removal must leave the directory"
        );
    }

    /// A copy staged from a write-only source carries that mode; a read-only
    /// probe open is refused, so the probe falls back to a write-only open and
    /// the orphan still clears.
    #[cfg(unix)]
    #[tokio::test]
    async fn delete_directory_clears_an_orphan_whose_mode_denies_read() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let dir = root.join("staging/").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();

        let orphan = temp::temp_sibling(&dir_path.join("child.bin"));
        std::fs::write(&orphan, b"staged from a write-only source").unwrap();
        std::fs::set_permissions(&orphan, std::fs::Permissions::from_mode(0o200)).unwrap();
        // Root reads anything; the case is only meaningful when read is denied.
        if std::fs::File::open(&orphan).is_ok() {
            return;
        }

        backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: dir.clone(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .expect("an orphan whose mode denies read still clears");
        assert!(!orphan.exists());
        assert!(!dir_path.exists());
    }

    /// A name whose leading segment is not UTF-8 is no temp to either matcher
    /// here and is served as an object; the removal keeps it, and the C host's
    /// clearable predicate agrees so neither host destroys what the other
    /// serves.
    #[cfg(unix)]
    #[tokio::test]
    async fn delete_directory_keeps_a_non_utf8_name_wearing_the_staging_shape() {
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let dir = root.join("staging/").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        seed_empty_dir(&backend, &dir).await;
        let dir_path = dir.to_file_path().unwrap();

        let object = dir_path.join(std::ffi::OsStr::from_bytes(b".\xff.1.2.3.tmp"));
        match std::fs::write(&object, b"served") {
            // APFS refuses names that are not UTF-8, so no such object can
            // exist there to keep.
            Err(err) if err.raw_os_error() == Some(libc::EILSEQ) => {
                eprintln!("skipping: the filesystem refuses a non-UTF-8 name");
                return;
            }
            result => result.unwrap(),
        }
        assert!(!temp::is_clearable_staging_temp(&object));
        assert!(!temp::is_atomic_write_temp_sibling(&object));

        let err = backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: dir.clone(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .expect_err("an object holds the directory");
        assert_eq!(err.code(), ErrorCode::DirectoryNotEmpty, "{err:?}");
        assert_eq!(std::fs::read(&object).unwrap(), b"served");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_directory_refuses_a_symlink_entry_and_leaves_link_target_intact() {
        for target_is_inside_root in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let target = if target_is_inside_root {
                tmp.path().join("real")
            } else {
                outside.path().to_path_buf()
            };
            let target_contents = target.join("contents");
            let sentinel = target_contents.join("sentinel");
            std::fs::create_dir_all(&target_contents).unwrap();
            std::fs::write(&sentinel, b"keep me").unwrap();

            let link = tmp.path().join("vdir");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let root = Url::from_directory_path(tmp.path()).unwrap();
            let backend = backend_over_tempdir(&tmp).await;

            let err = backend
                .delete_directory(
                    Request::new(DeleteDirectoryRequest {
                        address: root.join("vdir/").unwrap(),
                        options: DeleteDirectoryOptions,
                    }),
                    None,
                )
                .await
                .unwrap_err();

            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert!(err.message().contains("symlink"), "{err}");
            assert!(err.next_action().is_some(), "{err}");
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "the link must survive"
            );
            assert!(target.is_dir(), "the target directory must survive");
            assert!(sentinel.is_file(), "the target's contents must survive");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_directory_refuses_a_symlink_to_a_file_and_leaves_both_intact() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real.txt");
        std::fs::write(&target, b"keep me").unwrap();
        let link = tmp.path().join("vfile");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let err = backend
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: root.join("vfile/").unwrap(),
                    options: DeleteDirectoryOptions,
                }),
                None,
            )
            .await
            .unwrap_err();

        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("symlink"), "{err}");
        assert!(
            err.message()
                .contains("delete_directory will not remove or follow"),
            "{err}"
        );
        assert!(!err.message().contains("use delete()"), "{err}");
        assert!(
            err.next_action().is_some_and(|action| {
                action.contains("host filesystem") && !action.contains("use delete()")
            }),
            "{err}"
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link must survive"
        );
        assert!(target.is_file(), "the target file must survive");
    }

    /// A real `ENOTEMPTY` from the kernel, produced by an actual syscall rather
    /// than a synthesized `io::Error`, must surface as the non-retryable
    /// `DirectoryNotEmpty` rather than falling through to `Transient`. `rename`
    /// onto a populated directory is the deterministic single-threaded way to
    /// make the kernel raise it through the backend: once the emptiness scan
    /// agrees with the kernel, `delete_directory`'s own `remove_dir` can only
    /// see `ENOTEMPTY` when a concurrent writer wins a race, which no
    /// thread-free test can stage.
    ///
    /// Linux-only, and the gate is about the *syscall's* contract rather than
    /// the backend's: POSIX lets `rename` onto a populated directory fail with
    /// either `ENOTEMPTY` or `EEXIST`, and `EEXIST` maps through the
    /// `AlreadyExists` arm instead. A platform taking the other branch would
    /// redden this without a defect behind it. The mapping itself is asserted
    /// portably by the `ErrorKind` case in `errors.rs`, and the errno
    /// translation by the `from_raw_os_error(ENOTEMPTY)` case beside it; what
    /// this case adds is that a real kernel raises it through a real backend
    /// call, which is worth having on the one platform where the errno is
    /// pinned.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_kernel_directory_not_empty_is_not_retryable() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let source = root.join("source/").unwrap();
        let destination = root.join("destination/").unwrap();
        for address in [&source, &destination] {
            backend
                .create_directory(
                    Request::new(CreateDirectoryRequest {
                        address: address.clone(),
                        options: CreateDirectoryOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
        }
        write_with_options(
            &backend,
            &destination.join("occupant.txt").unwrap(),
            b"held",
            WriteOptions::default(),
        )
        .await
        .unwrap();

        let err = backend
            .rename(
                Request::new(RenameRequest {
                    source: source.clone(),
                    destination: destination.clone(),
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await
            .expect_err("a rename onto a populated directory cannot succeed");
        assert_eq!(
            err.code(),
            ErrorCode::DirectoryNotEmpty,
            "the kernel's ENOTEMPTY must keep its own code: {err:?}"
        );
        assert!(
            !err.code().bucket().retryable(),
            "replaying this rename cannot make the destination empty"
        );
    }

    // ----- watch_directory ---------------------------------------------------

    /// A poll interval well under the per-event timeout so the watcher observes
    /// changes within a couple of cycles, while staying above the 10ms floor.
    const WATCH_POLL: std::time::Duration = std::time::Duration::from_millis(20);
    /// Generous-but-finite ceiling so a stuck watcher fails the test instead of
    /// hanging the suite.
    const WATCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    async fn start_watch(
        backend: &LayerHandle,
        prefix: &Url,
        recursive: bool,
        cancel: Option<CancellationToken>,
    ) -> ChangeStream {
        backend
            .watch_directory(
                Request::new(WatchDirectoryRequest {
                    prefix: prefix.clone(),
                    options: WatchDirectoryOptions {
                        recursive,
                        include_metadata_changes: true,
                        poll_interval: WATCH_POLL,
                    },
                }),
                cancel,
            )
            .await
            .unwrap()
    }

    /// Poll the blocking iterator off the async executor, failing if no event
    /// arrives inside [`WATCH_TIMEOUT`]. Returns the event and stream so the
    /// caller can keep polling; the outer timeout bounds the wait.
    async fn next_change(mut stream: ChangeStream) -> (ChangeEvent, ChangeStream) {
        let join = tokio::task::spawn_blocking(move || {
            let event = match stream.next() {
                Some(Ok(event)) => Some(event),
                Some(Err(err)) => panic!("watch stream errored: {err:?}"),
                None => None,
            };
            (event, stream)
        });
        let (event, stream) = tokio::time::timeout(WATCH_TIMEOUT, join)
            .await
            .expect("watch event did not arrive before the test timeout")
            .expect("watch blocking task panicked");
        (
            event.expect("watch stream ended before producing an event"),
            stream,
        )
    }

    fn change_address(event: &ChangeEvent) -> &Url {
        match event {
            ChangeEvent::Object { address, .. } => address,
            ChangeEvent::Opened => panic!("expected an Object change, got Opened"),
            ChangeEvent::Lapsed { .. } => panic!("expected an Object change, got Lapsed"),
        }
    }

    fn change_kind(event: &ChangeEvent) -> ChangeKind {
        match event {
            ChangeEvent::Object { kind, .. } => *kind,
            ChangeEvent::Opened => panic!("expected an Object change, got Opened"),
            ChangeEvent::Lapsed { .. } => panic!("expected an Object change, got Lapsed"),
        }
    }

    #[tokio::test]
    async fn watch_directory_reports_opened_before_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let stream = start_watch(&backend, &root, false, None).await;
        assert!(!stream.is_push(), "native file watches use the Pull bridge");
        let (event, _stream) = next_change(stream).await;

        assert_eq!(event, ChangeEvent::Opened);
    }

    #[tokio::test]
    async fn watch_directory_reports_create_modify_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("watched.txt").unwrap();
        let path = file.to_file_path().unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let stream = start_watch(&backend, &root, false, None).await;
        let (event, stream) = next_change(stream).await;
        assert_eq!(event, ChangeEvent::Opened);

        // Created.
        std::fs::write(&path, b"v1").unwrap();
        let (event, stream) = next_change(stream).await;
        assert_eq!(change_kind(&event), ChangeKind::Created);
        assert_eq!(change_address(&event), &file);

        // Modified. A coarse filesystem mtime can collapse two writes inside the
        // same tick; nudge the mtime forward so the diff is unambiguous.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, b"v2 longer").unwrap();
        let (event, stream) = next_change(stream).await;
        assert_eq!(change_kind(&event), ChangeKind::Modified);
        assert_eq!(change_address(&event), &file);

        // Deleted.
        std::fs::remove_file(&path).unwrap();
        let (event, _stream) = next_change(stream).await;
        assert_eq!(change_kind(&event), ChangeKind::Deleted);
        assert_eq!(change_address(&event), &file);
    }

    #[tokio::test]
    async fn watch_directory_change_etag_matches_stat() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("etagged.txt").unwrap();
        let path = file.to_file_path().unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let stream = start_watch(&backend, &root, false, None).await;
        let (event, stream) = next_change(stream).await;
        assert_eq!(event, ChangeEvent::Opened);
        std::fs::write(&path, b"payload").unwrap();
        let (event, _stream) = next_change(stream).await;
        let watch_etag = match event {
            ChangeEvent::Object { etag, .. } => etag,
            ChangeEvent::Opened => panic!("expected an Object change"),
            ChangeEvent::Lapsed { .. } => panic!("expected an Object change"),
        };
        // The etag carried on the change event must round-trip against stat so a
        // caller can use it as an if_match precondition.
        let info = stat(&backend, &file).await;
        assert!(watch_etag.is_some(), "create event must carry an etag");
        assert_eq!(watch_etag, info.etag);
    }

    #[tokio::test]
    async fn watch_directory_stops_when_cancelled() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let cancel = CancellationToken::new();
        let mut stream = start_watch(&backend, &root, false, Some(cancel.clone())).await;

        // Cancel before polling: the stream must end promptly rather than block
        // forever waiting for a change that will never come.
        cancel.cancel();
        let ended = tokio::time::timeout(
            WATCH_TIMEOUT,
            tokio::task::spawn_blocking(move || stream.next().is_none()),
        )
        .await
        .expect("cancelled watch stream did not terminate before the test timeout")
        .expect("watch blocking task panicked");
        assert!(ended, "a cancelled watch stream must end (next() -> None)");
    }

    #[tokio::test]
    async fn watch_directory_recursive_reports_nested_create() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let nested_dir = tmp.path().join("nested");
        std::fs::create_dir_all(&nested_dir).unwrap();
        let nested = root.join("nested/").unwrap().join("leaf.txt").unwrap();
        let nested_path = nested_dir.join("leaf.txt");
        let backend = backend_over_tempdir(&tmp).await;

        let stream = start_watch(&backend, &root, true, None).await;
        let (event, stream) = next_change(stream).await;
        assert_eq!(event, ChangeEvent::Opened);
        std::fs::write(&nested_path, b"deep").unwrap();
        let (event, _stream) = next_change(stream).await;
        assert_eq!(change_kind(&event), ChangeKind::Created);
        assert_eq!(change_address(&event), &nested);
    }

    #[tokio::test]
    async fn watch_directory_on_missing_directory_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        // In-root spelling but the directory does not exist on disk, so the
        // initial snapshot's read_dir fails. watch_directory must surface that
        // as an Err rather than hanging or panicking.
        let missing = root.join("nonexistent/").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let result = backend
            .watch_directory(
                Request::new(WatchDirectoryRequest {
                    prefix: missing,
                    options: WatchDirectoryOptions {
                        recursive: false,
                        include_metadata_changes: true,
                        poll_interval: WATCH_POLL,
                    },
                }),
                None,
            )
            .await;
        assert!(
            result.is_err(),
            "watch_directory on a missing directory must error, not hang"
        );
    }

    // Owner resolution mirrors the cdylib's
    // `modified_by_resolves_owning_user_or_falls_back_to_uid_string`: the
    // running process's uid always resolves (to a username or `uid:N`), and a
    // wholly implausible uid exercises the `uid:N` fallback even on hosts with
    // a real `/etc/passwd`.
    #[cfg(unix)]
    #[test]
    fn modified_by_resolves_owning_user_or_falls_back_to_uid_string() {
        let my_uid = unsafe { libc::getuid() };
        let resolved = owner::resolve_uid(my_uid);
        assert!(!resolved.is_empty(), "resolve_uid produced empty string");
        let absent_uid = 0xFFFE_FFFEu32;
        let absent = owner::resolve_uid(absent_uid);
        assert_eq!(absent, format!("uid:{absent_uid}"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stat_and_list_resolve_owner_only_when_requested() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("owned.txt").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        write_file(&backend, &file, b"hi").await;

        let owner = owner::resolve_uid(unsafe { libc::getuid() });
        for (fields, expected_owner) in [
            (InfoFields::empty(), None),
            (InfoFields::SIZE, None),
            (InfoFields::MODIFIED_BY, Some(owner.as_str())),
        ] {
            let info = backend
                .stat(
                    Request::new(StatRequest {
                        address: file.clone(),
                        options: StatOptions {
                            fields,
                            ..Default::default()
                        },
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(info.modified_by.as_deref(), expected_owner);

            let entries = list_stream_items(
                &backend,
                &root,
                ListOptions {
                    fields,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
            let [entry] = entries.as_slice() else {
                panic!("expected one directory entry");
            };
            assert_eq!(entry.address, file);
            assert_eq!(entry.modified_by.as_deref(), expected_owner);
        }
    }

    // `read` must refuse special filesystem objects (a fifo here) without
    // blocking on an open/read of the pipe. Mirrors the cdylib's
    // `file_backend_rejects_fifo_read_without_opening_it`.
    #[cfg(unix)]
    #[tokio::test]
    async fn read_rejects_fifo_without_opening_it() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let fifo_path = tmp.path().join("pipe");
        let c_path = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(
            rc,
            0,
            "mkfifo({}) failed: {}",
            fifo_path.display(),
            std::io::Error::last_os_error()
        );

        let fifo = root.join("pipe").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let err = backend
            .read(
                Request::new(ReadRequest {
                    address: fifo,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }

    // ----- ranged streaming reads --------------------------------------------

    /// Drain a `ReadResult::Stream` into a single Vec, asserting the variant.
    async fn drain_stream(result: ReadResult) -> Vec<u8> {
        use futures::StreamExt;
        match result {
            ReadResult::Stream { mut stream, .. } => {
                let mut out = Vec::new();
                while let Some(chunk) = stream.next().await {
                    out.extend_from_slice(&chunk.unwrap());
                }
                out
            }
            other => panic!("expected a Stream, got {other:?}"),
        }
    }

    // A closed byte range must stream (not buffer) exactly the requested bytes.
    // Mirrors the cdylib `read`: a ranged read returns `ReadResult::Stream`
    // produced by `open_ranged_stream`, never an in-memory `Bytes` slice.
    #[tokio::test]
    async fn ranged_read_streams_exactly_the_requested_window() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("ranged.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        // A multi-KB body so the streamed window is a genuine sub-slice.
        let body: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        write_file(&backend, &file, &body).await;

        let result = backend
            .read(
                Request::new(ReadRequest {
                    address: file.clone(),
                    options: ReadOptions {
                        range: Some(ByteRange {
                            start: 10,
                            end_inclusive: Some(19),
                        }),
                        ..ReadOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        let streamed = drain_stream(result).await;
        assert_eq!(
            streamed,
            &body[10..20],
            "a closed range must stream exactly bytes [start, end_inclusive]"
        );
    }

    // An open-ended range (`bytes=N-`) streams from `start` to end-of-object.
    #[tokio::test]
    async fn open_ended_range_streams_tail_to_eof() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("tail.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let body: Vec<u8> = (0..4096u32).map(|i| (i % 97) as u8).collect();
        write_file(&backend, &file, &body).await;

        let result = backend
            .read(
                Request::new(ReadRequest {
                    address: file.clone(),
                    options: ReadOptions {
                        range: Some(ByteRange {
                            start: 4000,
                            end_inclusive: None,
                        }),
                        ..ReadOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        let streamed = drain_stream(result).await;
        assert_eq!(streamed, &body[4000..]);
    }

    // A whole-object read (no range) returns a `LocalDelegate` — the cdylib
    // file-plugin contract. The broker's raw-read path streams the delegate
    // itself, and buffering callers (`read_bytes`) are bulk-buffered by the
    // byte-cache wrapper, so the built-in must not eagerly buffer to `Bytes`.
    #[tokio::test]
    async fn whole_read_returns_local_delegate() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("whole.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let body: Vec<u8> = (0..2048u32).map(|i| (i % 13) as u8).collect();
        write_file(&backend, &file, &body).await;

        let result = backend
            .read(
                Request::new(ReadRequest {
                    address: file,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        match result {
            ReadResult::LocalDelegate(local) => {
                assert_eq!(tokio::fs::read(&local.path).await.unwrap(), body);
                assert_eq!(local.info.size, Some(2048));
            }
            other => panic!("expected LocalDelegate, got {other:?}"),
        }
    }

    // A range whose start is at or beyond the object size is InvalidArgument
    // (the cdylib's `open_ranged_stream` guard).
    #[tokio::test]
    async fn ranged_read_start_beyond_object_is_invalid_argument() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("short.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        write_file(&backend, &file, b"0123456789").await;

        let err = backend
            .read(
                Request::new(ReadRequest {
                    address: file,
                    options: ReadOptions {
                        range: Some(ByteRange {
                            start: 100,
                            end_inclusive: None,
                        }),
                        ..ReadOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn read_refuses_an_already_cancelled_token() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("cancelled.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        write_file(&backend, &file, b"0123456789").await;
        let cancel = CancellationToken::new();
        cancel.cancel();

        for options in [
            ReadOptions {
                range: Some(ByteRange {
                    start: 0,
                    end_inclusive: None,
                }),
                ..ReadOptions::default()
            },
            ReadOptions::default(),
        ] {
            let err = backend
                .read(
                    Request::new(ReadRequest {
                        address: file.clone(),
                        options,
                    }),
                    Some(cancel.clone()),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Cancelled);
        }
    }

    #[tokio::test]
    async fn ranged_read_stream_cancellation_is_a_single_terminal_error() {
        use futures::StreamExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("cancel-mid-stream.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let body = vec![42; 128 * 1024];
        write_file(&backend, &file, &body).await;
        let cancel = CancellationToken::new();

        let result = backend
            .read(
                Request::new(ReadRequest {
                    address: file,
                    options: ReadOptions {
                        range: Some(ByteRange {
                            start: 0,
                            end_inclusive: None,
                        }),
                        ..ReadOptions::default()
                    },
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();
        let ReadResult::Stream { mut stream, .. } = result else {
            panic!("expected a Stream, got {result:?}");
        };
        let first = stream.next().await.unwrap().unwrap();
        assert!(!first.is_empty());
        assert!(first.len() < body.len());

        cancel.cancel();
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .expect("cancelled read stream did not stop promptly")
            .expect("cancelled read stream must report cancellation")
            .expect_err("cancelled read stream yielded another chunk");
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn ranged_read_stream_cancelled_before_first_poll_yields_one_error() {
        use futures::StreamExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("cancel-before-poll.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        write_file(&backend, &file, b"0123456789").await;
        let cancel = CancellationToken::new();

        let result = backend
            .read(
                Request::new(ReadRequest {
                    address: file,
                    options: ReadOptions {
                        range: Some(ByteRange {
                            start: 0,
                            end_inclusive: None,
                        }),
                        ..ReadOptions::default()
                    },
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();
        let ReadResult::Stream { mut stream, .. } = result else {
            panic!("expected a Stream, got {result:?}");
        };

        cancel.cancel();
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), stream.next())
            .await
            .expect("cancelled read stream did not stop promptly")
            .expect("cancelled read stream must report cancellation")
            .expect_err("cancelled read stream yielded a chunk");
        assert_eq!(err.code(), ErrorCode::Cancelled);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn ranged_and_whole_reads_with_a_live_token_behave_as_before() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("live-token.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        let body: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        write_file(&backend, &file, &body).await;
        let cancel = CancellationToken::new();

        let result = backend
            .read(
                Request::new(ReadRequest {
                    address: file.clone(),
                    options: ReadOptions {
                        range: Some(ByteRange {
                            start: 10,
                            end_inclusive: Some(19),
                        }),
                        ..ReadOptions::default()
                    },
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();
        assert_eq!(drain_stream(result).await, &body[10..20]);

        let result = backend
            .read(
                Request::new(ReadRequest {
                    address: file,
                    options: ReadOptions::default(),
                }),
                Some(cancel),
            )
            .await
            .unwrap();
        let ReadResult::LocalDelegate(local) = result else {
            panic!("expected LocalDelegate, got {result:?}");
        };
        assert_eq!(local.info.size, Some(body.len() as u64));
        assert_eq!(tokio::fs::read(&local.path).await.unwrap(), body);
    }

    // ----- check_access ------------------------------------------------------

    fn all_ops() -> AccessOps {
        AccessOps {
            read: true,
            write: true,
            delete: true,
            update_metadata: true,
        }
    }

    async fn check_access(
        backend: &LayerHandle,
        address: &Url,
        operations: AccessOps,
    ) -> Result<AccessDecision> {
        backend
            .check_access(
                Request::new(CheckAccessRequest {
                    address: address.clone(),
                    operations,
                }),
                None,
            )
            .await
    }

    // check_access on a target that does not exist is NotFound, not a vacuous
    // AccessDecision. Mirrors the cdylib's SPI-faithful behavior.
    #[tokio::test]
    async fn check_access_missing_target_is_not_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let missing = root.join("ghost.txt").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let err = check_access(&backend, &missing, all_ops())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound);
    }

    // In a read-only PARENT directory, delete is denied (the dentry can't be
    // unlinked) even though the file itself is writable; the same file in a
    // writable dir allows delete. Mirrors the cdylib's parent-readonly rule.
    #[cfg(unix)]
    #[tokio::test]
    async fn check_access_delete_denied_under_readonly_parent() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        // A file in a writable dir: delete is allowed.
        let writable_dir = tmp.path().join("writable");
        std::fs::create_dir_all(&writable_dir).unwrap();
        let writable = root.join("writable/").unwrap().join("doc.txt").unwrap();
        write_file(&backend, &writable, b"body").await;
        let allowed = check_access(&backend, &writable, all_ops()).await.unwrap();
        assert!(
            !allowed.denied_ops.delete,
            "delete must be allowed in a writable parent dir"
        );

        // A file in a read-only dir: delete is denied (parent_readonly).
        let ro_dir = tmp.path().join("readonly");
        std::fs::create_dir_all(&ro_dir).unwrap();
        let guarded_path = ro_dir.join("doc.txt");
        std::fs::write(&guarded_path, b"body").unwrap();
        let guarded = root.join("readonly/").unwrap().join("doc.txt").unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let decision = check_access(&backend, &guarded, all_ops()).await;

        // Restore perms so the tempdir can clean up regardless of assertions.
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let decision = decision.unwrap();
        assert!(
            decision.denied_ops.delete,
            "delete must be denied when the parent dir is read-only"
        );
        assert!(!decision.allowed, "a denied op must clear `allowed`");
        assert!(
            decision.reason.is_some(),
            "a denial must carry an explanatory reason"
        );
    }

    // ----- OS-specific error mapping (map_io) --------------------------------

    // An over-long filename surfaces ENAMETOOLONG, which `map_io` maps to
    // InvalidArgument (not the generic Transient default).
    #[cfg(unix)]
    #[tokio::test]
    async fn write_with_overlong_name_maps_to_invalid_argument() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        // 5000 chars far exceeds NAME_MAX (255 on Linux/most filesystems).
        let long_name = "a".repeat(5000);
        let file = root.join(&long_name).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let err = backend
            .write(
                Request::new(WriteRequest {
                    address: file,
                    body: Body::Bytes(b"x".to_vec()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    // ----- delete idempotency ------------------------------------------------

    // Deleting a non-existent in-root path is idempotent success, matching the
    // cdylib. (The pre-A6 built-in propagated NotFound here.)
    #[tokio::test]
    async fn delete_missing_target_is_idempotent_success() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let missing = root.join("never-existed.txt").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        backend
            .delete(
                Request::new(DeleteRequest {
                    address: missing,
                    options: DeleteOptions::default(),
                }),
                None,
            )
            .await
            .expect("delete on a missing target must be idempotent success");
    }

    // ----- effective permissions ---------------------------------------------

    // stat reports the readonly approximation the descriptor advertises
    // (`populates_effective_permissions_on_stat`): a read-only entry surfaces
    // READ only, a writable entry the full set. Mirrors the legacy cdylib's
    // `effective_permissions_from_metadata`.
    #[cfg(unix)]
    #[tokio::test]
    async fn stat_reports_readonly_approximation_for_effective_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let writable = root.join("rw.txt").unwrap();
        write_file(&backend, &writable, b"body").await;
        assert_eq!(
            stat(&backend, &writable).await.effective_permissions,
            Some(EffectivePermissions::all()),
            "a writable entry advertises the full permission set"
        );

        let readonly = root.join("ro.txt").unwrap();
        write_file(&backend, &readonly, b"body").await;
        let ro_path = readonly.to_file_path().unwrap();
        std::fs::set_permissions(&ro_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(
            stat(&backend, &readonly).await.effective_permissions,
            Some(EffectivePermissions::READ),
            "a read-only entry advertises READ only"
        );
    }

    // The read-only flag's meaning per platform: a POSIX read-only entry (no
    // write bit) denies writes whether it is a file or a directory; a Windows
    // FILE_ATTRIBUTE_READONLY denies writes on a file only.
    #[test]
    fn readonly_flag_denies_writes_except_on_a_windows_directory() {
        for windows in [false, true] {
            for is_dir in [false, true] {
                assert!(
                    !readonly_flag_denies_writes(is_dir, false, windows),
                    "a clear flag never denies (windows={windows}, is_dir={is_dir})"
                );
            }
            assert!(
                readonly_flag_denies_writes(false, true, windows),
                "a read-only file denies writes (windows={windows})"
            );
        }
        assert!(
            readonly_flag_denies_writes(true, true, false),
            "a POSIX read-only directory denies writes"
        );
        assert!(
            !readonly_flag_denies_writes(true, true, true),
            "a Windows directory's read-only attribute does not deny writes"
        );
    }

    #[test]
    fn effective_permissions_for_readonly_entries_per_platform() {
        let windows_dir = EffectivePermissions::READ
            | EffectivePermissions::WRITE
            | EffectivePermissions::UPDATE_METADATA;
        let cases = [
            // (is_dir, readonly, windows, expected)
            (false, false, false, EffectivePermissions::all()),
            (true, false, false, EffectivePermissions::all()),
            (false, false, true, EffectivePermissions::all()),
            (true, false, true, EffectivePermissions::all()),
            (false, true, false, EffectivePermissions::READ),
            (true, true, false, EffectivePermissions::READ),
            (false, true, true, EffectivePermissions::READ),
            (true, true, true, windows_dir),
        ];
        for (is_dir, readonly, windows, expected) in cases {
            assert_eq!(
                effective_permissions_for(is_dir, readonly, windows),
                expected,
                "is_dir={is_dir}, readonly={readonly}, windows={windows}"
            );
        }
    }

    // On Windows a directory carrying FILE_ATTRIBUTE_READONLY (as Documents
    // and Desktop do) stays writable: stat advertises WRITE, check_access
    // allows writing into it, a new child can be created and deleted, and the
    // child's delete is not denied for the parent's attribute. A file with the
    // attribute is still denied write.
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_readonly_directory_attribute_does_not_deny_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        let dir_path = tmp.path().join("marked");
        std::fs::create_dir_all(&dir_path).unwrap();
        let ro_file_path = dir_path.join("locked.txt");
        std::fs::write(&ro_file_path, b"body").unwrap();
        let mut file_permissions = std::fs::metadata(&ro_file_path).unwrap().permissions();
        file_permissions.set_readonly(true);
        std::fs::set_permissions(&ro_file_path, file_permissions).unwrap();
        let mut dir_permissions = std::fs::metadata(&dir_path).unwrap().permissions();
        dir_permissions.set_readonly(true);
        std::fs::set_permissions(&dir_path, dir_permissions).unwrap();

        let outcome = async {
            assert!(
                std::fs::metadata(&dir_path)
                    .unwrap()
                    .permissions()
                    .readonly(),
                "set_permissions must set FILE_ATTRIBUTE_READONLY on the directory"
            );
            let dir = root.join("marked/").unwrap();
            let dir_permissions = stat(&backend, &dir).await.effective_permissions.unwrap();
            assert!(
                dir_permissions.contains(EffectivePermissions::WRITE),
                "a read-only-attributed directory advertises WRITE, got {dir_permissions:?}"
            );
            let decision = check_access(
                &backend,
                &dir,
                AccessOps {
                    read: true,
                    write: true,
                    delete: false,
                    update_metadata: false,
                },
            )
            .await
            .unwrap();
            assert!(
                decision.allowed && !decision.denied_ops.write,
                "writing into a read-only-attributed directory is allowed: {decision:?}"
            );

            let child = dir.join("new.txt").unwrap();
            write_file(&backend, &child, b"created").await;
            let child_decision = check_access(&backend, &child, all_ops()).await.unwrap();
            assert!(
                child_decision.allowed,
                "a writable child of a read-only-attributed directory allows every \
                 op, delete included: {child_decision:?}"
            );
            backend
                .delete(
                    Request::new(DeleteRequest {
                        address: child,
                        options: DeleteOptions::default(),
                    }),
                    None,
                )
                .await
                .expect("deleting a child of a read-only-attributed directory succeeds");

            let ro_file = dir.join("locked.txt").unwrap();
            assert_eq!(
                stat(&backend, &ro_file).await.effective_permissions,
                Some(EffectivePermissions::READ),
                "a read-only file advertises READ only"
            );
            let file_decision = check_access(&backend, &ro_file, all_ops()).await.unwrap();
            assert!(
                file_decision.denied_ops.write && file_decision.denied_ops.delete,
                "a read-only file is denied write and delete: {file_decision:?}"
            );
        };
        let result = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;

        // Clear both attributes so the tempdir can clean up regardless of the
        // assertions.
        for path in [&dir_path, &ro_file_path] {
            let mut permissions = std::fs::metadata(path).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            std::fs::set_permissions(path, permissions).unwrap();
        }
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    // ----- Body::LocalFile write ---------------------------------------------

    // A LocalFile body streams through the exclusive O_EXCL temp handle (no
    // reopen-by-path) and commits the source bytes verbatim, leaving no orphan.
    #[tokio::test]
    async fn write_local_file_body_commits_source_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let dest = root.join("from-local.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        // Source file used purely as the write body (an external local path).
        let source = tmp.path().join("source.bin");
        let body: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&source, &body).unwrap();

        backend
            .write(
                Request::new(WriteRequest {
                    address: dest.clone(),
                    body: Body::LocalFile(source),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();

        let read = backend
            .read(
                Request::new(ReadRequest {
                    address: dest,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let (bytes, _) = read_content(read).await;
        assert_eq!(bytes, body);
        assert_eq!(
            temp_sibling_count(tmp.path()),
            0,
            "LocalFile write must not leave a temp sibling orphan"
        );
    }

    // ----- precondition / lost-update locking --------------------------------

    // copy(a→b) and copy(b→a) issued concurrently take the source+destination
    // locks in opposite path orders. The canonical (path-sorted) ordering must
    // prevent an ABBA deadlock; a broken ordering would hang past the timeout.
    #[tokio::test]
    async fn concurrent_cross_copies_do_not_deadlock() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let a = root.join("a.bin").unwrap();
        let b = root.join("b.bin").unwrap();
        let backend = backend_over_tempdir(&tmp).await;
        write_file(&backend, &a, b"aaaa").await;
        write_file(&backend, &b, b"bbbb").await;

        let copy = |backend: LayerHandle, source: Url, destination: Url| async move {
            backend
                .copy(
                    Request::new(CopyRequest {
                        source,
                        destination,
                        options: CopyOptions::default(),
                    }),
                    None,
                )
                .await
        };

        let run = async {
            let mut handles = Vec::new();
            for _ in 0..32 {
                handles.push(tokio::spawn(copy(backend.clone(), a.clone(), b.clone())));
                handles.push(tokio::spawn(copy(backend.clone(), b.clone(), a.clone())));
            }
            for handle in handles {
                // Individual copies may error (e.g. transient overwrite races);
                // we only care that none deadlock.
                let _ = handle.await.unwrap();
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), run)
            .await
            .expect("cross copies deadlocked — canonical lock ordering is broken");
    }

    // delete's if_match lock: a delete(if_match=X) must never unlink a file a
    // concurrent writer has since changed to Y. With the per-path lock the
    // check+unlink and the writer's rename serialize, so afterward the file
    // always still exists (as Y) — either delete matched X and removed it before
    // the writer recreated it as Y, or the writer won and delete saw Y≠X and
    // bailed with PreconditionFailed. Without the lock, delete can check X, the
    // writer commits Y, and delete then unlinks Y — leaving the file gone.
    // Verified to fail if the delete lock is reverted.
    #[tokio::test]
    async fn delete_if_match_lock_never_unlinks_a_changed_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let file = root.join("guarded.txt").unwrap();
        let path = file.to_file_path().unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        for round in 0..100 {
            write_file(&backend, &file, b"XXXX").await;
            let etag_x = stat(&backend, &file).await.etag.unwrap();

            let deleter = {
                let backend = backend.clone();
                let address = file.clone();
                tokio::spawn(async move {
                    backend
                        .delete(
                            Request::new(DeleteRequest {
                                address,
                                options: DeleteOptions {
                                    if_match: Some(etag_x),
                                },
                            }),
                            None,
                        )
                        .await
                })
            };
            let writer = {
                let backend = backend.clone();
                let address = file.clone();
                tokio::spawn(async move {
                    write_with_options(&backend, &address, b"YYYYYYYY", WriteOptions::default())
                        .await
                })
            };
            let _ = deleter.await.unwrap();
            writer.await.unwrap().unwrap();

            assert!(
                path.exists(),
                "round {round}: delete(if_match=X) unlinked the file after a concurrent \
                 write changed it to Y — the if_match precondition wasn't honored under the lock"
            );
        }
    }

    // copy's if_source lock: a copy that passes if_source=X must commit exactly
    // X's bytes, never content a concurrent writer wrote after the check. The
    // source lock is held across the if_source stat AND the byte copy, so a copy
    // either reads X (before the writer) or fails if_source (after it). X and Y
    // differ in length so their etags differ regardless of mtime resolution.
    // Verified to fail if the source-side lock is reverted (copy then reads Y
    // after passing the X check).
    #[tokio::test]
    async fn copy_if_source_lock_never_commits_post_check_content() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Url::from_directory_path(tmp.path()).unwrap();
        let src = root.join("src.bin").unwrap();
        let dst = root.join("dst.bin").unwrap();
        let dst_path = dst.to_file_path().unwrap();
        let backend = backend_over_tempdir(&tmp).await;

        for round in 0..100 {
            write_file(&backend, &src, b"XXXX").await;
            let etag_x = stat(&backend, &src).await.etag.unwrap();
            let _ = tokio::fs::remove_file(&dst_path).await;

            let copier = {
                let backend = backend.clone();
                let (source, destination) = (src.clone(), dst.clone());
                tokio::spawn(async move {
                    backend
                        .copy(
                            Request::new(CopyRequest {
                                source,
                                destination,
                                options: CopyOptions {
                                    if_source: Some(etag_x),
                                    ..CopyOptions::default()
                                },
                            }),
                            None,
                        )
                        .await
                })
            };
            let writer = {
                let backend = backend.clone();
                let address = src.clone();
                tokio::spawn(async move {
                    write_with_options(&backend, &address, b"YYYYYYYY", WriteOptions::default())
                        .await
                })
            };
            let copy_result = copier.await.unwrap();
            writer.await.unwrap().unwrap();

            if copy_result.is_ok() {
                let bytes = tokio::fs::read(&dst_path).await.unwrap();
                assert_eq!(
                    bytes, b"XXXX",
                    "round {round}: copy passed if_source=X but committed non-X bytes — the \
                     source lock didn't hold across the if_source check and the read"
                );
            }
        }
    }

    /// A listing entry's address is spelled the way the rest of the stack
    /// spells that node, so an entry under a configured root is recognisably
    /// under it.
    ///
    /// The two producers are different code: the root comes from
    /// `root_url_from_config`, which ends in `address::parse`, and an entry
    /// comes from `path_to_file_url`, which starts at `Url::from_file_path`.
    /// They agree only because the entry side ends in `canonicalize` too — the
    /// `url` crate's escape set is not this project's, and `|` is the byte the
    /// two spell differently. It is `/C|/x` that makes this test load-bearing;
    /// every other row is already canonical out of `Url::from_file_path` and
    /// would pass with the call deleted.
    #[test]
    fn a_listing_entry_is_spelled_the_way_its_root_is() {
        // `Url::from_file_path` takes a native absolute path, which on Windows
        // starts at a drive; there `\` is a separator rather than a name byte.
        let paths: &[&str] = if cfg!(windows) {
            &[
                r"C:\data\x",
                r"C:\x|y",
                r"C:\srv\assets\a%b",
                r"C:\srv\assets\a b",
                r"C:\srv\assets\a:b",
                r"C:\srv\assets\plain.usd",
            ]
        } else {
            &[
                "/C:/data/x",
                "/C|/x",
                "/srv/assets/a%b",
                "/srv/assets/a b",
                "/srv/assets/a\\b",
                "/srv/assets/a:b",
                "/srv/assets/plain.usd",
            ]
        };
        for path in paths {
            let entry = path_to_file_url(Path::new(path)).unwrap();
            assert_eq!(
                ovstorage_layer::canonicalize(entry.clone()),
                entry,
                "{path}: a listing entry must already be canonical"
            );
        }

        // The whole point, end to end: a Windows root and an entry beneath it
        // are spelled the same way, so the entry is inside the root's node.
        let root = root_url_from_config("C:\\data").unwrap();
        let entry = path_to_file_url(Path::new(if cfg!(windows) {
            r"C:\data\x"
        } else {
            "/C:/data/x"
        }))
        .unwrap();
        assert_eq!(root.as_str(), "file:///C:/data/");
        assert!(
            entry.as_str().starts_with(root.as_str()),
            "{} is not under {}",
            entry.as_str(),
            root.as_str()
        );
    }

    /// A `root` or `prefix` whose parse moves it to a different node is a
    /// load error, because the one that matters destroys an authority nothing
    /// downstream can rebuild.
    ///
    /// `file://server/C:/data/` parsed to `file:///C:/data/` with no host at
    /// all under `url` 2.5.8, so `FileBackend::file_path`'s refusal of a
    /// non-local authority had nothing left to refuse: an operator naming a
    /// remote share installed a connection over the local disk of the same
    /// name, and on Windows a write or a delete beneath it landed on
    /// `C:\data`. `url` 2.5.9 keeps the host, but the spelling is still that
    /// local disk to any parser following the older URL Standard text, so the
    /// drive-letter rows are refused on their shape, with a diagnostic that
    /// says so rather than claiming the parse moved them.
    ///
    /// Only the authority is asked about. Normalizing a config address's PATH
    /// is what `address::parse` is for, so the accept half carries the
    /// spellings whose PATH the parser rewrites as well as every `file:`
    /// authority spelling that works: none at all, the no-`//` `file:/data/`
    /// form the public plugin doc blesses, `localhost`, and a real host — the
    /// last of which is refused later, by `file_path`, with a diagnostic naming
    /// the authority instead of the parse.
    #[test]
    fn a_root_whose_parse_moves_it_is_refused() {
        for (spelling, resolved) in [
            ("file://server/C:/data/", "file://server/C:/data/"),
            ("file://server/C|/data/", "file://server/C:/data/"),
            // `%43` is an unreserved `C`, so this is the same shape once
            // normalized, though no parser reads it as a drive letter itself.
            ("file://server/%43:/data/", "file://server/%43:/data/"),
            // The UNC spelling a Windows operator actually writes. It contains
            // no `//` at all, so a raw scan for `scheme://` reports no
            // authority — while the parser folds the separators and finds one.
            (r#"file:\\server\C:\data\"#, "file://server/C:/data/"),
        ] {
            let Err(err) = root_url_from_config(spelling) else {
                panic!("{spelling} must be refused: it parses to {resolved}");
            };
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{spelling}");
            assert!(
                err.message().contains(resolved)
                    && err.message().contains("drive letter")
                    && err.message().contains("serves only local paths"),
                "{spelling}: the refusal must name the drive letter and what it parses to, got {}",
                err.message()
            );
        }

        // A move with no drive letter keeps the generic diagnostic, which
        // names the authority the parse produced.
        let Err(err) = root_url_from_config(r#"file:\\server\share\data\"#) else {
            panic!("a backslash UNC spelling creates an authority and must be refused");
        };
        assert!(
            err.message()
                .contains("does not resolve to the authority its spelling names"),
            "{}",
            err.message()
        );

        for spelling in [
            "file:///data/assets/",
            // The minimal, authority-less form. `docs/public/plugin-storage/
            // plugin-file.md` publishes it and `route_address_from_config`'s
            // doc comment uses it as its worked example, so refusing it would
            // break a documented configuration — and it has no authority for
            // either rewrite to move.
            "file:/data/assets/",
            "file:/srv/public/",
            // Path rewrites, which are `address::parse`'s job rather than a
            // retarget: the resolved address is the one the operator asked for.
            "file:///srv/../data/assets/",
            "file:///srv//data/assets/",
            "file://localhost/data/assets/",
            "file://server/share/assets/",
        ] {
            root_url_from_config(spelling)
                .unwrap_or_else(|err| panic!("{spelling} must load: {}", err.message()));
        }

        // And the remote share that survives parsing is still refused, one
        // layer down and for the reason it reads like — the guard above did not
        // take over that job (`file_path_rejects_non_local_authority` owns the
        // full statement of that rule).
        let root = root_url_from_config("file://server/share/assets/").unwrap();
        let err = file_path(&root).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn root_config_accepts_file_urls_and_filesystem_paths() {
        assert_eq!(
            root_url_from_config("file:///data/assets/")
                .unwrap()
                .as_str(),
            "file:///data/assets/"
        );
        // Plain filesystem paths normalize to a trailing-slash `file:` root.
        assert_eq!(
            root_url_from_config("/data/assets").unwrap().as_str(),
            "file:///data/assets/"
        );
        // A Windows drive letter is spelled plainly in the canonical form, the
        // same way `Url::from_file_path` and every other tool spells it.
        // `canonicalize` escapes `:` in a `file:` path only where the URL has
        // an authority to lose (`CANONICAL_FILE_SHARE_PATH`); a local root has
        // none, so the drive designator stays readable.
        assert_eq!(
            root_url_from_config("C:\\data").unwrap().as_str(),
            "file:///C:/data/"
        );
        // This suite can decide the SERIALIZATION, asserted above:
        // `root_url_from_config` emits the drive designator unescaped, which is
        // this crate's own behaviour, and it is the same spelling
        // `FileBackend::path_to_file_url` produces for an entry under that
        // root, so a listing entry and its root agree byte for byte.
        //
        // The decode is load bearing: if `Url::to_file_path` did not read a
        // `C:` first segment back as a drive, every Windows `file:` root would
        // be unresolvable. It lives in the `url` crate behind
        // `#[cfg(windows)]`; the POSIX implementation yields a path to a
        // directory literally named `C:`, so only a Windows host can assert it.
        // The Windows CI leg runs this crate's lib suite, which includes this
        // test. Both the canonical spelling and the escaped `C%3A` one decode.
        if cfg!(windows) {
            for spelling in ["file:///C:/data/", "file:///C%3A/data/"] {
                assert_eq!(
                    Url::parse(spelling).unwrap().to_file_path().unwrap(),
                    Path::new(r"C:\data"),
                    "{spelling}"
                );
            }
        }
        let err = root_url_from_config("s3://bucket/").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    /// The two forms of `root` treat `?` and `#` oppositely, and each is right
    /// for its own grammar.
    ///
    /// A `file:` URL is a configuration address, so it is refused for carrying
    /// either — `address::parse` would drop the fragment and
    /// `is_ancestor_or_self` would pin the route to the exact query, so the
    /// spelling would not mean what it reads like.
    ///
    /// A plain filesystem path is not a URL, so the same bytes are ordinary
    /// characters in a directory name and are escaped instead. Refusing them
    /// would make a legal directory unconfigurable, and interpolating them raw
    /// resolves a DIFFERENT directory: unescaped, `/srv/da#ta` becomes
    /// `file:///srv/da/`, the parent of what was asked for.
    ///
    /// Load-bearing lines: the `refused_config_component` block in
    /// `root_url_from_config`, and the six escaping `replace` calls in
    /// `root_url_from_filesystem_path`. Neither can cover for the other —
    /// deleting the first reddens the URL rows and the `prefix` row, deleting
    /// the escapes reddens only the plain-path rows.
    #[test]
    fn a_file_url_root_refuses_a_query_or_fragment_and_a_path_root_escapes_them() {
        for (spelling, component) in [
            ("file:///data/assets/#note", "fragment"),
            ("file:///data/assets/?v=1", "query"),
        ] {
            let Err(err) = root_url_from_config(spelling) else {
                panic!("{spelling} must be refused");
            };
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{spelling}");
            assert!(
                err.message().contains(component),
                "{spelling}: the refusal must name what it refused: {}",
                err.message()
            );
        }

        // The plain-path form keeps every byte. Both the serialization AND
        // the resolved filesystem path are asserted for every row: asserting
        // the serialization alone would stay green if the escape were correct
        // and the decode back to a path were not, which is the frame the loss
        // would move to. On Windows each row is put under a drive, since a
        // driveless root names no native path there.
        let (drive, url_drive) = if cfg!(windows) {
            ("C:", "/C:")
        } else {
            ("", "")
        };
        for (path, serialized, resolved) in [
            ("/srv/da#ta", "file:///srv/da%23ta/", "/srv/da#ta/"),
            ("/srv/da?ta", "file:///srv/da%3Fta/", "/srv/da?ta/"),
            ("/srv/a%20b", "file:///srv/a%2520b/", "/srv/a%20b/"),
            // The parser REMOVES these three rather than reading them as a
            // delimiter, so unescaped they merge two directory names into one
            // with no `?` or `#` anywhere in the string.
            ("/srv/a\tb", "file:///srv/a%09b/", "/srv/a\tb/"),
            ("/srv/a\nb", "file:///srv/a%0Ab/", "/srv/a\nb/"),
            ("/srv/a\rb", "file:///srv/a%0Db/", "/srv/a\rb/"),
        ] {
            let path = format!("{drive}{path}");
            let serialized = format!("file://{url_drive}{}", &serialized["file://".len()..]);
            let resolved = format!("{drive}{resolved}");
            let resolved = if cfg!(windows) {
                resolved.replace('/', "\\")
            } else {
                resolved
            };
            let root = root_url_from_config(&path).unwrap();
            assert_eq!(root.as_str(), serialized, "plain path {path}");
            assert_eq!(
                file_path(&root).unwrap().to_string_lossy(),
                resolved,
                "the escaped root must resolve to the directory that was named: {path}"
            );
        }

        // The refusal is on the field the operator wrote, not always on
        // `root`: the same loader serves `prefix`.
        let Err(err) = route_address_from_config(
            &LayerConfig::from([(
                "prefix".to_string(),
                ConfigValue::String("file:///srv/pub?v=1".to_string()),
            )]),
            &root_url_from_config("/srv").unwrap(),
        ) else {
            panic!("a query on `prefix` must be refused");
        };
        assert!(
            err.message().contains("'prefix'"),
            "the refusal must name the field the operator wrote: {}",
            err.message()
        );

        // The ordinary path is untouched by the escaping.
        assert_eq!(
            root_url_from_config("/data/assets").unwrap().as_str(),
            "file:///data/assets/"
        );
    }

    // Host connection config accepts a plain filesystem path as `root`; that
    // path must register and serve through the native Layer.
    #[tokio::test]
    async fn add_connection_accepts_plain_filesystem_path_root() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = {
            let config = LayerConfig::new();
            FileBackendFactory
                .create_backend("files", &config, None)
                .await
                .unwrap()
        };

        let mut config = HashMap::new();
        config.insert(
            "root".into(),
            ConfigValue::String(tmp.path().to_string_lossy().into_owned()),
        );
        let connection = backend
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "files".into(),
                    connection: ConnectionRequest {
                        backend_kind: FILE_BACKEND_KIND.into(),
                        config,
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .unwrap();

        let root = connection.current_addresses[0].clone();
        assert_eq!(root.scheme(), "file");
        let file = root.join("hello.txt").unwrap();
        write_file(&backend, &file, b"hello").await;
        let info = backend
            .stat(
                Request::new(StatRequest {
                    address: file,
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(info.size, Some(5));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_prefers_longest_overlapping_connection_root() {
        for reverse_order in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let srv_dir = tmp.path().join("srv");
            let outside = tmp.path().join("outside.txt");
            std::fs::create_dir_all(&srv_dir).unwrap();
            std::fs::write(srv_dir.join("inside.txt"), b"inside").unwrap();
            std::fs::write(&outside, b"outside").unwrap();
            std::os::unix::fs::symlink(&outside, srv_dir.join("escape")).unwrap();

            let backend = FileBackendFactory
                .create_backend("files", &LayerConfig::new(), None)
                .await
                .unwrap();
            let mut broad_config = LayerConfig::new();
            broad_config.insert("root".into(), ConfigValue::String("/".into()));
            let mut narrow_config = LayerConfig::new();
            narrow_config.insert(
                "root".into(),
                ConfigValue::String(srv_dir.to_string_lossy().into_owned()),
            );
            narrow_config.insert("confine_to_root".into(), ConfigValue::Bool(true));

            let add_connection = |config| LayerConnectionRequest {
                target: "files".into(),
                connection: ConnectionRequest {
                    backend_kind: FILE_BACKEND_KIND.into(),
                    config,
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            };
            let narrow_connection = if reverse_order {
                let narrow = backend
                    .add_connection(Request::new(add_connection(narrow_config)), None)
                    .await
                    .unwrap();
                backend
                    .add_connection(Request::new(add_connection(broad_config)), None)
                    .await
                    .unwrap();
                narrow
            } else {
                backend
                    .add_connection(Request::new(add_connection(broad_config)), None)
                    .await
                    .unwrap();
                backend
                    .add_connection(Request::new(add_connection(narrow_config)), None)
                    .await
                    .unwrap()
            };

            let srv = Url::from_directory_path(&srv_dir).unwrap();
            let inside = srv.join("inside.txt").unwrap();
            let root_info = backend
                .root_info_for(&inside, &Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(root_info.root, srv, "reverse_order={reverse_order}");
            assert_eq!(
                root_info.connection_id,
                Some(narrow_connection.id),
                "reverse_order={reverse_order}"
            );

            let escape = Url::from_file_path(srv_dir.join("escape")).unwrap();
            let err = backend
                .stat(
                    Request::new(StatRequest {
                        address: escape,
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .expect_err("the narrow root's jail must deny its escaping symlink");
            assert_eq!(err.code(), ErrorCode::PermissionDenied);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn enclosing_confining_root_is_not_disarmed_by_a_narrower_root() {
        for reverse_order in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let broad_dir = tmp.path().join("broad");
            let narrow_dir = broad_dir.join("narrow");
            let outside = tmp.path().join("outside.txt");
            std::fs::create_dir_all(&narrow_dir).unwrap();
            std::fs::write(&outside, b"outside").unwrap();
            std::os::unix::fs::symlink(&outside, narrow_dir.join("escape")).unwrap();

            let backend = FileBackendFactory
                .create_backend("files", &LayerConfig::new(), None)
                .await
                .unwrap();
            let mut broad_config = LayerConfig::new();
            broad_config.insert(
                "root".into(),
                ConfigValue::String(broad_dir.to_string_lossy().into_owned()),
            );
            broad_config.insert("confine_to_root".into(), ConfigValue::Bool(true));
            let mut narrow_config = LayerConfig::new();
            narrow_config.insert(
                "root".into(),
                ConfigValue::String(narrow_dir.to_string_lossy().into_owned()),
            );
            let request = |config| {
                Request::new(LayerConnectionRequest {
                    target: "files".into(),
                    connection: ConnectionRequest {
                        backend_kind: FILE_BACKEND_KIND.into(),
                        config,
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                })
            };
            if reverse_order {
                backend
                    .add_connection(request(narrow_config), None)
                    .await
                    .unwrap();
                backend
                    .add_connection(request(broad_config), None)
                    .await
                    .unwrap();
            } else {
                backend
                    .add_connection(request(broad_config), None)
                    .await
                    .unwrap();
                backend
                    .add_connection(request(narrow_config), None)
                    .await
                    .unwrap();
            }

            let escape = Url::from_file_path(narrow_dir.join("escape")).unwrap();
            let err = backend
                .stat(
                    Request::new(StatRequest {
                        address: escape,
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .expect_err("every containing confining root must retain its jail");
            assert_eq!(err.code(), ErrorCode::PermissionDenied);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unconvertible_root_does_not_poison_a_valid_root() {
        let tmp = tempfile::tempdir().unwrap();
        let file_path = tmp.path().join("inside.txt");
        std::fs::write(&file_path, b"inside").unwrap();
        let mut config = LayerConfig::new();
        config.insert(
            "root".into(),
            ConfigValue::String(tmp.path().to_string_lossy().into_owned()),
        );
        let backend = FileBackendFactory
            .create_backend("files", &config, None)
            .await
            .unwrap();
        let mut invalid = LayerConfig::new();
        invalid.insert(
            "root".into(),
            ConfigValue::String("file://nas/share/".into()),
        );
        backend
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "files".into(),
                    connection: ConnectionRequest {
                        backend_kind: FILE_BACKEND_KIND.into(),
                        config: invalid,
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .unwrap();

        let address = Url::from_file_path(&file_path).unwrap();
        let info = backend
            .stat(
                Request::new(StatRequest {
                    address: address.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(info.size, Some(6));
        assert_eq!(
            backend
                .root_info_for(&address, &Extensions::new(), None)
                .await
                .unwrap()
                .root,
            Url::from_directory_path(tmp.path()).unwrap()
        );
    }
}
