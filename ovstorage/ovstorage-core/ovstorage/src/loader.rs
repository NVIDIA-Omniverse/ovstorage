// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Host callback substrate shared by loaded ABI-v2 plugins.

use std::ptr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ovstorage_plugin::{ConnectionId, Error, ErrorCode, Result, ffi, marshal};
use tracing::{debug_span, info, warn};

use crate::auth::{
    AuthRefreshLock, AuthRefreshSnapshot, RefreshOutcome, RefreshRecord, SecretStore,
};

struct OpenedSubstrate {
    secret_store: Arc<dyn SecretStore>,
    refresh_lock: Arc<AuthRefreshLock>,
    #[cfg(feature = "test-support")]
    close_handles: Option<Box<dyn Fn() + Send + Sync>>,
}

/// Long-lived state shared by every plugin loaded in the process.
/// Each plugin's `ffi::HostCallbacks::host_state` points at the shared
/// state holding an `Arc` of this.
pub(crate) struct HostCallbacksProvider {
    auth_dir: Option<std::path::PathBuf>,
    opened: OnceLock<OpenedSubstrate>,
    open_lock: std::sync::Mutex<()>,
}

impl HostCallbacksProvider {
    #[cfg(test)]
    pub fn new(
        secret_store: Arc<dyn SecretStore>,
        refresh_lock: Arc<AuthRefreshLock>,
    ) -> Arc<Self> {
        let opened = OnceLock::new();
        let _ = opened.set(OpenedSubstrate {
            secret_store,
            refresh_lock,
            #[cfg(feature = "test-support")]
            close_handles: None,
        });
        Arc::new(Self {
            auth_dir: None,
            opened,
            open_lock: std::sync::Mutex::new(()),
        })
    }

    pub fn new_lazy(auth_dir: std::path::PathBuf) -> Arc<Self> {
        Arc::new(Self {
            auth_dir: Some(auth_dir),
            opened: OnceLock::new(),
            open_lock: std::sync::Mutex::new(()),
        })
    }

    pub fn ensure_open(&self) -> Result<()> {
        self.open().map(|_| ())
    }

    fn open(&self) -> Result<&OpenedSubstrate> {
        if let Some(opened) = self.opened.get() {
            return Ok(opened);
        }
        let _guard = self
            .open_lock
            .lock()
            .expect("ovstorage host substrate open mutex poisoned");
        if let Some(opened) = self.opened.get() {
            return Ok(opened);
        }
        let auth_dir = self
            .auth_dir
            .as_deref()
            .expect("lazy HostCallbacksProvider has an auth_dir");
        let sqlite_store = Arc::new(crate::auth::SqliteSecretStore::open(auth_dir)?);
        let refresh_lock = Arc::new(AuthRefreshLock::open(auth_dir)?);
        #[cfg(feature = "test-support")]
        let close_handles: Option<Box<dyn Fn() + Send + Sync>> = {
            let close_store = Arc::clone(&sqlite_store);
            let close_lock = Arc::clone(&refresh_lock);
            Some(Box::new(move || {
                close_store.close_open_handles();
                close_lock.close_open_handles();
            }))
        };
        let secret_store: Arc<dyn SecretStore> = sqlite_store;
        let _ = self.opened.set(OpenedSubstrate {
            secret_store,
            refresh_lock,
            #[cfg(feature = "test-support")]
            close_handles,
        });
        Ok(self.opened.get().expect("OpenedSubstrate just initialized"))
    }

    /// Open the substrate only if `auth.sqlite` already exists on disk (or if
    /// `auth_dir` is a non-directory entry that `SqliteSecretStore::open` must
    /// diagnose). Anonymous reads and deletes never materialize a new auth
    /// directory or database.
    fn open_if_materialized(&self) -> Result<Option<&OpenedSubstrate>> {
        if let Some(opened) = self.opened.get() {
            return Ok(Some(opened));
        }
        let Some(auth_dir) = self.auth_dir.as_deref() else {
            return self.open().map(Some);
        };
        match std::fs::symlink_metadata(auth_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.file_type().is_dir() => {
                match std::fs::symlink_metadata(auth_dir.join("auth.sqlite")) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    _ => {}
                }
            }
            _ => {}
        }
        self.open().map(Some)
    }

    #[cfg(feature = "test-support")]
    pub fn close_open_handles(&self) {
        if let Some(opened) = self.opened.get()
            && let Some(close) = opened.close_handles.as_ref()
        {
            close();
        }
    }
}

pub(crate) fn ensure_registered_substrate_open() -> Result<()> {
    if let Some(registered) = REGISTERED.get() {
        registered.provider.ensure_open()?;
    }
    Ok(())
}

pub(crate) struct HostCallbacksState {
    pub(crate) provider: Arc<HostCallbacksProvider>,
}

/// Process-global host registration, set once per process. Every
/// `ovstorage_plugin_init_v1` call receives a process-lifetime table for
/// its host kind; both tables share one state and callback implementation.
/// Plugins may retain the table pointer for the cdylib's lifetime.
/// Multiple Stack builds share one substrate; conflicting substrates
/// fail with `Unsupported`.
struct RegisteredHost {
    provider: Arc<HostCallbacksProvider>,
    // Pinned for the static's lifetime; plugins dereference into the
    // state box from their callbacks.
    library_callbacks: Box<ffi::HostCallbacks>,
    broker_callbacks: OnceLock<Box<ffi::HostCallbacks>>,
    _state: Box<HostCallbacksState>,
}

// SAFETY: pointers are read-only after init; the boxes don't move
// once placed in the OnceLock.
unsafe impl Send for RegisteredHost {}
unsafe impl Sync for RegisteredHost {}

static REGISTERED: OnceLock<RegisteredHost> = OnceLock::new();

/// Read the process-lifetime table for a host kind, if the substrate is registered.
pub(crate) fn host_callbacks_for(
    host_kind: ffi::HostKindV1,
) -> Option<&'static ffi::HostCallbacks> {
    let registered = REGISTERED.get()?;
    Some(match host_kind {
        ffi::HostKindV1::Library => &registered.library_callbacks,
        ffi::HostKindV1::Broker => registered.broker_callbacks.get_or_init(|| {
            build_host_callbacks(
                registered.library_callbacks.host_state.cast(),
                ffi::HostKindV1::Broker,
            )
        }),
    })
}

/// First call wins; same Arcs are no-ops; different Arcs return Err.
pub(crate) fn register_host_substrate(provider: Arc<HostCallbacksProvider>) -> Result<()> {
    let mut newly_registered = false;
    let existing = REGISTERED.get_or_init(|| {
        newly_registered = true;
        let mut state = Box::new(HostCallbacksState {
            provider: provider.clone(),
        });
        let callbacks = build_host_callbacks(&mut *state, ffi::HostKindV1::Library);
        let ptr: *const ffi::HostCallbacks = &*callbacks;
        // SAFETY: callbacks lives in the static for the process's
        // lifetime; the box's address is stable.
        unsafe {
            marshal::register_host(ptr);
        }
        RegisteredHost {
            provider: provider.clone(),
            library_callbacks: callbacks,
            broker_callbacks: OnceLock::new(),
            _state: state,
        }
    });
    if newly_registered {
        info!("host substrate registered");
    }
    if Arc::ptr_eq(&existing.provider, &provider)
        || (existing.provider.auth_dir.is_some() && existing.provider.auth_dir == provider.auth_dir)
        || existing
            .provider
            .opened
            .get()
            .zip(provider.opened.get())
            .is_some_and(|(left, right)| {
                Arc::ptr_eq(&left.secret_store, &right.secret_store)
                    && Arc::ptr_eq(&left.refresh_lock, &right.refresh_lock)
            })
    {
        Ok(())
    } else {
        warn!(error.code = ?ErrorCode::Unsupported, "host substrate conflict: a different SecretStore/AuthRefreshLock pair was already registered");
        Err(Error::new(
            ErrorCode::Unsupported,
            "ovstorage host callbacks are process-global (plugin SPI \
             registers them set-once-per-process); a different \
             SecretStore + AuthRefreshLock pair has already been \
             registered. Reuse the existing substrate or run the \
             second Stack host in a separate process. The ovstorage broker \
             provides a process boundary but is not recommended for new \
             deployments (see docs/public/plugin-storage/plugin-broker.md).",
        ))
    }
}

/// The state and returned table must outlive any plugin retaining their pointers.
fn build_host_callbacks(
    state: *mut HostCallbacksState,
    host_kind: ffi::HostKindV1,
) -> Box<ffi::HostCallbacks> {
    Box::new(ffi::HostCallbacks {
        struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
        host_state: state.cast(),
        secret_get: host_secret_get,
        secret_put: host_secret_put,
        secret_delete: host_secret_delete,
        // The legacy slot preserves serialization without a wait bound.
        // Bounded callers use the try slot and retain their local credential
        // on contention without invoking a grant or persistence callback.
        auth_refresh_lock_with_refresh: host_auth_refresh_lock_with_refresh,
        host_kind: host_kind as u32,
        log: host_log,
        metrics: &crate::plugin_metrics::SINK,
        counter: Some(host_counter),
        tracer: &crate::host_tracer::HOST_TRACER_VTABLE,
        auth_refresh_lock_try_with_refresh: Some(host_auth_refresh_lock_try_with_refresh),
        token_rotated: Some(host_token_rotated),
    })
}

/// Fan a plugin's token-change report out to the credential authority's
/// watchers. Copies the borrowed key and realm; never blocks and never calls
/// back into the plugin. A malformed key is dropped; a malformed realm is
/// reported as none.
unsafe extern "C" fn host_token_rotated(
    _state: *mut core::ffi::c_void,
    key: *const ffi::ConnectionKey,
    realm: *const ffi::Str,
    generation: u64,
    expires_at_unix_nanos: u64,
    reason: u32,
) {
    let _ = std::panic::catch_unwind(|| {
        if key.is_null() {
            return;
        }
        // SAFETY: the plugin lends a valid key for the duration of the call.
        let (target, id) = unsafe {
            let key = &*key;
            match (borrow_str(&key.target, "target"), borrow_str(&key.id, "id")) {
                (Ok(target), Ok(id)) => (target.to_owned(), id.to_owned()),
                _ => return,
            }
        };
        // SAFETY: a non-NULL realm is lent for the duration of the call.
        let realm = (!realm.is_null())
            .then(|| unsafe { borrow_str(&*realm, "realm") }.ok())
            .flatten()
            .map(str::to_owned);
        crate::credential_authority::publish_token_change(
            crate::credential_authority::token_change_from_parts(
                target,
                id,
                realm,
                generation,
                expires_at_unix_nanos,
                reason,
            ),
        );
    });
}

/// Copy borrowed plugin metric data into the host's recorder. Recorder
/// panics are contained here so they cannot unwind through the plugin ABI.
unsafe extern "C" fn host_counter(
    _state: *mut core::ffi::c_void,
    name: *const ffi::Str,
    labels: *const ffi::MetricLabel,
    label_count: usize,
    value: u64,
) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: callback inputs follow HostCounterFn's borrowed-data
        // contract. Null optional arrays are handled before making a slice.
        unsafe {
            let Some(name) = read_log_str(name) else {
                return;
            };
            let labels = if label_count == 0 {
                &[][..]
            } else if labels.is_null()
                || label_count > isize::MAX as usize / std::mem::size_of::<ffi::MetricLabel>()
            {
                return;
            } else {
                std::slice::from_raw_parts(labels, label_count)
            };
            let Some(labels) = labels
                .iter()
                .map(|label| {
                    Some(metrics::Label::new(
                        read_log_str(&label.key)?,
                        read_log_str(&label.value)?,
                    ))
                })
                .collect::<Option<Vec<_>>>()
            else {
                return;
            };
            metrics::counter!(name, labels).increment(value);
        }
    });
}

/// Forwards one plugin event into the host's logging pipeline. Routed
/// through `log::log!` (not `tracing::event!`) because the plugin's
/// target is only known at runtime, and `tracing::event!`'s `target:`
/// requires a const expression. `tracing-log::LogTracer` (installed by
/// `tracing_init::init_tracing`) translates the log record into a
/// tracing event whose metadata target IS the plugin's runtime target,
/// so `RUST_LOG=ovstorage_plugin_nucleus=trace` filters work normally.
unsafe extern "C" fn host_log(
    _state: *mut core::ffi::c_void,
    level: u8,
    target: *const ffi::Str,
    message: *const ffi::Str,
) {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    unsafe {
        let target = read_log_str(target);
        let message = read_log_str(message);
        let target_ref = target.as_deref().unwrap_or("plugin");
        let message_ref = message
            .as_deref()
            .unwrap_or("<plugin emitted unreadable log message>");
        let log_level = match level {
            x if x == ffi::LogLevelV1::Trace as u8 => log::Level::Trace,
            x if x == ffi::LogLevelV1::Debug as u8 => log::Level::Debug,
            x if x == ffi::LogLevelV1::Warn as u8 => log::Level::Warn,
            x if x == ffi::LogLevelV1::Error as u8 => log::Level::Error,
            // Info plus any unknown future level falls through here.
            _ => log::Level::Info,
        };
        log::log!(target: target_ref, log_level, "{message_ref}");
    }
}

/// Read a borrowed plugin-supplied UTF-8 string. Returns `None` for null
/// pointer or non-UTF-8 bytes; the host then substitutes a placeholder
/// rather than dropping the event.
unsafe fn read_log_str(value: *const ffi::Str) -> Option<String> {
    unsafe {
        if value.is_null() {
            return None;
        }
        let s = &*value;
        if s.ptr.is_null() {
            return None;
        }
        let bytes = std::slice::from_raw_parts(s.ptr as *const u8, s.len);
        std::str::from_utf8(bytes).ok().map(str::to_string)
    }
}

unsafe extern "C" fn host_secret_get(
    state: *mut core::ffi::c_void,
    key: *const ffi::SecretKey,
    out_value: *mut ffi::Optional<ffi::SecretBytes>,
) -> *mut ffi::Error {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let span = debug_span!("host.secret_get");
    let _enter = span.enter();
    unsafe {
        let result = (|| -> Result<()> {
            let provider = host_provider(state)?;
            let key = read_secret_key(key)?;
            let value = match provider.open_if_materialized()? {
                Some(opened) => {
                    opened
                        .secret_store
                        .get(&key.backend_kind, &key.connection_id.0, &key.field)?
                }
                None => None,
            };
            match value {
                Some(bytes) => {
                    let ffi_bytes = marshal::descriptor::secret_bytes_to_ffi(bytes);
                    ptr::write(out_value, ffi::Optional::some(ffi_bytes));
                }
                None => {
                    ptr::write(out_value, ffi::Optional::none());
                }
            }
            Ok(())
        })();
        error_into_raw(result)
    }
}

unsafe extern "C" fn host_secret_put(
    state: *mut core::ffi::c_void,
    key: *const ffi::SecretKey,
    value: *const ffi::SecretBytes,
) -> *mut ffi::Error {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let span = debug_span!("host.secret_put");
    let _enter = span.enter();
    unsafe {
        let result = (|| -> Result<()> {
            let provider = host_provider(state)?;
            let key = read_secret_key(key)?;
            if value.is_null() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "secret_put: value pointer is null",
                ));
            }
            let bytes_slice =
                std::slice::from_raw_parts((*value).bytes.ptr as *const u8, (*value).bytes.len);
            let secret = ovstorage_plugin::SecretBytes(bytes_slice.to_vec());
            provider.open()?.secret_store.put(
                &key.backend_kind,
                &key.connection_id.0,
                &key.field,
                &secret,
            )
        })();
        error_into_raw(result)
    }
}

unsafe extern "C" fn host_secret_delete(
    state: *mut core::ffi::c_void,
    key: *const ffi::SecretKey,
) -> *mut ffi::Error {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let span = debug_span!("host.secret_delete");
    let _enter = span.enter();
    unsafe {
        let result = (|| -> Result<()> {
            let provider = host_provider(state)?;
            let key = read_secret_key(key)?;
            let Some(opened) = provider.open_if_materialized()? else {
                return Ok(());
            };
            opened
                .secret_store
                .delete(&key.backend_kind, &key.connection_id.0, &key.field)
        })();
        error_into_raw(result)
    }
}

unsafe extern "C" fn host_auth_refresh_lock_with_refresh(
    state: *mut core::ffi::c_void,
    backend_kind: *const ffi::Str,
    connection_id: *const ffi::ConnectionId,
    freshness_window_ms: u64,
    refresh_state: *mut core::ffi::c_void,
    refresh_fn: ffi::HostRefreshFn,
) -> *mut ffi::Error {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let span = debug_span!("host.auth_refresh_lock");
    let _enter = span.enter();
    unsafe {
        let result = (|| -> Result<()> {
            let provider = host_provider(state)?;
            if backend_kind.is_null() || connection_id.is_null() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "auth_refresh_lock_with_refresh: backend_kind/connection_id is null",
                ));
            }
            let backend_kind = borrow_str(&*backend_kind, "backend_kind")?;
            let connection_id_str = borrow_str(&(*connection_id).id, "connection_id")?;
            let window = Duration::from_millis(freshness_window_ms);
            let outcome = provider.open()?.refresh_lock.with_refresh_unbounded::<()>(
                backend_kind,
                connection_id_str,
                window,
                || {
                    let err_ptr = refresh_fn(refresh_state);
                    if err_ptr.is_null() {
                        Ok(RefreshRecord {
                            value: (),
                            snapshot: AuthRefreshSnapshot {
                                refreshed_unix_ms: unix_ms(),
                                expires_at_unix_ms: None,
                            },
                        })
                    } else {
                        Err(marshal::error::from_ffi(ffi::abi_alloc::abi_unbox(err_ptr)))
                    }
                },
            )?;
            // Both Refreshed(()) and Skipped(_) signal success to the plugin.
            match outcome {
                RefreshOutcome::Refreshed(()) => (),
                RefreshOutcome::Skipped(_) => (),
            };
            Ok(())
        })();
        error_into_raw(result)
    }
}

unsafe extern "C" fn host_auth_refresh_lock_try_with_refresh(
    state: *mut core::ffi::c_void,
    backend_kind: *const ffi::Str,
    connection_id: *const ffi::ConnectionId,
    freshness_window_ms: u64,
    lock_timeout_ms: u64,
    refresh_state: *mut core::ffi::c_void,
    refresh_fn: ffi::HostRefreshFn,
    out_acquired: *mut bool,
) -> *mut ffi::Error {
    let _marked = ovstorage_plugin::runtime_thread::enter_runtime_thread();
    let span = debug_span!("host.auth_refresh_lock_try");
    let _enter = span.enter();
    unsafe {
        if !out_acquired.is_null() {
            *out_acquired = false;
        }
        let result = (|| -> Result<()> {
            let provider = host_provider(state)?;
            if backend_kind.is_null() || connection_id.is_null() || out_acquired.is_null() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "auth_refresh_lock_try_with_refresh: backend_kind/connection_id/out_acquired is null",
                ));
            }
            let backend_kind = borrow_str(&*backend_kind, "backend_kind")?;
            let connection_id_str = borrow_str(&(*connection_id).id, "connection_id")?;
            let outcome = provider.open()?.refresh_lock.try_with_refresh::<()>(
                backend_kind,
                connection_id_str,
                Duration::from_millis(freshness_window_ms),
                Duration::from_millis(lock_timeout_ms),
                || {
                    let err_ptr = refresh_fn(refresh_state);
                    if err_ptr.is_null() {
                        Ok(RefreshRecord {
                            value: (),
                            snapshot: AuthRefreshSnapshot {
                                refreshed_unix_ms: unix_ms(),
                                expires_at_unix_ms: None,
                            },
                        })
                    } else {
                        Err(marshal::error::from_ffi(ffi::abi_alloc::abi_unbox(err_ptr)))
                    }
                },
            )?;
            // Both Refreshed(()) and Skipped(_) mean the lock was acquired.
            *out_acquired = outcome.is_some();
            Ok(())
        })();
        error_into_raw(result)
    }
}

unsafe fn host_provider(state: *mut core::ffi::c_void) -> Result<Arc<HostCallbacksProvider>> {
    unsafe {
        if state.is_null() {
            return Err(Error::new(
                ErrorCode::Internal,
                "host callback invoked with null host_state",
            ));
        }
        let state = &*(state as *const HostCallbacksState);
        Ok(Arc::clone(&state.provider))
    }
}

struct DecodedKey {
    backend_kind: String,
    connection_id: ConnectionId,
    field: String,
}

unsafe fn read_secret_key(key: *const ffi::SecretKey) -> Result<DecodedKey> {
    unsafe {
        if key.is_null() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "keyring callback: key pointer is null",
            ));
        }
        let key = &*key;
        let backend_kind = borrow_str(&key.backend_kind, "backend_kind")?.to_owned();
        let connection_id = borrow_str(&key.connection_id.id, "connection_id")?.to_owned();
        let field = borrow_str(&key.field, "field")?.to_owned();
        if connection_id.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "connection id must not be empty",
            ));
        }
        Ok(DecodedKey {
            backend_kind,
            connection_id: ConnectionId(connection_id),
            field,
        })
    }
}

unsafe fn borrow_str<'a>(value: &'a ffi::Str, field: &str) -> Result<&'a str> {
    unsafe {
        if value.ptr.is_null() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{field} is null"),
            ));
        }
        let bytes = std::slice::from_raw_parts(value.ptr as *const u8, value.len);
        std::str::from_utf8(bytes)
            .map_err(|_| Error::new(ErrorCode::InvalidArgument, format!("{field} is not UTF-8")))
    }
}

fn error_into_raw(result: Result<()>) -> *mut ffi::Error {
    match result {
        Ok(()) => ptr::null_mut(),
        Err(error) => ffi::abi_alloc::abi_box(marshal::error::to_ffi(&error)),
    }
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::SqliteSecretStore;
    use std::ffi::c_void;
    use std::mem::{offset_of, size_of};
    use std::sync::mpsc;
    use std::time::Instant;

    #[test]
    fn host_callbacks_append_full_tracer_table() {
        let state_dir = tempfile::tempdir().expect("host state directory");
        let provider = HostCallbacksProvider::new(
            Arc::new(crate::auth::SqliteSecretStore::open(state_dir.path()).expect("secret store")),
            Arc::new(AuthRefreshLock::open(state_dir.path()).expect("refresh lock")),
        );
        let mut state = Box::new(HostCallbacksState { provider });
        let callbacks = build_host_callbacks(&mut *state, ffi::HostKindV1::Library);

        assert_eq!(callbacks.struct_size, size_of::<ffi::HostCallbacks>());
        assert_eq!(
            offset_of!(ffi::HostCallbacks, tracer),
            offset_of!(ffi::HostCallbacks, counter) + size_of::<Option<ffi::HostCounterFn>>()
        );
        assert!(!callbacks.tracer.is_null());
        // SAFETY: build_host_callbacks supplies a static tracer table, and both
        // the callback allocation and its host state remain alive for this test.
        unsafe {
            assert_eq!(
                (*callbacks.tracer).struct_size,
                size_of::<ffi::HostTracerV1>()
            );
            assert!(
                marshal::HostCallbacks::from_raw(&*callbacks)
                    .unwrap()
                    .tracer()
                    .is_some()
            );
        }
    }

    fn callbacks(dir: &std::path::Path) -> (Box<ffi::HostCallbacks>, Box<HostCallbacksState>) {
        let mut state = Box::new(HostCallbacksState {
            provider: HostCallbacksProvider::new(
                Arc::new(SqliteSecretStore::open(dir).expect("secret store")),
                Arc::new(AuthRefreshLock::open(dir).expect("refresh lock")),
            ),
        });
        let callbacks = build_host_callbacks(&mut *state, ffi::HostKindV1::Library);
        (callbacks, state)
    }

    unsafe extern "C" fn counting_refresh_fn(state: *mut c_void) -> *mut ffi::Error {
        // SAFETY: tests pass an exclusively borrowed usize for the synchronous call.
        unsafe { *(state as *mut usize) += 1 };
        ptr::null_mut()
    }

    unsafe extern "C" fn failing_refresh_fn(_state: *mut c_void) -> *mut ffi::Error {
        error_into_raw(Err(Error::new(ErrorCode::Internal, "refresh failed")))
    }

    unsafe extern "C" fn marker_recording_refresh_fn(state: *mut c_void) -> *mut ffi::Error {
        // SAFETY: the test passes an exclusively borrowed Option<bool>.
        unsafe { *(state as *mut Option<bool>) = Some(crate::is_runtime_thread()) };
        ptr::null_mut()
    }

    #[test]
    fn host_callbacks_run_marked_as_a_runtime_thread() {
        let dir = tempfile::tempdir().expect("refresh-lock dir");
        let (callbacks, _state) = callbacks(dir.path());
        let backend_kind = marshal::primitive::str_ref_to_ffi("nucleus");
        let connection_id =
            marshal::connection::connection_id_to_ffi(ConnectionId("connection".into()));
        let mut observed: Option<bool> = None;
        // SAFETY: the callback table, state, strings and slot remain live for
        // the entire synchronous invocation on this thread.
        let error = unsafe {
            (callbacks.auth_refresh_lock_with_refresh)(
                callbacks.host_state,
                &backend_kind,
                &connection_id,
                0,
                &mut observed as *mut _ as *mut c_void,
                marker_recording_refresh_fn,
            )
        };
        assert!(error.is_null());
        assert_eq!(observed, Some(true));
        assert!(!crate::is_runtime_thread());
    }

    #[test]
    fn legacy_refresh_callback_waits_for_peer_before_invoking_refresh() {
        let dir = tempfile::tempdir().expect("refresh-lock dir");
        let holder_lock = AuthRefreshLock::open(dir.path()).expect("peer refresh lock");
        let (held_tx, held_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            holder_lock
                .try_with_refresh(
                    "nucleus",
                    "connection",
                    Duration::ZERO,
                    Duration::from_secs(10),
                    || {
                        held_tx.send(()).expect("notify lock held");
                        release_rx
                            .recv_timeout(Duration::from_secs(10))
                            .expect("release held lock");
                        Ok(RefreshRecord {
                            value: (),
                            snapshot: AuthRefreshSnapshot {
                                refreshed_unix_ms: unix_ms(),
                                expires_at_unix_ms: None,
                            },
                        })
                    },
                )
                .expect("holder refresh")
                .expect("holder acquired lock");
        });
        held_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("lock held");

        let waiter_dir = dir.path().to_path_buf();
        let (attempt_tx, attempt_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let (callbacks, _state) = callbacks(&waiter_dir);
            let backend_kind = marshal::primitive::str_ref_to_ffi("nucleus");
            let connection_id =
                marshal::connection::connection_id_to_ffi(ConnectionId("connection".into()));
            let mut count = 0usize;
            attempt_tx.send(()).expect("notify legacy attempt");
            // SAFETY: the callback table, state, strings and counter remain
            // live for the entire synchronous invocation on this thread.
            let error = unsafe {
                (callbacks.auth_refresh_lock_with_refresh)(
                    callbacks.host_state,
                    &backend_kind,
                    &connection_id,
                    0,
                    &mut count as *mut _ as *mut c_void,
                    counting_refresh_fn,
                )
            };
            assert!(error.is_null());
            done_tx.send(count).expect("report legacy refresh");
        });
        attempt_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("legacy attempt started");
        let while_held = done_rx.recv_timeout(Duration::from_millis(200));
        release_tx.send(()).expect("release holder");
        holder.join().expect("holder thread");
        assert!(matches!(while_held, Err(mpsc::RecvTimeoutError::Timeout)));
        assert_eq!(
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("legacy refresh completes after release"),
            1,
        );
        waiter.join().expect("legacy waiter thread");
    }

    #[test]
    fn bounded_refresh_callback_reports_contention_then_acquires() {
        let dir = tempfile::tempdir().expect("refresh-lock dir");
        let (callbacks, _state) = callbacks(dir.path());
        let try_refresh = callbacks.auth_refresh_lock_try_with_refresh.unwrap();
        let holder_lock = AuthRefreshLock::open(dir.path()).expect("second refresh lock");
        let (held_tx, held_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            holder_lock
                .try_with_refresh(
                    "nucleus",
                    "connection",
                    Duration::ZERO,
                    Duration::from_secs(10),
                    || {
                        held_tx.send(()).expect("notify lock held");
                        release_rx
                            .recv_timeout(Duration::from_secs(10))
                            .expect("release held lock");
                        Ok(RefreshRecord {
                            value: (),
                            snapshot: AuthRefreshSnapshot {
                                refreshed_unix_ms: unix_ms(),
                                expires_at_unix_ms: None,
                            },
                        })
                    },
                )
                .expect("holder refresh")
                .expect("holder acquired lock");
        });
        held_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("lock held");

        let backend_kind = marshal::primitive::str_ref_to_ffi("nucleus");
        let connection_id =
            marshal::connection::connection_id_to_ffi(ConnectionId("connection".into()));
        let mut count = 0usize;
        let mut acquired = true;
        let start = Instant::now();
        // SAFETY: state, strings, counter and output remain live throughout the call.
        let error = unsafe {
            try_refresh(
                callbacks.host_state,
                &backend_kind,
                &connection_id,
                0,
                200,
                &mut count as *mut _ as *mut c_void,
                counting_refresh_fn,
                &mut acquired,
            )
        };
        let elapsed = start.elapsed();
        release_tx.send(()).expect("release holder");
        holder.join().expect("holder thread");
        assert!(error.is_null());
        assert!(!acquired);
        assert_eq!(count, 0);
        assert!(
            elapsed >= Duration::from_millis(200),
            "elapsed: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "elapsed: {elapsed:?}");

        // Zero freshness forces a refresh; a fresh record then skips the callback.
        for freshness_window_ms in [0, 60_000] {
            acquired = false;
            // SAFETY: all callback arguments remain live and exclusively borrowed.
            let error = unsafe {
                try_refresh(
                    callbacks.host_state,
                    &backend_kind,
                    &connection_id,
                    freshness_window_ms,
                    200,
                    &mut count as *mut _ as *mut c_void,
                    counting_refresh_fn,
                    &mut acquired,
                )
            };
            assert!(error.is_null());
            assert!(acquired);
            assert_eq!(count, 1);
        }
        drop(backend_kind);
        drop(connection_id);
    }

    #[test]
    fn bounded_refresh_callback_validates_arguments_and_propagates_errors() {
        let dir = tempfile::tempdir().expect("refresh-lock dir");
        let (callbacks, _state) = callbacks(dir.path());
        let try_refresh = callbacks.auth_refresh_lock_try_with_refresh.unwrap();
        let backend_kind = marshal::primitive::str_ref_to_ffi("nucleus");
        let connection_id =
            marshal::connection::connection_id_to_ffi(ConnectionId("connection".into()));
        let mut count = 0usize;
        for null_argument in 0..3 {
            let mut acquired = true;
            // SAFETY: null arguments must be rejected before dereferencing them;
            // every other argument points to live, exclusively borrowed state.
            let error = unsafe {
                try_refresh(
                    callbacks.host_state,
                    if null_argument == 0 {
                        ptr::null()
                    } else {
                        &backend_kind
                    },
                    if null_argument == 1 {
                        ptr::null()
                    } else {
                        &connection_id
                    },
                    0,
                    0,
                    &mut count as *mut _ as *mut c_void,
                    counting_refresh_fn,
                    if null_argument == 2 {
                        ptr::null_mut()
                    } else {
                        &mut acquired
                    },
                )
            };
            assert!(!error.is_null());
            // SAFETY: the callback returned an owned ABI error.
            let error = unsafe { marshal::error::from_ffi(ffi::abi_alloc::abi_unbox(error)) };
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert_eq!(count, 0);
            if null_argument != 2 {
                assert!(!acquired);
            }
        }
        let mut acquired = true;
        // SAFETY: strings, host state and output are live; the failing callback
        // does not use its opaque refresh state.
        let error = unsafe {
            try_refresh(
                callbacks.host_state,
                &backend_kind,
                &connection_id,
                0,
                0,
                ptr::null_mut(),
                failing_refresh_fn,
                &mut acquired,
            )
        };
        assert!(!error.is_null());
        // SAFETY: the callback returned an owned ABI error.
        let error = unsafe { marshal::error::from_ffi(ffi::abi_alloc::abi_unbox(error)) };
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(error.message(), "refresh failed");
        assert!(!acquired);
        drop(backend_kind);
        drop(connection_id);
    }

    #[test]
    fn lazy_provider_creates_auth_directory_on_first_refresh_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        for bounded in [false, true] {
            let auth_dir = dir.path().join(if bounded { "bounded" } else { "legacy" });
            let mut state = Box::new(HostCallbacksState {
                provider: HostCallbacksProvider::new_lazy(auth_dir.clone()),
            });
            let callbacks = build_host_callbacks(&mut *state, ffi::HostKindV1::Library);
            // SAFETY: callbacks and state remain live for this test.
            let host = unsafe { marshal::HostCallbacks::from_raw(&*callbacks).unwrap() };
            assert!(!auth_dir.exists());
            let connection_id = ConnectionId("c1".into());
            let mut calls = 0;
            let refresh = || {
                assert!(auth_dir.join("auth.sqlite").exists());
                calls += 1;
                Ok(())
            };
            if bounded {
                assert_eq!(
                    host.auth_refresh_lock_try_with_refresh(
                        "nucleus",
                        &connection_id,
                        Duration::ZERO,
                        Duration::from_secs(1),
                        refresh,
                    )
                    .unwrap(),
                    marshal::RefreshLockAttempt::Acquired
                );
            } else {
                host.auth_refresh_lock_with_refresh(
                    "nucleus",
                    &connection_id,
                    Duration::ZERO,
                    refresh,
                )
                .unwrap();
            }
            assert_eq!(calls, 1);
            assert!(auth_dir.join("auth.sqlite").exists());
        }
    }

    #[test]
    fn lazy_provider_creates_auth_directory_on_first_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let auth_dir = dir.path().join("auth");
        let mut state = Box::new(HostCallbacksState {
            provider: HostCallbacksProvider::new_lazy(auth_dir.clone()),
        });
        let callbacks = build_host_callbacks(&mut *state, ffi::HostKindV1::Library);
        // SAFETY: callbacks and state remain live for this test.
        let host = unsafe { marshal::HostCallbacks::from_raw(&*callbacks).unwrap() };
        assert!(
            !auth_dir.exists(),
            "registering a lazy provider must not create the auth directory"
        );

        let connection_id = ConnectionId("c1".into());
        assert_eq!(
            host.secret_get("nucleus", &connection_id, "token").unwrap(),
            None
        );
        assert!(
            !auth_dir.exists(),
            "reading from an unmaterialized store must not create the auth directory"
        );

        host.secret_delete("nucleus", &connection_id, "token")
            .unwrap();
        assert!(
            !auth_dir.exists(),
            "deleting from an unmaterialized store must not create the auth directory"
        );

        let value = crate::SecretBytes(b"secret-value".to_vec());
        host.secret_put("nucleus", &connection_id, "token", &value)
            .unwrap();
        assert!(
            auth_dir.join("auth.sqlite").exists(),
            "storing a credential must lazily create the auth directory and database"
        );

        assert_eq!(
            host.secret_get("nucleus", &connection_id, "token")
                .unwrap()
                .as_ref()
                .map(|bytes| bytes.0.as_slice()),
            Some(b"secret-value".as_slice())
        );
    }
}
